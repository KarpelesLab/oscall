//! `oscall::fs::open_beneath`: what may be opened under a directory, and
//! every way out of it that must be refused.
//!
//! The same cases run twice on Linux: with `openat2` where the kernel has
//! it, and in a thread whose `seccomp` filter refuses `openat2`, where
//! oscall walks the path itself as it does on the other systems.

mod common;

use std::path::{MAIN_SEPARATOR_STR, Path};

use oscall::fs::{self, OpenOptions};
use oscall::{ErrorKind, OwnedHandle, io};

const READ: OpenOptions = OpenOptions::new().read(true);
const CREATE: OpenOptions = OpenOptions::new().write(true).create(true).truncate(true);
const CREATE_NEW: OpenOptions = OpenOptions::new().write(true).create_new(true);
const DIRECTORY: OpenOptions = OpenOptions::new().read(true).directory(true);

fn s(path: &Path) -> &str {
    path.to_str().unwrap()
}

fn read_all(handle: &OwnedHandle) -> Vec<u8> {
    let mut all = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match io::read(handle, &mut buf).unwrap() {
            0 => return all,
            n => all.extend_from_slice(&buf[..n]),
        }
    }
}

/// A relative path with the separator of the system, which is what a
/// link's target must have on Windows.
fn native(path: &str) -> String {
    path.replace('/', MAIN_SEPARATOR_STR)
}

/// Makes the link `link` under `dir`, to `target`, and says whether it
/// could: Windows wants a privilege for it, which the runners of GitHub
/// have, and WASI hosts may refuse a target that leaves the directory.
fn link(dir: &OwnedHandle, target: &str, link: &str) -> bool {
    match fs::symlink_at(target, dir, link) {
        Ok(()) => true,
        // ERROR_PRIVILEGE_NOT_HELD
        Err(error) if cfg!(windows) && error.raw_os_error() == 1314 => {
            assert!(
                std::env::var_os("GITHUB_ACTIONS").is_none(),
                "symbolic links need a privilege the runner lacks"
            );
            false
        }
        Err(_) if cfg!(target_os = "wasi") => false,
        Err(error) => panic!("symlink({target:?}, {link:?}): {error:?}"),
    }
}

/// Every case, in a fresh tree named `name`.
fn cases(name: &str) {
    let base = common::tmp_dir(name);
    let dir = base.join("root");
    std::fs::create_dir_all(dir.join("sub").join("deep")).unwrap();
    std::fs::write(dir.join("file"), b"file").unwrap();
    std::fs::write(dir.join("sub").join("inner"), b"inner").unwrap();
    std::fs::write(base.join("outside"), b"outside").unwrap();
    let root = fs::open(s(&dir), &DIRECTORY).unwrap();
    let absolute = std::env::current_dir().unwrap().join(&dir);

    let opens = |path: &str, expected: &[u8]| {
        let handle = fs::open_beneath(&root, path, &READ)
            .unwrap_or_else(|error| panic!("{path:?}: {error:?}"));
        assert_eq!(read_all(&handle), expected, "{path:?}");
    };
    let fails = |path: &str, options: &OpenOptions, kind: ErrorKind| {
        let result = fs::open_beneath(&root, path, options);
        assert_eq!(result.map(drop).unwrap_err(), kind, "{path:?}");
    };
    let escapes = |path: &str| fails(path, &READ, ErrorKind::CrossesDevices);

    // What is under the directory, `..` included while it stays there.
    opens("file", b"file");
    opens("./file", b"file");
    opens("sub/inner", b"inner");
    opens("sub/../file", b"file");
    opens("sub/deep/../../sub/./inner", b"inner");
    if cfg!(windows) {
        opens("sub\\..\\sub\\inner", b"inner");
    }
    for path in [".", "./", "sub", "sub/", "sub/.", "sub/deep/.."] {
        let handle = fs::open_beneath(&root, path, &DIRECTORY).unwrap();
        assert!(fs::handle_metadata(&handle).unwrap().is_dir(), "{path:?}");
    }
    let sub = fs::open_beneath(&root, "sub/deep/..", &DIRECTORY).unwrap();
    assert!(fs::metadata_at(&sub, "inner").unwrap().is_file());

    // The ways out by the path itself.
    escapes("..");
    escapes("../");
    escapes("../outside");
    escapes("../root/file");
    escapes("sub/../..");
    escapes("sub/deep/../../../outside");
    escapes("./sub/../../outside");
    escapes(s(&absolute.join("file")));
    escapes("/");
    if cfg!(windows) {
        escapes("\\file");
        escapes("C:file");
        escapes("C:\\file");
    }
    // Nothing was created by a path that leaves.
    fails("../created", &CREATE, ErrorKind::CrossesDevices);
    assert!(!base.join("created").exists());

    // The ordinary failures.
    fails("", &READ, ErrorKind::NotFound);
    fails("fi\0le", &READ, ErrorKind::InvalidInput);
    fails("missing", &READ, ErrorKind::NotFound);
    fails("missing/file", &READ, ErrorKind::NotFound);
    fails("file/", &READ, ErrorKind::NotADirectory);
    fails("file/x", &READ, ErrorKind::NotADirectory);
    fails("file", &CREATE_NEW, ErrorKind::AlreadyExists);
    fails("file", &DIRECTORY, ErrorKind::NotADirectory);

    // What is created is created under the directory.
    drop(fs::open_beneath(&root, "sub/../made", &CREATE_NEW).unwrap());
    assert!(dir.join("made").is_file());

    // Links: relative ones that stay inside are followed, on the way and
    // at the end.
    if !link(&root, &native("sub/inner"), "to-inner") {
        eprintln!("symbolic links cannot be made here: not tested");
        return;
    }
    opens("to-inner", b"inner");
    assert!(link(&root, "sub", "to-sub"));
    opens("to-sub/inner", b"inner");
    opens("to-sub/../file", b"file");
    // Targets that go up, which Node's WASI refuses to make.
    if link(&root, &native("../file"), "sub/up-file") {
        opens("sub/up-file", b"file");
        assert!(link(&root, &native("../sub"), "sub/up-sub"));
        opens("sub/up-sub/up-sub/inner", b"inner");
        // `deep/back` is the directory itself, from which `..` leaves.
        assert!(link(&root, &native("../.."), "sub/deep/back"));
        opens("sub/deep/back/file", b"file");
        opens("sub/deep/back/sub/deep/back/file", b"file");
        escapes("sub/deep/back/..");
        escapes("sub/deep/back/../outside");
        let back = fs::open_beneath(&root, "sub/deep/back", &DIRECTORY).unwrap();
        assert!(fs::metadata_at(&back, "file").unwrap().is_file());
    }

    // The last component, when it is not to be followed.
    fails("to-inner", &READ.no_follow(true), ErrorKind::FilesystemLoop);
    fails(
        "to-sub",
        &DIRECTORY.no_follow(true),
        ErrorKind::FilesystemLoop,
    );
    // Created through a link that points to nothing yet, where it points.
    if link(&root, &native("sub/target"), "dangling") {
        drop(fs::open_beneath(&root, "dangling", &CREATE).unwrap());
        assert!(dir.join("sub").join("target").is_file());
        // Never through a link, with `create_new`: the link exists,
        // whether or not what it points to does. A WASI host may answer
        // for the link not followed instead (Node's: ELOOP).
        let exists = |path: &str| {
            let error = fs::open_beneath(&root, path, &CREATE_NEW)
                .map(drop)
                .unwrap_err();
            let loops = cfg!(target_os = "wasi") && error == ErrorKind::FilesystemLoop;
            assert!(
                loops || error == ErrorKind::AlreadyExists,
                "{path:?}: {error:?}"
            );
        };
        exists("to-inner");
        assert!(link(&root, &native("sub/never"), "dangling-new"));
        exists("dangling-new");
        assert!(!dir.join("sub").join("never").exists());
    }

    // A handle of a path alone is of what a link points to, unless the
    // link is not to be followed.
    #[cfg(any(target_os = "linux", target_os = "fullrust"))]
    {
        use oscall::fs::linux::OpenOptionsExt;
        let path_only = OpenOptions::new().path_only(true);
        for path in ["to-inner", "to-sub/inner", "to-sub"] {
            let handle = fs::open_beneath(&root, path, &path_only).unwrap();
            let meta = fs::handle_metadata(&handle).unwrap();
            assert!(!meta.is_symlink(), "{path:?}");
        }
        let handle = fs::open_beneath(&root, "to-inner", &path_only.no_follow(true)).unwrap();
        assert!(fs::handle_metadata(&handle).unwrap().is_symlink());
        assert!(link(&root, "../outside", "path-up"));
        fails("path-up", &path_only, ErrorKind::CrossesDevices);
    }

    // Links that lead out: relative ones that climb above, absolute ones
    // even to what is under the directory.
    if link(&root, &native("../outside"), "up") {
        escapes("up");
        fails("up", &CREATE, ErrorKind::CrossesDevices);
    }
    if link(&root, &native("../../outside"), "sub/up-up") {
        escapes("sub/up-up");
    }
    if link(&root, &native("../../.."), "sub/deep/above") {
        escapes("sub/deep/above/outside");
        escapes("sub/deep/above");
    }
    if link(&root, &native("deep/../../.."), "sub/round") {
        escapes("sub/round/outside");
    }
    if link(&root, s(&absolute.join("file")), "absolute-in") {
        escapes("absolute-in");
        assert!(link(&root, s(&absolute.join("sub")), "absolute-dir"));
        escapes("absolute-dir/inner");
        let outside = std::env::current_dir().unwrap().join(&base).join("outside");
        assert!(link(&root, s(&outside), "absolute-out"));
        escapes("absolute-out");
        // Not even created through.
        let created = std::env::current_dir().unwrap().join(&base).join("created");
        assert!(link(&root, s(&created), "absolute-new"));
        fails("absolute-new", &CREATE, ErrorKind::CrossesDevices);
        assert!(!created.exists());
        // An absolute link is not refused when it is not followed.
        fails(
            "absolute-out",
            &READ.no_follow(true),
            ErrorKind::FilesystemLoop,
        );
    }
    // On Windows, absolute targets that name no drive: a share, and a
    // volume. They are read back as written, and lead out.
    if cfg!(windows) && link(&root, s(&absolute.join("file")), "absolute-drive") {
        for (target, name) in [
            (r"\\localhost\oscall-none\file", "share"),
            (
                r"\\?\Volume{00000000-0000-0000-0000-000000000000}\file",
                "volume",
            ),
        ] {
            assert!(link(&root, target, name));
            let mut buf = [0u8; 256];
            let len = fs::read_link_at(&root, name, &mut buf).unwrap();
            assert_eq!(&buf[..len], target.as_bytes(), "{name}");
            escapes(name);
        }
    }
    if !cfg!(windows) && link(&root, "/", "slash") {
        escapes("slash");
        escapes("slash/etc");
    }

    // Loops, and how many links are too many: 40 are followed, as Linux.
    assert!(link(&root, "loop-b", "loop-a"));
    assert!(link(&root, "loop-a", "loop-b"));
    fails("loop-a", &READ, ErrorKind::FilesystemLoop);
    fails("loop-a/x", &READ, ErrorKind::FilesystemLoop);
    assert!(link(&root, "self", "self"));
    fails("self", &READ, ErrorKind::FilesystemLoop);
    assert!(link(&root, "file", "chain-0"));
    for i in 1..=40 {
        assert!(link(
            &root,
            &format!("chain-{}", i - 1),
            &format!("chain-{i}")
        ));
    }
    // `chain-39` takes 40 links to reach the file, `chain-40` 41.
    opens("chain-39", b"file");
    fails("chain-40", &READ, ErrorKind::FilesystemLoop);
}

#[test]
fn beneath() {
    cases("fs-beneath");
}

/// The same, where the kernel does not do it: `openat2` refused by a
/// filter, as some container runtimes do.
#[cfg(any(target_os = "linux", target_os = "fullrust"))]
#[test]
fn beneath_walked() {
    use oscall::process::linux::{self, seccomp};
    use oscall::raw::linux::nr;

    // The filter is the thread's own: the other tests keep `openat2`.
    std::thread::spawn(|| {
        let mut buf = [seccomp::Instruction::default(); seccomp::len_for(1)];
        // EPERM, which oscall does not remember as it does ENOSYS.
        let program =
            seccomp::deny_list(&mut buf, &[nr::OPENAT2], seccomp::Action::Errno(1)).unwrap();
        let installed = linux::set_no_new_privileges()
            .and_then(|()| seccomp::install(program, seccomp::FilterFlags::empty()));
        if let Err(error) = installed {
            // qemu-user does not filter.
            eprintln!("no seccomp filter ({error:?}): the walk is not tested");
            return;
        }
        cases("fs-beneath-walked");
    })
    .join()
    .unwrap();
}
