//! `oscall::fs::unix` under a directory: the owner, FIFOs and permission
//! checks of a path relative to an open directory, and `access`.
#![cfg(any(target_os = "linux", target_os = "fullrust", target_os = "macos"))]

mod common;

use std::path::Path;

use oscall::fs::unix::{self, Access, AccessFlags, MetadataExt};
use oscall::fs::{self, FileType, OpenOptions, Permissions};
use oscall::{ErrorKind, OwnedHandle};

const DIRECTORY: OpenOptions = OpenOptions::new().read(true).directory(true);

/// A fresh directory for the test `name`, and a handle open on it.
fn dir(name: &str) -> (std::path::PathBuf, OwnedHandle) {
    // Absolute, so that it can be given where a relative path is wanted.
    let path = std::path::absolute(common::tmp_dir(name)).unwrap();
    let handle = fs::open(path.to_str().unwrap(), &DIRECTORY).unwrap();
    (path, handle)
}

/// Says what the system kept a test from doing: see `common::skip`.
fn skip(reason: &str) {
    #[cfg(any(target_os = "linux", target_os = "fullrust"))]
    common::skip(reason);
    #[cfg(target_os = "macos")]
    common::note(&format!("skipped: {reason}"));
}

fn s(path: &Path) -> &str {
    path.to_str().unwrap()
}

/// The user and group of the process, as they own what it creates.
fn owner(dir: &OwnedHandle) -> (u32, u32) {
    let meta = fs::handle_metadata(dir).unwrap();
    (meta.uid(), meta.gid())
}

#[test]
fn chown_at() {
    let (path, dir) = dir("fs-unix-chown-at");
    std::fs::write(path.join("file"), b"").unwrap();
    std::fs::create_dir(path.join("sub")).unwrap();
    std::fs::write(path.join("sub/inner"), b"").unwrap();
    let (uid, gid) = owner(&dir);

    // To what it is already: allowed to the owner.
    unix::chown_at(&dir, "file", None, None).unwrap();
    unix::chown_at(&dir, "file", Some(uid), Some(gid)).unwrap();
    unix::chown_at(&dir, "./sub/inner", Some(uid), None).unwrap();
    unix::chown_at(&dir, ".", None, Some(gid)).unwrap();
    unix::lchown_at(&dir, "file", Some(uid), Some(gid)).unwrap();
    let meta = fs::metadata_at(&dir, "file").unwrap();
    assert_eq!((meta.uid(), meta.gid()), (uid, gid));

    // Giving a file away is for the superuser.
    if uid != 0 {
        for result in [
            unix::chown_at(&dir, "file", Some(0), None),
            unix::lchown_at(&dir, "file", Some(0), None),
        ] {
            assert_eq!(result.unwrap_err(), ErrorKind::PermissionDenied);
        }
        let meta = fs::metadata_at(&dir, "file").unwrap();
        assert_eq!((meta.uid(), meta.gid()), (uid, gid));
    }

    // Of a link to nothing, only the link has an owner to change.
    std::os::unix::fs::symlink("gone", path.join("dangling")).unwrap();
    assert_eq!(
        unix::chown_at(&dir, "dangling", Some(uid), Some(gid)).unwrap_err(),
        ErrorKind::NotFound
    );
    unix::lchown_at(&dir, "dangling", Some(uid), Some(gid)).unwrap();
    assert_eq!(
        fs::symlink_metadata_at(&dir, "dangling").unwrap().uid(),
        uid
    );

    assert_eq!(
        unix::chown_at(&dir, "missing", None, None).unwrap_err(),
        ErrorKind::NotFound
    );
    let absolute = path.join("file");
    for result in [
        unix::chown_at(&dir, s(&absolute), None, None),
        unix::lchown_at(&dir, s(&absolute), None, None),
        unix::chown_at(&dir, "/", None, None),
    ] {
        assert_eq!(result.unwrap_err(), ErrorKind::InvalidInput);
    }
}

#[test]
fn mkfifo_at() {
    let (path, dir) = dir("fs-unix-mkfifo-at");
    std::fs::create_dir(path.join("sub")).unwrap();
    match unix::mkfifo_at(&dir, "fifo", 0o640) {
        Ok(()) => {}
        // Before macOS 13.
        Err(error) if cfg!(target_os = "macos") && error == ErrorKind::Unsupported => {
            skip("no mkfifoat before macOS 13");
            return;
        }
        Err(error) => panic!("{error:?}"),
    }
    unix::mkfifo_at(&dir, "./sub/fifo", 0o600).unwrap();
    for name in ["fifo", "sub/fifo"] {
        let meta = fs::metadata_at(&dir, name).unwrap();
        assert_eq!(meta.file_type(), FileType::Fifo, "{name}");
        assert_eq!(std::fs::metadata(path.join(name)).unwrap().len(), 0);
    }
    // What the umask leaves of the mode, and nothing more.
    let mode = fs::metadata_at(&dir, "sub/fifo")
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & !0o600, 0, "{mode:o}");

    assert_eq!(
        unix::mkfifo_at(&dir, "fifo", 0o600).unwrap_err(),
        ErrorKind::AlreadyExists
    );
    assert_eq!(
        unix::mkfifo_at(&dir, "missing/fifo", 0o600).unwrap_err(),
        ErrorKind::NotFound
    );
    let absolute = path.join("other");
    assert_eq!(
        unix::mkfifo_at(&dir, s(&absolute), 0o600).unwrap_err(),
        ErrorKind::InvalidInput
    );
    assert!(!absolute.exists());
}

#[test]
fn access() {
    let (path, dir) = dir("fs-unix-access");
    let readable = path.join("readable");
    std::fs::write(&readable, b"").unwrap();
    fs::set_permissions(s(&readable), Permissions::from_mode(0o444)).unwrap();
    let script = path.join("script");
    std::fs::write(&script, b"#!/bin/sh\n").unwrap();
    fs::set_permissions(s(&script), Permissions::from_mode(0o700)).unwrap();
    let (uid, _) = owner(&dir);

    let none = AccessFlags::empty();
    let all = Access::READ | Access::WRITE | Access::EXECUTE;
    for flags in [none, AccessFlags::EFFECTIVE_IDS] {
        // Exists.
        unix::access(s(&readable), Access::empty(), flags).unwrap();
        unix::access(s(&readable), Access::READ, flags).unwrap();
        unix::access_at(&dir, "readable", Access::READ, flags).unwrap();
        unix::access_at(&dir, "script", all, flags).unwrap();
        unix::access_at(&dir, ".", all, flags).unwrap();
        // The superuser may write whatever the bits say, and execute what
        // anyone may.
        if uid != 0 {
            for result in [
                unix::access(s(&readable), Access::WRITE, flags),
                unix::access_at(&dir, "readable", Access::WRITE, flags),
                unix::access_at(&dir, "readable", Access::READ | Access::EXECUTE, flags),
            ] {
                assert_eq!(result.unwrap_err(), ErrorKind::PermissionDenied);
            }
        }
        assert_eq!(
            unix::access_at(&dir, "readable", Access::EXECUTE, flags).unwrap_err(),
            ErrorKind::PermissionDenied
        );
        assert_eq!(
            unix::access_at(&dir, "missing", Access::empty(), flags).unwrap_err(),
            ErrorKind::NotFound
        );
    }

    // A link to nothing exists only as itself.
    std::os::unix::fs::symlink("gone", path.join("dangling")).unwrap();
    std::os::unix::fs::symlink("readable", path.join("link")).unwrap();
    assert_eq!(
        unix::access_at(&dir, "dangling", Access::empty(), none).unwrap_err(),
        ErrorKind::NotFound
    );
    let no_follow = match unix::access_at(&dir, "dangling", Access::empty(), AccessFlags::NO_FOLLOW)
    {
        Ok(()) => true,
        // Before Linux 5.8, or a system call filter of that time.
        Err(error)
            if cfg!(not(target_os = "macos"))
                && (error == ErrorKind::Unsupported || error == ErrorKind::PermissionDenied) =>
        {
            skip("no faccessat2");
            false
        }
        Err(error) => panic!("{error:?}"),
    };
    if no_follow {
        let both = AccessFlags::NO_FOLLOW | AccessFlags::EFFECTIVE_IDS;
        unix::access(s(&path.join("dangling")), Access::empty(), both).unwrap();
        unix::access_at(&dir, "link", Access::READ, AccessFlags::NO_FOLLOW).unwrap();
        assert_eq!(
            unix::access_at(&dir, "missing", Access::empty(), both).unwrap_err(),
            ErrorKind::NotFound
        );
    }
    // Followed, the link is the file.
    unix::access_at(&dir, "link", Access::READ, none).unwrap();
    if uid != 0 {
        assert_eq!(
            unix::access_at(&dir, "link", Access::WRITE, none).unwrap_err(),
            ErrorKind::PermissionDenied
        );
    }

    for result in [
        unix::access_at(&dir, s(&readable), Access::empty(), none),
        unix::access_at(&dir, "/", Access::READ, none),
    ] {
        assert_eq!(result.unwrap_err(), ErrorKind::InvalidInput);
    }
    assert_eq!(
        unix::access_at(&dir, "", Access::empty(), none).unwrap_err(),
        ErrorKind::NotFound
    );
}

#[test]
fn flags_debug() {
    assert_eq!(
        format!("{:?}", Access::READ | Access::EXECUTE),
        "Access(READ | EXECUTE)"
    );
    assert_eq!(
        format!("{:?}", AccessFlags::NO_FOLLOW),
        "AccessFlags(NO_FOLLOW)"
    );
}

/// `O_NONBLOCK`, and as a flag of the system's own.
#[test]
fn open_nonblocking_and_custom_flags() {
    use unix::OpenOptionsExt;
    let (path, dir) = dir("fs-unix-open-flags");
    unix::mkfifo_at(&dir, "fifo", 0o600).unwrap();

    // Without a writer, a FIFO opened for reading would wait.
    let read = OpenOptions::new().read(true);
    let reader = fs::open_at(&dir, "fifo", &read.nonblocking(true)).unwrap();
    let mut buf = [0u8; 4];
    // Nothing written and a writer gone, or never there: the end.
    assert_eq!(oscall::io::read(&reader, &mut buf).unwrap(), 0);
    let writer = fs::open_at(&dir, "fifo", &OpenOptions::new().write(true)).unwrap();
    // A writer now, with nothing written: not the end, and no waiting.
    let error = oscall::io::read(&reader, &mut buf).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::WouldBlock);
    drop((reader, writer));

    // For writing alone without a reader: ENXIO.
    let write = OpenOptions::new().write(true).nonblocking(true);
    let error = fs::open_at(&dir, "fifo", &write).unwrap_err();
    assert_eq!(error.raw_os_error(), 6, "{error:?}");

    // The flags of the system, the access mode left out.
    #[cfg(any(target_os = "linux", target_os = "fullrust"))]
    let (o_creat, o_directory, o_nofollow) =
        if cfg!(any(target_arch = "arm", target_arch = "aarch64")) {
            (0o100, 0o40000, 0o100000)
        } else {
            (0o100, 0o200000, 0o400000)
        };
    #[cfg(target_os = "macos")]
    let (o_creat, o_directory, o_nofollow) = (0x200, 0x10_0000, 0x100);
    // O_CREAT with read access alone, which the options refuse.
    let create = read.custom_flags(o_creat | 0o2).mode(0o640);
    fs::open_at(&dir, "made", &create).unwrap();
    let meta = fs::metadata(s(&path.join("made"))).unwrap();
    assert!(meta.is_file());
    // Read access only: the 0o2 (O_RDWR) was left out.
    let handle = fs::open_at(&dir, "made", &read.custom_flags(0o2)).unwrap();
    assert!(oscall::io::write(&handle, b"x").is_err());

    // A link, opened as a directory without following it: the system's
    // own answer, where the options answer ELOOP on both.
    fs::symlink_at(".", &dir, "link").unwrap();
    let error = fs::open_at(&dir, "link", &read.directory(true).no_follow(true)).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::FilesystemLoop);
    let error =
        fs::open_at(&dir, "link", &read.custom_flags(o_directory | o_nofollow)).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::NotADirectory, "{error:?}");
}

#[test]
fn mknod_any_type() {
    const S_IFIFO: u32 = 0o010000;
    const S_IFCHR: u32 = 0o020000;
    const S_IFREG: u32 = 0o100000;
    const S_IFSOCK: u32 = 0o140000;
    let (path, dir) = dir("fs-unix-mknod");
    unix::mknod_at(&dir, "fifo", S_IFIFO | 0o600, 0).unwrap();
    let kind = |name: &str| fs::symlink_metadata_at(&dir, name).unwrap().file_type();
    assert_eq!(kind("fifo"), FileType::Fifo);
    assert_eq!(
        unix::mknod_at(&dir, "fifo", S_IFIFO | 0o600, 0)
            .unwrap_err()
            .kind(),
        ErrorKind::AlreadyExists
    );
    #[cfg(any(target_os = "linux", target_os = "fullrust"))]
    {
        unix::mknod_at(&dir, "file", S_IFREG | 0o600, 0).unwrap();
        unix::mknod(s(&path.join("socket")), S_IFSOCK | 0o600, 0).unwrap();
        assert_eq!(kind("file"), FileType::File);
        assert_eq!(kind("socket"), FileType::Socket);
        assert_eq!(
            unix::mknod_at(&dir, "file", S_IFREG, 0).unwrap_err().kind(),
            ErrorKind::AlreadyExists
        );
    }
    // macOS makes devices and FIFOs alone: the superuser is asked for
    // first, then the type refused.
    #[cfg(target_os = "macos")]
    {
        let refused = |error: oscall::Error| {
            assert!(
                error.kind() == ErrorKind::PermissionDenied
                    || error.kind() == ErrorKind::InvalidInput,
                "{error:?}"
            );
        };
        refused(unix::mknod_at(&dir, "file", S_IFREG | 0o600, 0).unwrap_err());
        refused(unix::mknod(s(&path.join("socket")), S_IFSOCK | 0o600, 0).unwrap_err());
    }

    // The device numbers, both ways.
    let device = unix::make_device(1, 3);
    assert_eq!(
        (unix::device_major(device), unix::device_minor(device)),
        (1, 3)
    );
    #[cfg(any(target_os = "linux", target_os = "fullrust"))]
    {
        let big = unix::make_device(0x1234, 0x56789);
        assert_eq!(unix::device_major(big), 0x1234);
        assert_eq!(unix::device_minor(big), 0x56789);
        // Beyond what the kernel encodes.
        let error = unix::mknod_at(&dir, "big", S_IFCHR | 0o600, big).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
    }

    // `/dev/null` again, which takes the privilege of making devices.
    let null = fs::metadata("/dev/null").unwrap().rdev();
    match unix::mknod_at(&dir, "null", S_IFCHR | 0o666, null) {
        Ok(()) => {
            let meta = fs::symlink_metadata_at(&dir, "null").unwrap();
            assert_eq!(meta.file_type(), FileType::CharDevice);
            assert_eq!(meta.rdev(), null);
        }
        Err(error) if error.kind() == ErrorKind::PermissionDenied => {
            skip("making a device needs privileges")
        }
        Err(error) => panic!("{error:?}"),
    }
}

#[test]
fn symlink_times_and_now() {
    use oscall::fs::FileTimes;
    use oscall::time::Timestamp;
    use unix::FileTimesExt;
    let (_path, dir) = dir("fs-unix-symlink-times");
    std::fs::write(_path.join("file"), b"").unwrap();
    fs::symlink_at("file", &dir, "link").unwrap();
    let old = Timestamp {
        secs: 1_000_000,
        nanos: 0,
    };
    let times = FileTimes::new().accessed(old).modified(old);
    fs::set_times_at(&dir, "file", times).unwrap();

    // The link alone.
    let later = Timestamp {
        secs: 2_000_000,
        nanos: 0,
    };
    unix::set_symlink_times_at(&dir, "link", FileTimes::new().modified(later)).unwrap();
    assert_eq!(
        fs::symlink_metadata_at(&dir, "link").unwrap().modified(),
        later
    );
    assert_eq!(fs::metadata_at(&dir, "file").unwrap().modified(), old);

    // Now: the time of the system, the other time left alone.
    let before = oscall::time::now().unwrap();
    fs::set_times_at(&dir, "file", FileTimes::new().modified_now()).unwrap();
    let meta = fs::metadata_at(&dir, "file").unwrap();
    assert!(
        meta.modified().secs >= before.secs - 1,
        "{:?}",
        meta.modified()
    );
    assert_eq!(meta.accessed(), old);
    // A time given after replaces it, and the reverse.
    fs::set_times_at(
        &dir,
        "file",
        FileTimes::new().accessed_now().accessed(old).modified(old),
    )
    .unwrap();
    let meta = fs::metadata_at(&dir, "file").unwrap();
    assert_eq!((meta.accessed(), meta.modified()), (old, old));
    unix::set_symlink_times_at(&dir, "link", FileTimes::new().modified(old).modified_now())
        .unwrap();
    let link = fs::symlink_metadata_at(&dir, "link").unwrap();
    assert!(link.modified().secs >= before.secs - 1);
}

#[test]
fn space_counts_files() {
    use unix::SpaceExt;
    let (path, dir) = dir("fs-unix-space-files");
    for space in [
        fs::space(s(&path)).unwrap(),
        fs::handle_space(&dir).unwrap(),
    ] {
        // Zero where the filesystem does not count them.
        assert!(space.files_free() <= space.files() || space.files() == 0);
    }
}

/// Even an existing storage reservation past EOF must be left alone.
#[cfg(any(target_os = "linux", target_os = "fullrust"))]
#[test]
fn punch_hole_keeps_reservation() {
    use oscall::raw::linux::syscall;

    let dir = common::tmp_dir("fs-punch-hole-reservation");
    let options = OpenOptions::new().write(true).create_new(true);
    let file = fs::open(s(&dir.join("file")), &options).unwrap();
    const LEN: u64 = 64 * 1024;
    const FAR: u64 = 1 << 20;
    const KEEP_SIZE: usize = 1;
    fs::set_len(&file, LEN).unwrap();
    // Reserve a MiB beyond EOF without extending the file.
    #[cfg(target_pointer_width = "64")]
    // SAFETY: fallocate takes four integers.
    let reserved = unsafe { syscall!(FALLOCATE, file.as_raw(), KEEP_SIZE, FAR, FAR) };
    #[cfg(target_pointer_width = "32")]
    // SAFETY: the offset and length each take two registers, low half first.
    let reserved = unsafe { syscall!(FALLOCATE, file.as_raw(), KEEP_SIZE, FAR, 0, FAR, 0) };
    if let Err(error) = reserved {
        assert!(matches!(
            error.kind(),
            ErrorKind::Unsupported | ErrorKind::InvalidInput
        ));
        common::note(&format!(
            "no fallocate with KEEP_SIZE on this filesystem: {error}"
        ));
        return;
    }
    fs::sync_all(&file).unwrap();
    let before = fs::handle_metadata(&file).unwrap();
    assert_eq!(before.len(), LEN);
    if before.blocks() == 0 {
        common::note("the filesystem reports no reserved blocks");
        return;
    }

    // A range entirely past EOF, then one that starts in the file.
    for start in [FAR, 0] {
        match fs::punch_hole(&file, start, 2 * FAR - start) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::Unsupported => return,
            Err(error) => panic!("punch_hole: {error:?}"),
        }
        fs::sync_all(&file).unwrap();
        let after = fs::handle_metadata(&file).unwrap();
        assert_eq!(after.len(), LEN);
        assert_eq!(after.blocks(), before.blocks());
    }
}
