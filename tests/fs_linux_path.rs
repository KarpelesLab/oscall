//! Linux path resolution, handles of a path alone (`O_PATH`) and files
//! without a name (`O_TMPFILE`).
#![cfg(any(target_os = "linux", target_os = "fullrust"))]

mod common;

use oscall::ErrorKind;
use oscall::fs::linux::{self, OpenOptionsExt};
use oscall::fs::{self, FileTimes, FileType, OpenOptions};
use oscall::time::Timestamp;
use std::path::Path;

fn s(path: &Path) -> &str {
    path.to_str().unwrap()
}

#[test]
fn canonicalize_symlink_limit() {
    let dir = std::fs::canonicalize(common::tmp_dir("fs_linux_link_limit")).unwrap();
    std::fs::write(dir.join("0"), b"").unwrap();
    for i in 1..=41 {
        std::os::unix::fs::symlink((i - 1).to_string(), dir.join(i.to_string())).unwrap();
    }

    let mut buf = [0; 4096];
    let len = fs::canonicalize(s(&dir.join("40")), &mut buf).unwrap();
    assert_eq!(&buf[..len], s(&dir.join("0")).as_bytes());
    assert_eq!(
        fs::canonicalize(s(&dir.join("41")), &mut buf).unwrap_err(),
        ErrorKind::FilesystemLoop
    );
}

#[test]
fn canonicalize_relative_path_limit() {
    let dir = common::tmp_dir("fs_linux_path_limit");
    let absolute = std::fs::canonicalize(&dir).unwrap();
    let mut path = dir.clone();
    // The absolute path and its NUL fill PATH_MAX exactly.
    let mut left = 4095 - absolute.as_os_str().len();
    while left > 256 {
        path.push("d".repeat(127));
        left -= 128;
    }
    path.push("d".repeat(left - 1));
    std::fs::create_dir_all(&path).unwrap();
    let mut buf = [0; 4095];
    assert_eq!(fs::canonicalize(s(&path), &mut buf).unwrap(), buf.len());
    let expected = absolute.join(path.strip_prefix(&dir).unwrap());
    assert_eq!(&buf, s(&expected).as_bytes());

    // The relative path still fits, but the absolute one no longer does.
    let file = path.join("f");
    std::fs::write(&file, b"").unwrap();
    assert_eq!(
        fs::canonicalize(s(&file), &mut buf).unwrap_err(),
        ErrorKind::InvalidFilename
    );
}

/// The options of a handle of a path alone.
fn path() -> OpenOptions {
    OpenOptions::new().path_only(true)
}

#[test]
fn options() {
    let dir = common::tmp_dir("fs_linux_path_options");
    let invalid = [
        path().write(true),
        path().append(true),
        path().create(true),
        path().create_new(true),
        path().truncate(true),
        path().tmpfile(true),
        OpenOptions::new().read(true).tmpfile(true),
        OpenOptions::new().write(true).tmpfile(true).create(true),
        OpenOptions::new()
            .write(true)
            .tmpfile(true)
            .create_new(true),
        OpenOptions::new().write(true).tmpfile(true).truncate(true),
        OpenOptions::new().write(true).tmpfile(true).directory(true),
        path().tmpfile_no_link(true),
        OpenOptions::new().read(true).tmpfile_no_link(true),
        OpenOptions::new()
            .write(true)
            .tmpfile_no_link(true)
            .create(true),
    ];
    for options in invalid {
        let error = fs::open(s(&dir), &options).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput, "{options:?}");
    }
    // Neither read nor anything else is needed; read is ignored.
    drop(fs::open(s(&dir), &path()).unwrap());
    drop(fs::open(s(&dir), &path().read(true)).unwrap());
    // The other options are as they were.
    assert_eq!(
        OpenOptions::new()
            .path_only(false)
            .tmpfile(false)
            .tmpfile_no_link(false),
        OpenOptions::new()
    );
}

#[test]
fn path_handles() {
    let dir = common::tmp_dir("fs_linux_path_handles");
    std::fs::write(dir.join("file"), b"data").unwrap();
    std::os::unix::fs::symlink("file", dir.join("link")).unwrap();
    std::fs::create_dir(dir.join("sub")).unwrap();

    let file = fs::open(s(&dir.join("file")), &path()).unwrap();
    let link = fs::open(s(&dir.join("link")), &path().no_follow(true)).unwrap();
    let followed = fs::open(s(&dir.join("link")), &path()).unwrap();
    let sub = fs::open(s(&dir.join("sub")), &path().directory(true)).unwrap();

    assert_eq!(
        fs::handle_metadata(&file).unwrap().file_type(),
        FileType::File
    );
    assert_eq!(fs::handle_metadata(&file).unwrap().len(), 4);
    assert_eq!(
        fs::handle_metadata(&link).unwrap().file_type(),
        FileType::Symlink
    );
    assert_eq!(
        fs::handle_metadata(&followed).unwrap().file_type(),
        FileType::File
    );
    assert_eq!(
        fs::handle_metadata(&sub).unwrap().file_type(),
        FileType::Directory
    );
    assert!(fs::handle_space(&file).is_ok());
    fs::unix::fchown(&file, None, None).unwrap();

    // The target of the link, through its handle.
    let mut buf = [0; 64];
    let len = linux::read_link_handle(&link, &mut buf).unwrap();
    assert_eq!(&buf[..len], b"file");
    assert_eq!(
        linux::read_link_handle(&link, &mut [0; 4])
            .unwrap_err()
            .kind(),
        ErrorKind::BufferTooSmall
    );
    #[cfg(feature = "alloc")]
    assert_eq!(linux::read_link_handle_vec(&link).unwrap(), b"file");
    for other in [&file, &sub, &followed] {
        let error = linux::read_link_handle(other, &mut buf).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::NotFound);
    }

    // A directory asked for, and a link found: as without `O_PATH`.
    let error = fs::open(
        s(&dir.join("link")),
        &path().no_follow(true).directory(true),
    )
    .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::FilesystemLoop);
    let error = fs::open(s(&dir.join("file")), &path().directory(true)).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::NotADirectory);

    // What reads, writes or changes the file through the handle.
    let bad = |result: oscall::Result<()>| {
        assert_eq!(result.unwrap_err().kind(), ErrorKind::BadHandle);
    };
    bad(oscall::io::read(&file, &mut buf).map(drop));
    bad(oscall::io::write(&file, b"x").map(drop));
    bad(fs::set_len(&file, 0));
    bad(fs::sync_all(&file));
    bad(fs::try_lock(&file, fs::LockKind::Shared).map(drop));
    bad(fs::unix::fget_xattr(&file, "user.oscall", &mut buf).map(drop));
    let mut list =
        fs::Dir::from_handle(fs::open(s(&dir.join("sub")), &path().directory(true)).unwrap());
    bad(list.next().map(drop));
    assert_eq!(std::fs::read(dir.join("file")).unwrap(), b"data");
}

/// The permissions and times of what a handle of a path names, which
/// `fchmod` and `utimensat` without a path refuse, are changed all the
/// same: see `set_handle_permissions_and_times`.
#[test]
fn path_handle_permissions_and_times() {
    let dir = common::tmp_dir("fs_linux_path_permissions");
    set_handle_permissions_and_times(&dir);
}

/// As above, with the calls of the newer kernels refused as an older
/// kernel refuses them (`fchmodat2` unknown, `AT_EMPTY_PATH` refused by
/// `utimensat`): what is done goes through `/proc/self/fd`.
#[test]
fn path_handle_permissions_and_times_through_proc() {
    use oscall::process::linux::seccomp::{self, Action, FilterFlags, Instruction};
    use oscall::raw::linux::nr;

    let dir = common::tmp_dir("fs_linux_path_permissions_proc");
    #[cfg(target_pointer_width = "32")]
    let utimensat = nr::UTIMENSAT_TIME64 as u32;
    #[cfg(target_pointer_width = "64")]
    let utimensat = nr::UTIMENSAT as u32;
    // The flags are the fourth argument; its low half comes first on
    // every architecture oscall has.
    const JSET: u16 = 0x45; // BPF_JMP | BPF_JSET | BPF_K
    let program = [
        Instruction::load(seccomp::DATA_NUMBER),
        Instruction::jump_if_equal(nr::FCHMODAT2 as u32, 0, 1),
        Instruction::ret(Action::Errno(38)), // ENOSYS
        Instruction::jump_if_equal(utimensat, 0, 3),
        Instruction::load(seccomp::DATA_ARGS + 3 * 8),
        Instruction::new(JSET, 0, 1, 0x1000), // AT_EMPTY_PATH
        Instruction::ret(Action::Errno(22)),  // EINVAL
        Instruction::ret(Action::Allow),
    ];
    // On a thread of its own, which alone gets the filter.
    std::thread::spawn(move || {
        oscall::process::linux::set_no_new_privileges().unwrap();
        if let Err(error) = seccomp::install(&program, FilterFlags::empty()) {
            assert!(common::emulated(), "install: {error:?}");
            common::note(&format!("skipped: qemu-user has no seccomp: {error}"));
            return;
        }
        set_handle_permissions_and_times(&dir);
    })
    .join()
    .unwrap();
}

/// `fs::set_handle_permissions` and `fs::set_handle_times` on handles of a
/// path, in `dir`.
fn set_handle_permissions_and_times(dir: &Path) {
    use oscall::fs::unix::MetadataExt;

    std::fs::write(dir.join("file"), b"data").unwrap();
    std::os::unix::fs::symlink("file", dir.join("link")).unwrap();
    let file = fs::open(s(&dir.join("file")), &path()).unwrap();
    let link = fs::open(s(&dir.join("link")), &path().no_follow(true)).unwrap();

    let mode = |path: &str| fs::symlink_metadata(s(&dir.join(path))).unwrap().raw_mode() & 0o7777;
    let modified = |path: &str| fs::symlink_metadata(s(&dir.join(path))).unwrap().modified();
    let permissions = fs::Permissions::from_mode;
    fs::set_handle_permissions(&file, permissions(0o604)).unwrap();
    assert_eq!(mode("file"), 0o604);
    fs::set_handle_permissions(&file, permissions(0o640)).unwrap();
    assert_eq!(mode("file"), 0o640);
    // A link itself has no permissions to change.
    let error = fs::set_handle_permissions(&link, permissions(0o600)).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Unsupported, "{error:?}");
    assert_eq!(mode("file"), 0o640);

    let at = |secs| Timestamp { secs, nanos: 0 };
    fs::set_handle_times(&file, FileTimes::new().modified(at(1000))).unwrap();
    assert_eq!(modified("file"), at(1000));
    // The link's own, not its target's.
    fs::set_handle_times(&link, FileTimes::new().modified(at(2000))).unwrap();
    assert_eq!(modified("link"), at(2000));
    assert_eq!(modified("file"), at(1000));

    // A file without a name left, through the handle it keeps.
    std::fs::remove_file(dir.join("file")).unwrap();
    fs::set_handle_permissions(&file, permissions(0o600)).unwrap();
    fs::set_handle_times(&file, FileTimes::new().modified(at(3000))).unwrap();
    let metadata = fs::handle_metadata(&file).unwrap();
    assert_eq!(metadata.raw_mode() & 0o7777, 0o600);
    assert_eq!(metadata.modified(), at(3000));
}

#[test]
fn path_handle_as_directory() {
    let dir = common::tmp_dir("fs_linux_path_directory");
    let sub = fs::open(s(&dir), &path().directory(true)).unwrap();
    let write = OpenOptions::new().write(true).create_new(true);

    oscall::io::write(fs::open_at(&sub, "file", &write).unwrap(), b"data").unwrap();
    assert_eq!(fs::metadata_at(&sub, "file").unwrap().len(), 4);
    fs::create_dir_at(&sub, "dir").unwrap();
    fs::symlink_at("file", &sub, "link").unwrap();
    let mut buf = [0; 16];
    let len = fs::read_link_at(&sub, "link", &mut buf).unwrap();
    assert_eq!(&buf[..len], b"file");
    assert_eq!(
        fs::symlink_metadata_at(&sub, "link").unwrap().file_type(),
        FileType::Symlink
    );
    fs::rename_at(&sub, "file", &sub, "renamed").unwrap();
    fs::hard_link_at(&sub, "renamed", &sub, "second").unwrap();
    let permissions = fs::metadata_at(&sub, "second").unwrap().permissions();
    fs::set_permissions_at(&sub, "second", permissions).unwrap();
    let epoch = FileTimes::new().modified(Timestamp::UNIX_EPOCH);
    fs::set_times_at(&sub, "second", epoch).unwrap();
    assert_eq!(
        fs::metadata_at(&sub, "renamed").unwrap().modified(),
        Timestamp::UNIX_EPOCH
    );
    fs::remove_file_at(&sub, "second").unwrap();
    fs::remove_dir_at(&sub, "dir").unwrap();
    // A handle of a path opened through another.
    let again = fs::open_at(&sub, "renamed", &path()).unwrap();
    assert_eq!(fs::handle_metadata(&again).unwrap().len(), 4);
    assert_eq!(std::fs::read(dir.join("renamed")).unwrap(), b"data");
}

#[test]
fn link_handle() {
    let dir = common::tmp_dir("fs_linux_path_link");
    let handle = fs::open(s(&dir), &path().directory(true)).unwrap();
    std::fs::write(dir.join("file"), b"data").unwrap();
    std::os::unix::fs::symlink("file", dir.join("link")).unwrap();

    let file = fs::open(s(&dir.join("file")), &path()).unwrap();
    let link = fs::open(s(&dir.join("link")), &path().no_follow(true)).unwrap();
    linux::link_handle(&file, &handle, "file2").unwrap();
    assert_eq!(std::fs::read(dir.join("file2")).unwrap(), b"data");
    // The link itself gets the name.
    linux::link_handle(&link, &handle, "link2").unwrap();
    assert_eq!(
        std::fs::read_link(dir.join("link2")).unwrap().as_os_str(),
        "file"
    );
    // A name removed is given back, while the file has another one.
    std::fs::remove_file(dir.join("file")).unwrap();
    linux::link_handle(&file, &handle, "back").unwrap();
    assert_eq!(std::fs::read(dir.join("back")).unwrap(), b"data");

    let error = linux::link_handle(&file, &handle, "back").unwrap_err();
    assert_eq!(error.kind(), ErrorKind::AlreadyExists);
    let error = linux::link_handle(&handle, &handle, "dir").unwrap_err();
    assert_eq!(error.kind(), ErrorKind::PermissionDenied);
    for (path, kind) in [("/abs", ErrorKind::InvalidInput), ("", ErrorKind::NotFound)] {
        let error = linux::link_handle(&file, &handle, path).unwrap_err();
        assert_eq!(error.kind(), kind, "{path:?}");
    }
    // Not once its last name is gone: only a file without a name from
    // the start is linked so.
    std::fs::remove_file(dir.join("back")).unwrap();
    std::fs::remove_file(dir.join("file2")).unwrap();
    let error = linux::link_handle(&file, &handle, "again").unwrap_err();
    assert_eq!(error.kind(), ErrorKind::NotFound);
}

/// `linkat` with `AT_EMPTY_PATH` refused, as it is to a thread whose
/// credentials are not those the handle was opened with: the name comes
/// from `/proc/self/fd`.
#[test]
fn link_handle_through_proc() {
    use oscall::process::linux::{capabilities, set_capabilities};

    let dir = common::tmp_dir("fs_linux_path_link_proc");
    let handle = fs::open(s(&dir), &path().directory(true)).unwrap();
    std::fs::write(dir.join("file"), b"data").unwrap();
    std::os::unix::fs::symlink("file", dir.join("link")).unwrap();
    let file = fs::open(s(&dir.join("file")), &path()).unwrap();
    let link = fs::open(s(&dir.join("link")), &path().no_follow(true)).unwrap();
    let tmp = fs::open(s(&dir), &OpenOptions::new().write(true).tmpfile(true));

    // The test runs on a thread of its own: only its credentials change.
    // A `capset` that changes nothing still makes them new ones.
    if let Err(error) = capabilities().and_then(|caps| set_capabilities(&caps)) {
        common::note(&format!("skipped: capset: {error}"));
        return;
    }
    linux::link_handle(&file, &handle, "file2").unwrap();
    assert_eq!(std::fs::read(dir.join("file2")).unwrap(), b"data");
    linux::link_handle(&link, &handle, "link2").unwrap();
    let found = fs::symlink_metadata(s(&dir.join("link2"))).unwrap();
    assert_eq!(found.file_type(), FileType::Symlink);
    match tmp {
        Ok(tmp) => {
            oscall::io::write(&tmp, b"tmp").unwrap();
            linux::link_handle(&tmp, &handle, "tmp").unwrap();
            assert_eq!(std::fs::read(dir.join("tmp")).unwrap(), b"tmp");
        }
        Err(error) => common::note(&format!("no O_TMPFILE here: {error}")),
    }
}

#[test]
fn tmpfile() {
    use oscall::fs::unix::MetadataExt;

    let dir = common::tmp_dir("fs_linux_path_tmpfile");
    let handle = fs::open(s(&dir), &path().directory(true)).unwrap();
    let options = OpenOptions::new()
        .read(true)
        .write(true)
        .tmpfile(true)
        .mode(0o640);
    let tmp = match fs::open(s(&dir), &options) {
        Ok(tmp) => tmp,
        Err(error) if error.kind() == ErrorKind::Unsupported => {
            common::note(&format!(
                "skipped: no O_TMPFILE on this filesystem: {error}"
            ));
            return;
        }
        Err(error) => panic!("{error}"),
    };
    // Nothing shows in the directory.
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
    let metadata = fs::handle_metadata(&tmp).unwrap();
    assert_eq!(metadata.file_type(), FileType::File);
    assert_eq!(metadata.links(), 0);
    oscall::io::write(&tmp, b"complete").unwrap();
    linux::link_handle(&tmp, &handle, "named").unwrap();
    assert_eq!(std::fs::read(dir.join("named")).unwrap(), b"complete");
    let metadata = fs::metadata(s(&dir.join("named"))).unwrap();
    assert_eq!(metadata.raw_mode() & 0o777 & !0o640, 0);
    assert_eq!(fs::handle_metadata(&tmp).unwrap().links(), 1);

    // Through an `_at` open, and gone with its handle when never named.
    let tmp = fs::open_at(&handle, ".", &options).unwrap();
    drop(tmp);
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);

    let error = fs::open(s(&dir.join("named")), &options).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::NotADirectory);
}

#[test]
fn tmpfile_no_link() {
    let dir = common::tmp_dir("fs_linux_path_tmpfile_no_link");
    let handle = fs::open(s(&dir), &path().directory(true)).unwrap();
    let options = OpenOptions::new()
        .read(true)
        .write(true)
        .tmpfile_no_link(true);
    let tmp = match fs::open(s(&dir), &options) {
        Ok(tmp) => tmp,
        Err(error) if error.kind() == ErrorKind::Unsupported => {
            common::note(&format!(
                "skipped: no O_TMPFILE on this filesystem: {error}"
            ));
            return;
        }
        Err(error) => panic!("{error}"),
    };
    assert_eq!(fs::handle_metadata(&tmp).unwrap().links(), 0);
    oscall::io::write(&tmp, b"secret").unwrap();
    // Read back through its handle, and never given a name: not directly,
    // and not through `/proc` either, which `link_handle` tries when the
    // first call says `ENOENT`.
    let mut buf = [0; 6];
    oscall::io::read_at(&tmp, &mut buf, 0).unwrap();
    assert_eq!(&buf, b"secret");
    let error = linux::link_handle(&tmp, &handle, "named").unwrap_err();
    assert_eq!(error.kind(), ErrorKind::NotFound);
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);

    // `tmpfile(false)` leaves it set; `tmpfile_no_link(false)` does not.
    let tmp = fs::open(s(&dir), &options.tmpfile(false)).unwrap();
    assert_eq!(
        linux::link_handle(&tmp, &handle, "named")
            .unwrap_err()
            .kind(),
        ErrorKind::NotFound
    );
    let tmp = fs::open(s(&dir), &options.tmpfile(true).tmpfile_no_link(false)).unwrap();
    linux::link_handle(&tmp, &handle, "named").unwrap();
}

/// `O_EXCL` without `O_CREAT`: the options it goes with, and a regular
/// file, which it leaves alone. Block devices are in `fs_linux`.
#[test]
fn exclusive() {
    let dir = common::tmp_dir("fs_linux_path_exclusive");
    let file = dir.join("file");
    std::fs::write(&file, b"data").unwrap();
    let exclusive = OpenOptions::new().read(true).exclusive(true);
    for options in [
        OpenOptions::new().exclusive(true),
        exclusive.write(true).create(true),
        exclusive.write(true).create_new(true),
        exclusive.write(true).truncate(true),
        exclusive.directory(true),
        exclusive.path_only(true),
        exclusive.write(true).tmpfile(true),
        exclusive.write(true).tmpfile_no_link(true),
    ] {
        assert_eq!(
            fs::open(s(&file), &options).unwrap_err(),
            ErrorKind::InvalidInput,
            "{options:?}"
        );
    }
    // Nothing is created: the file must be there.
    assert_eq!(
        fs::open(s(&dir.join("absent")), &exclusive).unwrap_err(),
        ErrorKind::NotFound
    );
    // A regular file is opened, twice over.
    let first = fs::open(s(&file), &exclusive.write(true)).unwrap();
    let second = fs::open(s(&file), &exclusive.append(true)).unwrap();
    oscall::io::write(&second, b"more").unwrap();
    let mut buf = [0; 8];
    assert_eq!(oscall::io::read(&first, &mut buf).unwrap(), 8);
    assert_eq!(&buf, b"datamore");
    // `exclusive(false)` undoes it.
    fs::open(
        s(&file),
        &exclusive.exclusive(false).write(true).truncate(true),
    )
    .unwrap();
}
