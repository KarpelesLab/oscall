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
