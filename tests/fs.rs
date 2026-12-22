//! `oscall::fs`: files, directories and metadata, checked against `std`.

mod common;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{RwLock, RwLockReadGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use oscall::fs::{self, Dir, FileTimes, FileType, LockKind, OpenOptions, Permissions};
use oscall::io::{self, SeekFrom};
use oscall::time::Timestamp;
use oscall::{AsHandle, BorrowedHandle, ErrorKind, OwnedHandle, RawHandle};

const READ: OpenOptions = OpenOptions::new().read(true);
const WRITE: OpenOptions = OpenOptions::new().write(true);
const READ_WRITE: OpenOptions = OpenOptions::new().read(true).write(true);
/// What `std::fs::File::create` does.
const CREATE: OpenOptions = OpenOptions::new().write(true).create(true).truncate(true);
const CREATE_NEW: OpenOptions = OpenOptions::new().write(true).create_new(true);
const DIRECTORY: OpenOptions = OpenOptions::new().read(true).directory(true);

/// The tests use relative paths, and one of them changes the current
/// directory: it takes this lock for writing, the others for reading.
static CURRENT_DIR: RwLock<()> = RwLock::new(());

/// A fresh directory for the test `name`, and the guard that keeps the
/// current directory where it is while the test runs.
fn tmp(name: &str) -> (PathBuf, RwLockReadGuard<'static, ()>) {
    let guard = CURRENT_DIR.read().unwrap_or_else(|e| e.into_inner());
    (common::tmp_dir(name), guard)
}

/// A path as a `&str`, which is a path for oscall with or without its `std`
/// feature.
fn s(path: &Path) -> &str {
    path.to_str().unwrap()
}

fn write_all(handle: &OwnedHandle, mut buf: &[u8]) {
    while !buf.is_empty() {
        let n = io::write(handle, buf).unwrap();
        assert!(n > 0);
        buf = &buf[n..];
    }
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

/// A handle value that is never open.
fn invalid_handle() -> BorrowedHandle<'static> {
    // A WASI descriptor is unsigned: take one that is merely not open.
    #[cfg(target_os = "wasi")]
    let raw: RawHandle = 123_456;
    // On Windows -1 is a pseudo-handle, of the current process: take a
    // value no handle of a test process has.
    #[cfg(windows)]
    let raw = 0x7ffc_0000usize as RawHandle;
    #[cfg(not(any(windows, target_os = "wasi")))]
    let raw: RawHandle = -1;
    // SAFETY: the value is not an open handle, and is only used to check
    // that the system refuses it.
    unsafe { BorrowedHandle::borrow_raw(raw) }
}

fn timestamp(time: SystemTime) -> Timestamp {
    let since = time.duration_since(UNIX_EPOCH).unwrap();
    Timestamp {
        secs: since.as_secs() as i64,
        nanos: since.subsec_nanos(),
    }
}

/// Creates a symbolic link, or returns `false` where the process is not
/// allowed to: on Windows it takes a privilege or the developer mode, which
/// a test runner may lack. Any other failure is a failure.
fn symlink(target: &str, link: &Path) -> bool {
    symlink_allowed(fs::symlink(target, s(link)), target, s(link))
}

/// As [`symlink`], for a link in an open directory.
fn symlink_at(target: &str, dir: &OwnedHandle, link: &str) -> bool {
    symlink_allowed(fs::symlink_at(target, dir, link), target, link)
}

fn symlink_allowed(result: oscall::Result<()>, target: &str, link: &str) -> bool {
    match result {
        Ok(()) => true,
        // ERROR_PRIVILEGE_NOT_HELD
        Err(error) if cfg!(windows) && error.raw_os_error() == 1314 => {
            // The runners of GitHub have the privilege: there, the tests
            // of symbolic links are not to be skipped without a word.
            assert!(
                std::env::var_os("GITHUB_ACTIONS").is_none(),
                "symbolic links need a privilege the runner lacks"
            );
            eprintln!("symbolic links need a privilege: not tested");
            false
        }
        Err(error) => panic!("symlink({target:?}, {link:?}): {error:?}"),
    }
}

#[test]
fn open_options() {
    let (dir, _guard) = tmp("fs-open-options");
    let path = dir.join("file");
    std::fs::write(&path, b"x").unwrap();
    let path = s(&path);

    // What makes no sense is refused before the system is asked.
    let new = OpenOptions::new;
    for invalid in [
        new(),
        new().create(true),
        new().read(true).create(true),
        new().read(true).create_new(true),
        new().read(true).truncate(true),
        new().append(true).truncate(true),
        new().write(true).append(true).truncate(true),
        new().read(true).write(true).directory(true),
        new().directory(true),
        new().read(true).create(true).directory(true),
        new().read(true).append(true).directory(true),
    ] {
        assert_eq!(
            fs::open(path, &invalid).unwrap_err(),
            ErrorKind::InvalidInput,
            "{invalid:?}"
        );
    }
    assert_eq!(OpenOptions::default(), new());
    // The file was not touched.
    assert_eq!(std::fs::read(path).unwrap(), b"x");

    for valid in [
        new().read(true),
        new().write(true),
        new().append(true),
        new().read(true).append(true),
        new().write(true).create(true),
        new().append(true).create(true),
        new().read(true).write(true).no_follow(true),
        new().write(true).mode(0o600),
    ] {
        fs::open(path, &valid).unwrap_or_else(|e| panic!("{valid:?}: {e}"));
    }
}

#[test]
fn open_read_write() {
    let (dir, _guard) = tmp("fs-open-read-write");
    let path = dir.join("file");
    let p = s(&path);

    assert_eq!(fs::open(p, &READ).unwrap_err(), ErrorKind::NotFound);
    assert_eq!(fs::open(p, &WRITE).unwrap_err(), ErrorKind::NotFound);
    assert_eq!(
        fs::open(s(&dir.join("missing").join("file")), &CREATE).unwrap_err(),
        ErrorKind::NotFound
    );

    // Created and written by oscall, read by std.
    let file = fs::open(p, &CREATE_NEW).unwrap();
    write_all(&file, b"hello");
    assert_eq!(std::fs::read(&path).unwrap(), b"hello");
    assert_eq!(
        fs::open(p, &CREATE_NEW).unwrap_err(),
        ErrorKind::AlreadyExists
    );
    // A handle open for writing only cannot read.
    assert!(io::read(&file, &mut [0u8; 4]).is_err());
    drop(file);

    // Written by std, read by oscall.
    std::fs::write(&path, b"from std").unwrap();
    let file = fs::open(p, &READ).unwrap();
    assert_eq!(read_all(&file), b"from std");
    // A handle open for reading only cannot write.
    assert!(io::write(&file, b"x").is_err());
    assert!(fs::set_len(&file, 0).is_err());
    drop(file);
    assert_eq!(std::fs::read(&path).unwrap(), b"from std");

    // Without truncation, what is not overwritten stays.
    let file = fs::open(p, &WRITE.create(true)).unwrap();
    write_all(&file, b"FROM");
    drop(file);
    assert_eq!(std::fs::read(&path).unwrap(), b"FROM std");

    // With it, nothing does: on a file that exists and on one that does not.
    let file = fs::open(p, &CREATE).unwrap();
    assert_eq!(fs::handle_metadata(&file).unwrap().len(), 0);
    write_all(&file, b"new");
    drop(file);
    assert_eq!(std::fs::read(&path).unwrap(), b"new");
    let file = fs::open(p, &WRITE.truncate(true)).unwrap();
    drop(file);
    assert_eq!(std::fs::read(&path).unwrap(), b"");
    let other = dir.join("other");
    drop(fs::open(s(&other), &CREATE).unwrap());
    assert_eq!(std::fs::read(&other).unwrap(), b"");
    assert_eq!(
        fs::open(s(&dir.join("none")), &WRITE.truncate(true)).unwrap_err(),
        ErrorKind::NotFound
    );

    // Reading and writing through one handle.
    let file = fs::open(p, &READ_WRITE).unwrap();
    write_all(&file, b"0123456789");
    assert_eq!(io::seek(&file, SeekFrom::Start(2)).unwrap(), 2);
    let mut buf = [0u8; 3];
    assert_eq!(io::read(&file, &mut buf).unwrap(), 3);
    assert_eq!(&buf, b"234");
    drop(file);

    // Appending: every write goes to the end, wherever the position is.
    let file = fs::open(p, &OpenOptions::new().append(true)).unwrap();
    write_all(&file, b"ab");
    io::seek(&file, SeekFrom::Start(0)).unwrap();
    write_all(&file, b"cd");
    drop(file);
    assert_eq!(std::fs::read(&path).unwrap(), b"0123456789abcd");
    let file = fs::open(p, &READ.append(true)).unwrap();
    assert_eq!(io::read(&file, &mut buf).unwrap(), 3);
    assert_eq!(&buf, b"012");
    write_all(&file, b"!");
    drop(file);
    assert_eq!(std::fs::read(&path).unwrap(), b"0123456789abcd!");
    // Appending creates too.
    let log = dir.join("log");
    let file = fs::open(s(&log), &OpenOptions::new().append(true).create(true)).unwrap();
    write_all(&file, b"line");
    drop(file);
    assert_eq!(std::fs::read(&log).unwrap(), b"line");
}

#[test]
fn path_types() {
    let (dir, _guard) = tmp("fs-path-types");
    let path = dir.join("h\u{e9}llo \u{4e16}\u{754c}");
    std::fs::write(&path, b"x").unwrap();
    let text = s(&path);

    assert_eq!(fs::metadata(text).unwrap().len(), 1);
    assert_eq!(fs::metadata(&text).unwrap().len(), 1);
    assert_eq!(fs::metadata(text.as_bytes()).unwrap().len(), 1);
    #[cfg(feature = "alloc")]
    {
        assert_eq!(fs::metadata(&text.to_string()).unwrap().len(), 1);
        assert_eq!(fs::metadata(&text.as_bytes().to_vec()).unwrap().len(), 1);
    }
    let c_string = std::ffi::CString::new(text).unwrap();
    assert_eq!(fs::metadata(c_string.as_c_str()).unwrap().len(), 1);
    #[cfg(feature = "std")]
    {
        assert_eq!(fs::metadata(&path).unwrap().len(), 1);
        assert_eq!(fs::metadata(path.as_path()).unwrap().len(), 1);
        assert_eq!(fs::metadata(path.as_os_str()).unwrap().len(), 1);
    }

    // A NUL cannot be in a path.
    assert_eq!(fs::metadata("a\0b").unwrap_err(), ErrorKind::InvalidInput);
    assert_eq!(fs::metadata("").unwrap_err(), ErrorKind::NotFound);
}

#[test]
fn open_directory() {
    let (dir, _guard) = tmp("fs-open-directory");
    let sub = dir.join("sub");
    let file = dir.join("file");
    std::fs::create_dir(&sub).unwrap();
    std::fs::write(&file, b"x").unwrap();

    let handle = fs::open(s(&sub), &DIRECTORY).unwrap();
    assert!(fs::handle_metadata(&handle).unwrap().is_dir());
    assert_eq!(
        fs::open(s(&file), &DIRECTORY).unwrap_err(),
        ErrorKind::NotADirectory
    );
    assert_eq!(
        fs::open(s(&dir.join("missing")), &DIRECTORY).unwrap_err(),
        ErrorKind::NotFound
    );

    // A directory is not a file to write to.
    assert_eq!(
        fs::open(s(&sub), &WRITE).unwrap_err(),
        ErrorKind::IsADirectory
    );
    assert_eq!(
        fs::open(s(&sub), &READ_WRITE).unwrap_err(),
        ErrorKind::IsADirectory
    );
    // Reading: only Windows refuses, the others open it.
    #[cfg(windows)]
    assert_eq!(
        fs::open(s(&sub), &READ).unwrap_err(),
        ErrorKind::IsADirectory
    );
    #[cfg(not(windows))]
    assert!(
        fs::handle_metadata(fs::open(s(&sub), &READ).unwrap())
            .unwrap()
            .is_dir()
    );
}

#[test]
fn no_follow() {
    let (dir, _guard) = tmp("fs-no-follow");
    let file = dir.join("file");
    let sub = dir.join("sub");
    std::fs::write(&file, b"content").unwrap();
    std::fs::create_dir(&sub).unwrap();

    // Not a link: no difference.
    let handle = fs::open(s(&file), &READ.no_follow(true)).unwrap();
    assert_eq!(read_all(&handle), b"content");
    fs::open(s(&sub), &DIRECTORY.no_follow(true)).unwrap();

    let link = dir.join("link");
    if symlink("file", &link) {
        assert_eq!(read_all(&fs::open(s(&link), &READ).unwrap()), b"content");
        assert_eq!(
            fs::open(s(&link), &READ.no_follow(true)).unwrap_err(),
            ErrorKind::FilesystemLoop
        );
        assert_eq!(
            fs::open(s(&link), &READ_WRITE.no_follow(true)).unwrap_err(),
            ErrorKind::FilesystemLoop
        );
        // Creating does not go through a link either.
        assert_eq!(
            fs::open(s(&link), &CREATE_NEW).unwrap_err(),
            ErrorKind::AlreadyExists
        );
    }
    let dir_link = dir.join("dir-link");
    if symlink("sub", &dir_link) {
        fs::open(s(&dir_link), &DIRECTORY).unwrap();
        assert_eq!(
            fs::open(s(&dir_link), &DIRECTORY.no_follow(true)).unwrap_err(),
            ErrorKind::FilesystemLoop
        );
        // Links on the way are followed.
        let through = dir_link.join("inner");
        std::fs::write(sub.join("inner"), b"in").unwrap();
        let handle = fs::open(s(&through), &READ.no_follow(true)).unwrap();
        assert_eq!(read_all(&handle), b"in");
    }
}

/// Compares what oscall and `std` say of one file.
fn check_metadata(meta: &fs::Metadata, std_meta: &std::fs::Metadata) {
    assert_eq!(meta.is_file(), std_meta.is_file());
    assert_eq!(meta.is_dir(), std_meta.is_dir());
    assert_eq!(meta.is_symlink(), std_meta.is_symlink());
    if std_meta.is_file() {
        assert_eq!(meta.len(), std_meta.len());
    }
    assert_eq!(meta.modified(), timestamp(std_meta.modified().unwrap()));
    assert_eq!(meta.accessed(), timestamp(std_meta.accessed().unwrap()));
    // Not every system, filesystem and libc has the time of creation. WASI
    // has none: what std calls so there is the time of the last change of
    // status, which is something else.
    #[cfg(not(target_os = "wasi"))]
    if let Ok(created) = std_meta.created() {
        assert_eq!(meta.created(), Some(timestamp(created)));
    }
    // WASI has no permissions, which std reports as "read-only" for every
    // file and oscall as "writable".
    #[cfg(not(target_os = "wasi"))]
    assert_eq!(
        meta.permissions().readonly(),
        std_meta.permissions().readonly()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(meta.permissions().mode(), std_meta.mode() & 0o7777);
        assert_eq!(fs::unix::MetadataExt::raw_mode(meta), std_meta.mode());
        assert_eq!(meta.links(), std_meta.nlink());
        assert_eq!(meta.device(), std_meta.dev());
        assert_eq!(meta.inode(), std_meta.ino());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        assert_eq!(
            fs::windows::MetadataExt::file_attributes(meta),
            std_meta.file_attributes()
        );
    }
}

#[test]
fn metadata() {
    let (dir, _guard) = tmp("fs-metadata");
    let path = dir.join("file");
    std::fs::write(&path, b"twelve bytes").unwrap();
    let std_file = std::fs::File::open(&path).unwrap();

    let meta = fs::metadata(s(&path)).unwrap();
    assert_eq!(meta.file_type(), FileType::File);
    assert!(meta.is_file() && !meta.is_dir() && !meta.is_symlink());
    assert_eq!(meta.len(), 12);
    assert_eq!(meta.links(), 1);
    assert!(!meta.permissions().readonly());
    // Written a moment ago.
    let now = timestamp(SystemTime::now());
    assert!((now.secs - meta.modified().secs).abs() < 300, "{meta:?}");
    assert!(meta.modified().nanos < 1_000_000_000);
    if let Some(created) = meta.created() {
        assert!((now.secs - created.secs).abs() < 300, "{meta:?}");
    }
    #[cfg(any(windows, target_os = "macos"))]
    assert!(meta.created().is_some());
    check_metadata(&meta, &std::fs::metadata(&path).unwrap());

    // By path without following, and by handle: the same file, the same
    // answer.
    assert_eq!(fs::symlink_metadata(s(&path)).unwrap(), meta);
    let by_handle = fs::handle_metadata(common::handle_of(&std_file)).unwrap();
    assert_eq!(by_handle, meta);
    check_metadata(&by_handle, &std_file.metadata().unwrap());
    let handle = fs::open(s(&path), &READ).unwrap();
    assert_eq!(fs::handle_metadata(&handle).unwrap(), meta);
    assert_eq!(fs::handle_metadata(handle).unwrap(), meta);

    // A directory.
    let meta = fs::metadata(s(&dir)).unwrap();
    assert_eq!(meta.file_type(), FileType::Directory);
    assert!(meta.is_dir() && !meta.is_file() && !meta.is_symlink());
    check_metadata(&meta, &std::fs::metadata(&dir).unwrap());
    let other = fs::metadata(s(&path)).unwrap();
    assert_ne!(meta.inode(), other.inode());
    assert_eq!(meta.device(), other.device());
    let handle = fs::open(s(&dir), &DIRECTORY).unwrap();
    let by_handle = fs::handle_metadata(&handle).unwrap();
    assert!(by_handle.is_dir());
    assert_eq!(by_handle.inode(), meta.inode());

    // Two names of one file are one file.
    let second = dir.join("second");
    std::fs::hard_link(&path, &second).unwrap();
    let (a, b) = (
        fs::metadata(s(&path)).unwrap(),
        fs::metadata(s(&second)).unwrap(),
    );
    assert_eq!(a, b);
    assert_eq!(a.links(), 2);
    let unrelated = dir.join("unrelated");
    std::fs::write(&unrelated, b"twelve bytes").unwrap();
    assert_ne!(fs::metadata(s(&unrelated)).unwrap().inode(), a.inode());

    let missing = dir.join("missing");
    assert_eq!(fs::metadata(s(&missing)).unwrap_err(), ErrorKind::NotFound);
    assert_eq!(
        fs::symlink_metadata(s(&missing)).unwrap_err(),
        ErrorKind::NotFound
    );
    assert_eq!(
        fs::handle_metadata(invalid_handle()).unwrap_err(),
        ErrorKind::BadHandle
    );

    // Links: followed or described.
    let link = dir.join("link");
    if symlink("file", &link) {
        let followed = fs::metadata(s(&link)).unwrap();
        assert_eq!(followed, a);
        check_metadata(&followed, &std::fs::metadata(&link).unwrap());
        let itself = fs::symlink_metadata(s(&link)).unwrap();
        assert_eq!(itself.file_type(), FileType::Symlink);
        assert!(itself.is_symlink() && !itself.is_file() && !itself.is_dir());
        assert_ne!(itself.inode(), a.inode());
        check_metadata(&itself, &std::fs::symlink_metadata(&link).unwrap());
    }
    let dangling = dir.join("dangling");
    if symlink("nothing", &dangling) {
        assert_eq!(fs::metadata(s(&dangling)).unwrap_err(), ErrorKind::NotFound);
        assert!(fs::symlink_metadata(s(&dangling)).unwrap().is_symlink());
    }
}

// WASI has no pipes.
#[cfg(not(target_os = "wasi"))]
#[test]
fn metadata_of_pipe() {
    let (reader, writer) = io::pipe().unwrap();
    assert_eq!(
        fs::handle_metadata(&reader).unwrap().file_type(),
        FileType::Fifo
    );
    assert_eq!(
        fs::handle_metadata(&writer).unwrap().file_type(),
        FileType::Fifo
    );
}

/// Marks a file sparse on Windows, where a file is not unless asked.
#[cfg(windows)]
fn make_sparse(file: &OwnedHandle) {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn DeviceIoControl(
            handle: *mut core::ffi::c_void,
            code: u32,
            input: *const core::ffi::c_void,
            input_len: u32,
            output: *mut core::ffi::c_void,
            output_len: u32,
            returned: *mut u32,
            overlapped: *mut core::ffi::c_void,
        ) -> i32;
    }
    const FSCTL_SET_SPARSE: u32 = 0x000900c4;
    let mut returned = 0;
    // SAFETY: the request takes no buffer when it sets the flag.
    let ok = unsafe {
        DeviceIoControl(
            file.as_raw(),
            FSCTL_SET_SPARSE,
            std::ptr::null(),
            0,
            std::ptr::null_mut(),
            0,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    assert_ne!(ok, 0, "{}", std::io::Error::last_os_error());
}

#[cfg(not(windows))]
fn make_sparse(_: &OwnedHandle) {}

#[test]
fn set_len() {
    let (dir, _guard) = tmp("fs-set-len");
    let path = dir.join("file");
    let file = fs::open(s(&path), &READ_WRITE.create_new(true)).unwrap();
    write_all(&file, b"0123456789");

    fs::set_len(&file, 4).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"0123");
    // The position did not move: it is now after the end.
    assert_eq!(io::seek(&file, SeekFrom::Current(0)).unwrap(), 10);
    fs::set_len(&file, 8).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"0123\0\0\0\0");
    fs::set_len(&file, 0).unwrap();
    assert_eq!(std::fs::metadata(&path).unwrap().len(), 0);

    // A size that does not fit in 32 bits, to prove the 64-bit path of
    // 32-bit targets. The file is sparse: it takes no room.
    const FAR: u64 = (5 << 30) + 7;
    make_sparse(&file);
    fs::set_len(&file, FAR).unwrap();
    assert_eq!(std::fs::metadata(&path).unwrap().len(), FAR);
    assert_eq!(fs::handle_metadata(&file).unwrap().len(), FAR);
    assert_eq!(fs::metadata(s(&path)).unwrap().len(), FAR);
    let mut buf = [1u8; 8];
    assert_eq!(io::read_at(&file, &mut buf, FAR - 4).unwrap(), 4);
    assert_eq!(buf, [0, 0, 0, 0, 1, 1, 1, 1]);
    // Cut between 4 GiB and the end, then below 4 GiB.
    fs::set_len(&file, (4 << 30) + 1).unwrap();
    assert_eq!(std::fs::metadata(&path).unwrap().len(), (4 << 30) + 1);
    fs::set_len(&file, 3).unwrap();
    assert_eq!(std::fs::metadata(&path).unwrap().len(), 3);

    assert_eq!(
        fs::set_len(&file, u64::MAX).unwrap_err(),
        ErrorKind::InvalidInput
    );
    assert_eq!(
        fs::set_len(invalid_handle(), 0).unwrap_err(),
        ErrorKind::BadHandle
    );
    drop(file);
    std::fs::remove_file(&path).unwrap();
}

#[test]
fn sync() {
    let (dir, _guard) = tmp("fs-sync");
    let path = dir.join("file");
    let file = fs::open(s(&path), &CREATE).unwrap();
    write_all(&file, b"durable");
    fs::sync_data(&file).unwrap();
    fs::sync_all(&file).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"durable");

    assert_eq!(
        fs::sync_all(invalid_handle()).unwrap_err(),
        ErrorKind::BadHandle
    );
    assert_eq!(
        fs::sync_data(invalid_handle()).unwrap_err(),
        ErrorKind::BadHandle
    );
}

#[test]
fn permissions_type() {
    let mut permissions = Permissions::from_mode(0o100644);
    assert_eq!(permissions.mode(), 0o644);
    assert!(!permissions.readonly());
    permissions.set_readonly(true);
    assert_eq!(permissions.mode(), 0o444);
    assert!(permissions.readonly());
    permissions.set_readonly(true);
    assert_eq!(permissions.mode(), 0o444);
    // Only the owner gets the right to write back.
    permissions.set_readonly(false);
    assert_eq!(permissions.mode(), 0o644);
    assert!(!permissions.readonly());
    assert!(Permissions::from_mode(0o555).readonly());
    assert!(!Permissions::from_mode(0o020).readonly());
    assert_eq!(Permissions::from_mode(0o7777).mode(), 0o7777);
    assert_eq!(format!("{permissions:?}"), "Permissions(0o644)");
    assert_eq!(permissions, Permissions::from_mode(0o644));
}

// WASI has no permissions: see `unsupported`.
#[cfg(not(target_os = "wasi"))]
#[test]
fn set_permissions() {
    let (dir, _guard) = tmp("fs-set-permissions");
    let path = dir.join("file");
    std::fs::write(&path, b"x").unwrap();
    let p = s(&path);

    // By path.
    let mut permissions = fs::metadata(p).unwrap().permissions();
    assert!(!permissions.readonly());
    permissions.set_readonly(true);
    fs::set_permissions(p, permissions).unwrap();
    assert!(std::fs::metadata(&path).unwrap().permissions().readonly());
    assert!(fs::metadata(p).unwrap().permissions().readonly());
    assert_eq!(fs::metadata(p).unwrap().permissions(), permissions);
    permissions.set_readonly(false);
    fs::set_permissions(p, permissions).unwrap();
    assert!(!std::fs::metadata(&path).unwrap().permissions().readonly());
    assert!(!fs::metadata(p).unwrap().permissions().readonly());

    // By handle.
    let file = fs::open(p, &READ_WRITE).unwrap();
    permissions.set_readonly(true);
    fs::set_handle_permissions(&file, permissions).unwrap();
    assert!(std::fs::metadata(&path).unwrap().permissions().readonly());
    assert!(fs::handle_metadata(&file).unwrap().permissions().readonly());
    // The handle was opened for writing and stays so.
    write_all(&file, b"y");
    permissions.set_readonly(false);
    fs::set_handle_permissions(&file, permissions).unwrap();
    assert!(!std::fs::metadata(&path).unwrap().permissions().readonly());
    drop(file);

    // The Unix bits are stored exactly where there are Unix bits.
    #[cfg(any(target_os = "linux", target_os = "fullrust", target_os = "macos"))]
    {
        for mode in [0o600, 0o640, 0o755, 0o444, 0o4711, 0o000, 0o644] {
            fs::set_permissions(p, Permissions::from_mode(mode)).unwrap();
            assert_eq!(fs::metadata(p).unwrap().permissions().mode(), mode);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let std_mode = std::fs::metadata(&path).unwrap().permissions().mode();
                assert_eq!(std_mode & 0o7777, mode);
            }
        }
        let file = fs::open(p, &READ).unwrap();
        fs::set_handle_permissions(&file, Permissions::from_mode(0o751)).unwrap();
        assert_eq!(fs::metadata(p).unwrap().permissions().mode(), 0o751);
        fs::set_permissions(p, Permissions::from_mode(0o644)).unwrap();
    }

    // The path is followed to what it names.
    let link = dir.join("link");
    if symlink("file", &link) {
        let mut permissions = fs::metadata(p).unwrap().permissions();
        permissions.set_readonly(true);
        fs::set_permissions(s(&link), permissions).unwrap();
        assert!(fs::metadata(p).unwrap().permissions().readonly());
        permissions.set_readonly(false);
        fs::set_permissions(s(&link), permissions).unwrap();
        assert!(!fs::metadata(p).unwrap().permissions().readonly());
    }

    let permissions = Permissions::from_mode(0o644);
    assert_eq!(
        fs::set_permissions(s(&dir.join("missing")), permissions).unwrap_err(),
        ErrorKind::NotFound
    );
    assert_eq!(
        fs::set_handle_permissions(invalid_handle(), permissions).unwrap_err(),
        ErrorKind::BadHandle
    );
}

/// The permission bits given at creation, less the umask, are those of the
/// new file or directory.
#[cfg(any(target_os = "linux", target_os = "fullrust", target_os = "macos"))]
#[test]
fn creation_mode() {
    let (dir, _guard) = tmp("fs-creation-mode");
    // Whatever the umask is, it does not add bits: nothing for the group
    // and the others stays nothing.
    let private = dir.join("private");
    drop(fs::open(s(&private), &CREATE_NEW.mode(0o600)).unwrap());
    let mode = fs::metadata(s(&private)).unwrap().permissions().mode();
    assert_eq!(mode & 0o077, 0);
    assert_eq!(mode & 0o700, 0o600 & mode);
    assert_ne!(mode & 0o400, 0);

    let default = dir.join("default");
    drop(fs::open(s(&default), &CREATE_NEW).unwrap());
    let mode = fs::metadata(s(&default)).unwrap().permissions().mode();
    assert_eq!(mode & 0o111, 0);
    let std_default = dir.join("std-default");
    std::fs::write(&std_default, b"").unwrap();
    assert_eq!(
        mode,
        fs::metadata(s(&std_default)).unwrap().permissions().mode()
    );

    let private_dir = dir.join("private-dir");
    fs::create_dir_with_mode(s(&private_dir), 0o700).unwrap();
    let mode = fs::metadata(s(&private_dir)).unwrap().permissions().mode();
    assert_eq!(mode & 0o077, 0);
    assert_ne!(mode & 0o100, 0);

    let default_dir = dir.join("default-dir");
    fs::create_dir(s(&default_dir)).unwrap();
    let std_default_dir = dir.join("std-default-dir");
    std::fs::create_dir(&std_default_dir).unwrap();
    assert_eq!(
        fs::metadata(s(&default_dir)).unwrap().permissions().mode(),
        fs::metadata(s(&std_default_dir))
            .unwrap()
            .permissions()
            .mode()
    );
}

#[test]
fn set_times() {
    let (dir, _guard) = tmp("fs-set-times");
    let path = dir.join("file");
    std::fs::write(&path, b"x").unwrap();
    let p = s(&path);

    // On WASI the host is in the way, and Node's only keeps whole seconds
    // of the times it is given: finer times are tested below.
    let half = if cfg!(target_os = "wasi") {
        0
    } else {
        500_000_000
    };
    let accessed = Timestamp {
        secs: 1_000_000_000,
        nanos: half,
    };
    let modified = Timestamp {
        secs: 1_234_567_890,
        nanos: 0,
    };
    fs::set_times(p, FileTimes::new().accessed(accessed).modified(modified)).unwrap();
    let meta = fs::metadata(p).unwrap();
    assert_eq!(meta.modified(), modified);
    assert_eq!(meta.accessed(), accessed);
    let std_meta = std::fs::metadata(&path).unwrap();
    assert_eq!(timestamp(std_meta.modified().unwrap()), modified);
    assert_eq!(timestamp(std_meta.accessed().unwrap()), accessed);

    // One at a time: the other stays.
    let later = Timestamp {
        secs: 1_500_000_000,
        nanos: half,
    };
    fs::set_times(p, FileTimes::new().modified(later)).unwrap();
    let meta = fs::metadata(p).unwrap();
    assert_eq!(meta.modified(), later);
    assert_eq!(meta.accessed(), accessed);
    fs::set_times(p, FileTimes::new().accessed(later)).unwrap();
    let meta = fs::metadata(p).unwrap();
    assert_eq!(meta.modified(), later);
    assert_eq!(meta.accessed(), later);
    // None: nothing changes.
    fs::set_times(p, FileTimes::new()).unwrap();
    assert_eq!(fs::metadata(p).unwrap().modified(), later);
    assert_eq!(FileTimes::default(), FileTimes::new());

    // By handle.
    let file = fs::open(p, &READ_WRITE).unwrap();
    fs::set_handle_times(
        &file,
        FileTimes::new().accessed(accessed).modified(modified),
    )
    .unwrap();
    let meta = fs::handle_metadata(&file).unwrap();
    assert_eq!(meta.modified(), modified);
    assert_eq!(meta.accessed(), accessed);
    assert_eq!(
        timestamp(std::fs::metadata(&path).unwrap().modified().unwrap()),
        modified
    );
    drop(file);

    // Finer than a second, where nothing in the way rounds it: 100 ns is
    // what NTFS keeps.
    #[cfg(not(target_os = "wasi"))]
    {
        let fine = Timestamp {
            secs: 1_600_000_000,
            nanos: 123_456_700,
        };
        fs::set_times(p, FileTimes::new().modified(fine).accessed(fine)).unwrap();
        let meta = fs::metadata(p).unwrap();
        // The filesystem of the test directory may be coarser than that.
        assert_eq!(meta.modified().secs, fine.secs);
        assert_eq!(
            meta.modified(),
            timestamp(std::fs::metadata(&path).unwrap().modified().unwrap())
        );
        // A directory has times too.
        fs::set_times(s(&dir), FileTimes::new().modified(modified)).unwrap();
        assert_eq!(fs::metadata(s(&dir)).unwrap().modified(), modified);
    }

    let invalid = Timestamp {
        secs: 0,
        nanos: 1_000_000_000,
    };
    assert_eq!(
        fs::set_times(p, FileTimes::new().modified(invalid)).unwrap_err(),
        ErrorKind::InvalidInput
    );
    assert_eq!(
        fs::set_times(p, FileTimes::new().accessed(invalid)).unwrap_err(),
        ErrorKind::InvalidInput
    );
    assert_eq!(
        fs::set_times(s(&dir.join("missing")), FileTimes::new().modified(modified)).unwrap_err(),
        ErrorKind::NotFound
    );
    assert_eq!(
        fs::set_handle_times(invalid_handle(), FileTimes::new().modified(modified)).unwrap_err(),
        ErrorKind::BadHandle
    );
}

// WASI has no file locks: see `unsupported`.
#[cfg(not(target_os = "wasi"))]
#[test]
fn locks() {
    let (dir, _guard) = tmp("fs-locks");
    let path = dir.join("file");
    std::fs::write(&path, b"x").unwrap();
    // Two opens of the file: locks are between them, not between threads.
    let a = fs::open(s(&path), &READ_WRITE).unwrap();
    let b = fs::open(s(&path), &READ_WRITE).unwrap();

    // Exclusive keeps everyone out.
    fs::lock(&a, LockKind::Exclusive).unwrap();
    assert!(!fs::try_lock(&b, LockKind::Exclusive).unwrap());
    assert!(!fs::try_lock(&b, LockKind::Shared).unwrap());
    fs::unlock(&a).unwrap();

    // Shared is shared, and keeps exclusive out.
    assert!(fs::try_lock(&b, LockKind::Shared).unwrap());
    assert!(fs::try_lock(&a, LockKind::Shared).unwrap());
    let c = fs::open(s(&path), &READ).unwrap();
    assert!(!fs::try_lock(&c, LockKind::Exclusive).unwrap());
    fs::lock(&c, LockKind::Shared).unwrap();
    fs::unlock(&c).unwrap();
    fs::unlock(&a).unwrap();
    assert!(!fs::try_lock(&c, LockKind::Exclusive).unwrap());
    fs::unlock(&b).unwrap();
    assert!(fs::try_lock(&c, LockKind::Exclusive).unwrap());
    assert!(!fs::try_lock(&a, LockKind::Shared).unwrap());

    // Closing the handle releases its lock.
    drop(c);
    assert!(fs::try_lock(&a, LockKind::Exclusive).unwrap());
    fs::unlock(&a).unwrap();
    // Unlocking what is not locked is fine.
    fs::unlock(&a).unwrap();
    fs::unlock(&b).unwrap();

    // std's locks are the same locks.
    let std_file = std::fs::File::open(&path).unwrap();
    std_file.lock().unwrap();
    assert!(!fs::try_lock(&a, LockKind::Shared).unwrap());
    std_file.unlock().unwrap();
    assert!(fs::try_lock(&a, LockKind::Exclusive).unwrap());
    assert!(std_file.try_lock_shared().is_err());
    fs::unlock(&a).unwrap();
    std_file.try_lock_shared().unwrap();
    assert!(fs::try_lock(&a, LockKind::Shared).unwrap());
    assert!(!fs::try_lock(&b, LockKind::Exclusive).unwrap());
    fs::unlock(&a).unwrap();
    drop(std_file);

    // A blocking lock waits for the holder to let go.
    fs::lock(&a, LockKind::Exclusive).unwrap();
    let released = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|scope| {
        let waiter = scope.spawn(|| {
            fs::lock(&b, LockKind::Exclusive).unwrap();
            let seen = released.load(std::sync::atomic::Ordering::SeqCst);
            fs::unlock(&b).unwrap();
            seen
        });
        std::thread::sleep(std::time::Duration::from_millis(100));
        released.store(true, std::sync::atomic::Ordering::SeqCst);
        fs::unlock(&a).unwrap();
        assert!(waiter.join().unwrap(), "the lock was taken while held");
    });

    assert_eq!(
        fs::lock(invalid_handle(), LockKind::Shared).unwrap_err(),
        ErrorKind::BadHandle
    );
    assert_eq!(
        fs::try_lock(invalid_handle(), LockKind::Exclusive).unwrap_err(),
        ErrorKind::BadHandle
    );
    assert_eq!(
        fs::unlock(invalid_handle()).unwrap_err(),
        ErrorKind::BadHandle
    );
}

// WASI has no file locks: see `unsupported`.
#[cfg(not(target_os = "wasi"))]
#[test]
fn range_locks() {
    const SHARED: LockKind = LockKind::Shared;
    const EXCLUSIVE: LockKind = LockKind::Exclusive;
    let (dir, _guard) = tmp("fs-range-locks");
    let path = dir.join("file");
    // One byte: most of what is locked below is past the end of the file.
    std::fs::write(&path, b"x").unwrap();
    // Two opens of the file: locks are between them, not between threads.
    let a = fs::open(s(&path), &READ_WRITE).unwrap();
    let b = fs::open(s(&path), &READ_WRITE).unwrap();

    // An exclusive lock keeps everyone out of every byte of its range, and
    // of those alone.
    fs::lock_range(&a, 10, 10, EXCLUSIVE).unwrap();
    assert!(!fs::try_lock_range(&b, 10, 10, EXCLUSIVE).unwrap());
    assert!(!fs::try_lock_range(&b, 10, 10, SHARED).unwrap());
    assert!(!fs::try_lock_range(&b, 5, 6, EXCLUSIVE).unwrap());
    assert!(!fs::try_lock_range(&b, 19, 100, SHARED).unwrap());
    assert!(!fs::try_lock_range(&b, 0, 1000, SHARED).unwrap());
    assert!(!fs::try_lock_range(&b, 12, 1, SHARED).unwrap());
    assert!(fs::try_lock_range(&b, 0, 10, EXCLUSIVE).unwrap());
    assert!(fs::try_lock_range(&b, 20, 10, EXCLUSIVE).unwrap());
    // And the holder is kept out of the ranges of the other.
    assert!(!fs::try_lock_range(&a, 9, 1, SHARED).unwrap());
    assert!(!fs::try_lock_range(&a, 29, 5, EXCLUSIVE).unwrap());
    assert!(fs::try_lock_range(&a, 30, 5, EXCLUSIVE).unwrap());
    fs::unlock_range(&a, 30, 5).unwrap();
    fs::unlock_range(&b, 0, 10).unwrap();
    fs::unlock_range(&b, 20, 10).unwrap();
    // Unlocked, a range is free again, and the others are as they were.
    assert!(fs::try_lock_range(&a, 0, 10, SHARED).unwrap());
    fs::unlock_range(&a, 0, 10).unwrap();
    assert!(!fs::try_lock_range(&b, 10, 10, SHARED).unwrap());
    fs::unlock_range(&a, 10, 10).unwrap();
    assert!(fs::try_lock_range(&b, 10, 10, EXCLUSIVE).unwrap());
    assert!(!fs::try_lock_range(&a, 10, 10, SHARED).unwrap());
    fs::unlock_range(&b, 10, 10).unwrap();

    // Shared is shared, and keeps exclusive out.
    let c = fs::open(s(&path), &READ).unwrap();
    assert!(fs::try_lock_range(&a, 0, 8, SHARED).unwrap());
    assert!(fs::try_lock_range(&b, 4, 8, SHARED).unwrap());
    fs::lock_range(&c, 0, 12, SHARED).unwrap();
    fs::unlock_range(&c, 0, 12).unwrap();
    let d = fs::open(s(&path), &READ_WRITE).unwrap();
    assert!(!fs::try_lock_range(&d, 0, 4, EXCLUSIVE).unwrap());
    assert!(!fs::try_lock_range(&d, 4, 4, EXCLUSIVE).unwrap());
    assert!(!fs::try_lock_range(&d, 8, 4, EXCLUSIVE).unwrap());
    assert!(fs::try_lock_range(&d, 12, 4, EXCLUSIVE).unwrap());
    fs::unlock_range(&d, 12, 4).unwrap();
    fs::unlock_range(&a, 0, 8).unwrap();
    assert!(fs::try_lock_range(&d, 0, 4, EXCLUSIVE).unwrap());
    assert!(!fs::try_lock_range(&d, 4, 4, EXCLUSIVE).unwrap());
    fs::unlock_range(&b, 4, 8).unwrap();
    assert!(fs::try_lock_range(&d, 4, 4, EXCLUSIVE).unwrap());
    assert!(!fs::try_lock_range(&c, 3, 2, SHARED).unwrap());

    // Closing the handle releases its locks.
    drop(d);
    assert!(fs::try_lock_range(&c, 3, 2, SHARED).unwrap());
    fs::unlock_range(&c, 3, 2).unwrap();
    // Unlocking what is not locked is fine.
    fs::unlock_range(&c, 3, 2).unwrap();
    fs::unlock_range(&a, 1000, 1).unwrap();

    // Offsets are 64 bits wide, both halves of them, and so are lengths.
    const FAR: u64 = 5 << 40;
    fs::lock_range(&a, FAR, 1 << 33, EXCLUSIVE).unwrap();
    assert!(!fs::try_lock_range(&b, FAR + (1 << 33) - 1, 1, SHARED).unwrap());
    assert!(!fs::try_lock_range(&b, FAR - 1, 2, SHARED).unwrap());
    assert!(fs::try_lock_range(&b, FAR + (1 << 33), 1, EXCLUSIVE).unwrap());
    assert!(fs::try_lock_range(&b, FAR - 1, 1, EXCLUSIVE).unwrap());
    // What the low halves alone would name is free.
    assert!(fs::try_lock_range(&b, 0, 1 << 33, EXCLUSIVE).unwrap());
    fs::unlock_range(&b, 0, 1 << 33).unwrap();
    fs::unlock_range(&b, FAR - 1, 1).unwrap();
    fs::unlock_range(&b, FAR + (1 << 33), 1).unwrap();
    fs::unlock_range(&a, FAR, 1 << 33).unwrap();
    // The last byte there is, and everything from an offset on.
    const END: u64 = i64::MAX as u64;
    assert!(fs::try_lock_range(&a, END - 1, 1, EXCLUSIVE).unwrap());
    assert!(!fs::try_lock_range(&b, 100, END - 100, SHARED).unwrap());
    assert!(fs::try_lock_range(&b, 100, END - 101, SHARED).unwrap());
    assert!(!fs::try_lock_range(&a, 1 << 50, 1, EXCLUSIVE).unwrap());
    assert!(fs::try_lock_range(&a, 99, 1, EXCLUSIVE).unwrap());
    fs::unlock_range(&a, 99, 1).unwrap();
    fs::unlock_range(&a, END - 1, 1).unwrap();
    fs::unlock_range(&b, 100, END - 101).unwrap();

    // No byte, and bytes no offset reaches, are refused before the system
    // is asked.
    for (offset, length) in [
        (0, 0),
        (7, 0),
        (0, END + 1),
        (END, 1),
        (1, END),
        (u64::MAX, 2),
    ] {
        assert_eq!(
            fs::lock_range(&a, offset, length, SHARED).unwrap_err(),
            ErrorKind::InvalidInput
        );
        assert_eq!(
            fs::try_lock_range(&a, offset, length, EXCLUSIVE).unwrap_err(),
            ErrorKind::InvalidInput
        );
        assert_eq!(
            fs::unlock_range(&a, offset, length).unwrap_err(),
            ErrorKind::InvalidInput
        );
    }

    // The lock belongs to the open file: a duplicate of the handle releases
    // it, and holds it when the handle is closed.
    let twin = io::duplicate(&a).unwrap();
    fs::lock_range(&a, 0, 4, EXCLUSIVE).unwrap();
    fs::unlock_range(&twin, 0, 4).unwrap();
    assert!(fs::try_lock_range(&b, 0, 4, EXCLUSIVE).unwrap());
    fs::unlock_range(&b, 0, 4).unwrap();
    fs::lock_range(&a, 0, 4, EXCLUSIVE).unwrap();
    drop(a);
    assert!(!fs::try_lock_range(&b, 0, 4, SHARED).unwrap());
    // Closing another open of the file takes nothing from this one, which
    // the record locks of POSIX would not say.
    drop(fs::open(s(&path), &READ).unwrap());
    assert!(!fs::try_lock_range(&b, 0, 4, SHARED).unwrap());
    drop(twin);
    assert!(fs::try_lock_range(&b, 0, 4, SHARED).unwrap());
    fs::unlock_range(&b, 0, 4).unwrap();
    let a = fs::open(s(&path), &READ_WRITE).unwrap();

    // The whole-file lock is another lock on Linux, and a lock on every
    // byte on macOS and Windows.
    // fullrust is Linux by another name.
    let apart = cfg!(any(target_os = "linux", target_os = "fullrust"));
    fs::lock(&a, EXCLUSIVE).unwrap();
    assert_eq!(fs::try_lock_range(&b, 0, 4, SHARED).unwrap(), apart);
    if apart {
        fs::unlock_range(&b, 0, 4).unwrap();
    }
    fs::unlock(&a).unwrap();

    // A blocking lock waits for the holder to let go, of the bytes it wants
    // alone.
    fs::lock_range(&a, 0, 10, EXCLUSIVE).unwrap();
    fs::lock_range(&a, 20, 10, EXCLUSIVE).unwrap();
    let released = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|scope| {
        let waiter = scope.spawn(|| {
            fs::lock_range(&b, 10, 10, SHARED).unwrap();
            fs::lock_range(&b, 5, 5, SHARED).unwrap();
            let seen = released.load(std::sync::atomic::Ordering::SeqCst);
            fs::unlock_range(&b, 5, 5).unwrap();
            fs::unlock_range(&b, 10, 10).unwrap();
            seen
        });
        std::thread::sleep(std::time::Duration::from_millis(100));
        released.store(true, std::sync::atomic::Ordering::SeqCst);
        fs::unlock_range(&a, 0, 10).unwrap();
        assert!(waiter.join().unwrap(), "the lock was taken while held");
    });
    fs::unlock_range(&a, 20, 10).unwrap();

    assert_eq!(
        fs::lock_range(invalid_handle(), 0, 1, SHARED).unwrap_err(),
        ErrorKind::BadHandle
    );
    assert_eq!(
        fs::try_lock_range(invalid_handle(), 0, 1, EXCLUSIVE).unwrap_err(),
        ErrorKind::BadHandle
    );
    assert_eq!(
        fs::unlock_range(invalid_handle(), 0, 1).unwrap_err(),
        ErrorKind::BadHandle
    );
}

#[test]
fn directories() {
    let (dir, _guard) = tmp("fs-directories");
    let sub = dir.join("sub");
    let file = dir.join("file");
    std::fs::write(&file, b"x").unwrap();

    fs::create_dir(s(&sub)).unwrap();
    assert!(std::fs::metadata(&sub).unwrap().is_dir());
    assert_eq!(
        fs::create_dir(s(&sub)).unwrap_err(),
        ErrorKind::AlreadyExists
    );
    assert_eq!(
        fs::create_dir(s(&file)).unwrap_err(),
        ErrorKind::AlreadyExists
    );
    assert_eq!(
        fs::create_dir(s(&dir.join("a").join("b"))).unwrap_err(),
        ErrorKind::NotFound
    );
    fs::create_dir_with_mode(s(&sub.join("inner")), 0o755).unwrap();
    assert!(std::fs::metadata(sub.join("inner")).unwrap().is_dir());

    // Removing: each kind with its own function.
    assert_eq!(
        fs::remove_dir(s(&sub)).unwrap_err(),
        ErrorKind::DirectoryNotEmpty
    );
    assert_eq!(
        fs::remove_dir(s(&file)).unwrap_err(),
        ErrorKind::NotADirectory
    );
    assert_eq!(
        fs::remove_file(s(&sub)).unwrap_err(),
        ErrorKind::IsADirectory
    );
    assert_eq!(
        fs::remove_dir(s(&dir.join("missing"))).unwrap_err(),
        ErrorKind::NotFound
    );
    assert_eq!(
        fs::remove_file(s(&dir.join("missing"))).unwrap_err(),
        ErrorKind::NotFound
    );
    assert!(sub.exists() && file.exists());

    fs::remove_dir(s(&sub.join("inner"))).unwrap();
    fs::remove_dir(s(&sub)).unwrap();
    assert!(!sub.exists());
    fs::remove_file(s(&file)).unwrap();
    assert!(!file.exists());
    assert_eq!(fs::remove_file(s(&file)).unwrap_err(), ErrorKind::NotFound);

    // A file that is open can be removed, on every system; the handle goes
    // on working.
    let handle = fs::open(s(&file), &READ_WRITE.create_new(true)).unwrap();
    write_all(&handle, b"still here");
    fs::remove_file(s(&file)).unwrap();
    assert_eq!(fs::metadata(s(&file)).unwrap_err(), ErrorKind::NotFound);
    io::seek(&handle, SeekFrom::Start(0)).unwrap();
    assert_eq!(read_all(&handle), b"still here");
}

#[test]
fn rename() {
    let (dir, _guard) = tmp("fs-rename");
    let a = dir.join("a");
    let b = dir.join("b");
    std::fs::write(&a, b"A").unwrap();

    fs::rename(s(&a), s(&b)).unwrap();
    assert!(!a.exists());
    assert_eq!(std::fs::read(&b).unwrap(), b"A");

    // An existing file is replaced.
    std::fs::write(&a, b"new A").unwrap();
    fs::rename(s(&a), s(&b)).unwrap();
    assert!(!a.exists());
    assert_eq!(std::fs::read(&b).unwrap(), b"new A");

    // To another directory, and a directory itself.
    let sub = dir.join("sub");
    std::fs::create_dir(&sub).unwrap();
    fs::rename(s(&b), s(&sub.join("c"))).unwrap();
    assert_eq!(std::fs::read(sub.join("c")).unwrap(), b"new A");
    let moved = dir.join("moved");
    fs::rename(s(&sub), s(&moved)).unwrap();
    assert!(!sub.exists());
    assert_eq!(std::fs::read(moved.join("c")).unwrap(), b"new A");

    assert_eq!(fs::rename(s(&a), s(&b)).unwrap_err(), ErrorKind::NotFound);
    assert_eq!(
        fs::rename(s(&moved.join("c")), s(&dir.join("no").join("c"))).unwrap_err(),
        ErrorKind::NotFound
    );
    // A file does not replace a directory.
    std::fs::write(&a, b"A").unwrap();
    assert!(fs::rename(s(&a), s(&moved)).is_err());
    assert!(a.exists() && moved.join("c").exists());
}

#[test]
fn hard_link() {
    let (dir, _guard) = tmp("fs-hard-link");
    let original = dir.join("original");
    let link = dir.join("link");
    std::fs::write(&original, b"shared").unwrap();

    fs::hard_link(s(&original), s(&link)).unwrap();
    assert_eq!(std::fs::read(&link).unwrap(), b"shared");
    let (a, b) = (
        fs::metadata(s(&original)).unwrap(),
        fs::metadata(s(&link)).unwrap(),
    );
    assert_eq!(a.links(), 2);
    assert_eq!((a.device(), a.inode()), (b.device(), b.inode()));
    // One file: what is written through a name is read through the other.
    std::fs::write(&link, b"changed").unwrap();
    assert_eq!(std::fs::read(&original).unwrap(), b"changed");
    // And it outlives its first name.
    fs::remove_file(s(&original)).unwrap();
    assert_eq!(std::fs::read(&link).unwrap(), b"changed");
    assert_eq!(fs::metadata(s(&link)).unwrap().links(), 1);

    std::fs::write(&original, b"other").unwrap();
    assert_eq!(
        fs::hard_link(s(&original), s(&link)).unwrap_err(),
        ErrorKind::AlreadyExists
    );
    assert_eq!(
        fs::hard_link(s(&dir.join("missing")), s(&dir.join("new"))).unwrap_err(),
        ErrorKind::NotFound
    );
}

#[test]
fn symlinks() {
    let (dir, _guard) = tmp("fs-symlinks");
    let file = dir.join("file");
    let sub = dir.join("sub");
    std::fs::write(&file, b"content").unwrap();
    std::fs::create_dir(&sub).unwrap();
    std::fs::write(sub.join("inner"), b"inner").unwrap();

    // Reading a link that is none.
    let mut buf = [0u8; 256];
    assert_eq!(
        fs::read_link(s(&file), &mut buf).unwrap_err(),
        ErrorKind::InvalidInput
    );
    assert_eq!(
        fs::read_link(s(&file), &mut []).unwrap_err(),
        ErrorKind::InvalidInput
    );
    assert_eq!(
        fs::read_link(s(&dir.join("missing")), &mut buf).unwrap_err(),
        ErrorKind::NotFound
    );

    let link = dir.join("link");
    if !symlink("file", &link) {
        return;
    }
    // The link works, and holds what it was given.
    assert_eq!(std::fs::read(&link).unwrap(), b"content");
    assert_eq!(std::fs::read_link(&link).unwrap(), Path::new("file"));
    let len = fs::read_link(s(&link), &mut buf).unwrap();
    assert_eq!(&buf[..len], b"file");
    assert_eq!(
        fs::symlink(s(&file), s(&link)).unwrap_err(),
        ErrorKind::AlreadyExists
    );

    // A buffer that is too small says so, down to an empty one.
    for size in 0..4 {
        assert_eq!(
            fs::read_link(s(&link), &mut buf[..size]).unwrap_err(),
            ErrorKind::BufferTooSmall,
            "{size}"
        );
    }
    let len = fs::read_link(s(&link), &mut buf[..5]).unwrap();
    assert_eq!(&buf[..len], b"file");
    #[cfg(feature = "alloc")]
    {
        assert_eq!(fs::read_link_vec(s(&link)).unwrap(), b"file");
        assert_eq!(
            fs::read_link_vec(s(&file)).unwrap_err(),
            ErrorKind::InvalidInput
        );
        // Longer than the first buffer tried.
        let long_target = "x".repeat(700);
        let long = dir.join("long");
        assert!(symlink(&long_target, &long));
        assert_eq!(fs::read_link_vec(s(&long)).unwrap(), long_target.as_bytes());
        assert_eq!(
            fs::read_link(s(&long), &mut buf).unwrap_err(),
            ErrorKind::BufferTooSmall
        );
        fs::remove_file(s(&long)).unwrap();
    }

    // A link made by std reads the same.
    #[cfg(unix)]
    {
        let std_link = dir.join("std-link");
        std::os::unix::fs::symlink("sub/inner", &std_link).unwrap();
        let len = fs::read_link(s(&std_link), &mut buf).unwrap();
        assert_eq!(&buf[..len], b"sub/inner");
    }

    // A link to a directory is one the system can walk through: on Windows
    // this proves it was created as a directory link.
    let dir_link = dir.join("dir-link");
    assert!(symlink("sub", &dir_link));
    assert_eq!(std::fs::read(dir_link.join("inner")).unwrap(), b"inner");
    let names: Vec<_> = std::fs::read_dir(&dir_link)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(names, ["inner"]);
    assert!(fs::metadata(s(&dir_link)).unwrap().is_dir());
    assert!(fs::symlink_metadata(s(&dir_link)).unwrap().is_symlink());
    let len = fs::read_link(s(&dir_link), &mut buf).unwrap();
    assert_eq!(&buf[..len], b"sub");

    // A relative target is relative to the link, not to the process. (Not
    // on WASI: Node's refuses a target that goes up, which it takes as
    // relative to the preopened directory.)
    #[cfg(not(target_os = "wasi"))]
    {
        let nested = sub.join("up");
        let target = format!("..{}file", std::path::MAIN_SEPARATOR);
        assert!(symlink(&target, &nested));
        assert_eq!(std::fs::read(&nested).unwrap(), b"content");
        let nested_dir = sub.join("self");
        let target = format!("..{}sub", std::path::MAIN_SEPARATOR);
        assert!(symlink(&target, &nested_dir));
        assert_eq!(std::fs::read(nested_dir.join("inner")).unwrap(), b"inner");
    }

    // A link to nothing is still a link.
    let dangling = dir.join("dangling");
    assert!(symlink("nothing", &dangling));
    let len = fs::read_link(s(&dangling), &mut buf).unwrap();
    assert_eq!(&buf[..len], b"nothing");
    assert_eq!(
        fs::open(s(&dangling), &READ).unwrap_err(),
        ErrorKind::NotFound
    );

    // Removing a link leaves what it points to.
    fs::remove_file(s(&link)).unwrap();
    fs::remove_file(s(&dangling)).unwrap();
    // On Windows a link to a directory is removed as a directory.
    #[cfg(windows)]
    fs::remove_dir(s(&dir_link)).unwrap();
    #[cfg(not(windows))]
    fs::remove_file(s(&dir_link)).unwrap();
    assert!(file.exists() && sub.join("inner").exists());
    assert!(std::fs::symlink_metadata(&link).is_err());
    assert!(std::fs::symlink_metadata(&dir_link).is_err());
}

/// Compares `fs::canonicalize` with `std`'s, result or failure.
#[cfg(not(target_os = "wasi"))]
fn check_canonicalize(path: &str) {
    let mut buf = [0u8; 4096];
    let ours = fs::canonicalize(path, &mut buf).map(|len| buf[..len].to_vec());
    match (ours, std::fs::canonicalize(path)) {
        (Ok(ours), Ok(theirs)) => {
            assert_eq!(
                String::from_utf8_lossy(&ours),
                theirs.to_str().unwrap(),
                "{path:?}"
            );
            // One byte less than it takes is not enough; just enough is.
            let len = ours.len();
            assert_eq!(
                fs::canonicalize(path, &mut buf[..len - 1]).unwrap_err(),
                ErrorKind::BufferTooSmall,
                "{path:?}"
            );
            assert_eq!(fs::canonicalize(path, &mut buf[..len]).unwrap(), len);
            #[cfg(feature = "alloc")]
            assert_eq!(fs::canonicalize_vec(path).unwrap(), ours);
        }
        (Err(ours), Err(theirs)) => {
            assert_eq!(Some(ours.raw_os_error()), theirs.raw_os_error(), "{path:?}");
        }
        (ours, theirs) => panic!("{path:?}: {ours:?} but std says {theirs:?}"),
    }
}

// WASI has no absolute paths: see `unsupported`.
#[cfg(not(target_os = "wasi"))]
#[test]
fn canonicalize() {
    let (dir, _guard) = tmp("fs-canonicalize");
    let sep = std::path::MAIN_SEPARATOR;
    let sub = dir.join("sub");
    std::fs::create_dir(&sub).unwrap();
    std::fs::create_dir(sub.join("deep")).unwrap();
    std::fs::write(dir.join("file"), b"x").unwrap();
    std::fs::write(sub.join("inner"), b"x").unwrap();
    let d = s(&dir);

    let mut paths = vec![
        ".".to_string(),
        "..".to_string(),
        format!("..{sep}.."),
        d.to_string(),
        format!("{d}{sep}file"),
        format!("{d}{sep}sub"),
        format!("{d}{sep}sub{sep}"),
        format!("{d}{sep}sub{sep}inner"),
        format!("{d}{sep}sub{sep}..{sep}file"),
        format!("{d}{sep}.{sep}sub{sep}.{sep}deep{sep}..{sep}..{sep}file"),
        format!("{d}{sep}sub{sep}deep{sep}..{sep}inner"),
        format!("{d}{sep}{sep}sub{sep}{sep}inner"),
        format!("{d}{sep}missing"),
        format!("{d}{sep}missing{sep}..{sep}file"),
        format!("{d}{sep}file{sep}inner"),
        format!("{d}{sep}sub{sep}missing{sep}x"),
        "target".to_string(),
        format!(".{sep}target{sep}..{sep}target"),
    ];
    // The same, from the root.
    let absolute = std::fs::canonicalize(&dir).unwrap();
    let a = absolute.to_str().unwrap();
    paths.extend([
        a.to_string(),
        format!("{a}{sep}file"),
        format!("{a}{sep}sub{sep}..{sep}sub{sep}inner"),
        format!("{a}{sep}..{sep}..{sep}.."),
        format!("{a}{sep}missing"),
    ]);
    #[cfg(not(windows))]
    paths.extend(
        [
            "/",
            "///",
            "/..",
            "/../..",
            "/.",
            "/./",
            "../../../../../../../../../../../../../../../../..",
            "../../../../../../../../../../../../../../../../../",
        ]
        .map(String::from),
    );

    // Through links: to a file, to a directory, relative and absolute,
    // chained, dangling and looping.
    if symlink("file", &dir.join("to-file")) {
        assert!(symlink("sub", &dir.join("to-sub")));
        assert!(symlink(&format!("..{sep}file"), &sub.join("up-file")));
        assert!(symlink("..", &sub.join("up")));
        assert!(symlink(a, &dir.join("to-absolute")));
        assert!(symlink("to-sub", &dir.join("chain")));
        assert!(symlink("nothing", &dir.join("dangling")));
        paths.extend([
            format!("{d}{sep}to-file"),
            format!("{d}{sep}to-sub"),
            format!("{d}{sep}to-sub{sep}inner"),
            format!("{d}{sep}to-sub{sep}.."),
            format!("{d}{sep}to-sub{sep}..{sep}file"),
            format!("{d}{sep}to-sub{sep}up-file"),
            format!("{d}{sep}to-sub{sep}up{sep}to-sub{sep}up{sep}file"),
            format!("{d}{sep}to-absolute"),
            format!("{d}{sep}to-absolute{sep}sub{sep}inner"),
            format!("{d}{sep}to-absolute{sep}to-absolute{sep}chain{sep}deep"),
            format!("{d}{sep}chain"),
            format!("{d}{sep}chain{sep}deep{sep}..{sep}inner"),
            format!("{d}{sep}dangling"),
            format!("{d}{sep}dangling{sep}x"),
            format!("{d}{sep}to-file{sep}x"),
        ]);
        // What only Unix-like systems let a link hold.
        #[cfg(not(windows))]
        {
            assert!(symlink("sub/", &dir.join("slash")));
            assert!(symlink("./sub//deep/..", &dir.join("messy")));
            assert!(symlink("loop-b", &dir.join("loop-a")));
            assert!(symlink("loop-a", &dir.join("loop-b")));
            assert!(symlink("/", &dir.join("root")));
            paths.extend([
                format!("{d}/slash"),
                format!("{d}/slash/inner"),
                format!("{d}/messy"),
                format!("{d}/messy/inner"),
                format!("{d}/loop-a"),
                format!("{d}/loop-a/x"),
                format!("{d}/root"),
                format!("{d}/root/"),
                format!("{d}/to-file/"),
                format!("{d}/file/"),
                format!("{d}/file/."),
                format!("{d}/file/.."),
            ]);
        }
    }
    for path in &paths {
        check_canonicalize(path);
    }

    let mut buf = [0u8; 16];
    // Two leading slashes are the root, whatever the libc behind std makes
    // of them (musl keeps them).
    #[cfg(not(windows))]
    {
        assert_eq!(fs::canonicalize("//", &mut buf).unwrap(), 1);
        assert_eq!(buf[0], b'/');
        let len = fs::canonicalize("//..//.", &mut buf).unwrap();
        assert_eq!(&buf[..len], b"/");
    }
    assert_eq!(
        fs::canonicalize("", &mut buf).unwrap_err(),
        ErrorKind::NotFound
    );
    assert_eq!(
        fs::canonicalize("a\0b", &mut buf).unwrap_err(),
        ErrorKind::InvalidInput
    );
    assert_eq!(
        fs::canonicalize(d, &mut []).unwrap_err(),
        ErrorKind::BufferTooSmall
    );
}

// WASI has no current directory: see `unsupported`.
#[cfg(not(target_os = "wasi"))]
#[test]
fn current_dir() {
    // Nothing else may use a relative path while this runs.
    let _guard = CURRENT_DIR.write().unwrap_or_else(|e| e.into_inner());
    let dir = common::tmp_dir("fs-current-dir");
    std::fs::write(dir.join("here"), b"found").unwrap();

    let original = std::env::current_dir().unwrap();
    let mut buf = [0u8; 4096];
    let len = fs::current_dir(&mut buf).unwrap();
    assert_eq!(
        std::str::from_utf8(&buf[..len]).unwrap(),
        original.to_str().unwrap()
    );
    // Too small, by a lot and by one byte; the exact size may or may not
    // do, as some systems want room for a NUL.
    assert_eq!(
        fs::current_dir(&mut []).unwrap_err(),
        ErrorKind::BufferTooSmall
    );
    assert_eq!(
        fs::current_dir(&mut buf[..1]).unwrap_err(),
        ErrorKind::BufferTooSmall
    );
    assert_eq!(
        fs::current_dir(&mut buf[..len - 1]).unwrap_err(),
        ErrorKind::BufferTooSmall
    );
    assert_eq!(fs::current_dir(&mut buf[..len + 1]).unwrap(), len);
    #[cfg(feature = "alloc")]
    assert_eq!(
        fs::current_dir_vec().unwrap(),
        original.to_str().unwrap().as_bytes()
    );

    // Failures leave it where it is.
    assert_eq!(
        fs::set_current_dir(s(&dir.join("missing"))).unwrap_err(),
        ErrorKind::NotFound
    );
    assert_eq!(
        fs::set_current_dir(s(&dir.join("here"))).unwrap_err(),
        ErrorKind::NotADirectory
    );
    assert_eq!(std::env::current_dir().unwrap(), original);

    // Change it, and relative paths follow, for std as well.
    let result = std::panic::catch_unwind(|| {
        fs::set_current_dir(s(&dir)).unwrap();
        let now = std::env::current_dir().unwrap();
        assert_eq!(now, original.join(&dir));
        let mut buf = [0u8; 4096];
        let len = fs::current_dir(&mut buf).unwrap();
        assert_eq!(
            std::str::from_utf8(&buf[..len]).unwrap(),
            now.to_str().unwrap()
        );
        assert_eq!(std::fs::read("here").unwrap(), b"found");
        assert_eq!(fs::metadata("here").unwrap().len(), 5);
        fs::set_current_dir("..").unwrap();
        assert_eq!(std::env::current_dir().unwrap(), now.parent().unwrap());
    });
    // Whatever happened, the other tests need it back.
    fs::set_current_dir(s(&original)).unwrap();
    assert_eq!(std::env::current_dir().unwrap(), original);
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
}

/// Lists a directory with oscall: the names, with the type and the inode
/// of each.
fn list(dir: &mut Dir) -> BTreeMap<String, (Option<FileType>, u64)> {
    let mut entries = BTreeMap::new();
    while let Some(entry) = dir.next().unwrap() {
        let name = String::from_utf8(entry.name().to_vec()).unwrap();
        let copy = entry;
        assert_eq!(copy.name(), entry.name());
        assert!(format!("{entry:?}").contains("DirEntry"));
        let previous = entries.insert(name.clone(), (entry.file_type(), entry.inode()));
        assert!(previous.is_none(), "{name} listed twice");
    }
    // The end is the end.
    assert!(dir.next().unwrap().is_none());
    entries
}

/// Checks a listing against `std`'s and against the metadata of each entry.
fn check_listing(path: &Path, entries: &BTreeMap<String, (Option<FileType>, u64)>) {
    let mut expected = Vec::new();
    for entry in std::fs::read_dir(path).unwrap() {
        expected.push(entry.unwrap().file_name().into_string().unwrap());
    }
    expected.sort();
    assert_eq!(entries.keys().cloned().collect::<Vec<_>>(), expected);

    for (name, &(file_type, inode)) in entries {
        let meta = fs::symlink_metadata(s(&path.join(name))).unwrap();
        // The type may be missing, never wrong.
        if let Some(file_type) = file_type {
            assert_eq!(file_type, meta.file_type(), "{name}");
        }
        #[cfg(any(windows, target_os = "macos"))]
        assert!(file_type.is_some(), "{name}");
        if inode != 0 {
            assert_eq!(inode, meta.inode(), "{name}");
        }
        #[cfg(any(
            target_os = "linux",
            target_os = "fullrust",
            target_os = "macos",
            windows
        ))]
        assert_ne!(inode, 0, "{name}");
    }
}

#[test]
fn read_dir() {
    let (dir, _guard) = tmp("fs-read-dir");

    // An empty directory has no entries: `.` and `..` are not listed.
    let mut empty = Dir::open(s(&dir)).unwrap();
    assert!(empty.next().unwrap().is_none());
    assert!(empty.next().unwrap().is_none());
    assert!(format!("{empty:?}").starts_with("Dir("));
    drop(empty);

    std::fs::write(dir.join("file"), b"x").unwrap();
    std::fs::create_dir(dir.join("sub")).unwrap();
    std::fs::write(dir.join("sub").join("inner"), b"x").unwrap();
    std::fs::write(dir.join(".hidden"), b"x").unwrap();
    std::fs::write(dir.join("h\u{e9}llo \u{4e16}\u{754c} \u{1f600}"), b"x").unwrap();
    std::fs::write(dir.join("a".repeat(120)), b"x").unwrap();
    let mut expected = 5;
    if symlink("file", &dir.join("link")) {
        assert!(symlink("sub", &dir.join("dir-link")));
        assert!(symlink("nothing", &dir.join("dangling")));
        expected += 3;
    }

    let mut listing = Dir::open(s(&dir)).unwrap();
    let entries = list(&mut listing);
    assert_eq!(entries.len(), expected);
    check_listing(&dir, &entries);
    // Where the system tells the type, it is the entry's own, not what a
    // link points to.
    let known = |name: &str, file_type| {
        let (found, _) = entries[name];
        assert!(
            found.is_none() || found == Some(file_type),
            "{name}: {found:?}"
        );
    };
    known("file", FileType::File);
    known("sub", FileType::Directory);
    known(".hidden", FileType::File);
    if expected == 8 {
        known("link", FileType::Symlink);
        known("dir-link", FileType::Symlink);
        known("dangling", FileType::Symlink);
    }

    // The handle of the listing is the directory's.
    let meta = fs::handle_metadata(&listing).unwrap();
    assert!(meta.is_dir());
    assert_eq!(meta.inode(), fs::metadata(s(&dir)).unwrap().inode());
    assert_eq!(listing.as_handle().as_raw(), listing.as_handle().as_raw());
    drop(listing);

    // From a handle opened by hand.
    let handle = fs::open(s(&dir.join("sub")), &DIRECTORY).unwrap();
    let mut listing = Dir::from_handle(handle);
    let entries = list(&mut listing);
    assert_eq!(entries.keys().collect::<Vec<_>>(), ["inner"]);
    drop(listing);

    assert_eq!(
        Dir::open(s(&dir.join("missing"))).unwrap_err(),
        ErrorKind::NotFound
    );
    assert_eq!(
        Dir::open(s(&dir.join("file"))).unwrap_err(),
        ErrorKind::NotADirectory
    );
    // A handle that is no directory fails when listed.
    let file = fs::open(s(&dir.join("file")), &READ).unwrap();
    assert!(Dir::from_handle(file).next().is_err());
}

/// More entries than the buffer holds at once, with names of every length:
/// the listing is refilled many times and loses nothing.
#[test]
fn read_dir_large() {
    let (dir, _guard) = tmp("fs-read-dir-large");
    let mut expected = Vec::new();
    for i in 0..700usize {
        let name = format!("{i:03}-{}", "n".repeat(i % 61 * 2));
        if i % 50 == 0 {
            std::fs::create_dir(dir.join(&name)).unwrap();
        } else {
            std::fs::write(dir.join(&name), b"").unwrap();
        }
        expected.push(name);
    }
    // The longest name a filesystem takes; on Windows, the longest that
    // keeps the whole path within the 260 units of a classic path.
    let longest = "L".repeat(if cfg!(windows) { 120 } else { 255 });
    std::fs::write(dir.join(&longest), b"").unwrap();
    expected.push(longest);
    expected.sort();

    let mut listing = Dir::open(s(&dir)).unwrap();
    let entries = list(&mut listing);
    assert_eq!(entries.keys().cloned().collect::<Vec<_>>(), expected);
    check_listing(&dir, &entries);
    for (name, (file_type, _)) in &entries {
        let is_dir = name[..3].parse::<usize>().is_ok_and(|i| i % 50 == 0);
        if let Some(file_type) = file_type {
            let expected = if is_dir {
                FileType::Directory
            } else {
                FileType::File
            };
            assert_eq!(*file_type, expected, "{name}");
        }
    }

    // Entries removed and listed again.
    for name in expected.iter().skip(10) {
        let path = dir.join(name);
        if path.is_dir() {
            fs::remove_dir(s(&path)).unwrap();
        } else {
            fs::remove_file(s(&path)).unwrap();
        }
    }
    let entries = list(&mut Dir::open(s(&dir)).unwrap());
    assert_eq!(entries.len(), 10);
}

/// The functions that work from an open directory do what those that take
/// a path do.
#[test]
fn at_open_and_metadata() {
    let (dir, _guard) = tmp("fs-at-open");
    let root = fs::open(s(&dir), &DIRECTORY).unwrap();
    std::fs::create_dir(dir.join("sub")).unwrap();
    std::fs::write(dir.join("sub").join("file"), b"content").unwrap();

    // Opening, with every form a relative path takes.
    for path in ["sub/file", "./sub/file", "sub/./file", "sub//file"] {
        let file = fs::open_at(&root, path, &READ).unwrap();
        assert_eq!(read_all(&file), b"content", "{path}");
    }
    // A `Dir` is a directory handle too, and so is one opened from one.
    let listing = Dir::open(s(&dir)).unwrap();
    let sub = fs::open_at(&listing, "sub", &DIRECTORY).unwrap();
    assert_eq!(
        read_all(&fs::open_at(&sub, "file", &READ).unwrap()),
        b"content"
    );
    let mut inner = Dir::open_at(&root, "sub").unwrap();
    assert_eq!(inner.next().unwrap().unwrap().name(), b"file");
    assert!(inner.next().unwrap().is_none());

    // Creating, truncating, appending.
    let new = fs::open_at(&root, "sub/new", &CREATE_NEW).unwrap();
    write_all(&new, b"first");
    drop(new);
    assert_eq!(
        std::fs::read(dir.join("sub").join("new")).unwrap(),
        b"first"
    );
    assert_eq!(
        fs::open_at(&root, "sub/new", &CREATE_NEW).unwrap_err(),
        ErrorKind::AlreadyExists
    );
    let append = OpenOptions::new().append(true).create(true);
    write_all(&fs::open_at(&sub, "new", &append).unwrap(), b" second");
    assert_eq!(
        std::fs::read(dir.join("sub").join("new")).unwrap(),
        b"first second"
    );
    write_all(&fs::open_at(&sub, "new", &CREATE).unwrap(), b"3");
    assert_eq!(std::fs::read(dir.join("sub").join("new")).unwrap(), b"3");
    write_all(&fs::open_at(&sub, "other", &CREATE).unwrap(), b"4");
    assert_eq!(std::fs::read(dir.join("sub").join("other")).unwrap(), b"4");
    let truncate = OpenOptions::new().write(true).truncate(true);
    drop(fs::open_at(&sub, "other", &truncate).unwrap());
    assert_eq!(std::fs::read(dir.join("sub").join("other")).unwrap(), b"");
    assert_eq!(
        fs::open_at(&sub, "nothing", &truncate).unwrap_err(),
        ErrorKind::NotFound
    );

    // What the path names, and what was asked for.
    assert_eq!(
        fs::open_at(&root, "missing", &READ).unwrap_err(),
        ErrorKind::NotFound
    );
    assert_eq!(
        fs::open_at(&root, "missing/file", &CREATE).unwrap_err(),
        ErrorKind::NotFound
    );
    assert_eq!(
        fs::open_at(&root, "sub", &READ_WRITE).unwrap_err(),
        ErrorKind::IsADirectory
    );
    assert_eq!(
        fs::open_at(&root, "sub/file", &DIRECTORY).unwrap_err(),
        ErrorKind::NotADirectory
    );
    // Windows says of a file used as a directory that the path is not
    // found, as it does to `open`.
    assert_eq!(
        fs::open_at(&root, "sub/file/more", &READ).unwrap_err(),
        if cfg!(windows) {
            ErrorKind::NotFound
        } else {
            ErrorKind::NotADirectory
        }
    );
    assert_eq!(
        fs::open_at(&root, "sub", &OpenOptions::new()).unwrap_err(),
        ErrorKind::InvalidInput
    );

    // Metadata: the same as by path, and as `std` sees it.
    let by_path = fs::metadata(s(&dir.join("sub").join("file"))).unwrap();
    assert_eq!(fs::metadata_at(&root, "sub/file").unwrap(), by_path);
    assert_eq!(fs::metadata_at(&sub, "file").unwrap(), by_path);
    assert_eq!(fs::symlink_metadata_at(&sub, "file").unwrap(), by_path);
    check_metadata(
        &fs::metadata_at(&root, "sub/file").unwrap(),
        &std::fs::metadata(dir.join("sub").join("file")).unwrap(),
    );
    check_metadata(
        &fs::metadata_at(&root, "sub").unwrap(),
        &std::fs::metadata(dir.join("sub")).unwrap(),
    );
    // `.` is the directory itself, and a trailing separator asks for a
    // directory.
    let itself = fs::metadata_at(&root, ".").unwrap();
    assert!(itself.is_dir());
    let expected = fs::metadata(s(&dir)).unwrap();
    assert_eq!(
        (itself.device(), itself.inode()),
        (expected.device(), expected.inode())
    );
    assert!(fs::metadata_at(&root, "sub/").unwrap().is_dir());
    assert!(fs::metadata_at(&root, "sub/.").unwrap().is_dir());
    assert_eq!(
        fs::metadata_at(&root, "sub/file/").unwrap_err(),
        ErrorKind::NotADirectory
    );
    assert_eq!(
        fs::metadata_at(&root, "missing").unwrap_err(),
        ErrorKind::NotFound
    );
    assert_eq!(
        fs::symlink_metadata_at(&root, "sub/missing").unwrap_err(),
        ErrorKind::NotFound
    );

    // What is not a directory is not a place to look from.
    let file = fs::open_at(&root, "sub/file", &READ).unwrap();
    assert!(fs::metadata_at(&file, "file").is_err());
    assert!(fs::open_at(&file, "file", &READ).is_err());
    assert_eq!(
        fs::metadata_at(invalid_handle(), "file").unwrap_err(),
        ErrorKind::BadHandle
    );
    assert_eq!(
        fs::open_at(invalid_handle(), "file", &READ).unwrap_err(),
        ErrorKind::BadHandle
    );
}

/// The paths the `_at` functions refuse are the same everywhere, whatever
/// the function.
#[test]
fn at_paths() {
    let (dir, _guard) = tmp("fs-at-paths");
    let root = fs::open(s(&dir), &DIRECTORY).unwrap();
    std::fs::create_dir(dir.join("sub")).unwrap();
    std::fs::write(dir.join("file"), b"x").unwrap();
    let absolute = std::env::current_dir()
        .map(|current| current.join(&dir).join("file"))
        .unwrap_or_else(|_| PathBuf::from("/file"));
    let mut buf = [0u8; 64];
    let times = FileTimes::new();
    let permissions = Permissions::from_mode(0o644);

    let mut refused = vec![
        "/file".to_string(),
        "/".to_string(),
        "/sub/../file".to_string(),
        "fi\0le".to_string(),
        s(&absolute).to_string(),
    ];
    if cfg!(windows) {
        refused.extend(["\\file", "\\..\\file", "C:file", "C:\\file"].map(String::from));
    }
    for path in &refused {
        let path = path.as_str();
        let check = |result: oscall::Result<()>| {
            assert_eq!(result.unwrap_err(), ErrorKind::InvalidInput, "{path:?}");
        };
        check(fs::open_at(&root, path, &READ).map(drop));
        check(fs::open_at(&root, path, &CREATE).map(drop));
        check(Dir::open_at(&root, path).map(drop));
        check(fs::metadata_at(&root, path).map(drop));
        check(fs::symlink_metadata_at(&root, path).map(drop));
        check(fs::set_permissions_at(&root, path, permissions));
        check(fs::set_times_at(&root, path, times));
        check(fs::create_dir_at(&root, path));
        check(fs::create_dir_at_with_mode(&root, path, 0o700));
        check(fs::remove_dir_at(&root, path));
        check(fs::remove_file_at(&root, path));
        check(fs::rename_at(&root, path, &root, "new"));
        check(fs::rename_at(&root, "file", &root, path));
        check(fs::hard_link_at(&root, path, &root, "new"));
        check(fs::hard_link_at(&root, "file", &root, path));
        check(fs::symlink_at("file", &root, path));
        check(fs::read_link_at(&root, path, &mut buf).map(drop));
        #[cfg(feature = "alloc")]
        check(fs::read_link_at_vec(&root, path).map(drop));
    }
    // The empty path names nothing.
    assert_eq!(
        fs::open_at(&root, "", &READ).unwrap_err(),
        ErrorKind::NotFound
    );
    assert_eq!(fs::metadata_at(&root, "").unwrap_err(), ErrorKind::NotFound);
    assert_eq!(
        fs::remove_file_at(&root, "").unwrap_err(),
        ErrorKind::NotFound
    );
    // A name that merely starts with dots is a name.
    for name in ["..file", "...", ".hidden", "sub/..x"] {
        drop(fs::open_at(&root, name, &CREATE_NEW).unwrap());
        assert!(fs::metadata_at(&root, name).unwrap().is_file(), "{name}");
        fs::remove_file_at(&root, name).unwrap();
    }
    // Nothing was created, renamed or removed by the calls refused.
    let mut names: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(names, ["file", "sub"]);
    assert!(std::fs::read_dir(dir.join("sub")).unwrap().next().is_none());

    // The directory itself is not something to create, remove or rename
    // through its own handle.
    assert!(fs::create_dir_at(&root, ".").is_err());
    assert!(fs::remove_dir_at(&root, ".").is_err());
    assert!(fs::remove_file_at(&root, ".").is_err());
    assert!(fs::rename_at(&root, ".", &root, "moved").is_err());
    assert!(fs::rename_at(&root, "file", &root, ".").is_err());
    assert!(fs::hard_link_at(&root, "file", &root, ".").is_err());
    assert!(dir.join("file").exists() && dir.join("sub").exists());
}

/// `..` in the path of an `_at` function is the parent, as in any path:
/// of the directory, of a subdirectory, of what a link points to.
#[test]
fn at_parent() {
    let (dir, _guard) = tmp("fs-at-parent");
    std::fs::create_dir_all(dir.join("top").join("sub").join("deep")).unwrap();
    std::fs::create_dir(dir.join("other")).unwrap();
    std::fs::write(dir.join("top").join("file"), b"top").unwrap();
    std::fs::write(dir.join("outside"), b"outside").unwrap();
    let top = fs::open(s(&dir.join("top")), &DIRECTORY).unwrap();
    let sub = fs::open_at(&top, "sub", &DIRECTORY).unwrap();
    let sep = std::path::MAIN_SEPARATOR;

    // WASI hosts refuse a path that climbs above the directory of the
    // handle: there the paths go down to `sub` first, from `top`.
    let wasi = cfg!(target_os = "wasi");
    if wasi {
        assert_eq!(
            fs::open_at(&sub, "..", &DIRECTORY).unwrap_err(),
            ErrorKind::PermissionDenied
        );
    }
    let (base, down) = if wasi { (&top, "sub/") } else { (&sub, "") };
    let at = |path: &str| format!("{down}{path}");

    let mut forms = vec!["..", "../", "./..", "deep/../..", "deep/../../."];
    if cfg!(windows) {
        forms.extend(["..\\", "deep\\..\\.."]);
    }
    for form in forms {
        // `sub/..` is `top`.
        let form = at(form);
        let form = form.as_str();
        let parent = fs::open_at(base, form, &DIRECTORY).unwrap();
        assert!(
            fs::metadata_at(&parent, "file").unwrap().is_file(),
            "{form}"
        );
        assert_eq!(
            fs::metadata_at(base, form).unwrap().inode(),
            fs::handle_metadata(&top).unwrap().inode(),
            "{form}"
        );
    }
    assert_eq!(
        read_all(&fs::open_at(base, &*at("../file"), &READ).unwrap()),
        b"top"
    );
    assert_eq!(
        read_all(&fs::open_at(&top, "sub/deep/../../file", &READ).unwrap()),
        b"top"
    );
    let mut listed = Dir::open_at(base, &*at("..")).unwrap();
    let mut names = Vec::new();
    while let Some(entry) = listed.next().unwrap() {
        names.push(String::from_utf8(entry.name().to_vec()).unwrap());
    }
    names.sort();
    assert_eq!(names, ["file", "sub"]);

    // Every function takes it.
    fs::create_dir_at(base, &*at("../made")).unwrap();
    assert!(dir.join("top").join("made").is_dir());
    fs::remove_dir_at(base, &*at("deep/../../made")).unwrap();
    drop(fs::open_at(base, &*at("../new"), &CREATE_NEW).unwrap());
    fs::rename_at(base, &*at("../new"), &top, "sub/../renamed").unwrap();
    assert!(dir.join("top").join("renamed").is_file());
    fs::hard_link_at(base, &*at("../renamed"), base, &*at("./../linked")).unwrap();
    assert!(dir.join("top").join("linked").is_file());
    fs::remove_file_at(base, &*at("../linked")).unwrap();
    fs::set_times_at(base, &*at("../renamed"), FileTimes::new()).unwrap();
    if !wasi {
        // (WASI has no permissions.)
        fs::set_permissions_at(base, &*at("../renamed"), Permissions::from_mode(0o644)).unwrap();
    }
    assert!(fs::metadata_at(base, &*at("../renamed")).unwrap().is_file());
    fs::remove_file_at(base, &*at("../renamed")).unwrap();
    assert!(!dir.join("top").join("renamed").exists());
    if symlink_at("file", base, &at("../up-link")) {
        let mut buf = [0u8; 64];
        let len = fs::read_link_at(base, &*at("../up-link"), &mut buf).unwrap();
        assert_eq!(&buf[..len], b"file");
        fs::remove_file_at(base, &*at("../up-link")).unwrap();
    }
    if wasi {
        return;
    }

    // `..` after a link is the parent of where it leads: `top/sub/link` is
    // `other`, whose parent is `dir`.
    if symlink_at(&format!("..{sep}..{sep}other"), &top, "sub/link") {
        assert_eq!(
            read_all(&fs::open_at(&sub, "link/../outside", &READ).unwrap()),
            b"outside"
        );
    }
    // Above the directory the handle is open on.
    assert_eq!(
        read_all(&fs::open_at(&top, "../outside", &READ).unwrap()),
        b"outside"
    );
    assert!(fs::metadata_at(&top, "../other").unwrap().is_dir());
}

#[test]
fn at_directories() {
    let (dir, _guard) = tmp("fs-at-directories");
    let root = fs::open(s(&dir), &DIRECTORY).unwrap();
    std::fs::write(dir.join("file"), b"x").unwrap();

    fs::create_dir_at(&root, "sub").unwrap();
    assert!(std::fs::metadata(dir.join("sub")).unwrap().is_dir());
    assert_eq!(
        fs::create_dir_at(&root, "sub").unwrap_err(),
        ErrorKind::AlreadyExists
    );
    assert_eq!(
        fs::create_dir_at(&root, "file").unwrap_err(),
        ErrorKind::AlreadyExists
    );
    assert_eq!(
        fs::create_dir_at(&root, "a/b").unwrap_err(),
        ErrorKind::NotFound
    );
    fs::create_dir_at_with_mode(&root, "sub/inner", 0o755).unwrap();
    assert!(
        std::fs::metadata(dir.join("sub").join("inner"))
            .unwrap()
            .is_dir()
    );
    // In a directory just created, through a handle to it.
    let sub = fs::open_at(&root, "sub", &DIRECTORY).unwrap();
    fs::create_dir_at(&sub, "second/").unwrap();
    assert!(
        std::fs::metadata(dir.join("sub").join("second"))
            .unwrap()
            .is_dir()
    );
    #[cfg(any(target_os = "linux", target_os = "fullrust", target_os = "macos"))]
    {
        fs::create_dir_at_with_mode(&root, "private", 0o700).unwrap();
        let mode = fs::metadata_at(&root, "private")
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0);
        assert_ne!(mode & 0o400, 0);
        fs::remove_dir_at(&root, "private").unwrap();
    }

    // Removing: each kind with its own function.
    assert_eq!(
        fs::remove_dir_at(&root, "sub").unwrap_err(),
        ErrorKind::DirectoryNotEmpty
    );
    assert_eq!(
        fs::remove_dir_at(&root, "file").unwrap_err(),
        ErrorKind::NotADirectory
    );
    assert_eq!(
        fs::remove_file_at(&root, "sub").unwrap_err(),
        ErrorKind::IsADirectory
    );
    assert_eq!(
        fs::remove_dir_at(&root, "missing").unwrap_err(),
        ErrorKind::NotFound
    );
    assert_eq!(
        fs::remove_file_at(&root, "missing").unwrap_err(),
        ErrorKind::NotFound
    );
    assert_eq!(
        fs::remove_file_at(&root, "missing/file").unwrap_err(),
        ErrorKind::NotFound
    );
    assert!(dir.join("sub").exists() && dir.join("file").exists());

    fs::remove_dir_at(&root, "sub/inner").unwrap();
    fs::remove_dir_at(&sub, "second").unwrap();
    fs::remove_dir_at(&root, "sub").unwrap();
    assert!(!dir.join("sub").exists());
    fs::remove_file_at(&root, "file").unwrap();
    assert!(!dir.join("file").exists());
    assert_eq!(
        fs::remove_file_at(&root, "file").unwrap_err(),
        ErrorKind::NotFound
    );

    // A file that is open can be removed, as by path.
    let handle = fs::open_at(&root, "file", &READ_WRITE.create_new(true)).unwrap();
    write_all(&handle, b"still here");
    fs::remove_file_at(&root, "file").unwrap();
    assert_eq!(
        fs::metadata_at(&root, "file").unwrap_err(),
        ErrorKind::NotFound
    );
    io::seek(&handle, SeekFrom::Start(0)).unwrap();
    assert_eq!(read_all(&handle), b"still here");

    assert_eq!(
        fs::create_dir_at(invalid_handle(), "x").unwrap_err(),
        ErrorKind::BadHandle
    );
    assert_eq!(
        fs::remove_dir_at(invalid_handle(), "x").unwrap_err(),
        ErrorKind::BadHandle
    );
    assert_eq!(
        fs::remove_file_at(invalid_handle(), "x").unwrap_err(),
        ErrorKind::BadHandle
    );
}

/// A directory handle names the directory, not its path: what is done
/// through it lands in the directory wherever it has been moved to.
// Not on WASI: the host decides. Node's keeps the path each descriptor was
// opened with, and looks paths up from it again.
#[cfg(not(target_os = "wasi"))]
#[test]
fn at_follows_the_directory() {
    let (dir, _guard) = tmp("fs-at-follows");
    std::fs::create_dir(dir.join("before")).unwrap();
    let handle = fs::open(s(&dir.join("before")), &DIRECTORY).unwrap();
    std::fs::rename(dir.join("before"), dir.join("after")).unwrap();
    // Another directory takes the name.
    std::fs::create_dir(dir.join("before")).unwrap();

    write_all(&fs::open_at(&handle, "file", &CREATE_NEW).unwrap(), b"x");
    fs::create_dir_at(&handle, "sub").unwrap();
    assert_eq!(std::fs::read(dir.join("after").join("file")).unwrap(), b"x");
    assert!(dir.join("after").join("sub").is_dir());
    assert!(
        std::fs::read_dir(dir.join("before"))
            .unwrap()
            .next()
            .is_none()
    );
    assert!(fs::metadata_at(&handle, "file").unwrap().is_file());
    fs::remove_file_at(&handle, "file").unwrap();
    fs::remove_dir_at(&handle, "sub").unwrap();
    assert!(
        std::fs::read_dir(dir.join("after"))
            .unwrap()
            .next()
            .is_none()
    );
}

#[test]
fn at_rename_and_hard_link() {
    let (dir, _guard) = tmp("fs-at-rename");
    let root = fs::open(s(&dir), &DIRECTORY).unwrap();
    std::fs::create_dir(dir.join("one")).unwrap();
    std::fs::create_dir(dir.join("two")).unwrap();
    let one = fs::open_at(&root, "one", &DIRECTORY).unwrap();
    let two = fs::open_at(&root, "two", &DIRECTORY).unwrap();
    std::fs::write(dir.join("one").join("a"), b"A").unwrap();

    // In one directory.
    fs::rename_at(&one, "a", &one, "b").unwrap();
    assert!(!dir.join("one").join("a").exists());
    assert_eq!(std::fs::read(dir.join("one").join("b")).unwrap(), b"A");
    // An existing file is replaced.
    std::fs::write(dir.join("one").join("a"), b"new A").unwrap();
    fs::rename_at(&one, "a", &one, "b").unwrap();
    assert!(!dir.join("one").join("a").exists());
    assert_eq!(std::fs::read(dir.join("one").join("b")).unwrap(), b"new A");
    // From a directory to another, with paths of several components.
    fs::rename_at(&one, "b", &two, "c").unwrap();
    assert!(!dir.join("one").join("b").exists());
    assert_eq!(std::fs::read(dir.join("two").join("c")).unwrap(), b"new A");
    fs::rename_at(&root, "two/c", &root, "one/d").unwrap();
    assert_eq!(std::fs::read(dir.join("one").join("d")).unwrap(), b"new A");
    // A directory itself.
    fs::rename_at(&root, "two", &one, "moved").unwrap();
    assert!(!dir.join("two").exists());
    assert!(dir.join("one").join("moved").is_dir());
    // The handle of what was moved still names it.
    #[cfg(not(target_os = "wasi"))]
    {
        drop(fs::open_at(&two, "inside", &CREATE_NEW).unwrap());
        assert!(dir.join("one").join("moved").join("inside").is_file());
        fs::remove_file_at(&two, "inside").unwrap();
    }

    assert_eq!(
        fs::rename_at(&one, "a", &one, "b").unwrap_err(),
        ErrorKind::NotFound
    );
    assert_eq!(
        fs::rename_at(&one, "d", &one, "no/d").unwrap_err(),
        ErrorKind::NotFound
    );
    // A file does not replace a directory.
    assert!(fs::rename_at(&one, "d", &one, "moved").is_err());
    assert!(dir.join("one").join("d").is_file() && dir.join("one").join("moved").is_dir());
    assert_eq!(
        fs::rename_at(invalid_handle(), "d", &one, "e").unwrap_err(),
        ErrorKind::BadHandle
    );
    assert_eq!(
        fs::rename_at(&one, "d", invalid_handle(), "e").unwrap_err(),
        ErrorKind::BadHandle
    );
    assert!(dir.join("one").join("d").is_file());

    // Hard links.
    let moved = fs::open_at(&one, "moved", &DIRECTORY).unwrap();
    fs::hard_link_at(&one, "d", &moved, "link").unwrap();
    let link = dir.join("one").join("moved").join("link");
    assert_eq!(std::fs::read(&link).unwrap(), b"new A");
    let (a, b) = (
        fs::metadata_at(&one, "d").unwrap(),
        fs::metadata_at(&moved, "link").unwrap(),
    );
    assert_eq!(a.links(), 2);
    assert_eq!((a.device(), a.inode()), (b.device(), b.inode()));
    std::fs::write(&link, b"changed").unwrap();
    assert_eq!(
        std::fs::read(dir.join("one").join("d")).unwrap(),
        b"changed"
    );
    fs::remove_file_at(&one, "d").unwrap();
    assert_eq!(std::fs::read(&link).unwrap(), b"changed");
    assert_eq!(fs::metadata_at(&root, "one/moved/link").unwrap().links(), 1);

    fs::hard_link_at(&root, "one/moved/link", &root, "one/d").unwrap();
    assert_eq!(
        fs::hard_link_at(&moved, "link", &one, "d").unwrap_err(),
        ErrorKind::AlreadyExists
    );
    assert_eq!(
        fs::hard_link_at(&one, "missing", &one, "new").unwrap_err(),
        ErrorKind::NotFound
    );
    assert_eq!(
        fs::hard_link_at(invalid_handle(), "d", &one, "new").unwrap_err(),
        ErrorKind::BadHandle
    );
    assert_eq!(
        fs::hard_link_at(&one, "d", invalid_handle(), "new").unwrap_err(),
        ErrorKind::BadHandle
    );
    assert!(!dir.join("one").join("new").exists());
}

#[test]
fn at_times_and_permissions() {
    let (dir, _guard) = tmp("fs-at-times");
    let root = fs::open(s(&dir), &DIRECTORY).unwrap();
    std::fs::create_dir(dir.join("sub")).unwrap();
    let path = dir.join("sub").join("file");
    std::fs::write(&path, b"x").unwrap();

    let accessed = Timestamp {
        secs: 1_000_000_000,
        nanos: 0,
    };
    let modified = Timestamp {
        secs: 1_234_567_890,
        nanos: 0,
    };
    let times = FileTimes::new().accessed(accessed).modified(modified);
    fs::set_times_at(&root, "sub/file", times).unwrap();
    let meta = fs::metadata_at(&root, "sub/file").unwrap();
    assert_eq!((meta.accessed(), meta.modified()), (accessed, modified));
    let std_meta = std::fs::metadata(&path).unwrap();
    assert_eq!(timestamp(std_meta.modified().unwrap()), modified);
    assert_eq!(timestamp(std_meta.accessed().unwrap()), accessed);
    // One at a time, and of a directory.
    let later = Timestamp {
        secs: 1_500_000_000,
        nanos: 0,
    };
    fs::set_times_at(&root, "sub/file", FileTimes::new().modified(later)).unwrap();
    let meta = fs::metadata_at(&root, "sub/file").unwrap();
    assert_eq!((meta.accessed(), meta.modified()), (accessed, later));
    fs::set_times_at(&root, "sub", times).unwrap();
    assert_eq!(
        timestamp(
            std::fs::metadata(dir.join("sub"))
                .unwrap()
                .modified()
                .unwrap()
        ),
        modified
    );
    assert_eq!(
        fs::set_times_at(&root, "missing", times).unwrap_err(),
        ErrorKind::NotFound
    );
    assert_eq!(
        fs::set_times_at(invalid_handle(), "file", times).unwrap_err(),
        ErrorKind::BadHandle
    );
    let bad = Timestamp {
        secs: 0,
        nanos: 1_000_000_000,
    };
    assert_eq!(
        fs::set_times_at(&root, "sub/file", FileTimes::new().modified(bad)).unwrap_err(),
        ErrorKind::InvalidInput
    );

    let readonly = Permissions::from_mode(0o444);
    #[cfg(target_os = "wasi")]
    assert_eq!(
        fs::set_permissions_at(&root, "sub/file", readonly).unwrap_err(),
        ErrorKind::Unsupported
    );
    #[cfg(not(target_os = "wasi"))]
    {
        let writable = Permissions::from_mode(0o644);
        fs::set_permissions_at(&root, "sub/file", readonly).unwrap();
        assert!(
            fs::metadata_at(&root, "sub/file")
                .unwrap()
                .permissions()
                .readonly()
        );
        assert!(std::fs::metadata(&path).unwrap().permissions().readonly());
        fs::set_permissions_at(&root, "sub/file", writable).unwrap();
        assert!(!std::fs::metadata(&path).unwrap().permissions().readonly());
        #[cfg(any(target_os = "linux", target_os = "fullrust", target_os = "macos"))]
        {
            fs::set_permissions_at(&root, "sub/file", Permissions::from_mode(0o640)).unwrap();
            let mode = fs::metadata(s(&path)).unwrap().permissions().mode();
            assert_eq!(mode, 0o640);
        }
        assert_eq!(
            fs::set_permissions_at(&root, "missing", writable).unwrap_err(),
            ErrorKind::NotFound
        );
        assert_eq!(
            fs::set_permissions_at(invalid_handle(), "file", writable).unwrap_err(),
            ErrorKind::BadHandle
        );
    }
}

#[test]
fn at_symlinks() {
    let (dir, _guard) = tmp("fs-at-symlinks");
    let root = fs::open(s(&dir), &DIRECTORY).unwrap();
    std::fs::write(dir.join("file"), b"content").unwrap();
    std::fs::create_dir(dir.join("sub")).unwrap();
    std::fs::write(dir.join("sub").join("inner"), b"inner").unwrap();
    let sub = fs::open_at(&root, "sub", &DIRECTORY).unwrap();
    let sep = std::path::MAIN_SEPARATOR;
    let mut buf = [0u8; 512];

    // Reading a link that is none.
    assert_eq!(
        fs::read_link_at(&root, "file", &mut buf).unwrap_err(),
        ErrorKind::InvalidInput
    );
    assert_eq!(
        fs::read_link_at(&root, "sub", &mut buf).unwrap_err(),
        ErrorKind::InvalidInput
    );
    assert_eq!(
        fs::read_link_at(&root, "file", &mut []).unwrap_err(),
        ErrorKind::InvalidInput
    );
    assert_eq!(
        fs::read_link_at(&root, "missing", &mut buf).unwrap_err(),
        ErrorKind::NotFound
    );
    assert_eq!(
        fs::read_link_at(invalid_handle(), "file", &mut buf).unwrap_err(),
        ErrorKind::BadHandle
    );
    assert_eq!(
        fs::symlink_at("file", invalid_handle(), "link").unwrap_err(),
        ErrorKind::BadHandle
    );

    if !symlink_at("file", &root, "link") {
        return;
    }
    // The link works, and holds what it was given.
    assert_eq!(std::fs::read(dir.join("link")).unwrap(), b"content");
    assert_eq!(
        std::fs::read_link(dir.join("link")).unwrap(),
        Path::new("file")
    );
    let len = fs::read_link_at(&root, "link", &mut buf).unwrap();
    assert_eq!(&buf[..len], b"file");
    let len = fs::read_link(s(&dir.join("link")), &mut buf).unwrap();
    assert_eq!(&buf[..len], b"file");
    #[cfg(feature = "alloc")]
    assert_eq!(fs::read_link_at_vec(&root, "link").unwrap(), b"file");
    assert_eq!(
        fs::symlink_at("sub", &root, "link").unwrap_err(),
        ErrorKind::AlreadyExists
    );
    assert_eq!(
        fs::symlink_at("file", &root, "file").unwrap_err(),
        ErrorKind::AlreadyExists
    );
    assert_eq!(
        fs::symlink_at("file", &root, "missing/link").unwrap_err(),
        ErrorKind::NotFound
    );
    for size in 0..4 {
        assert_eq!(
            fs::read_link_at(&root, "link", &mut buf[..size]).unwrap_err(),
            ErrorKind::BufferTooSmall,
            "{size}"
        );
    }

    // Followed or not.
    assert!(fs::metadata_at(&root, "link").unwrap().is_file());
    assert!(fs::symlink_metadata_at(&root, "link").unwrap().is_symlink());
    check_metadata(
        &fs::symlink_metadata_at(&root, "link").unwrap(),
        &std::fs::symlink_metadata(dir.join("link")).unwrap(),
    );
    assert_eq!(
        read_all(&fs::open_at(&root, "link", &READ).unwrap()),
        b"content"
    );
    assert_eq!(
        fs::open_at(&root, "link", &READ.no_follow(true)).unwrap_err(),
        ErrorKind::FilesystemLoop
    );
    assert_eq!(
        fs::open_at(&root, "link", &CREATE_NEW).unwrap_err(),
        ErrorKind::AlreadyExists
    );

    // A link to a directory, which is a kind of its own on Windows.
    assert!(symlink_at("sub", &root, "dir-link"));
    assert!(fs::metadata_at(&root, "dir-link").unwrap().is_dir());
    assert!(
        fs::symlink_metadata_at(&root, "dir-link")
            .unwrap()
            .is_symlink()
    );
    assert_eq!(
        std::fs::read(dir.join("dir-link").join("inner")).unwrap(),
        b"inner"
    );
    assert_eq!(
        read_all(&fs::open_at(&root, "dir-link/inner", &READ).unwrap()),
        b"inner"
    );
    assert_eq!(
        fs::open_at(&root, "dir-link", &DIRECTORY.no_follow(true)).unwrap_err(),
        ErrorKind::FilesystemLoop
    );
    let through = fs::open_at(&root, "dir-link", &DIRECTORY).unwrap();
    assert!(fs::metadata_at(&through, "inner").unwrap().is_file());

    // Links in a subdirectory, to what is next to them and to what is
    // above: the target is relative to where the link is. (Some WASI hosts
    // refuse a target that goes up.)
    assert!(symlink_at("inner", &root, "sub/next"));
    assert_eq!(
        std::fs::read(dir.join("sub").join("next")).unwrap(),
        b"inner"
    );
    if !cfg!(target_os = "wasi") {
        assert!(symlink_at(&format!("..{sep}file"), &sub, "up"));
        assert_eq!(
            std::fs::read(dir.join("sub").join("up")).unwrap(),
            b"content"
        );
        assert_eq!(
            read_all(&fs::open_at(&root, "sub/up", &READ).unwrap()),
            b"content"
        );
        assert!(symlink_at("..", &root, "sub/parent"));
        assert!(fs::metadata_at(&sub, "parent").unwrap().is_dir());
        assert_eq!(
            std::fs::read(dir.join("sub").join("parent").join("file")).unwrap(),
            b"content"
        );
        assert!(symlink_at(&format!("..{sep}sub"), &root, "sub/again"));
        assert_eq!(
            std::fs::read(dir.join("sub").join("again").join("inner")).unwrap(),
            b"inner"
        );
        // A target above the directory the link is made from.
        assert!(symlink_at(&format!("..{sep}sub"), &sub, "above"));
        assert_eq!(
            std::fs::read(dir.join("sub").join("above").join("inner")).unwrap(),
            b"inner"
        );
        assert!(fs::metadata_at(&sub, "above").unwrap().is_dir());
        let len = fs::read_link_at(&sub, "up", &mut buf).unwrap();
        assert_eq!(&buf[..len], format!("..{sep}file").as_bytes());
        assert_eq!(
            std::fs::read_link(dir.join("sub").join("up")).unwrap(),
            Path::new(&format!("..{sep}file"))
        );
    }

    // Absolute targets, to a file and to a directory: read back as `std`
    // reads them, and as the link `symlink` makes of the same target.
    #[cfg(not(target_os = "wasi"))]
    {
        let current = std::env::current_dir().unwrap();
        for (name, target) in [("abs-file", "file"), ("abs-dir", "sub")] {
            let target = current.join(&dir).join(target);
            assert!(symlink_at(s(&target), &root, name));
            let link = dir.join(name);
            assert_eq!(
                std::fs::metadata(&link).unwrap().is_dir(),
                target.is_dir(),
                "{name}"
            );
            let len = fs::read_link_at(&root, name, &mut buf).unwrap();
            assert_eq!(
                std::fs::read_link(&link).unwrap(),
                Path::new(std::str::from_utf8(&buf[..len]).unwrap()),
                "{name}"
            );
            let by_path = dir.join(format!("{name}-by-path"));
            assert!(symlink(s(&target), &by_path));
            assert_eq!(
                std::fs::read_link(&by_path).unwrap(),
                std::fs::read_link(&link).unwrap(),
                "{name}"
            );
            assert_eq!(
                fs::symlink_metadata(s(&by_path)).unwrap().file_type(),
                fs::symlink_metadata(s(&link)).unwrap().file_type()
            );
            #[cfg(windows)]
            {
                use fs::windows::MetadataExt;
                assert_eq!(
                    fs::symlink_metadata(s(&by_path)).unwrap().file_attributes(),
                    fs::symlink_metadata(s(&link)).unwrap().file_attributes(),
                    "{name}"
                );
            }
        }
        assert_eq!(std::fs::read(dir.join("abs-file")).unwrap(), b"content");
        assert_eq!(
            std::fs::read(dir.join("abs-dir").join("inner")).unwrap(),
            b"inner"
        );
    }
    // The links `symlink_at` and `symlink` make of a relative target are
    // the same too.
    #[cfg(windows)]
    {
        use fs::windows::MetadataExt;
        for (at, target) in [("link", "file"), ("dir-link", "sub")] {
            let by_path = dir.join(format!("{at}-by-path"));
            assert!(symlink(target, &by_path));
            assert_eq!(
                fs::symlink_metadata(s(&by_path)).unwrap().file_attributes(),
                fs::symlink_metadata_at(&root, at)
                    .unwrap()
                    .file_attributes(),
                "{at}"
            );
        }
    }

    // A dangling link is a link, removed like one; the others too.
    assert!(symlink_at("nothing", &root, "dangling"));
    assert!(
        fs::symlink_metadata_at(&root, "dangling")
            .unwrap()
            .is_symlink()
    );
    assert_eq!(
        fs::metadata_at(&root, "dangling").unwrap_err(),
        ErrorKind::NotFound
    );
    fs::remove_file_at(&root, "dangling").unwrap();
    fs::remove_file_at(&root, "link").unwrap();
    // On Windows a link to a directory is a directory to remove.
    if cfg!(windows) {
        fs::remove_dir_at(&root, "dir-link").unwrap();
    } else {
        fs::remove_file_at(&root, "dir-link").unwrap();
    }
    assert!(std::fs::symlink_metadata(dir.join("link")).is_err());
    assert!(std::fs::symlink_metadata(dir.join("dir-link")).is_err());
    assert!(std::fs::symlink_metadata(dir.join("dangling")).is_err());
    // What they pointed to is still there.
    assert_eq!(std::fs::read(dir.join("file")).unwrap(), b"content");
    assert_eq!(
        std::fs::read(dir.join("sub").join("inner")).unwrap(),
        b"inner"
    );
}

/// Bytes that do not repeat at the size of any buffer.
fn pattern(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (i % 251) as u8 ^ (i >> 12) as u8)
        .collect()
}

#[test]
fn copy() {
    let (dir, _guard) = tmp("fs-copy");
    let from = dir.join("from");
    let to = dir.join("to");
    // More than any buffer or pipe holds, and not a multiple of them.
    let content = pattern((1 << 20) + 123);
    std::fs::write(&from, &content).unwrap();

    assert_eq!(fs::copy(s(&from), s(&to)).unwrap(), content.len() as u64);
    assert_eq!(std::fs::read(&to).unwrap(), content);
    assert_eq!(std::fs::read(&from).unwrap(), content);
    // As `std` copies.
    let std_to = dir.join("std-to");
    assert_eq!(std::fs::copy(&from, &std_to).unwrap(), content.len() as u64);
    assert_eq!(std::fs::read(&std_to).unwrap(), content);
    // The two files are two files.
    std::fs::write(&from, b"changed").unwrap();
    assert_eq!(std::fs::read(&to).unwrap(), content);

    // A file that exists is replaced, whether it was longer or shorter.
    assert_eq!(fs::copy(s(&from), s(&to)).unwrap(), 7);
    assert_eq!(std::fs::read(&to).unwrap(), b"changed");
    std::fs::write(&from, &content[..70_000]).unwrap();
    assert_eq!(fs::copy(s(&from), s(&to)).unwrap(), 70_000);
    assert_eq!(std::fs::read(&to).unwrap(), &content[..70_000]);
    // Its other names name the new content: it is written, not replaced by
    // another file.
    let name = dir.join("other-name");
    std::fs::hard_link(&to, &name).unwrap();
    assert_eq!(fs::copy(s(&std_to), s(&to)).unwrap(), content.len() as u64);
    assert_eq!(std::fs::read(&name).unwrap(), content);

    // An empty file.
    let empty = dir.join("empty");
    std::fs::write(&empty, b"").unwrap();
    assert_eq!(fs::copy(s(&empty), s(&to)).unwrap(), 0);
    assert_eq!(std::fs::read(&to).unwrap(), b"");
    assert_eq!(fs::copy(s(&empty), s(&dir.join("new-empty"))).unwrap(), 0);
    assert_eq!(std::fs::read(dir.join("new-empty")).unwrap(), b"");

    // What cannot be copied, and what is left of the destination.
    let missing = dir.join("missing");
    let untouched = dir.join("untouched");
    assert_eq!(
        fs::copy(s(&missing), s(&untouched)).unwrap_err(),
        ErrorKind::NotFound
    );
    assert_eq!(
        fs::copy(s(&from), s(&missing.join("file"))).unwrap_err(),
        ErrorKind::NotFound
    );
    let sub = dir.join("sub");
    std::fs::create_dir(&sub).unwrap();
    assert_eq!(
        fs::copy(s(&sub), s(&untouched)).unwrap_err(),
        ErrorKind::IsADirectory
    );
    assert!(!untouched.exists());
    assert!(fs::copy(s(&from), s(&sub)).is_err());
    assert!(sub.is_dir());

    // A file is not copied to itself, under whatever name, and keeps its
    // content.
    let expected = std::fs::read(&from).unwrap();
    assert_eq!(
        fs::copy(s(&from), s(&from)).unwrap_err(),
        ErrorKind::InvalidInput
    );
    assert_eq!(std::fs::read(&from).unwrap(), expected);
    let same = dir.join("same");
    std::fs::hard_link(&from, &same).unwrap();
    assert_eq!(
        fs::copy(s(&from), s(&same)).unwrap_err(),
        ErrorKind::InvalidInput
    );
    assert_eq!(std::fs::read(&from).unwrap(), expected);
    assert_eq!(std::fs::read(&same).unwrap(), expected);

    // Symbolic links are followed: the source is what the link points to,
    // and the destination too.
    let link = dir.join("link");
    if symlink("from", &link) {
        let copied = dir.join("from-link");
        assert_eq!(
            fs::copy(s(&link), s(&copied)).unwrap(),
            expected.len() as u64
        );
        assert!(fs::symlink_metadata(s(&copied)).unwrap().is_file());
        assert_eq!(std::fs::read(&copied).unwrap(), expected);

        let target = dir.join("target");
        std::fs::write(&target, b"old").unwrap();
        let to_link = dir.join("to-link");
        assert!(symlink("target", &to_link));
        assert_eq!(fs::copy(s(&empty), s(&to_link)).unwrap(), 0);
        assert!(fs::symlink_metadata(s(&to_link)).unwrap().is_symlink());
        assert_eq!(std::fs::read(&target).unwrap(), b"");
        // To itself through a link.
        assert_eq!(
            fs::copy(s(&from), s(&link)).unwrap_err(),
            ErrorKind::InvalidInput
        );
        assert_eq!(std::fs::read(&from).unwrap(), expected);
    }
}

/// The permissions of a file are those of its copy.
// WASI has no permissions.
#[cfg(not(target_os = "wasi"))]
#[test]
fn copy_permissions() {
    let (dir, _guard) = tmp("fs-copy-permissions");
    let from = dir.join("from");
    let to = dir.join("to");
    std::fs::write(&from, b"read only").unwrap();
    let mut permissions = fs::metadata(s(&from)).unwrap().permissions();
    permissions.set_readonly(true);
    fs::set_permissions(s(&from), permissions).unwrap();

    assert_eq!(fs::copy(s(&from), s(&to)).unwrap(), 9);
    assert_eq!(std::fs::read(&to).unwrap(), b"read only");
    assert!(fs::metadata(s(&to)).unwrap().permissions().readonly());
    assert_eq!(
        fs::metadata(s(&to)).unwrap().permissions(),
        fs::metadata(s(&from)).unwrap().permissions()
    );

    // Where there are Unix bits, they are copied exactly, whatever the
    // umask is, to a new file and to one that existed.
    #[cfg(any(target_os = "linux", target_os = "fullrust", target_os = "macos"))]
    for mode in [0o640, 0o755, 0o600] {
        fs::set_permissions(s(&from), Permissions::from_mode(mode)).unwrap();
        let new = dir.join(format!("new-{mode:o}"));
        fs::copy(s(&from), s(&new)).unwrap();
        assert_eq!(fs::metadata(s(&new)).unwrap().permissions().mode(), mode);
        let existing = dir.join(format!("existing-{mode:o}"));
        std::fs::write(&existing, b"some content").unwrap();
        fs::set_permissions(s(&existing), Permissions::from_mode(0o666)).unwrap();
        fs::copy(s(&from), s(&existing)).unwrap();
        assert_eq!(std::fs::read(&existing).unwrap(), b"read only");
        assert_eq!(
            fs::metadata(s(&existing)).unwrap().permissions().mode(),
            mode
        );
    }

    // So that the directory can be removed, on every system.
    for path in [&from, &to] {
        let mut permissions = fs::metadata(s(path)).unwrap().permissions();
        permissions.set_readonly(false);
        fs::set_permissions(s(path), permissions).unwrap();
    }
}

/// The files the kernel makes up as they are read have no size to go by.
#[cfg(any(target_os = "linux", target_os = "fullrust"))]
#[test]
fn copy_special_files() {
    let (dir, _guard) = tmp("fs-copy-special");
    let to = dir.join("version");
    let expected = std::fs::read("/proc/version").unwrap();
    assert!(!expected.is_empty());
    assert_eq!(
        fs::copy("/proc/version", s(&to)).unwrap(),
        expected.len() as u64
    );
    assert_eq!(std::fs::read(&to).unwrap(), expected);
    // To a device: nothing is cut or given permissions.
    let from = dir.join("from");
    std::fs::write(&from, pattern(100_000)).unwrap();
    assert_eq!(fs::copy(s(&from), "/dev/null").unwrap(), 100_000);
}

// WASI cannot tell: see `unsupported`.
#[cfg(not(target_os = "wasi"))]
#[test]
fn space() {
    let (dir, _guard) = tmp("fs-space");
    let path = dir.join("file");
    std::fs::write(&path, b"x").unwrap();

    let of_dir = fs::space(s(&dir)).unwrap();
    assert!(of_dir.total() > 0);
    assert!(of_dir.free() <= of_dir.total(), "{of_dir:?}");
    assert!(of_dir.available() <= of_dir.free(), "{of_dir:?}");
    // A file tells as much as its directory, and a handle as much as a
    // path. (What is free changes as the other tests write.)
    assert_eq!(fs::space(s(&path)).unwrap().total(), of_dir.total());
    let handle = fs::open(s(&dir), &DIRECTORY).unwrap();
    assert_eq!(fs::handle_space(&handle).unwrap().total(), of_dir.total());
    let handle = fs::open(s(&path), &READ).unwrap();
    assert_eq!(fs::handle_space(&handle).unwrap().total(), of_dir.total());

    assert_eq!(
        fs::space(s(&dir.join("missing"))).unwrap_err(),
        ErrorKind::NotFound
    );
    assert_eq!(
        fs::handle_space(invalid_handle()).unwrap_err(),
        ErrorKind::BadHandle
    );

    // What the system's own function for it says.
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;

        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetDiskFreeSpaceExW(
                directory: *const u16,
                available: *mut u64,
                total: *mut u64,
                free: *mut u64,
            ) -> i32;
        }
        let wide: Vec<u16> = dir.as_os_str().encode_wide().chain([0]).collect();
        let (mut available, mut total, mut free) = (0, 0, 0);
        // SAFETY: a NUL-terminated wide string, and three integers the
        // call writes.
        let ok =
            unsafe { GetDiskFreeSpaceExW(wide.as_ptr(), &mut available, &mut total, &mut free) };
        assert_ne!(ok, 0);
        assert_eq!(of_dir.total(), total);
        // Free space moves with what else runs: within 1 GiB of each other.
        assert!(of_dir.free().abs_diff(free) < 1 << 30, "{of_dir:?} {free}");
        assert!(
            of_dir.available().abs_diff(available) < 1 << 30,
            "{of_dir:?} {available}"
        );
    }
    // What `df` says, where there is one to ask.
    #[cfg(unix)]
    {
        let output = std::process::Command::new("df")
            .arg("-Pk")
            .arg(&dir)
            .output();
        let total = output
            .ok()
            .filter(|output| output.status.success())
            .and_then(|output| {
                let text = String::from_utf8(output.stdout).ok()?;
                // The last line: the device, then the size in kilobytes. The
                // device may hold spaces; the numbers are the columns before
                // the capacity (`42%`).
                let line = text.lines().last()?.to_string();
                let columns: Vec<&str> = line.split_whitespace().collect();
                let capacity = columns.iter().position(|column| column.ends_with('%'))?;
                columns.get(capacity.checked_sub(3)?)?.parse::<u64>().ok()
            });
        match total {
            Some(total) => assert_eq!(of_dir.total() / 1024, total),
            None => eprintln!("no df to compare with"),
        }
    }
}

#[test]
fn allocate() {
    let (dir, _guard) = tmp("fs-allocate");
    let path = dir.join("file");
    let file = fs::open(s(&path), &READ_WRITE.create_new(true)).unwrap();
    write_all(&file, b"abc");
    const LEN: u64 = 1 << 20;

    // Arguments are checked on every system, and first.
    assert_eq!(
        fs::allocate(&file, u64::MAX).unwrap_err(),
        ErrorKind::InvalidInput
    );
    assert_eq!(
        fs::allocate(invalid_handle(), LEN).unwrap_err(),
        ErrorKind::BadHandle
    );
    assert_eq!(
        fs::allocate(invalid_handle(), 0).unwrap_err(),
        ErrorKind::BadHandle
    );
    fs::allocate(&file, 0).unwrap();
    assert_eq!(fs::handle_metadata(&file).unwrap().len(), 3);

    match fs::allocate(&file, LEN) {
        Ok(()) => {}
        // Not every WASI host does it.
        Err(error) if cfg!(target_os = "wasi") && error.kind() == ErrorKind::Unsupported => {
            eprintln!("the host does not allocate: not tested");
            return;
        }
        Err(error) => panic!("allocate: {error:?}"),
    }
    // The file is that long, with what it held and zeroes after it.
    assert_eq!(fs::handle_metadata(&file).unwrap().len(), LEN);
    assert_eq!(std::fs::metadata(&path).unwrap().len(), LEN);
    let content = std::fs::read(&path).unwrap();
    assert_eq!(&content[..3], b"abc");
    assert!(content[3..].iter().all(|&byte| byte == 0));
    // The position has not moved.
    assert_eq!(io::seek(&file, SeekFrom::Current(0)).unwrap(), 3);
    // The space is the file's: it takes as many blocks as its size says,
    // which a file merely made longer does not.
    #[cfg(any(target_os = "linux", target_os = "fullrust", target_os = "macos"))]
    {
        use fs::unix::MetadataExt;
        let blocks = fs::handle_metadata(&file).unwrap().blocks();
        assert!(blocks * 512 >= LEN, "{blocks}");
    }

    // A file is never made shorter.
    fs::allocate(&file, 10).unwrap();
    assert_eq!(fs::handle_metadata(&file).unwrap().len(), LEN);
    fs::allocate(&file, LEN).unwrap();
    assert_eq!(fs::handle_metadata(&file).unwrap().len(), LEN);
    // And can be made longer again, by a length that is not a whole number
    // of blocks.
    fs::allocate(&file, LEN + 12_345).unwrap();
    assert_eq!(fs::handle_metadata(&file).unwrap().len(), LEN + 12_345);
    write_all(&file, b"def");
    let content = std::fs::read(&path).unwrap();
    assert_eq!(content.len() as u64, LEN + 12_345);
    assert_eq!(&content[..6], b"abcdef");
    assert!(content[6..].iter().all(|&byte| byte == 0));

    // A handle that cannot write cannot allocate.
    let reader = fs::open(s(&path), &READ).unwrap();
    assert!(fs::allocate(&reader, 2 * LEN).is_err());
    assert_eq!(fs::metadata(s(&path)).unwrap().len(), LEN + 12_345);
}

#[test]
fn punch_hole() {
    let (dir, _guard) = tmp("fs-punch-hole");
    let path = dir.join("file");
    let file = fs::open(s(&path), &READ_WRITE.create_new(true)).unwrap();
    // Large enough for whole blocks of any filesystem in the middle.
    const LEN: u64 = 1 << 20;
    write_all(&file, &vec![0xa5; LEN as usize]);

    // Arguments are checked on every system, and first.
    assert_eq!(
        fs::punch_hole(&file, u64::MAX, 1).unwrap_err(),
        ErrorKind::InvalidInput
    );
    assert_eq!(
        fs::punch_hole(&file, i64::MAX as u64, 1).unwrap_err(),
        ErrorKind::InvalidInput
    );
    // WASI has no such operation, so a nonempty range never reaches the
    // host. The portable layer checks the handle for an empty range.
    assert_eq!(
        fs::punch_hole(invalid_handle(), 0, 10).unwrap_err(),
        if cfg!(target_os = "wasi") {
            ErrorKind::Unsupported
        } else {
            ErrorKind::BadHandle
        }
    );
    assert_eq!(
        fs::punch_hole(invalid_handle(), 0, 0).unwrap_err(),
        ErrorKind::BadHandle
    );
    fs::punch_hole(&file, 10, 0).unwrap();

    // A punch past EOF must leave even the sparse attribute unchanged.
    #[cfg(windows)]
    {
        use fs::windows::MetadataExt;
        const FILE_ATTRIBUTE_SPARSE_FILE: u32 = 0x200;
        let sparse =
            || fs::handle_metadata(&file).unwrap().file_attributes() & FILE_ATTRIBUTE_SPARSE_FILE;
        let before = sparse();
        fs::punch_hole(&file, LEN, 4096).unwrap();
        assert_eq!(sparse(), before);
    }

    // Not aligned to anything: partial blocks at both edges.
    const START: u64 = 1000;
    const END: u64 = LEN - 3000;
    match fs::punch_hole(&file, START, END - START) {
        Ok(()) => {}
        Err(error) if error.kind() == ErrorKind::Unsupported => {
            eprintln!("the system or filesystem does not punch holes: not tested");
            return;
        }
        Err(error) => panic!("punch_hole: {error:?}"),
    }
    let check = |end: u64| {
        // The size has not changed, and the range reads as zeroes.
        assert_eq!(fs::handle_metadata(&file).unwrap().len(), LEN);
        let content = std::fs::read(&path).unwrap();
        assert_eq!(content.len() as u64, LEN);
        let (start, end) = (START as usize, end as usize);
        assert!(content[..start].iter().all(|&byte| byte == 0xa5));
        assert!(content[start..end].iter().all(|&byte| byte == 0));
        assert!(content[end..].iter().all(|&byte| byte == 0xa5));
    };
    check(END);
    // A sparse file can have holes inside the requested length.
    #[cfg(windows)]
    {
        fs::allocate(&file, LEN / 2).unwrap();
        check(END);
    }
    // The position has not moved.
    assert_eq!(io::seek(&file, SeekFrom::Current(0)).unwrap(), LEN);
    // The storage is freed: the file takes fewer blocks than its size.
    #[cfg(any(target_os = "linux", target_os = "fullrust", target_os = "macos"))]
    {
        use fs::unix::MetadataExt;
        let blocks = fs::handle_metadata(&file).unwrap().blocks();
        assert!(blocks * 512 < LEN, "{blocks}");
    }

    // A range past the end leaves the file as it is, and one across the
    // end stops there.
    fs::punch_hole(&file, LEN + 100, 4096).unwrap();
    check(END);
    fs::punch_hole(&file, END - 10, 1 << 30).unwrap();
    check(LEN);
    // A few bytes inside a block, and again a range that is a hole already.
    fs::punch_hole(&file, 10, 5).unwrap();
    let content = std::fs::read(&path).unwrap();
    assert_eq!(&content[8..17], &[0xa5, 0xa5, 0, 0, 0, 0, 0, 0xa5, 0xa5]);
    fs::punch_hole(&file, START, 4096).unwrap();
    assert_eq!(fs::handle_metadata(&file).unwrap().len(), LEN);
}

/// What Linux and macOS add to the metadata, and the owner of a file.
#[cfg(any(target_os = "linux", target_os = "fullrust", target_os = "macos"))]
#[test]
fn unix_owner_and_metadata() {
    use fs::unix::{self, MetadataExt};

    let (dir, _guard) = tmp("fs-unix-owner");
    let path = dir.join("file");
    std::fs::write(&path, pattern(10_000)).unwrap();
    let p = s(&path);

    let meta = fs::metadata(p).unwrap();
    assert_eq!(meta.raw_mode() & 0o170000, 0o100000);
    assert_eq!(meta.raw_mode() & 0o7777, meta.permissions().mode());
    assert!(
        meta.blocks() * 512 >= 10_000 || meta.blocks() == 0,
        "{}",
        meta.blocks()
    );
    assert!(meta.block_size() >= 512);
    assert_eq!(meta.rdev(), 0);
    // The owner of a new file is the user of the process, which owns the
    // directory it was made in as well.
    let (uid, gid) = (meta.uid(), meta.gid());
    assert_eq!(fs::metadata(s(&dir)).unwrap().uid(), uid);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        for path in [p, s(&dir), "/", "/dev/null"] {
            let meta = fs::metadata(path).unwrap();
            let std_meta = std::fs::metadata(path).unwrap();
            assert_eq!(meta.uid(), std_meta.uid(), "{path}");
            assert_eq!(meta.gid(), std_meta.gid(), "{path}");
            assert_eq!(meta.rdev(), std_meta.rdev(), "{path}");
            assert_eq!(meta.blocks(), std_meta.blocks(), "{path}");
            assert_eq!(meta.block_size() as u64, std_meta.blksize(), "{path}");
            assert_eq!(meta.raw_mode(), std_meta.mode(), "{path}");
        }
    }
    // A device file stands for a device: the null device is number 1, 3 on
    // Linux.
    let null = fs::metadata("/dev/null").unwrap();
    assert_eq!(null.file_type(), FileType::CharDevice);
    assert_ne!(null.rdev(), 0);
    #[cfg(any(target_os = "linux", target_os = "fullrust"))]
    assert_eq!(null.rdev(), 0x103);
    assert_eq!(fs::metadata("/").unwrap().uid(), 0);
    let file = fs::open(p, &READ).unwrap();
    assert_eq!(fs::handle_metadata(&file).unwrap(), meta);

    // Changing nothing, and changing to what it is already, is allowed to
    // the owner.
    unix::chown(p, None, None).unwrap();
    unix::chown(p, Some(uid), None).unwrap();
    unix::chown(p, None, Some(gid)).unwrap();
    unix::chown(p, Some(uid), Some(gid)).unwrap();
    unix::lchown(p, Some(uid), Some(gid)).unwrap();
    unix::fchown(&file, None, None).unwrap();
    unix::fchown(&file, Some(uid), Some(gid)).unwrap();
    let after = fs::metadata(p).unwrap();
    assert_eq!((after.uid(), after.gid()), (uid, gid));

    // Giving a file away is for the superuser.
    if uid != 0 {
        assert_eq!(
            unix::chown(p, Some(0), None).unwrap_err(),
            ErrorKind::PermissionDenied
        );
        assert_eq!(
            unix::lchown(p, Some(0), None).unwrap_err(),
            ErrorKind::PermissionDenied
        );
        assert_eq!(
            unix::fchown(&file, Some(0), None).unwrap_err(),
            ErrorKind::PermissionDenied
        );
        let after = fs::metadata(p).unwrap();
        assert_eq!((after.uid(), after.gid()), (uid, gid));
    }

    // A link is followed by one and not by the other: of a link to
    // nothing, only the link itself has an owner to change.
    let dangling = dir.join("dangling");
    std::fs::write(dir.join("gone"), b"").unwrap();
    assert!(symlink("gone", &dangling));
    unix::chown(s(&dangling), Some(uid), Some(gid)).unwrap();
    std::fs::remove_file(dir.join("gone")).unwrap();
    assert_eq!(
        unix::chown(s(&dangling), Some(uid), Some(gid)).unwrap_err(),
        ErrorKind::NotFound
    );
    unix::lchown(s(&dangling), Some(uid), Some(gid)).unwrap();
    assert_eq!(fs::symlink_metadata(s(&dangling)).unwrap().uid(), uid);

    let missing = dir.join("missing");
    assert_eq!(
        unix::chown(s(&missing), None, None).unwrap_err(),
        ErrorKind::NotFound
    );
    assert_eq!(
        unix::lchown(s(&missing), None, None).unwrap_err(),
        ErrorKind::NotFound
    );
    assert_eq!(
        unix::fchown(invalid_handle(), None, None).unwrap_err(),
        ErrorKind::BadHandle
    );
}

/// Extended attributes: values with names, on a path, on a link and on a
/// handle.
#[cfg(any(target_os = "linux", target_os = "fullrust", target_os = "macos"))]
#[test]
fn unix_extended_attributes() {
    use fs::unix::{self, XattrMode};

    /// What the systems say of an attribute that is not there, where it
    /// is an error.
    const NO_ATTRIBUTE: i32 = if cfg!(target_os = "macos") { 93 } else { 61 };

    let (dir, _guard) = tmp("fs-unix-xattr");
    let path = dir.join("file");
    std::fs::write(&path, b"data").unwrap();
    let p = s(&path);
    let file = fs::open(p, &READ_WRITE).unwrap();
    let mut buf = [0u8; 64];

    // The names of a list, sorted.
    fn names(list: &[u8]) -> Vec<String> {
        assert!(list.is_empty() || list.ends_with(&[0]));
        let mut names: Vec<String> = list
            .split(|&byte| byte == 0)
            .filter(|name| !name.is_empty())
            .map(|name| String::from_utf8(name.to_vec()).unwrap())
            // What a security module adds to every file is not the
            // test's.
            .filter(|name| name.starts_with("user."))
            .collect();
        names.sort();
        names
    }

    // A file has none to begin with.
    assert_eq!(unix::get_xattr(p, "user.oscall.one", &mut buf), Ok(None));
    if let Err(error) = unix::set_xattr(p, "user.oscall.one", b"first", XattrMode::Any) {
        // A filesystem that keeps none (a tmpfs before Linux 6.6).
        assert_eq!(error.kind(), ErrorKind::Unsupported, "{error:?}");
        common::note(&format!(
            "skipped: no extended attributes on the filesystem of the tests: {error}"
        ));
        return;
    }
    assert_eq!(unix::get_xattr(p, "user.oscall.one", &mut buf), Ok(Some(5)));
    assert_eq!(&buf[..5], b"first");
    // An empty buffer asks for the length, and a short one is refused.
    assert_eq!(unix::get_xattr(p, "user.oscall.one", &mut []), Ok(Some(5)));
    let error = unix::get_xattr(p, "user.oscall.one", &mut buf[..4]).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::BufferTooSmall, "{error:?}");
    assert_eq!(
        unix::get_xattr(p, "user.oscall.one", &mut buf[..5]),
        Ok(Some(5))
    );

    // Creating what is there and replacing what is not are refused.
    let error = unix::set_xattr(p, "user.oscall.one", b"again", XattrMode::Create).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::AlreadyExists, "{error:?}");
    let error = unix::set_xattr(p, "user.oscall.two", b"second", XattrMode::Replace).unwrap_err();
    assert_eq!(error.raw_os_error(), NO_ATTRIBUTE, "{error:?}");
    unix::set_xattr(p, "user.oscall.one", b"replaced", XattrMode::Replace).unwrap();
    unix::set_xattr(p, "user.oscall.two", b"", XattrMode::Create).unwrap();
    assert_eq!(unix::get_xattr(p, "user.oscall.one", &mut buf), Ok(Some(8)));
    assert_eq!(&buf[..8], b"replaced");
    // A value may be empty, which is not the same as none.
    assert_eq!(unix::get_xattr(p, "user.oscall.two", &mut buf), Ok(Some(0)));
    assert_eq!(XattrMode::default(), XattrMode::Any);

    // By handle: the same file, the same attributes. Bytes of any value.
    let binary: Vec<u8> = (0..=255).collect();
    unix::fset_xattr(&file, "user.oscall.three", &binary, XattrMode::Any).unwrap();
    let mut large = [0u8; 512];
    assert_eq!(
        unix::get_xattr(p, "user.oscall.three", &mut large),
        Ok(Some(256))
    );
    assert_eq!(&large[..256], &binary[..]);
    assert_eq!(
        unix::fget_xattr(&file, "user.oscall.one", &mut buf),
        Ok(Some(8))
    );
    assert_eq!(&buf[..8], b"replaced");
    assert_eq!(
        unix::fget_xattr(&file, "user.oscall.none", &mut buf),
        Ok(None)
    );
    let error = unix::fset_xattr(&file, "user.oscall.one", b"", XattrMode::Create).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::AlreadyExists, "{error:?}");

    // The list, by path and by handle.
    let all = ["user.oscall.one", "user.oscall.three", "user.oscall.two"];
    let len = unix::list_xattr(p, &mut []).unwrap();
    assert!(len >= all.iter().map(|name| name.len() + 1).sum());
    let n = unix::list_xattr(p, &mut large).unwrap();
    assert_eq!(n, len);
    assert_eq!(names(&large[..n]), all);
    let error = unix::list_xattr(p, &mut large[..len - 1]).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::BufferTooSmall, "{error:?}");
    let n = unix::flist_xattr(&file, &mut large).unwrap();
    assert_eq!(names(&large[..n]), all);
    assert_eq!(unix::flist_xattr(&file, &mut []), Ok(len));

    // Removing, once.
    unix::remove_xattr(p, "user.oscall.two").unwrap();
    let error = unix::remove_xattr(p, "user.oscall.two").unwrap_err();
    assert_eq!(error.raw_os_error(), NO_ATTRIBUTE, "{error:?}");
    unix::fremove_xattr(&file, "user.oscall.three").unwrap();
    let error = unix::fremove_xattr(&file, "user.oscall.three").unwrap_err();
    assert_eq!(error.raw_os_error(), NO_ATTRIBUTE, "{error:?}");
    let n = unix::list_xattr(p, &mut large).unwrap();
    assert_eq!(names(&large[..n]), ["user.oscall.one"]);

    // A directory has them too.
    unix::set_xattr(s(&dir), "user.oscall.dir", b"d", XattrMode::Create).unwrap();
    assert_eq!(
        unix::get_xattr(s(&dir), "user.oscall.dir", &mut buf),
        Ok(Some(1))
    );
    unix::remove_xattr(s(&dir), "user.oscall.dir").unwrap();

    // A link is followed, or is not: its own attributes are not the
    // file's.
    let link = dir.join("link");
    assert!(symlink("file", &link));
    let l = s(&link);
    assert_eq!(unix::get_xattr(l, "user.oscall.one", &mut buf), Ok(Some(8)));
    assert_eq!(unix::lget_xattr(l, "user.oscall.one", &mut buf), Ok(None));
    assert_eq!(
        unix::lget_xattr(p, "user.oscall.one", &mut buf),
        Ok(Some(8))
    );
    let n = unix::llist_xattr(l, &mut large).unwrap();
    assert!(names(&large[..n]).is_empty());
    let n = unix::llist_xattr(p, &mut large).unwrap();
    assert_eq!(names(&large[..n]), ["user.oscall.one"]);
    let own = unix::lset_xattr(l, "user.oscall.link", b"l", XattrMode::Any);
    if cfg!(target_os = "macos") {
        // A link has attributes of its own there.
        own.unwrap();
        assert_eq!(
            unix::lget_xattr(l, "user.oscall.link", &mut buf),
            Ok(Some(1))
        );
        assert_eq!(unix::get_xattr(l, "user.oscall.link", &mut buf), Ok(None));
        let n = unix::llist_xattr(l, &mut large).unwrap();
        assert_eq!(names(&large[..n]), ["user.oscall.link"]);
        unix::lremove_xattr(l, "user.oscall.link").unwrap();
        assert_eq!(unix::lget_xattr(l, "user.oscall.link", &mut buf), Ok(None));
    } else {
        // On Linux a link has none of the user's.
        let error = own.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::PermissionDenied, "{error:?}");
        let error = unix::lremove_xattr(l, "user.oscall.one").unwrap_err();
        assert_eq!(error.kind(), ErrorKind::PermissionDenied, "{error:?}");
    }
    // Through the path of the file itself, the `l` forms are the plain
    // ones.
    unix::lset_xattr(p, "user.oscall.four", b"4", XattrMode::Create).unwrap();
    assert_eq!(
        unix::get_xattr(p, "user.oscall.four", &mut buf),
        Ok(Some(1))
    );
    unix::lremove_xattr(p, "user.oscall.four").unwrap();
    assert_eq!(unix::get_xattr(p, "user.oscall.four", &mut buf), Ok(None));
    // Removing through the link removes the file's.
    unix::remove_xattr(l, "user.oscall.one").unwrap();
    assert_eq!(unix::get_xattr(p, "user.oscall.one", &mut buf), Ok(None));

    // A name of no class means nothing to Linux; macOS takes any.
    let plain = unix::set_xattr(p, "oscall-plain", b"x", XattrMode::Any);
    if cfg!(target_os = "macos") {
        plain.unwrap();
        assert_eq!(unix::get_xattr(p, "oscall-plain", &mut buf), Ok(Some(1)));
    } else {
        let error = plain.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Unsupported, "{error:?}");
    }

    // What is not there, and what is no name.
    let missing = dir.join("missing");
    let m = s(&missing);
    let name = "user.oscall.one";
    let any = XattrMode::Any;
    let errors = [
        unix::get_xattr(m, name, &mut buf).unwrap_err(),
        unix::lget_xattr(m, name, &mut buf).unwrap_err(),
        unix::set_xattr(m, name, b"", any).unwrap_err(),
        unix::lset_xattr(m, name, b"", any).unwrap_err(),
        unix::remove_xattr(m, name).unwrap_err(),
        unix::lremove_xattr(m, name).unwrap_err(),
        unix::list_xattr(m, &mut buf).unwrap_err(),
        unix::llist_xattr(m, &mut buf).unwrap_err(),
    ];
    for (i, error) in errors.into_iter().enumerate() {
        assert_eq!(error.kind(), ErrorKind::NotFound, "{i}: {error:?}");
    }
    let errors = [
        unix::fget_xattr(invalid_handle(), name, &mut buf).unwrap_err(),
        unix::fset_xattr(invalid_handle(), name, b"", any).unwrap_err(),
        unix::fremove_xattr(invalid_handle(), name).unwrap_err(),
        unix::flist_xattr(invalid_handle(), &mut buf).unwrap_err(),
    ];
    for (i, error) in errors.into_iter().enumerate() {
        assert_eq!(error.kind(), ErrorKind::BadHandle, "{i}: {error:?}");
    }
    let error = unix::get_xattr(p, "user.a\0b", &mut buf).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidInput, "{error:?}");
    let error = unix::set_xattr("a\0b", name, b"", any).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidInput, "{error:?}");
}

#[cfg(any(target_os = "linux", target_os = "fullrust", target_os = "macos"))]
#[test]
fn unix_mkfifo() {
    use fs::unix::{self, MetadataExt};

    let (dir, _guard) = tmp("fs-unix-mkfifo");
    let path = dir.join("fifo");
    unix::mkfifo(s(&path), 0o600).unwrap();
    let meta = fs::metadata(s(&path)).unwrap();
    assert_eq!(meta.file_type(), FileType::Fifo);
    assert_eq!(meta.raw_mode() & 0o170000, 0o010000);
    // Whatever the umask is, it adds nothing.
    assert_eq!(meta.permissions().mode() & 0o077, 0);
    assert_ne!(meta.permissions().mode() & 0o400, 0);
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        assert!(std::fs::metadata(&path).unwrap().file_type().is_fifo());
    }

    assert_eq!(
        unix::mkfifo(s(&path), 0o600).unwrap_err(),
        ErrorKind::AlreadyExists
    );
    assert_eq!(
        unix::mkfifo(s(&dir.join("missing").join("fifo")), 0o600).unwrap_err(),
        ErrorKind::NotFound
    );

    // It is a pipe: what is written to it is read from it. Opened for both
    // at once, it waits for nobody.
    let both = fs::open(s(&path), &READ_WRITE).unwrap();
    assert_eq!(
        fs::handle_metadata(&both).unwrap().file_type(),
        FileType::Fifo
    );
    let writer = fs::open(s(&path), &WRITE).unwrap();
    let reader = fs::open(s(&path), &READ).unwrap();
    write_all(&writer, b"through the fifo");
    let mut buf = [0u8; 32];
    let len = io::read(&reader, &mut buf).unwrap();
    assert_eq!(&buf[..len], b"through the fifo");
    // Once nobody writes, the reader sees the end.
    drop(writer);
    drop(both);
    assert_eq!(io::read(&reader, &mut buf).unwrap(), 0);

    fs::remove_file(s(&path)).unwrap();
    assert!(!path.exists());
}

/// Paths longer than the 260 units Win32 takes without ceremony work, on
/// Windows as elsewhere, relative and absolute.
#[test]
fn long_paths() {
    let (dir, _guard) = tmp("fs-long-paths");
    // Five directories with names of 60 bytes: a path of some 350, short
    // enough to be converted without the `alloc` feature.
    let mut long = dir.clone();
    for letter in ["a", "b", "c", "d", "e"] {
        long.push(letter.repeat(60));
        fs::create_dir(s(&long)).unwrap();
        assert!(fs::metadata(s(&long)).unwrap().is_dir());
    }
    assert!(
        s(&long).len() > 300 && s(&long).len() < 450,
        "{}",
        s(&long).len()
    );
    assert!(std::fs::metadata(&long).unwrap().is_dir());
    assert_eq!(
        fs::create_dir(s(&long)).unwrap_err(),
        ErrorKind::AlreadyExists
    );

    // Files: created, written, read, described.
    let file = long.join("file.txt");
    let handle = fs::open(s(&file), &CREATE_NEW).unwrap();
    write_all(&handle, b"far down");
    drop(handle);
    assert_eq!(std::fs::read(&file).unwrap(), b"far down");
    assert_eq!(read_all(&fs::open(s(&file), &READ).unwrap()), b"far down");
    let meta = fs::metadata(s(&file)).unwrap();
    assert!(meta.is_file());
    assert_eq!(meta.len(), 8);
    check_metadata(&meta, &std::fs::metadata(&file).unwrap());
    assert_eq!(fs::symlink_metadata(s(&file)).unwrap(), meta);
    assert_eq!(
        fs::metadata(s(&long.join("missing"))).unwrap_err(),
        ErrorKind::NotFound
    );
    assert_eq!(
        fs::open(s(&file), &CREATE_NEW).unwrap_err(),
        ErrorKind::AlreadyExists
    );
    // With `/` as the separator, and with `.` and `..` in the path, which
    // the extended form itself does not allow.
    let slashes = s(&file).replace('\\', "/");
    assert_eq!(fs::metadata(slashes.as_str()).unwrap(), meta);
    let dotted = long
        .join(".")
        .join("..")
        .join("e".repeat(60))
        .join("file.txt");
    assert_eq!(fs::metadata(s(&dotted)).unwrap(), meta);

    // Times and permissions.
    let modified = Timestamp {
        secs: 1_234_567_890,
        nanos: 0,
    };
    fs::set_times(s(&file), FileTimes::new().modified(modified)).unwrap();
    assert_eq!(fs::metadata(s(&file)).unwrap().modified(), modified);
    #[cfg(not(target_os = "wasi"))]
    {
        let mut permissions = fs::metadata(s(&file)).unwrap().permissions();
        permissions.set_readonly(true);
        fs::set_permissions(s(&file), permissions).unwrap();
        assert!(std::fs::metadata(&file).unwrap().permissions().readonly());
        permissions.set_readonly(false);
        fs::set_permissions(s(&file), permissions).unwrap();
        assert!(!std::fs::metadata(&file).unwrap().permissions().readonly());
        assert!(fs::space(s(&file)).unwrap().total() > 0);
    }

    // Names: renamed, linked, copied, listed.
    let renamed = long.join("renamed.txt");
    fs::rename(s(&file), s(&renamed)).unwrap();
    assert!(!file.exists());
    assert_eq!(std::fs::read(&renamed).unwrap(), b"far down");
    fs::hard_link(s(&renamed), s(&file)).unwrap();
    assert_eq!(fs::metadata(s(&file)).unwrap().links(), 2);
    let copied = long.join("copied.txt");
    assert_eq!(fs::copy(s(&file), s(&copied)).unwrap(), 8);
    assert_eq!(std::fs::read(&copied).unwrap(), b"far down");
    // From a short path to a long one and back.
    let short = dir.join("short.txt");
    assert_eq!(fs::copy(s(&copied), s(&short)).unwrap(), 8);
    std::fs::write(&short, b"from above").unwrap();
    assert_eq!(fs::copy(s(&short), s(&copied)).unwrap(), 10);
    assert_eq!(std::fs::read(&copied).unwrap(), b"from above");
    fs::rename(s(&short), s(&long.join("moved.txt"))).unwrap();
    assert_eq!(
        std::fs::read(long.join("moved.txt")).unwrap(),
        b"from above"
    );
    let mut names: Vec<_> = list(&mut Dir::open(s(&long)).unwrap())
        .into_keys()
        .collect();
    names.sort();
    assert_eq!(
        names,
        ["copied.txt", "file.txt", "moved.txt", "renamed.txt"]
    );
    // The directory is one to work from, as any other.
    let handle = fs::open(s(&long), &DIRECTORY).unwrap();
    assert_eq!(fs::metadata_at(&handle, "file.txt").unwrap().len(), 8);

    // Links.
    let link = long.join("link");
    if symlink("file.txt", &link) {
        assert_eq!(std::fs::read(&link).unwrap(), b"far down");
        let mut buf = [0u8; 64];
        let len = fs::read_link(s(&link), &mut buf).unwrap();
        assert_eq!(&buf[..len], b"file.txt");
        assert!(fs::symlink_metadata(s(&link)).unwrap().is_symlink());
        fs::remove_file(s(&link)).unwrap();
    }

    // The absolute path, which is longer still, and the one the system
    // makes of it.
    #[cfg(not(target_os = "wasi"))]
    {
        let absolute = std::env::current_dir().unwrap().join(&file);
        assert!(s(&absolute).len() > s(&file).len());
        assert_eq!(fs::metadata(s(&absolute)).unwrap().len(), 8);
        assert_eq!(
            read_all(&fs::open(s(&absolute), &READ).unwrap()),
            b"far down"
        );
        // Without `alloc`, a path this long is too long to be converted.
        if s(&absolute).len() < 500 {
            let mut buf = [0u8; 1024];
            let len = fs::canonicalize(s(&file), &mut buf).unwrap();
            assert_eq!(
                Path::new(std::str::from_utf8(&buf[..len]).unwrap()),
                std::fs::canonicalize(&file).unwrap()
            );
            // What comes out goes back in.
            let canonical = std::str::from_utf8(&buf[..len]).unwrap();
            assert_eq!(fs::metadata(canonical).unwrap().len(), 8);
        }
        let other = absolute.with_file_name("absolute.txt");
        drop(fs::open(s(&other), &CREATE_NEW).unwrap());
        assert!(long.join("absolute.txt").is_file());
        fs::remove_file(s(&other)).unwrap();
        assert!(!long.join("absolute.txt").exists());
    }

    // Removed, bottom up.
    assert_eq!(
        fs::remove_dir(s(&long)).unwrap_err(),
        ErrorKind::DirectoryNotEmpty
    );
    for name in ["copied.txt", "file.txt", "moved.txt", "renamed.txt"] {
        fs::remove_file(s(&long.join(name))).unwrap();
    }
    while long != dir {
        fs::remove_dir(s(&long)).unwrap();
        assert!(!long.exists());
        long.pop();
    }
}

/// What WASI lacks says so.
#[cfg(target_os = "wasi")]
#[test]
fn unsupported() {
    let (dir, _guard) = tmp("fs-unsupported");
    let path = dir.join("file");
    std::fs::write(&path, b"x").unwrap();
    let file = fs::open(s(&path), &READ_WRITE).unwrap();
    let permissions = Permissions::from_mode(0o644);
    let mut buf = [0u8; 64];

    assert_eq!(
        fs::set_permissions(s(&path), permissions).unwrap_err(),
        ErrorKind::Unsupported
    );
    assert_eq!(
        fs::set_handle_permissions(&file, permissions).unwrap_err(),
        ErrorKind::Unsupported
    );
    assert_eq!(
        fs::lock(&file, LockKind::Shared).unwrap_err(),
        ErrorKind::Unsupported
    );
    assert_eq!(
        fs::try_lock(&file, LockKind::Exclusive).unwrap_err(),
        ErrorKind::Unsupported
    );
    assert_eq!(fs::unlock(&file).unwrap_err(), ErrorKind::Unsupported);
    assert_eq!(
        fs::canonicalize(s(&path), &mut buf).unwrap_err(),
        ErrorKind::Unsupported
    );
    assert_eq!(
        fs::current_dir(&mut buf).unwrap_err(),
        ErrorKind::Unsupported
    );
    assert_eq!(
        fs::set_current_dir(s(&dir)).unwrap_err(),
        ErrorKind::Unsupported
    );
    #[cfg(feature = "alloc")]
    {
        assert_eq!(
            fs::canonicalize_vec(s(&path)).unwrap_err(),
            ErrorKind::Unsupported
        );
        assert_eq!(fs::current_dir_vec().unwrap_err(), ErrorKind::Unsupported);
    }
    assert_eq!(fs::space(s(&path)).unwrap_err(), ErrorKind::Unsupported);
    assert_eq!(fs::handle_space(&file).unwrap_err(), ErrorKind::Unsupported);
    // Permissions read as "everything allowed".
    assert!(!fs::metadata(s(&path)).unwrap().permissions().readonly());
    assert_eq!(fs::metadata(s(&path)).unwrap().created(), None);
}

/// Paths are looked up in the preopened directories on WASI: the forms a
/// path to the same file can take all find it.
#[cfg(target_os = "wasi")]
#[test]
fn preopens() {
    let (dir, _guard) = tmp("fs-preopens");
    let path = dir.join("file");
    std::fs::write(&path, b"x").unwrap();
    let p = s(&path);
    let inode = fs::metadata(p).unwrap().inode();

    for form in [
        format!("./{p}"),
        format!(".//{p}"),
        format!("{p}/"),
        format!("{}/../file", s(&dir.join("sub"))),
    ] {
        match fs::metadata(form.as_str()) {
            Ok(meta) => assert_eq!(meta.inode(), inode, "{form}"),
            // A host may refuse a trailing slash on a file or a component
            // that does not exist, as a Unix system does.
            Err(error) => assert!(
                form.ends_with('/') || form.contains(".."),
                "{form}: {error}"
            ),
        }
    }
    // The preopened directory itself.
    assert!(fs::metadata(".").unwrap().is_dir());
    assert!(fs::metadata("").is_err() || fs::metadata("").unwrap().is_dir());
    let entries = list(&mut Dir::open(".").unwrap());
    assert!(entries.contains_key("target"), "{entries:?}");
    // Nothing is above it.
    assert!(fs::metadata("..").is_err());
}

/// Handles open for overlapped (asynchronous) operation, which oscall is
/// given without knowing: a call must still return only when its operation
/// is complete.
#[cfg(windows)]
mod overlapped {
    use std::fs::File;
    use std::os::windows::fs::OpenOptionsExt;
    use std::thread;
    use std::time::{Duration, Instant};

    use oscall::fs::{self, Dir, LockKind};
    use oscall::io;

    use super::common::handle_of;
    use super::tmp;

    const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;

    /// Long enough for a thread to be waiting in its call.
    const SETTLE: Duration = Duration::from_millis(300);

    fn raw<T>(result: oscall::Result<T>) -> Result<T, i32> {
        result.map_err(|e| e.raw_os_error())
    }

    #[test]
    fn locks() {
        let (dir, _guard) = tmp("fs-locks-overlapped");
        let path = dir.join("file");
        std::fs::write(&path, b"x").unwrap();
        let open = || {
            File::options()
                .read(true)
                .write(true)
                .custom_flags(FILE_FLAG_OVERLAPPED)
                .open(&path)
                .unwrap()
        };
        let (a, b) = (open(), open());
        let try_lock = |file: &File, kind| raw(fs::try_lock(handle_of(file), kind));

        assert_eq!(raw(fs::lock(handle_of(&a), LockKind::Exclusive)), Ok(()));
        assert_eq!(try_lock(&b, LockKind::Exclusive), Ok(false));
        assert_eq!(try_lock(&b, LockKind::Shared), Ok(false));

        // A lock that has to wait: the system leaves the request pending.
        thread::scope(|scope| {
            let waiter = scope.spawn(|| {
                let start = Instant::now();
                let locked = raw(fs::lock(handle_of(&b), LockKind::Exclusive));
                let elapsed = start.elapsed();
                assert_eq!(locked, Ok(()), "lock: {locked:?} after {elapsed:?}");
                elapsed
            });
            thread::sleep(SETTLE);
            assert!(!waiter.is_finished());
            assert_eq!(raw(fs::unlock(handle_of(&a))), Ok(()));
            let elapsed = waiter.join().unwrap();
            assert!(elapsed >= SETTLE - Duration::from_millis(50), "{elapsed:?}");
        });
        // `b` has it now.
        assert_eq!(try_lock(&a, LockKind::Shared), Ok(false));
        assert_eq!(raw(fs::unlock(handle_of(&b))), Ok(()));
        assert_eq!(try_lock(&a, LockKind::Shared), Ok(true));
        assert_eq!(try_lock(&b, LockKind::Shared), Ok(true));
        assert_eq!(try_lock(&b, LockKind::Exclusive), Ok(false));
        assert_eq!(raw(fs::unlock(handle_of(&a))), Ok(()));
        assert_eq!(raw(fs::unlock(handle_of(&b))), Ok(()));
        // Unlocking what is not locked is fine.
        assert_eq!(raw(fs::unlock(handle_of(&a))), Ok(()));
        assert_eq!(try_lock(&a, LockKind::Exclusive), Ok(true));
    }

    #[test]
    fn listing() {
        let (dir, _guard) = tmp("fs-dir-overlapped");
        let mut expected = Vec::new();
        for i in 0..300 {
            let name = format!("a-rather-long-name-to-fill-the-buffer-{i:03}");
            std::fs::write(dir.join(&name), b"").unwrap();
            expected.push(name);
        }
        let std_dir = File::options()
            .read(true)
            .custom_flags(FILE_FLAG_OVERLAPPED | FILE_FLAG_BACKUP_SEMANTICS)
            .open(&dir)
            .unwrap();
        // The same open directory, in the same mode.
        let handle = io::duplicate(handle_of(&std_dir)).unwrap();
        let mut listing = Dir::from_handle(handle);
        let mut names = Vec::new();
        loop {
            match listing.next() {
                Ok(Some(entry)) => names.push(String::from_utf8(entry.name().to_vec()).unwrap()),
                Ok(None) => break,
                Err(error) => panic!("after {}: {}", names.len(), error.raw_os_error()),
            }
        }
        names.sort();
        assert_eq!(names, expected);
    }
}
