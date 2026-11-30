//! Helpers shared by the integration tests (`mod common;`).
#![allow(dead_code)]

use std::path::PathBuf;

/// A fresh, empty directory for the test `name`, which must be unique among
/// the tests of the crate.
///
/// It is a relative path under `target/`: the only place every platform can
/// write to (on WASI, only the current directory is accessible).
pub fn tmp_dir(name: &str) -> PathBuf {
    let dir = PathBuf::from("target").join("oscall-tests").join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Borrows the handle of a `std` file, without needing the `std` feature of
/// oscall (the tests also run without it).
pub fn handle_of(file: &std::fs::File) -> oscall::BorrowedHandle<'_> {
    #[cfg(windows)]
    let raw = std::os::windows::io::AsRawHandle::as_raw_handle(file);
    #[cfg(not(windows))]
    let raw = std::os::fd::AsRawFd::as_raw_fd(file);
    // SAFETY: the handle stays open as long as `file` is borrowed.
    unsafe { oscall::BorrowedHandle::borrow_raw(raw) }
}
