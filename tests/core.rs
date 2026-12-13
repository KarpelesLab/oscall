//! The core types: errors and handles.

mod common;

use oscall::{AsHandle, Error, ErrorKind, OwnedHandle};

#[test]
fn error() {
    let err = Error::from(ErrorKind::NotFound);
    assert_eq!(err.kind(), ErrorKind::NotFound);
    assert_eq!(err, ErrorKind::NotFound);
    assert_eq!(Error::from_raw_os_error(err.raw_os_error()), err);
    assert!(err.to_string().starts_with("entity not found (os error "));

    // The code is the system's own: std reads it the same way.
    let io = std::io::Error::from_raw_os_error(err.raw_os_error());
    assert_eq!(io.kind(), std::io::ErrorKind::NotFound);
}

#[test]
fn handle() {
    let dir = common::tmp_dir("core-handle");
    let file = std::fs::File::create(dir.join("file")).unwrap();
    let borrowed = common::handle_of(&file);
    assert_eq!(borrowed.as_handle().as_raw(), borrowed.as_raw());
    #[cfg(feature = "std")]
    {
        assert_eq!(file.as_handle().as_raw(), borrowed.as_raw());
        oscall::fs::set_len(&file, 7).unwrap();
        assert_eq!(file.metadata().unwrap().len(), 7);
    }

    // An owned handle closes what it owns, and only that.
    #[cfg(windows)]
    let raw = std::os::windows::io::IntoRawHandle::into_raw_handle(file);
    #[cfg(not(windows))]
    let raw = std::os::fd::IntoRawFd::into_raw_fd(file);
    // SAFETY: `raw` is open and its ownership was just released by std.
    let owned = unsafe { OwnedHandle::from_raw(raw) };
    assert_eq!(owned.as_raw(), raw);
    assert_eq!(owned.as_handle().as_raw(), raw);
    let raw = owned.into_raw();
    // SAFETY: as above, ownership came back from `into_raw`.
    drop(unsafe { OwnedHandle::from_raw(raw) });
    std::fs::remove_file(dir.join("file")).unwrap();
}

#[test]
fn errno_names() {
    let not_found = Error::from(ErrorKind::NotFound);
    let invalid = Error::from(ErrorKind::InvalidInput);
    if cfg!(windows) || cfg!(all(target_family = "wasm", not(target_os = "wasi"))) {
        if cfg!(windows) {
            assert_eq!(not_found.errno_name(), None);
        }
        return;
    }
    assert_eq!(not_found.errno_name(), Some("ENOENT"));
    assert_eq!(invalid.errno_name(), Some("EINVAL"));
    let code = invalid.raw_os_error();
    assert_eq!(
        format!("{invalid:#}"),
        format!("invalid input (EINVAL, os error {code})")
    );
    assert_eq!(
        format!("{invalid}"),
        format!("invalid input (os error {code})")
    );
    // No name: the alternate form is the plain one.
    let unknown = Error::from_raw_os_error(0x7fff);
    assert_eq!(unknown.errno_name(), None);
    assert_eq!(format!("{unknown:#}"), format!("{unknown}"));
    #[cfg(any(target_os = "linux", target_os = "fullrust"))]
    assert_eq!(Error::from_raw_os_error(11).errno_name(), Some("EAGAIN"));
}
