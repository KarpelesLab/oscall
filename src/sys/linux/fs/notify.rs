//! `fs::linux::inotify`, `fs::linux::fanotify` and file handles: the system
//! calls. What the kernel writes is read by the public modules, which need
//! no `unsafe` for it.
//!
//! The constants are those of `include/uapi/linux/inotify.h`,
//! `include/uapi/linux/fanotify.h` and `include/uapi/linux/fcntl.h`, which
//! every architecture shares: `IN_NONBLOCK` and `IN_CLOEXEC` are
//! `O_NONBLOCK` and `O_CLOEXEC`, which differ on none of the six.

use core::ffi::c_char;

use super::{AT_EMPTY_PATH, AT_FDCWD, AT_SYMLINK_FOLLOW, O_BASE, O_RDWR, O_WRONLY};
use crate::path::with_cstr;
use crate::sys::syscall;
use crate::{BorrowedHandle, ErrorKind, OwnedHandle, Result};

const O_NONBLOCK: usize = 0o4000;
const O_CLOEXEC: usize = 0o2000000;
const FAN_CLOEXEC: usize = 0x0000_0001;
const FAN_NONBLOCK: usize = 0x0000_0002;

/// The longest file handle: `MAX_HANDLE_SZ`.
pub(crate) const MAX_HANDLE_SZ: usize = 128;

fn new_handle(fd: usize) -> OwnedHandle {
    // SAFETY: the descriptor was just created, close-on-exec, for us.
    unsafe { OwnedHandle::from_raw(fd as i32) }
}

/// `inotify_init1`, close-on-exec.
pub(crate) fn inotify_init(nonblocking: bool) -> Result<OwnedHandle> {
    let mut flags = O_CLOEXEC;
    if nonblocking {
        flags |= O_NONBLOCK;
    }
    // SAFETY: no memory is involved.
    unsafe { syscall!(INOTIFY_INIT1, flags) }.map(new_handle)
}

/// `inotify_add_watch`: the watch descriptor.
pub(crate) fn inotify_add_watch(fd: BorrowedHandle<'_>, path: &[u8], mask: u32) -> Result<i32> {
    with_cstr(path, |path| {
        // SAFETY: the path is a NUL-terminated string.
        let wd = unsafe { syscall!(INOTIFY_ADD_WATCH, fd.as_raw(), path.as_ptr(), mask) }?;
        Ok(wd as i32)
    })
}

/// `inotify_rm_watch`.
pub(crate) fn inotify_rm_watch(fd: BorrowedHandle<'_>, wd: i32) -> Result<()> {
    // SAFETY: no memory is involved.
    unsafe { syscall!(INOTIFY_RM_WATCH, fd.as_raw(), wd) }?;
    Ok(())
}

/// The access an event's descriptor is opened with.
pub(crate) fn event_access(read: bool, write: bool) -> usize {
    O_BASE
        | match (read, write) {
            (_, false) => 0, // O_RDONLY
            (false, true) => O_WRONLY,
            (true, true) => O_RDWR,
        }
}

/// `fanotify_init`, close-on-exec: `flags` are the kernel's, but for
/// `FAN_CLOEXEC` and `FAN_NONBLOCK`; `event_flags` how the descriptors
/// of events are opened.
pub(crate) fn fanotify_init(
    flags: u32,
    nonblocking: bool,
    event_flags: usize,
) -> Result<OwnedHandle> {
    let mut flags = flags as usize | FAN_CLOEXEC;
    if nonblocking {
        flags |= FAN_NONBLOCK;
    }
    // SAFETY: no memory is involved.
    unsafe { syscall!(FANOTIFY_INIT, flags, event_flags) }.map(new_handle)
}

/// `fanotify_mark` on what `path` names under `dir` (the current
/// directory for `None`), or with `path` `None` on what `dir` is.
pub(crate) fn fanotify_mark(
    group: BorrowedHandle<'_>,
    flags: u32,
    mask: u64,
    dir: Option<BorrowedHandle<'_>>,
    path: Option<&[u8]>,
) -> Result<()> {
    let dirfd = dir.map_or(AT_FDCWD, |dir| dir.as_raw());
    let mark = |path: *const c_char| -> Result<()> {
        let (fd, flags) = (group.as_raw(), flags as usize);
        // The mask is 64 bits: one register on a 64-bit architecture, two
        // on a 32-bit one, the low half first (`SC_ARG64`), in the third
        // and fourth, which no architecture has to align (32-bit ARM's
        // pair starts at an even register as it is).
        // SAFETY: the path is a NUL-terminated string or null; with a
        // null path the kernel takes the object from the descriptor
        // alone.
        #[cfg(target_pointer_width = "64")]
        unsafe { syscall!(FANOTIFY_MARK, fd, flags, mask, dirfd, path) }?;
        // SAFETY: as above.
        #[cfg(target_pointer_width = "32")]
        unsafe {
            syscall!(
                FANOTIFY_MARK,
                fd,
                flags,
                mask as u32,
                (mask >> 32) as u32,
                dirfd,
                path
            )
        }?;
        Ok(())
    };
    match path {
        Some(path) => with_cstr(path, |path| mark(path.as_ptr())),
        None => mark(core::ptr::null()),
    }
}

/// `struct file_handle`, with room for the longest.
#[repr(C)]
struct RawFileHandle {
    handle_bytes: u32,
    handle_type: i32,
    f_handle: [u8; MAX_HANDLE_SZ],
}

const _: () = assert!(size_of::<RawFileHandle>() == 8 + MAX_HANDLE_SZ);

/// `name_to_handle_at`: the type of the handle and its length in `bytes`.
/// With an empty `path`, the handle of what `dir` is (`AT_EMPTY_PATH`).
pub(crate) fn name_to_handle_at(
    dir: Option<BorrowedHandle<'_>>,
    path: &[u8],
    follow: bool,
    bytes: &mut [u8; MAX_HANDLE_SZ],
) -> Result<(i32, usize)> {
    let dirfd = dir.map_or(AT_FDCWD, |dir| dir.as_raw());
    let mut flags = if follow { AT_SYMLINK_FOLLOW } else { 0 };
    if path.is_empty() {
        flags |= AT_EMPTY_PATH;
    }
    let mut raw = RawFileHandle {
        handle_bytes: MAX_HANDLE_SZ as u32,
        handle_type: 0,
        f_handle: [0; MAX_HANDLE_SZ],
    };
    let mut mount_id = 0i32;
    with_cstr(path, |path| {
        // SAFETY: the path is a NUL-terminated string; the kernel writes
        // at most `handle_bytes` bytes after the header, and an `int` to
        // `mount_id`.
        unsafe {
            syscall!(
                NAME_TO_HANDLE_AT,
                dirfd,
                path.as_ptr(),
                &raw mut raw,
                &raw mut mount_id,
                flags
            )
        }
    })?;
    let len = raw.handle_bytes as usize;
    if len > MAX_HANDLE_SZ {
        return Err(ErrorKind::Other.into());
    }
    bytes.copy_from_slice(&raw.f_handle);
    Ok((raw.handle_type, len))
}

/// `open_by_handle_at` on the filesystem of `mount`, with the flags of
/// `openat`.
pub(crate) fn open_by_handle_at(
    mount: BorrowedHandle<'_>,
    handle_type: i32,
    bytes: &[u8],
    flags: usize,
) -> Result<OwnedHandle> {
    if bytes.len() > MAX_HANDLE_SZ {
        return Err(ErrorKind::InvalidInput.into());
    }
    let mut raw = RawFileHandle {
        handle_bytes: bytes.len() as u32,
        handle_type,
        f_handle: [0; MAX_HANDLE_SZ],
    };
    raw.f_handle[..bytes.len()].copy_from_slice(bytes);
    // SAFETY: the kernel reads the header and `handle_bytes` bytes after
    // it.
    unsafe { syscall!(OPEN_BY_HANDLE_AT, mount.as_raw(), &raw const raw, flags) }.map(new_handle)
}
