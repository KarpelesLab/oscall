//! `fs::unix`: extended attributes, on Linux and fullrust.
//!
//! The constants are those of `include/uapi/linux/xattr.h`, which every
//! architecture shares.

use crate::fs::unix::XattrMode;
use crate::path::with_cstr;
use crate::sys::{errno, syscall};
use crate::{BorrowedHandle, Result};

const XATTR_CREATE: usize = 1;
const XATTR_REPLACE: usize = 2;

/// The `XATTR_*` flag of `mode`.
fn flags(mode: XattrMode) -> usize {
    match mode {
        XattrMode::Any => 0,
        XattrMode::Create => XATTR_CREATE,
        XattrMode::Replace => XATTR_REPLACE,
    }
}

/// The length of a value read, or `None` when the system says there is no
/// such attribute.
fn value_len(result: Result<usize>) -> Result<Option<usize>> {
    match result {
        Ok(len) => Ok(Some(len)),
        Err(error) if error.raw_os_error() == errno::ENODATA => Ok(None),
        Err(error) => Err(error),
    }
}

pub(crate) fn get(path: &[u8], name: &[u8], buf: &mut [u8], follow: bool) -> Result<Option<usize>> {
    with_cstr(path, |path| {
        with_cstr(name, |name| {
            let (path, name) = (path.as_ptr(), name.as_ptr());
            let (value, len) = (buf.as_mut_ptr(), buf.len());
            // SAFETY: both strings are NUL-terminated, and the kernel
            // writes at most `len` bytes to `buf` (none when it is empty:
            // it then only says how long the value is).
            value_len(unsafe {
                if follow {
                    syscall!(GETXATTR, path, name, value, len)
                } else {
                    syscall!(LGETXATTR, path, name, value, len)
                }
            })
        })
    })
}

pub(crate) fn fget(
    handle: BorrowedHandle<'_>,
    name: &[u8],
    buf: &mut [u8],
) -> Result<Option<usize>> {
    with_cstr(name, |name| {
        let (value, len) = (buf.as_mut_ptr(), buf.len());
        // SAFETY: as for `get`.
        value_len(unsafe { syscall!(FGETXATTR, handle.as_raw(), name.as_ptr(), value, len) })
    })
}

pub(crate) fn set(
    path: &[u8],
    name: &[u8],
    value: &[u8],
    mode: XattrMode,
    follow: bool,
) -> Result<()> {
    let flags = flags(mode);
    with_cstr(path, |path| {
        with_cstr(name, |name| {
            let (path, name) = (path.as_ptr(), name.as_ptr());
            let (data, len) = (value.as_ptr(), value.len());
            // SAFETY: both strings are NUL-terminated, and the kernel
            // reads `len` bytes of `value`.
            unsafe {
                if follow {
                    syscall!(SETXATTR, path, name, data, len, flags)
                } else {
                    syscall!(LSETXATTR, path, name, data, len, flags)
                }
            }
            .map(drop)
        })
    })
}

pub(crate) fn fset(
    handle: BorrowedHandle<'_>,
    name: &[u8],
    value: &[u8],
    mode: XattrMode,
) -> Result<()> {
    let flags = flags(mode);
    with_cstr(name, |name| {
        let (data, len) = (value.as_ptr(), value.len());
        // SAFETY: as for `set`.
        unsafe { syscall!(FSETXATTR, handle.as_raw(), name.as_ptr(), data, len, flags) }.map(drop)
    })
}

pub(crate) fn remove(path: &[u8], name: &[u8], follow: bool) -> Result<()> {
    with_cstr(path, |path| {
        with_cstr(name, |name| {
            // SAFETY: both strings are NUL-terminated.
            unsafe {
                if follow {
                    syscall!(REMOVEXATTR, path.as_ptr(), name.as_ptr())
                } else {
                    syscall!(LREMOVEXATTR, path.as_ptr(), name.as_ptr())
                }
            }
            .map(drop)
        })
    })
}

pub(crate) fn fremove(handle: BorrowedHandle<'_>, name: &[u8]) -> Result<()> {
    with_cstr(name, |name| {
        // SAFETY: the name is a NUL-terminated string.
        unsafe { syscall!(FREMOVEXATTR, handle.as_raw(), name.as_ptr()) }.map(drop)
    })
}

pub(crate) fn list(path: &[u8], buf: &mut [u8], follow: bool) -> Result<usize> {
    with_cstr(path, |path| {
        let (names, len) = (buf.as_mut_ptr(), buf.len());
        // SAFETY: the path is a NUL-terminated string, and the kernel
        // writes at most `len` bytes to `buf`.
        unsafe {
            if follow {
                syscall!(LISTXATTR, path.as_ptr(), names, len)
            } else {
                syscall!(LLISTXATTR, path.as_ptr(), names, len)
            }
        }
    })
}

pub(crate) fn flist(handle: BorrowedHandle<'_>, buf: &mut [u8]) -> Result<usize> {
    // SAFETY: the kernel writes at most `buf.len()` bytes to `buf`.
    unsafe { syscall!(FLISTXATTR, handle.as_raw(), buf.as_mut_ptr(), buf.len()) }
}

/// `struct xattr_args` (Linux 6.13), what `setxattrat` and `getxattrat`
/// take the value in: a `__aligned_u64` and two `__u32`, 16 bytes on every
/// architecture.
#[repr(C, align(8))]
struct XattrArgs {
    value: u64,
    size: u32,
    flags: u32,
}

/// `AT_SYMLINK_NOFOLLOW` and `AT_EMPTY_PATH` of `flags`.
fn at_flags(flags: crate::fs::linux::XattrAtFlags) -> usize {
    use crate::fs::linux::XattrAtFlags;
    let mut at_flags = 0;
    if flags.contains(XattrAtFlags::NO_FOLLOW) {
        at_flags |= super::AT_SYMLINK_NOFOLLOW;
    }
    if flags.contains(XattrAtFlags::EMPTY_PATH) {
        at_flags |= super::AT_EMPTY_PATH;
    }
    at_flags
}

pub(crate) fn get_at(
    dir: BorrowedHandle<'_>,
    path: &[u8],
    flags: crate::fs::linux::XattrAtFlags,
    name: &[u8],
    buf: &mut [u8],
) -> Result<Option<usize>> {
    let at_flags = at_flags(flags);
    // The kernel writes no more than 64 KiB: a longer buffer is as good
    // as one of the most the structure holds.
    let len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
    let args = XattrArgs {
        value: buf.as_mut_ptr() as usize as u64,
        size: len,
        flags: 0,
    };
    with_cstr(path, |path| {
        with_cstr(name, |name| {
            let args = core::ptr::from_ref(&args);
            // SAFETY: both strings are NUL-terminated, `args` is a
            // `struct xattr_args` of the size given, and the kernel writes
            // at most `size` bytes, no more than `buf` has, to its value
            // (none when it is empty: it then only says how long the value
            // is).
            value_len(unsafe {
                syscall!(
                    GETXATTRAT,
                    dir.as_raw(),
                    path.as_ptr(),
                    at_flags,
                    name.as_ptr(),
                    args,
                    size_of::<XattrArgs>()
                )
            })
        })
    })
}

pub(crate) fn set_at(
    dir: BorrowedHandle<'_>,
    path: &[u8],
    flags: crate::fs::linux::XattrAtFlags,
    name: &[u8],
    value: &[u8],
    mode: XattrMode,
) -> Result<()> {
    let at_flags = at_flags(flags);
    // A length past what the structure holds is past what the kernel
    // takes (64 KiB), which it refuses (`E2BIG`).
    let len = u32::try_from(value.len()).unwrap_or(u32::MAX);
    let args = XattrArgs {
        value: value.as_ptr() as usize as u64,
        size: len,
        flags: self::flags(mode) as u32,
    };
    with_cstr(path, |path| {
        with_cstr(name, |name| {
            let args = core::ptr::from_ref(&args);
            // SAFETY: both strings are NUL-terminated, `args` is a
            // `struct xattr_args` of the size given, and the kernel reads
            // `size` bytes of its value, which `value` has.
            unsafe {
                syscall!(
                    SETXATTRAT,
                    dir.as_raw(),
                    path.as_ptr(),
                    at_flags,
                    name.as_ptr(),
                    args,
                    size_of::<XattrArgs>()
                )
            }
            .map(drop)
        })
    })
}

pub(crate) fn list_at(
    dir: BorrowedHandle<'_>,
    path: &[u8],
    flags: crate::fs::linux::XattrAtFlags,
    buf: &mut [u8],
) -> Result<usize> {
    let at_flags = at_flags(flags);
    with_cstr(path, |path| {
        let (names, len) = (buf.as_mut_ptr(), buf.len());
        // SAFETY: the path is a NUL-terminated string, and the kernel
        // writes at most `len` bytes to `buf`.
        unsafe {
            syscall!(
                LISTXATTRAT,
                dir.as_raw(),
                path.as_ptr(),
                at_flags,
                names,
                len
            )
        }
    })
}

pub(crate) fn remove_at(
    dir: BorrowedHandle<'_>,
    path: &[u8],
    flags: crate::fs::linux::XattrAtFlags,
    name: &[u8],
) -> Result<()> {
    let at_flags = at_flags(flags);
    with_cstr(path, |path| {
        with_cstr(name, |name| {
            // SAFETY: both strings are NUL-terminated.
            unsafe {
                syscall!(
                    REMOVEXATTRAT,
                    dir.as_raw(),
                    path.as_ptr(),
                    at_flags,
                    name.as_ptr()
                )
            }
            .map(drop)
        })
    })
}
