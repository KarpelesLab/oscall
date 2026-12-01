//! `fs::linux`: mounting, unmounting and the root directory.
//!
//! The constants are those of `include/uapi/linux/mount.h` and
//! `include/linux/fs.h`, which every architecture shares.

use core::ffi::c_char;

use crate::fs::linux::{MountFlags, Propagation, UnmountFlags};
use crate::path::with_cstr;
use crate::sys::syscall;
use crate::{ErrorKind, Result};

const MS_RDONLY: usize = 1;
const MS_NOSUID: usize = 2;
const MS_NODEV: usize = 4;
const MS_NOEXEC: usize = 8;
const MS_SYNCHRONOUS: usize = 16;
const MS_REMOUNT: usize = 32;
const MS_DIRSYNC: usize = 128;
const MS_NOSYMFOLLOW: usize = 256;
const MS_NOATIME: usize = 1024;
const MS_NODIRATIME: usize = 2048;
const MS_BIND: usize = 4096;
const MS_MOVE: usize = 8192;
const MS_REC: usize = 16384;
const MS_SILENT: usize = 32768;
const MS_UNBINDABLE: usize = 1 << 17;
const MS_PRIVATE: usize = 1 << 18;
const MS_SLAVE: usize = 1 << 19;
const MS_SHARED: usize = 1 << 20;
const MS_RELATIME: usize = 1 << 21;
const MS_STRICTATIME: usize = 1 << 24;
const MS_LAZYTIME: usize = 1 << 25;

const MNT_FORCE: usize = 1;
const MNT_DETACH: usize = 2;
const MNT_EXPIRE: usize = 4;
const UMOUNT_NOFOLLOW: usize = 8;

/// The `MS_*` flags of `flags`.
fn mount_flags(flags: MountFlags) -> usize {
    let table = [
        (MountFlags::READ_ONLY, MS_RDONLY),
        (MountFlags::NO_SUID, MS_NOSUID),
        (MountFlags::NO_DEV, MS_NODEV),
        (MountFlags::NO_EXEC, MS_NOEXEC),
        (MountFlags::SYNCHRONOUS, MS_SYNCHRONOUS),
        (MountFlags::DIR_SYNC, MS_DIRSYNC),
        (MountFlags::NO_SYMLINK_FOLLOW, MS_NOSYMFOLLOW),
        (MountFlags::NO_ATIME, MS_NOATIME),
        (MountFlags::NO_DIR_ATIME, MS_NODIRATIME),
        (MountFlags::REL_ATIME, MS_RELATIME),
        (MountFlags::STRICT_ATIME, MS_STRICTATIME),
        (MountFlags::LAZY_TIME, MS_LAZYTIME),
        (MountFlags::SILENT, MS_SILENT),
    ];
    let mut raw = 0;
    for (flag, value) in table {
        if flags.contains(flag) {
            raw |= value;
        }
    }
    raw
}

/// Calls `f` with `text` as a C string, or with a null pointer if it is
/// empty: what `mount` takes for an argument it is to ignore.
fn with_optional<R>(text: &[u8], f: impl FnOnce(*const c_char) -> Result<R>) -> Result<R> {
    if text.is_empty() {
        f(core::ptr::null())
    } else {
        with_cstr(text, |text| f(text.as_ptr()))
    }
}

/// `mount(source, target, fstype, flags, data)`, an empty string being no
/// argument, except for the target.
fn mount_raw(source: &[u8], target: &[u8], fstype: &[u8], flags: usize, data: &[u8]) -> Result<()> {
    with_cstr(target, |target| {
        with_optional(source, |source| {
            with_optional(fstype, |fstype| {
                with_optional(data, |data| {
                    // SAFETY: each pointer is null or a NUL-terminated
                    // string, which is what the kernel reads of all four
                    // (the data of the filesystems that take a structure
                    // is not something this function is given).
                    unsafe { syscall!(MOUNT, source, target.as_ptr(), fstype, flags, data) }
                        .map(drop)
                })
            })
        })
    })
}

pub(crate) fn mount(
    source: &[u8],
    target: &[u8],
    fstype: &[u8],
    flags: MountFlags,
    data: &[u8],
) -> Result<()> {
    // Without a type the kernel would take the call for something else,
    // or for nothing.
    if fstype.is_empty() {
        return Err(ErrorKind::InvalidInput.into());
    }
    mount_raw(source, target, fstype, mount_flags(flags), data)
}

pub(crate) fn bind(source: &[u8], target: &[u8], recursive: bool) -> Result<()> {
    let flags = MS_BIND | if recursive { MS_REC } else { 0 };
    mount_raw(source, target, b"", flags, b"")
}

pub(crate) fn remount(target: &[u8], flags: MountFlags, data: &[u8]) -> Result<()> {
    mount_raw(b"", target, b"", MS_REMOUNT | mount_flags(flags), data)
}

pub(crate) fn remount_bind(target: &[u8], flags: MountFlags) -> Result<()> {
    let flags = MS_REMOUNT | MS_BIND | mount_flags(flags);
    mount_raw(b"", target, b"", flags, b"")
}

pub(crate) fn set_propagation(
    target: &[u8],
    propagation: Propagation,
    recursive: bool,
) -> Result<()> {
    let kind = match propagation {
        Propagation::Private => MS_PRIVATE,
        Propagation::Slave => MS_SLAVE,
        Propagation::Shared => MS_SHARED,
        Propagation::Unbindable => MS_UNBINDABLE,
    };
    let flags = kind | if recursive { MS_REC } else { 0 };
    mount_raw(b"", target, b"", flags, b"")
}

pub(crate) fn move_mount(from: &[u8], to: &[u8]) -> Result<()> {
    mount_raw(from, to, b"", MS_MOVE, b"")
}

pub(crate) fn unmount(target: &[u8], flags: UnmountFlags) -> Result<()> {
    let table = [
        (UnmountFlags::FORCE, MNT_FORCE),
        (UnmountFlags::DETACH, MNT_DETACH),
        (UnmountFlags::EXPIRE, MNT_EXPIRE),
        (UnmountFlags::NO_FOLLOW, UMOUNT_NOFOLLOW),
    ];
    let mut raw = 0;
    for (flag, value) in table {
        if flags.contains(flag) {
            raw |= value;
        }
    }
    with_cstr(target, |target| {
        // SAFETY: `target` is a NUL-terminated string.
        unsafe { syscall!(UMOUNT2, target.as_ptr(), raw) }.map(drop)
    })
}

pub(crate) fn pivot_root(new_root: &[u8], put_old: &[u8]) -> Result<()> {
    with_cstr(new_root, |new_root| {
        with_cstr(put_old, |put_old| {
            // SAFETY: both paths are NUL-terminated strings.
            unsafe { syscall!(PIVOT_ROOT, new_root.as_ptr(), put_old.as_ptr()) }.map(drop)
        })
    })
}

pub(crate) fn chroot(path: &[u8]) -> Result<()> {
    with_cstr(path, |path| {
        // SAFETY: `path` is a NUL-terminated string.
        unsafe { syscall!(CHROOT, path.as_ptr()) }.map(drop)
    })
}
