//! Pseudo-terminals on Linux and fullrust.

use core::ffi::c_ulong;

use crate::fs::OpenOptions;
use crate::sys::{errno, fs, syscall};
use crate::{BorrowedHandle, OwnedHandle, Result};

// The supported architectures all follow asm-generic/ioctls.h.
pub(crate) const O_NOCTTY: i32 = 0o400;
pub(crate) const TIOCSCTTY: c_ulong = 0x540e;
pub(crate) const TIOCNOTTY: c_ulong = 0x5422;
pub(crate) const TIOCPKT: c_ulong = 0x5420;
const TIOCGPTN: u32 = 0x8004_5430;
const TIOCSPTLCK: u32 = 0x4004_5431;
const TIOCGPTPEER: u32 = 0x5441;

fn number(master: BorrowedHandle<'_>) -> Result<u32> {
    let mut number = 0u32;
    // SAFETY: TIOCGPTN writes an unsigned int.
    unsafe { syscall!(IOCTL, master.as_raw(), TIOCGPTN, &raw mut number) }?;
    Ok(number)
}

pub(crate) fn grantpt(master: BorrowedHandle<'_>) -> Result<()> {
    // devpts has already set the permissions. Still check the master.
    number(master).map(drop)
}

pub(crate) fn unlockpt(master: BorrowedHandle<'_>) -> Result<()> {
    let lock = 0i32;
    // SAFETY: TIOCSPTLCK reads an int.
    unsafe { syscall!(IOCTL, master.as_raw(), TIOCSPTLCK, &raw const lock) }.map(drop)
}

pub(crate) fn ptsname(master: BorrowedHandle<'_>, buf: &mut [u8; 128]) -> Result<usize> {
    let prefix = b"/dev/pts/";
    buf[..prefix.len()].copy_from_slice(prefix);
    let mut n = number(master)?;
    let mut end = prefix.len();
    loop {
        buf[end] = b'0' + (n % 10) as u8;
        end += 1;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    buf[prefix.len()..end].reverse();
    Ok(end)
}

pub(crate) fn open_peer(master: BorrowedHandle<'_>, options: &OpenOptions) -> Result<OwnedHandle> {
    let flags = fs::open_flags(options);
    // SAFETY: TIOCGPTPEER takes open flags by value.
    match unsafe { syscall!(IOCTL, master.as_raw(), TIOCGPTPEER, flags) } {
        // SAFETY: the result is a fresh descriptor for the peer.
        Ok(fd) => Ok(unsafe { OwnedHandle::from_raw(fd as i32) }),
        // Some emulators lack the request. In that case use the local
        // devpts mount, after checking that this is a PTY master.
        Err(error) if matches!(error.raw_os_error(), errno::ENOTTY | errno::ENOSYS) => {
            let mut name = [0; 128];
            let len = ptsname(master, &mut name)?;
            fs::open(&name[..len], options)
        }
        Err(error) => Err(error),
    }
}
