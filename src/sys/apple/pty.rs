//! Pseudo-terminals on macOS.

use core::ffi::c_ulong;

use crate::fs::OpenOptions;
use crate::sys::{fs, io::ioctl};
use crate::{BorrowedHandle, ErrorKind, OwnedHandle, Result};

// <sys/fcntl.h> and <sys/ttycom.h>.
pub(crate) const O_NOCTTY: i32 = 0x20000;
pub(crate) const TIOCSCTTY: c_ulong = 0x2000_7461;
pub(crate) const TIOCNOTTY: c_ulong = 0x2000_7471;
pub(crate) const TIOCPKT: c_ulong = 0x8004_7470;
const TIOCPTYGRANT: c_ulong = 0x2000_7454;
const TIOCPTYGNAME: c_ulong = 0x4080_7453;
const TIOCPTYUNLK: c_ulong = 0x2000_7452;

pub(crate) fn grantpt(master: BorrowedHandle<'_>) -> Result<()> {
    // SAFETY: TIOCPTYGRANT takes no argument.
    unsafe { ioctl(master, TIOCPTYGRANT, core::ptr::null_mut()) }.map(drop)
}

pub(crate) fn unlockpt(master: BorrowedHandle<'_>) -> Result<()> {
    // SAFETY: TIOCPTYUNLK takes no argument.
    unsafe { ioctl(master, TIOCPTYUNLK, core::ptr::null_mut()) }.map(drop)
}

pub(crate) fn ptsname(master: BorrowedHandle<'_>, buf: &mut [u8; 128]) -> Result<usize> {
    // SAFETY: TIOCPTYGNAME writes a NUL-terminated path in 128 bytes.
    unsafe { ioctl(master, TIOCPTYGNAME, buf.as_mut_ptr().cast()) }?;
    buf.iter()
        .position(|&c| c == 0)
        .ok_or(ErrorKind::InvalidFilename.into())
}

pub(crate) fn open_peer(master: BorrowedHandle<'_>, options: &OpenOptions) -> Result<OwnedHandle> {
    let mut name = [0; 128];
    let len = ptsname(master, &mut name)?;
    fs::open(&name[..len], options)
}
