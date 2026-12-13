//! Terminal control on macOS, through `libSystem`.

use core::ffi::{c_int, c_ulong};

use super::{cvt, io::ioctl};
use crate::io::unix::termios::{Termios, Winsize};
use crate::{BorrowedHandle, Result};

// <sys/termios.h> and <sys/ttycom.h> on x86_64 and aarch64.
const _: () = assert!(size_of::<Termios>() == 72 && align_of::<Termios>() == 8);
const _: () = assert!(core::mem::offset_of!(Termios, c_cc) == 32);
const _: () = assert!(core::mem::offset_of!(Termios, c_ispeed) == 56);
const _: () = assert!(core::mem::offset_of!(Termios, c_ospeed) == 64);
const _: () = assert!(size_of::<Winsize>() == 8 && align_of::<Winsize>() == 2);

mod c {
    use super::{Termios, c_int};

    unsafe extern "C" {
        pub(super) fn tcgetattr(fd: c_int, term: *mut Termios) -> c_int;
        pub(super) fn tcsetattr(fd: c_int, action: c_int, term: *const Termios) -> c_int;
        pub(super) fn tcdrain(fd: c_int) -> c_int;
        pub(super) fn tcflush(fd: c_int, queue: c_int) -> c_int;
        pub(super) fn tcflow(fd: c_int, action: c_int) -> c_int;
        pub(super) fn tcsendbreak(fd: c_int, duration: c_int) -> c_int;
        pub(super) fn tcgetpgrp(fd: c_int) -> c_int;
        pub(super) fn tcsetpgrp(fd: c_int, group: c_int) -> c_int;
    }
}

pub(crate) fn tcgetattr(handle: BorrowedHandle<'_>) -> Result<Termios> {
    let mut term = Termios::default();
    // SAFETY: the call writes one native `struct termios`.
    cvt(unsafe { c::tcgetattr(handle.as_raw(), &raw mut term) })?;
    Ok(term)
}

pub(crate) fn tcsetattr(handle: BorrowedHandle<'_>, action: i32, term: &Termios) -> Result<()> {
    // libSystem handles TCSASOFT by setting CIGNORE in a copy.
    // SAFETY: the call reads one native `struct termios`.
    cvt(unsafe { c::tcsetattr(handle.as_raw(), action, term) }).map(drop)
}

pub(crate) fn tcdrain(handle: BorrowedHandle<'_>) -> Result<()> {
    // SAFETY: no memory is involved.
    cvt(unsafe { c::tcdrain(handle.as_raw()) }).map(drop)
}

pub(crate) fn tcflush(handle: BorrowedHandle<'_>, queue: i32) -> Result<()> {
    // SAFETY: no memory is involved.
    cvt(unsafe { c::tcflush(handle.as_raw(), queue) }).map(drop)
}

pub(crate) fn tcflow(handle: BorrowedHandle<'_>, action: i32) -> Result<()> {
    // SAFETY: no memory is involved.
    cvt(unsafe { c::tcflow(handle.as_raw(), action) }).map(drop)
}

pub(crate) fn tcsendbreak(handle: BorrowedHandle<'_>, duration: i32) -> Result<()> {
    // SAFETY: no memory is involved.
    cvt(unsafe { c::tcsendbreak(handle.as_raw(), duration) }).map(drop)
}

pub(crate) fn tcgetpgrp(handle: BorrowedHandle<'_>) -> Result<u32> {
    // SAFETY: no memory is involved.
    cvt(unsafe { c::tcgetpgrp(handle.as_raw()) }).map(|group| group as u32)
}

pub(crate) fn tcsetpgrp(handle: BorrowedHandle<'_>, group: u32) -> Result<()> {
    // SAFETY: no memory is involved.
    cvt(unsafe { c::tcsetpgrp(handle.as_raw(), group as c_int) }).map(drop)
}

pub(crate) fn tcgetsid(handle: BorrowedHandle<'_>) -> Result<u32> {
    // libSystem omits tcgetsid. XNU implements the request from
    // <sys/ioctl_compat.h> in ttcompat, _IOR('t', 99, int).
    const TIOCGSID: c_ulong = 0x4004_7463;
    let mut sid: c_int = 0;
    // SAFETY: the request writes one int.
    unsafe { ioctl(handle, TIOCGSID, (&raw mut sid).cast()) }?;
    Ok(sid as u32)
}

pub(crate) fn tcgetwinsize(handle: BorrowedHandle<'_>) -> Result<Winsize> {
    // _IOR('t', 104, struct winsize).
    const TIOCGWINSZ: c_ulong = 0x4008_7468;
    let mut size = Winsize::default();
    // SAFETY: the request writes one native `struct winsize`.
    unsafe { ioctl(handle, TIOCGWINSZ, (&raw mut size).cast()) }?;
    Ok(size)
}

pub(crate) fn tcsetwinsize(handle: BorrowedHandle<'_>, size: &Winsize) -> Result<()> {
    // _IOW('t', 103, struct winsize).
    const TIOCSWINSZ: c_ulong = 0x8008_7467;
    // SAFETY: the request only reads the pointed-to `struct winsize`.
    unsafe {
        ioctl(
            handle,
            TIOCSWINSZ,
            core::ptr::from_ref(size).cast_mut().cast(),
        )
    }
    .map(drop)
}
