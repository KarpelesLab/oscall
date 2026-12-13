//! Terminal control on Linux and fullrust.
//!
//! The architectures oscall supports use the layouts and requests in
//! `asm-generic/termbits.h`, `asm-generic/ioctls.h` and `asm-generic/termios.h`.

use crate::io::unix::termios::{TCSADRAIN, TCSAFLUSH, TCSANOW, Termios, Winsize};
use crate::sys::{errno, syscall};
use crate::{BorrowedHandle, Error, ErrorKind, Result};

// The kernel's original struct termios is the first 36 bytes of termios2.
// The two speed fields that follow are part of the newer requests only.
const _: () = assert!(
    size_of::<Termios>() == 44
        && align_of::<Termios>() == 4
        && core::mem::offset_of!(Termios, c_line) == 16
        && core::mem::offset_of!(Termios, c_cc) == 17
        && core::mem::offset_of!(Termios, c_ispeed) == 36
        && core::mem::offset_of!(Termios, c_ospeed) == 40
        && size_of::<Winsize>() == 8
        && align_of::<Winsize>() == 2
);

const TCGETS: u32 = 0x5401;
const TCSETS: u32 = 0x5402;
const TCSETSW: u32 = 0x5403;
const TCSETSF: u32 = 0x5404;
const TCSBRK: u32 = 0x5409;
const TCXONC: u32 = 0x540a;
const TCFLSH: u32 = 0x540b;
const TIOCGPGRP: u32 = 0x540f;
const TIOCSPGRP: u32 = 0x5410;
const TIOCGWINSZ: u32 = 0x5413;
const TIOCSWINSZ: u32 = 0x5414;
const TCSBRKP: u32 = 0x5425;
const TIOCGSID: u32 = 0x5429;

// _IOR('T', 0x2a, struct termios2) and _IOW for the three setters.
const TCGETS2: u32 = 0x802c_542a;
const TCSETS2: u32 = 0x402c_542b;
const TCSETSW2: u32 = 0x402c_542c;
const TCSETSF2: u32 = 0x402c_542d;

const BOTHER: u32 = 0x1000;
const CBAUD: u32 = 0x100f;
const IBSHIFT: u32 = 16;
const CIBAUD: u32 = CBAUD << IBSHIFT;

// In c_cflag the low four bits number the first set of speeds. With
// BOTHER set, zero takes the numeric value in termios2 and 1..=15
// number a second set. CIBAUD uses the same codes shifted by IBSHIFT.
const RATES: [u32; 16] = [
    0, 50, 75, 110, 134, 150, 200, 300, 600, 1200, 1800, 2400, 4800, 9600, 19200, 38400,
];
const HIGH_RATES: [u32; 15] = [
    57600, 115200, 230400, 460800, 500000, 576000, 921600, 1000000, 1152000, 1500000, 2000000,
    2500000, 3000000, 3500000, 4000000,
];

fn speed_code(rate: u32) -> u32 {
    if let Some(i) = RATES.iter().position(|&r| r == rate) {
        i as u32
    } else if let Some(i) = HIGH_RATES.iter().position(|&r| r == rate) {
        BOTHER + 1 + i as u32
    } else {
        BOTHER
    }
}

fn speed(code: u32, numeric: Option<u32>) -> Result<u32> {
    match code & CBAUD {
        BOTHER => numeric.ok_or(ErrorKind::Unsupported.into()),
        index @ 0..=15 => Ok(RATES[index as usize]),
        index => Ok(HIGH_RATES[(index - BOTHER - 1) as usize]),
    }
}

fn decode(mut term: Termios, extended: bool) -> Result<Termios> {
    // A zero input selector follows the output speed. Keep it zero even
    // when the kernel reports the current output rate in c_ispeed.
    term.c_ispeed = speed(term.c_cflag >> IBSHIFT, extended.then_some(term.c_ispeed))?;
    term.c_ospeed = speed(term.c_cflag, extended.then_some(term.c_ospeed))?;
    term.c_cflag &= !(CBAUD | CIBAUD);
    Ok(term)
}

// Older terminals and versions of qemu-user may have only TCGETS/TCSETS.
fn unavailable(error: Error) -> bool {
    matches!(
        error.raw_os_error(),
        errno::ENOTTY | errno::ENOSYS | errno::EOPNOTSUPP
    )
}

pub(crate) fn tcgetattr(handle: BorrowedHandle<'_>) -> Result<Termios> {
    let fd = handle.as_raw();
    let mut term = Termios::default();
    // SAFETY: term has the layout of the kernel's struct termios2.
    match unsafe { syscall!(IOCTL, fd, TCGETS2, &raw mut term) } {
        Ok(_) => decode(term, true),
        Err(error) if unavailable(error) => {
            // SAFETY: TCGETS writes the common 36-byte prefix.
            unsafe { syscall!(IOCTL, fd, TCGETS, &raw mut term) }?;
            decode(term, false)
        }
        Err(error) => Err(error),
    }
}

pub(crate) fn tcsetattr(handle: BorrowedHandle<'_>, action: i32, term: &Termios) -> Result<()> {
    let (request, legacy) = match action {
        TCSANOW => (TCSETS2, TCSETS),
        TCSADRAIN => (TCSETSW2, TCSETSW),
        TCSAFLUSH => (TCSETSF2, TCSETSF),
        _ => return Err(ErrorKind::InvalidInput.into()),
    };
    let fd = handle.as_raw();
    let mut raw = *term;
    let input = speed_code(raw.c_ispeed);
    let output = speed_code(raw.c_ospeed);
    raw.c_cflag = (raw.c_cflag & !(CBAUD | CIBAUD)) | (input << IBSHIFT) | output;
    // SAFETY: all three requests read a struct termios2.
    match unsafe { syscall!(IOCTL, fd, request, &raw const raw) } {
        Ok(_) => Ok(()),
        Err(error) if unavailable(error) => {
            if input == BOTHER || output == BOTHER {
                // Distinguish an old terminal from a pipe or a file, which
                // must still fail with ENOTTY. TCSETS cannot express a
                // numeric rate and would silently apply the wrong one.
                // SAFETY: TCGETS writes the common 36-byte prefix.
                unsafe { syscall!(IOCTL, fd, TCGETS, &raw mut raw) }?;
                return Err(ErrorKind::Unsupported.into());
            }
            // SAFETY: the corresponding legacy request reads the common prefix.
            unsafe { syscall!(IOCTL, fd, legacy, &raw const raw) }.map(drop)
        }
        Err(error) => Err(error),
    }
}

pub(crate) fn tcdrain(handle: BorrowedHandle<'_>) -> Result<()> {
    // SAFETY: TCSBRK with a nonzero integer waits for output to drain.
    unsafe { syscall!(IOCTL, handle.as_raw(), TCSBRK, 1) }.map(drop)
}

pub(crate) fn tcflush(handle: BorrowedHandle<'_>, queue: i32) -> Result<()> {
    // SAFETY: TCFLSH takes an integer queue selector.
    unsafe { syscall!(IOCTL, handle.as_raw(), TCFLSH, queue) }.map(drop)
}

pub(crate) fn tcflow(handle: BorrowedHandle<'_>, action: i32) -> Result<()> {
    // SAFETY: TCXONC takes an integer action.
    unsafe { syscall!(IOCTL, handle.as_raw(), TCXONC, action) }.map(drop)
}

pub(crate) fn tcsendbreak(handle: BorrowedHandle<'_>, duration: i32) -> Result<()> {
    // TCSBRK sends the default break for zero. TCSBRKP accepts a
    // duration in tenths of a second.
    let request = if duration == 0 { TCSBRK } else { TCSBRKP };
    // SAFETY: both requests take an integer.
    unsafe { syscall!(IOCTL, handle.as_raw(), request, duration) }.map(drop)
}

pub(crate) fn tcgetpgrp(handle: BorrowedHandle<'_>) -> Result<u32> {
    let mut group = 0u32;
    // SAFETY: TIOCGPGRP writes a 32-bit process group ID.
    unsafe { syscall!(IOCTL, handle.as_raw(), TIOCGPGRP, &raw mut group) }?;
    Ok(group)
}

pub(crate) fn tcsetpgrp(handle: BorrowedHandle<'_>, group: u32) -> Result<()> {
    // SAFETY: TIOCSPGRP reads a 32-bit process group ID.
    unsafe { syscall!(IOCTL, handle.as_raw(), TIOCSPGRP, &raw const group) }.map(drop)
}

pub(crate) fn tcgetsid(handle: BorrowedHandle<'_>) -> Result<u32> {
    let mut session = 0u32;
    // SAFETY: TIOCGSID writes a 32-bit session ID.
    unsafe { syscall!(IOCTL, handle.as_raw(), TIOCGSID, &raw mut session) }?;
    Ok(session)
}

pub(crate) fn tcgetwinsize(handle: BorrowedHandle<'_>) -> Result<Winsize> {
    let mut size = Winsize::default();
    // SAFETY: TIOCGWINSZ writes the four unsigned shorts of struct winsize.
    unsafe { syscall!(IOCTL, handle.as_raw(), TIOCGWINSZ, &raw mut size) }?;
    Ok(size)
}

pub(crate) fn tcsetwinsize(handle: BorrowedHandle<'_>, size: &Winsize) -> Result<()> {
    // SAFETY: TIOCSWINSZ reads a struct winsize.
    unsafe { syscall!(IOCTL, handle.as_raw(), TIOCSWINSZ, size as *const Winsize) }.map(drop)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_speeds() {
        for &rate in RATES.iter().chain(&HIGH_RATES) {
            let code = speed_code(rate);
            assert_ne!(code, BOTHER);
            assert_eq!(speed(code, None).unwrap(), rate);
        }
        assert_eq!(speed_code(9600), 13);
        assert_eq!(speed_code(115200), 0x1002);
        assert_eq!(speed_code(4000000), 0x100f);
        assert_eq!(speed_code(123456), BOTHER);
        assert_eq!(speed(BOTHER, None).unwrap_err(), ErrorKind::Unsupported);
    }

    #[test]
    fn input_follows_output() {
        let flags = 0x8000_0080;
        let mut term = Termios {
            c_cflag: flags | BOTHER,
            c_ispeed: 123456,
            c_ospeed: 123456,
            ..Termios::default()
        };
        let decoded = decode(term, true).unwrap();
        assert_eq!(decoded.c_cflag, flags);
        assert_eq!(decoded.c_ispeed, 0);
        assert_eq!(decoded.c_ospeed, 123456);

        term.c_cflag = flags | (BOTHER << IBSHIFT) | 13;
        let decoded = decode(term, true).unwrap();
        assert_eq!(decoded.c_cflag, flags);
        assert_eq!(decoded.c_ispeed, 123456);
        assert_eq!(decoded.c_ospeed, 9600);

        term.c_cflag = flags | (0x100f << IBSHIFT) | 13;
        let decoded = decode(term, false).unwrap();
        assert_eq!(decoded.c_cflag, flags);
        assert_eq!(decoded.c_ispeed, 4000000);
        assert_eq!(decoded.c_ospeed, 9600);
    }
}
