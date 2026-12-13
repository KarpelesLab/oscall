//! Unix terminal settings, line discipline, job control and window size.
//!
//! Read the current [`Termios`] with [`tcgetattr`], change the fields you
//! need, then apply them with [`tcsetattr`]. The settings belong to the
//! terminal and affect every handle open on it. Keep a copy to restore.
//!
//! ```no_run
//! # fn main() -> oscall::Result<()> {
//! use oscall::io::{self, unix::termios::*};
//!
//! fn read_byte(tty: impl oscall::AsHandle) -> oscall::Result<Option<u8>> {
//!     let saved = tcgetattr(&tty)?;
//!     let mut raw = saved;
//!     cfmakeraw(&mut raw);
//!     tcsetattr(&tty, TCSANOW, &raw)?;
//!     let mut byte = [0];
//!     let read = io::read(&tty, &mut byte);
//!     tcsetattr(&tty, TCSANOW, &saved)?;
//!     Ok((read? != 0).then_some(byte[0]))
//! }
//! if let Some(tty) = io::stdin() {
//!     let _ = read_byte(tty)?;
//! }
//! # Ok(())
//! # }
//! ```
//!
//! # Editing the settings
//!
//! Flag masks and control character indices use the target's native
//! values. Clear a whole field before choosing a value for it, for
//! example `t.c_cflag = (t.c_cflag & !CSIZE) | CS8`. Speeds are in baud
//! on every system. The Linux backend handles the encoded speed bits.
//! To disable a special character set its slot to [`VDISABLE`], for
//! example `t.c_cc[VQUIT] = VDISABLE`.
//!
//! With [`ICANON`] set the terminal collects lines. Otherwise [`VMIN`]
//! and [`VTIME`] control a blocking read. Times are in tenths of a second.
//!
//! | Minimum | Time | When the read finishes |
//! |---|---|---|
//! | 0 | 0 | Immediately, even if there are no bytes |
//! | 0 | Positive | First available byte or timeout from the start of the read |
//! | Positive | 0 | Once enough bytes arrive |
//! | Positive | Positive | Once enough bytes arrive or the inter-byte timer expires after the first byte |
//!
//! Nonblocking I/O can return earlier. Terminal drivers can restrict
//! supported settings. Read them back to check what was accepted.
//!
//! # Platform support
//!
//! Linux and fullrust use the kernel terminal ioctls. macOS uses
//! `libSystem` and native ioctls for window size and session ID.
//! The module works without an allocator.

mod constants;
pub use constants::*;

use crate::sys::termios as sys;
use crate::{AsHandle, ErrorKind, Result};

/// A terminal flag word (`tcflag_t`).
#[cfg(not(target_os = "macos"))]
pub type TcFlag = u32;
/// A terminal flag word (`tcflag_t`).
#[cfg(target_os = "macos")]
pub type TcFlag = u64;

/// A numeric baud rate. [`B9600`] is 9600 on both platforms.
pub type Speed = TcFlag;

/// A terminal control character (`cc_t`).
pub type Cc = u8;

/// Terminal attributes. Start with [`tcgetattr`] to preserve the terminal's
/// settings. The derived default is all zeroes, including the hang-up
/// speed [`B0`]. For an interactive starting point see [`cfmakesane`].
///
/// On Linux this has the shape of the kernel's `termios2`, with numeric
/// speeds kept separate from `c_cflag`. Use [`tcsetattr`] to apply it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[repr(C)]
pub struct Termios {
    /// Input processing, including [`ICRNL`] and [`IXON`].
    pub c_iflag: TcFlag,
    /// Output processing, including [`OPOST`] and [`ONLCR`].
    pub c_oflag: TcFlag,
    /// Character size, parity and hardware control.
    pub c_cflag: TcFlag,
    /// Line editing, echo and signals.
    pub c_lflag: TcFlag,
    /// Line discipline number on Linux and fullrust.
    #[cfg(not(target_os = "macos"))]
    pub c_line: u8,
    /// Special characters and read parameters, indexed by `V*` constants.
    pub c_cc: [Cc; NCCS],
    /// Input baud rate. Zero follows the output rate.
    pub c_ispeed: Speed,
    /// Output baud rate. Zero requests a hangup.
    pub c_ospeed: Speed,
}

/// Terminal window dimensions. A zero dimension means it is unknown.
/// See [`tcgetwinsize`] and [`tcsetwinsize`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[repr(C)]
pub struct Winsize {
    /// Number of character rows.
    pub ws_row: u16,
    /// Number of character columns.
    pub ws_col: u16,
    /// Width in pixels.
    pub ws_xpixel: u16,
    /// Height in pixels.
    pub ws_ypixel: u16,
}

/// Tests whether a special character is enabled and matches an input
/// byte, as in BSD's `CCEQ`. Both arguments are bytes from the terminal's
/// character set. [`VMIN`] and [`VTIME`] contain numbers and should be
/// compared directly.
pub const fn cceq(character: Cc, byte: u8) -> bool {
    character != VDISABLE && character == byte
}

/// Reads the settings for `handle`. A file or pipe fails with `ENOTTY`.
pub fn tcgetattr(handle: impl AsHandle) -> Result<Termios> {
    sys::tcgetattr(handle.as_handle())
}

/// Applies `term` immediately ([`TCSANOW`]), after draining output
/// ([`TCSADRAIN`]), or after draining output and discarding unread input
/// ([`TCSAFLUSH`]). On macOS, combine the action with `TCSASOFT` to
/// leave hardware settings unchanged.
///
/// Linux uses `TCSETS2` and its variants for arbitrary baud rates.
/// If only the legacy interface is available, a rate it cannot encode
/// fails with [`Unsupported`](ErrorKind::Unsupported).
pub fn tcsetattr(handle: impl AsHandle, action: i32, term: &Termios) -> Result<()> {
    #[cfg(target_os = "macos")]
    let timing = action & !TCSASOFT;
    #[cfg(not(target_os = "macos"))]
    let timing = action;
    if !matches!(timing, TCSANOW | TCSADRAIN | TCSAFLUSH) {
        return Err(ErrorKind::InvalidInput.into());
    }
    sys::tcsetattr(handle.as_handle(), action, term)
}

/// The configured input speed in baud, or zero to follow the output speed.
pub const fn cfgetispeed(term: &Termios) -> Speed {
    term.c_ispeed
}

/// The configured output speed in baud.
pub const fn cfgetospeed(term: &Termios) -> Speed {
    term.c_ospeed
}

/// Sets the input speed in memory. Zero follows the output speed.
/// [`tcsetattr`] applies the change and reports driver errors.
pub const fn cfsetispeed(term: &mut Termios, speed: Speed) {
    term.c_ispeed = speed;
}

/// Sets the output speed in memory. [`B0`] requests a hangup when
/// [`tcsetattr`] applies the change.
pub const fn cfsetospeed(term: &mut Termios, speed: Speed) {
    term.c_ospeed = speed;
}

/// Sets both speeds in memory. Apply the change with [`tcsetattr`].
pub const fn cfsetspeed(term: &mut Termios, speed: Speed) {
    cfsetispeed(term, speed);
    cfsetospeed(term, speed);
}

/// Selects the system's raw mode in memory. Reads wait for one byte.
/// Disables canonical line editing, echo, signal characters and output
/// processing. Speeds and unrelated control characters are preserved.
/// Apply with [`tcsetattr`].
pub const fn cfmakeraw(term: &mut Termios) {
    term.c_iflag &= !(BRKINT | PARMRK | ISTRIP | INLCR | IGNCR | ICRNL | IXON);
    term.c_oflag &= !OPOST;
    term.c_lflag &= !(ECHO | ECHONL | ICANON | ISIG | IEXTEN);
    term.c_cflag = (term.c_cflag & !(CSIZE | PARENB)) | CS8;
    #[cfg(not(target_os = "macos"))]
    {
        term.c_iflag &= !IGNBRK;
    }
    #[cfg(target_os = "macos")]
    {
        term.c_iflag = (term.c_iflag & !(IMAXBEL | IXOFF | INPCK | IGNPAR)) | IGNBRK;
        term.c_lflag &= !(ECHOE | ECHOK | NOFLSH | TOSTOP | PENDIN);
        term.c_cflag |= CREAD;
    }
    term.c_cc[VMIN] = 1;
    term.c_cc[VTIME] = 0;
}

/// Resets the in-memory settings to a common interactive profile with
/// canonical input, echo, signals, CR-to-NL input, NL-to-CRLF output,
/// eight data bits and 9600 baud. This replaces prior custom settings.
/// To restore a particular terminal use a copy saved by [`tcgetattr`].
pub fn cfmakesane(term: &mut Termios) {
    *term = Termios {
        c_iflag: BRKINT | ICRNL | IXON | IMAXBEL,
        c_oflag: OPOST | ONLCR,
        c_cflag: CS8 | CREAD | HUPCL,
        c_lflag: ISIG | ICANON | IEXTEN | ECHO | ECHOE | ECHOK | ECHOKE | ECHOCTL,
        c_cc: [VDISABLE; NCCS],
        c_ispeed: B9600,
        c_ospeed: B9600,
        #[cfg(not(target_os = "macos"))]
        c_line: 0,
    };
    let cc = &mut term.c_cc;
    cc[VINTR] = 3;
    cc[VQUIT] = 28;
    cc[VERASE] = 127;
    cc[VKILL] = 21;
    cc[VEOF] = 4;
    cc[VMIN] = 1;
    cc[VTIME] = 0;
    cc[VSTART] = 17;
    cc[VSTOP] = 19;
    cc[VSUSP] = 26;
    cc[VREPRINT] = 18;
    cc[VDISCARD] = 15;
    cc[VWERASE] = 23;
    cc[VLNEXT] = 22;
    #[cfg(target_os = "macos")]
    {
        cc[VDSUSP] = 25;
        cc[VSTATUS] = 20;
    }
}

/// Waits for all pending output to be transmitted.
pub fn tcdrain(handle: impl AsHandle) -> Result<()> {
    sys::tcdrain(handle.as_handle())
}

/// Discards unread input ([`TCIFLUSH`]), unsent output ([`TCOFLUSH`])
/// or both ([`TCIOFLUSH`]).
pub fn tcflush(handle: impl AsHandle, queue: i32) -> Result<()> {
    if !matches!(queue, TCIFLUSH | TCOFLUSH | TCIOFLUSH) {
        return Err(ErrorKind::InvalidInput.into());
    }
    sys::tcflush(handle.as_handle(), queue)
}

/// Suspends or restarts output ([`TCOOFF`], [`TCOON`]) or sends the
/// stop or start character to the peer ([`TCIOFF`], [`TCION`]).
/// On macOS enable [`IXOFF`] to send these characters.
pub fn tcflow(handle: impl AsHandle, action: i32) -> Result<()> {
    if !matches!(action, TCOOFF | TCOON | TCIOFF | TCION) {
        return Err(ErrorKind::InvalidInput.into());
    }
    sys::tcflow(handle.as_handle(), action)
}

/// Sends a serial break. Zero selects the system default. Linux takes a
/// positive duration in tenths of a second. macOS uses a fixed duration.
/// A negative duration fails with [`InvalidInput`](ErrorKind::InvalidInput).
pub fn tcsendbreak(handle: impl AsHandle, duration: i32) -> Result<()> {
    if duration < 0 {
        return Err(ErrorKind::InvalidInput.into());
    }
    sys::tcsendbreak(handle.as_handle(), duration)
}

/// Returns the foreground process group of the controlling terminal.
pub fn tcgetpgrp(handle: impl AsHandle) -> Result<u32> {
    sys::tcgetpgrp(handle.as_handle())
}

/// Sets the foreground process group of the controlling terminal. The
/// group must be in the caller's session. A background caller can receive
/// `SIGTTOU` unless the signal is blocked or ignored.
pub fn tcsetpgrp(handle: impl AsHandle, group: u32) -> Result<()> {
    if group == 0 || group > i32::MAX as u32 {
        return Err(ErrorKind::InvalidInput.into());
    }
    sys::tcsetpgrp(handle.as_handle(), group)
}

/// Returns the terminal's session ID using `TIOCGSID`. A terminal with
/// no session can return `ENOTTY`.
pub fn tcgetsid(handle: impl AsHandle) -> Result<u32> {
    sys::tcgetsid(handle.as_handle())
}

/// Reads the terminal's window dimensions, including pixels where known.
/// For the portable character dimensions see [`crate::io::terminal_size`].
pub fn tcgetwinsize(handle: impl AsHandle) -> Result<Winsize> {
    sys::tcgetwinsize(handle.as_handle())
}

/// Changes the window dimensions. A change can cause `SIGWINCH` to be
/// sent to the foreground process group.
pub fn tcsetwinsize(handle: impl AsHandle, size: &Winsize) -> Result<()> {
    sys::tcsetwinsize(handle.as_handle(), size)
}
