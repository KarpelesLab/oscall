//! Unix pseudo-terminals.
//!
//! A terminal emulator reads and writes the master. A program on the
//! slave sees a terminal, with the line discipline and settings described
//! in [`termios`]. Both ends start out private to the process.
//!
//! ```no_run
//! # fn main() -> oscall::Result<()> {
//! use oscall::io::{self, unix::{pty, termios::*}};
//!
//! let size = Winsize { ws_row: 24, ws_col: 80, ..Winsize::default() };
//! let (master, slave) = pty::openpty(None, Some(&size))?;
//! let mut settings = tcgetattr(&slave)?;
//! cfmakeraw(&mut settings);
//! tcsetattr(&slave, TCSANOW, &settings)?;
//! io::write(&master, b"x")?;
//! let mut key = [0];
//! io::read(&slave, &mut key)?;
//! assert_eq!(&key, b"x");
//! # Ok(())
//! # }
//! ```
//!
//! Use [`login_tty`] in a child to give it the slave as its controlling
//! terminal. With the `alloc` feature, `forkpty` opens the pair, forks and
//! sets up that child in one call.

use super::termios::{self, Termios, Winsize};
use crate::fs::{self, OpenOptions, unix::OpenOptionsExt};
use crate::sys::pty as sys;
use crate::{AsHandle, ErrorKind, OwnedHandle, Result, io};

fn options() -> OpenOptions {
    OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(sys::O_NOCTTY)
}

/// Opens a new PTY master for reading and writing, without acquiring a
/// controlling terminal. The handle is blocking and close-on-exec.
///
/// Call [`grantpt`] and [`unlockpt`] before [`open_peer`], or use
/// [`openpty`] to do all four steps.
pub fn posix_openpt() -> Result<OwnedHandle> {
    fs::open("/dev/ptmx", &options())
}

/// Grants the caller access to the slave of `master`. Linux and fullrust
/// set the permissions on creation and this call checks the master.
/// macOS uses `TIOCPTYGRANT`.
pub fn grantpt(master: impl AsHandle) -> Result<()> {
    sys::grantpt(master.as_handle())
}

/// Unlocks the slave of `master` so it can be opened.
pub fn unlockpt(master: impl AsHandle) -> Result<()> {
    sys::unlockpt(master.as_handle())
}

/// Writes the slave's pathname into `buf` and returns its length in
/// bytes, without a trailing NUL. A buffer of 128 bytes suffices.
/// A shorter buffer that cannot hold the path is left unchanged and the
/// call fails with [`ErrorKind::BufferTooSmall`].
///
/// Linux and fullrust assume devpts is mounted at `/dev/pts`. Use
/// [`open_peer`] to open the slave of a master from another mount.
pub fn ptsname(master: impl AsHandle, buf: &mut [u8]) -> Result<usize> {
    let mut name = [0; 128];
    let len = sys::ptsname(master.as_handle(), &mut name)?;
    buf.get_mut(..len)
        .ok_or(ErrorKind::BufferTooSmall)?
        .copy_from_slice(&name[..len]);
    Ok(len)
}

/// As [`ptsname`], returning the path in a `Vec`.
#[cfg(feature = "alloc")]
pub fn ptsname_vec(master: impl AsHandle) -> Result<alloc::vec::Vec<u8>> {
    let mut name = [0; 128];
    let len = sys::ptsname(master.as_handle(), &mut name)?;
    let mut path = alloc::vec::Vec::new();
    path.try_reserve_exact(len)
        .map_err(|_| ErrorKind::OutOfMemory)?;
    path.extend_from_slice(&name[..len]);
    Ok(path)
}

/// Opens the slave for reading and writing, blocking and close-on-exec,
/// without acquiring a controlling terminal.
///
/// Linux and fullrust use `TIOCGPTPEER` to open the correct slave even
/// across mount namespaces. Where this request is unavailable, including
/// macOS, the call opens the local path from [`ptsname`].
pub fn open_peer(master: impl AsHandle) -> Result<OwnedHandle> {
    sys::open_peer(master.as_handle(), &options())
}

/// Opens and returns a PTY master and its slave, in that order. Both
/// handles are blocking and close-on-exec. Neither becomes the controlling
/// terminal.
///
/// If supplied, applies the terminal attributes and window size on the
/// slave. On any error both handles are closed.
pub fn openpty(
    term: Option<&Termios>,
    size: Option<&Winsize>,
) -> Result<(OwnedHandle, OwnedHandle)> {
    let master = posix_openpt()?;
    grantpt(&master)?;
    unlockpt(&master)?;
    let slave = open_peer(&master)?;
    if let Some(term) = term {
        termios::tcsetattr(&slave, termios::TCSANOW, term)?;
    }
    if let Some(size) = size {
        termios::tcsetwinsize(&slave, size)?;
    }
    Ok((master, slave))
}

/// Sets the controlling terminal of the calling session (`TIOCSCTTY`).
/// The caller should be a session leader without a controlling terminal.
/// This never requests taking a terminal from another session.
pub fn set_controlling_terminal(terminal: impl AsHandle) -> Result<()> {
    // SAFETY: TIOCSCTTY takes zero on Linux and no argument on macOS.
    unsafe { super::ioctl(terminal, sys::TIOCSCTTY, core::ptr::null_mut()) }.map(drop)
}

/// Detaches the caller from its controlling terminal (`TIOCNOTTY` on
/// `/dev/tty`). Fails if there is no controlling terminal.
///
/// On Linux and fullrust, a session leader detaches the whole session and
/// sends `SIGHUP` and `SIGCONT` to the foreground process group. macOS
/// rejects this call from a session leader.
pub fn detach_controlling_terminal() -> Result<()> {
    let options = OpenOptions::new()
        .read(true)
        .nonblocking(true)
        .custom_flags(sys::O_NOCTTY);
    let terminal = fs::open("/dev/tty", &options)?;
    // SAFETY: TIOCNOTTY takes no argument.
    unsafe { super::ioctl(&terminal, sys::TIOCNOTTY, core::ptr::null_mut()) }.map(drop)
}

/// A data packet. The following bytes are output from the slave.
pub const TIOCPKT_DATA: u8 = 0;
/// The slave's read queue was flushed.
pub const TIOCPKT_FLUSHREAD: u8 = 1;
/// The slave's write queue was flushed.
pub const TIOCPKT_FLUSHWRITE: u8 = 2;
/// Output stopped.
pub const TIOCPKT_STOP: u8 = 4;
/// Output resumed.
pub const TIOCPKT_START: u8 = 8;
/// The standard stop and start characters are no longer in use.
pub const TIOCPKT_NOSTOP: u8 = 16;
/// The standard stop and start characters are in use.
pub const TIOCPKT_DOSTOP: u8 = 32;
/// Terminal settings changed.
pub const TIOCPKT_IOCTL: u8 = 64;

/// Enables or disables packet mode on the master (`TIOCPKT`).
///
/// In packet mode each successful read starts with [`TIOCPKT_DATA`] and
/// bytes from the slave, or a nonzero combination of the other `TIOCPKT_*`
/// flags reporting changes at the slave. Allow room for the extra byte.
pub fn set_packet_mode(master: impl AsHandle, enabled: bool) -> Result<()> {
    let mut mode = i32::from(enabled);
    // SAFETY: TIOCPKT reads an int.
    unsafe { super::ioctl(master, sys::TIOCPKT, (&raw mut mode).cast()) }.map(drop)
}

/// Creates a session, makes `slave` its controlling terminal, and directs
/// standard input, output and error to it. The three descriptors are
/// inheritable. Closes the original unless it is one of those three.
///
/// Typically used in the child of a fork. An error may leave the new
/// session, controlling terminal or some redirections in place.
///
/// # Safety
///
/// The caller must be free to replace descriptors 0 through 2. No other
/// owner or outstanding borrow of those descriptors may be used, and no
/// other thread may access or change them during the call.
pub unsafe fn login_tty(slave: OwnedHandle) -> Result<()> {
    crate::process::unix::create_session()?;
    set_controlling_terminal(&slave)?;
    for fd in 0..=2 {
        if fd != slave.as_raw() {
            // SAFETY: the caller permits replacing all three descriptors.
            unsafe { super::dup2(&slave, fd) }?;
        }
    }
    if slave.as_raw() <= 2 {
        // dup2 onto itself would leave close-on-exec set.
        io::set_inheritable(&slave, true)?;
        let _ = slave.into_raw();
    }
    Ok(())
}

/// Which process returned from [`forkpty`].
#[cfg(feature = "alloc")]
#[derive(Debug)]
pub enum PtyFork {
    /// The calling process.
    Parent {
        /// The master, for communicating with the child.
        master: OwnedHandle,
        /// The new process, to be waited for.
        child: crate::process::Child,
    },
    /// The new session leader, with the slave on descriptors 0 through 2.
    Child,
}

/// Opens a PTY pair as [`openpty`] does, then forks. The parent gets the
/// master and a child to wait for. In the child, the slave becomes the
/// controlling terminal and all three standard descriptors.
///
/// A pipe carries the result of [`login_tty`] back to the parent before
/// this call returns. On setup failure only the parent returns, after
/// collecting the child.
///
/// On macOS closing the last slave descriptor can discard unread output.
/// If the parent needs the child's final message, let the child wait for
/// an acknowledgment before exiting.
///
/// # Safety
///
/// All requirements of [`fork`](crate::process::unix::fork) apply. The
/// child must also be free to replace its standard descriptors as required
/// by [`login_tty`]. In a multithreaded program or on Linux with a libc,
/// the child must restrict itself to system calls until it executes
/// another program or calls [`exit`](crate::process::exit). In particular,
/// it must never allocate, panic, use buffered I/O, or return from `main`.
///
/// ```no_run
/// # fn main() -> oscall::Result<()> {
/// use oscall::io::{self, unix::{pty::{forkpty, PtyFork}, termios::*}};
///
/// let mut term = Termios::default();
/// cfmakesane(&mut term);
/// cfmakeraw(&mut term); // One-byte reads, no echo.
/// // SAFETY: the child can replace its standard descriptors and only
/// // uses unbuffered system calls before exiting.
/// match unsafe { forkpty(Some(&term), None) }? {
///     PtyFork::Parent { master, mut child } => {
///         let mut message = [0];
///         assert_eq!(io::read(&master, &mut message)?, 1);
///         assert_eq!(message, *b"!");
///         assert_eq!(io::write(&master, b"+")?, 1);
///         assert!(child.wait()?.success());
///     }
///     PtyFork::Child => {
///         let mut ack = [0];
///         let ok = io::stdout().is_some_and(|fd| io::write(fd, b"!") == Ok(1))
///             && io::stdin().is_some_and(|fd| io::read(fd, &mut ack) == Ok(1))
///             && ack == *b"+";
///         oscall::process::exit(if ok { 0 } else { 1 });
///     }
/// }
/// # Ok(())
/// # }
/// ```
#[cfg(feature = "alloc")]
pub unsafe fn forkpty(term: Option<&Termios>, size: Option<&Winsize>) -> Result<PtyFork> {
    use crate::process::{self, unix::Fork};

    let (master, slave) = openpty(term, size)?;
    let (reader, mut writer) = io::pipe()?;
    if writer.as_raw() <= 2 {
        writer = super::duplicate_min(&writer, 3)?;
    }
    // SAFETY: the caller accepts the fork restrictions. All setup in the
    // child uses only system calls and stack storage.
    match unsafe { process::unix::fork() }? {
        Fork::Child => {
            drop(reader);
            drop(master);
            // SAFETY: the caller permits replacing the standard descriptors.
            let result = unsafe { login_tty(slave) };
            let status = result.err().map_or(0, crate::Error::raw_os_error);
            // One atomic pipe write. The child may return only if both
            // the setup and the notification succeeded.
            loop {
                match io::write(&writer, &status.to_ne_bytes()) {
                    Ok(4) if status == 0 => return Ok(PtyFork::Child),
                    Err(error) if error == ErrorKind::Interrupted => continue,
                    _ => process::exit(1),
                }
            }
        }
        Fork::Parent(mut child) => {
            drop(writer);
            drop(slave);
            if let Err(error) = read_status(&reader) {
                let _ = child.kill();
                while matches!(child.wait(), Err(e) if e == ErrorKind::Interrupted) {}
                return Err(error);
            }
            Ok(PtyFork::Parent { master, child })
        }
    }
}

#[cfg(feature = "alloc")]
fn read_status(reader: &OwnedHandle) -> Result<()> {
    let mut bytes = [0; 4];
    let mut rest = &mut bytes[..];
    while !rest.is_empty() {
        match io::read(reader, rest) {
            Ok(0) => return Err(ErrorKind::BrokenPipe.into()),
            Ok(n) => rest = &mut rest[n..],
            Err(error) if error == ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    match i32::from_ne_bytes(bytes) {
        0 => Ok(()),
        code => Err(crate::Error::from_raw_os_error(code)),
    }
}
