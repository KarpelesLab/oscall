//! Unix signal masks, synchronous waits and handlers.
//!
//! A thread can block a set of signals and accept them with [`wait`]
//! without installing a process-wide handler. For signals sent to the
//! process, block them before starting other threads so that all inherit
//! the mask. A signal sent with [`raise`] targets this thread alone.
//!
//! ```no_run
//! use oscall::process::unix::signals::{self, SignalSet, SIGUSR1};
//!
//! let set = SignalSet::new(&[SIGUSR1])?;
//! let previous = signals::block(&set)?;
//! signals::raise(SIGUSR1)?;
//! assert_eq!(signals::wait(&set)?, SIGUSR1);
//! signals::set_mask(&previous)?;
//! # Ok::<(), oscall::Error>(())
//! ```
//!
//! For asynchronous delivery with a pollable descriptor use
//! [`Signals`](crate::process::Signals). That subscription needs an
//! unblocked thread to receive the signal. A synchronous wait for the
//! same signal can consume it before the subscription sees it.

use crate::sys::process::signal as raw;
use crate::{ErrorKind, Result};

pub use super::{
    SIGALRM, SIGCHLD, SIGCONT, SIGHUP, SIGINT, SIGKILL, SIGPIPE, SIGQUIT, SIGSTOP, SIGTERM,
    SIGUSR1, SIGUSR2, SIGWINCH, default_signal, ignore_signal, send_signal, send_signal_to_group,
};

/// Illegal instruction.
pub const SIGILL: i32 = 4;
/// Trace or breakpoint trap.
pub const SIGTRAP: i32 = 5;
/// Abnormal termination requested by `abort`.
pub const SIGABRT: i32 = 6;
/// Emulator trap.
#[cfg(target_os = "macos")]
pub const SIGEMT: i32 = 7;
/// Bus error, for example access beyond the end of a mapped file.
pub const SIGBUS: i32 = raw::SIGBUS;
/// Arithmetic exception.
pub const SIGFPE: i32 = 8;
/// Invalid memory access.
pub const SIGSEGV: i32 = 11;
/// Bad system call.
pub const SIGSYS: i32 = raw::SIGSYS;
/// Stack fault.
#[cfg(any(target_os = "linux", target_os = "fullrust"))]
pub const SIGSTKFLT: i32 = 16;
/// The user requested a stop, usually with Ctrl-Z.
pub const SIGTSTP: i32 = raw::SIGTSTP;
/// A background process tried to read its controlling terminal.
pub const SIGTTIN: i32 = 21;
/// A background process tried to write to or control its terminal.
pub const SIGTTOU: i32 = 22;
/// Urgent data on a socket.
pub const SIGURG: i32 = raw::SIGURG;
/// CPU time limit exceeded.
pub const SIGXCPU: i32 = 24;
/// File size limit exceeded.
pub const SIGXFSZ: i32 = 25;
/// The virtual timer expired.
pub const SIGVTALRM: i32 = 26;
/// The profiling timer expired.
pub const SIGPROF: i32 = 27;
/// Asynchronous I/O notification.
pub const SIGIO: i32 = raw::SIGIO;
/// The user requested status information, usually with Ctrl-T.
#[cfg(target_os = "macos")]
pub const SIGINFO: i32 = 29;
/// Power failure.
#[cfg(any(target_os = "linux", target_os = "fullrust"))]
pub const SIGPWR: i32 = 30;

/// A set of asynchronous signals, indexed by the system's signal numbers.
///
/// Like [`Signals`](crate::process::Signals), excludes [`SIGKILL`],
/// [`SIGSTOP`], synchronous faults ([`SIGILL`], [`SIGTRAP`], [`SIGBUS`],
/// [`SIGFPE`], [`SIGSEGV`], [`SIGSYS`]) and on Linux the C library's
/// reserved signals 32 to 34. Linux real-time signals 35 to 64 are usable.
/// Queries omit excluded signals and mask changes preserve their state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SignalSet(raw::Mask);

impl SignalSet {
    /// The empty set.
    pub const fn empty() -> Self {
        Self(0)
    }

    /// Every supported asynchronous signal.
    pub const fn full() -> Self {
        const {
            let mut mask = 0;
            let mut signal = 1;
            while signal <= raw::SIGNALS as i32 {
                if raw::asynchronous(signal) {
                    mask |= 1 << (signal - 1);
                }
                signal += 1;
            }
            Self(mask)
        }
    }

    /// Collects the numbers in `signals`, accepting duplicates.
    /// Returns [`ErrorKind::InvalidInput`] for an unsupported number.
    pub fn new(signals: &[i32]) -> Result<Self> {
        let mut set = Self::empty();
        for &signal in signals {
            set.insert(signal)?;
        }
        Ok(set)
    }

    /// Adds a signal, returning whether it was newly inserted.
    /// Returns [`ErrorKind::InvalidInput`] for an unsupported number.
    pub fn insert(&mut self, signal: i32) -> Result<bool> {
        if !raw::asynchronous(signal) {
            return Err(ErrorKind::InvalidInput.into());
        }
        let old = self.0;
        self.0 |= 1 << (signal - 1);
        Ok(self.0 != old)
    }

    /// Removes a signal, returning whether it was present.
    pub fn remove(&mut self, signal: i32) -> bool {
        if !self.contains(signal) {
            return false;
        }
        self.0 &= !(1 << (signal - 1));
        true
    }

    /// Whether the set contains this signal.
    pub const fn contains(&self, signal: i32) -> bool {
        raw::asynchronous(signal) && self.0 & (1 << (signal - 1)) != 0
    }

    /// Whether the set contains no signals.
    pub const fn is_empty(&self) -> bool {
        self.0 == 0
    }

    /// The numbers in the set, in ascending order.
    pub fn iter(&self) -> impl Iterator<Item = i32> {
        (1..=raw::SIGNALS as i32).filter(|&signal| self.contains(signal))
    }

    fn from_mask(mask: raw::Mask) -> Self {
        Self(mask & Self::full().0)
    }

    // Keep any signals managed by the C library or other code outside
    // the set intact, even when replacing the entire mask.
    fn replacement(&self) -> Result<raw::Mask> {
        let old = raw::mask(raw::SETMASK, None)?;
        Ok(self.0 | (old & !Self::full().0))
    }

    fn check_wait(&self) -> Result<()> {
        if self.is_empty() || self.0 & !mask()?.0 != 0 {
            return Err(ErrorKind::InvalidInput.into());
        }
        Ok(())
    }
}

/// The supported signals currently blocked on this thread.
pub fn mask() -> Result<SignalSet> {
    raw::mask(raw::SETMASK, None).map(SignalSet::from_mask)
}

/// Blocks additional signals on this thread and returns its previous mask.
/// Signals may become pending until unblocked or consumed by [`wait`].
pub fn block(set: &SignalSet) -> Result<SignalSet> {
    raw::mask(raw::BLOCK, Some(set.0)).map(SignalSet::from_mask)
}

/// Unblocks signals on this thread and returns its previous mask.
/// A pending signal may be delivered before this call returns.
pub fn unblock(set: &SignalSet) -> Result<SignalSet> {
    raw::mask(raw::UNBLOCK, Some(set.0)).map(SignalSet::from_mask)
}

/// Replaces this thread's mask and returns its previous mask.
/// A newly unblocked signal may be delivered before this call returns.
pub fn set_mask(set: &SignalSet) -> Result<SignalSet> {
    raw::mask(raw::SETMASK, Some(set.replacement()?)).map(SignalSet::from_mask)
}

/// The signals pending for this thread. Linux and fullrust include
/// signals pending for the process. On macOS this snapshot covers only
/// the calling thread. It does not consume any signal.
pub fn pending() -> Result<SignalSet> {
    raw::pending().map(SignalSet::from_mask)
}

/// Atomically replaces the calling thread's mask for the duration of a
/// wait for a signal handler (`sigsuspend`). The system restores the
/// original mask on return. The usual `EINTR` means success here.
///
/// A handler for any unblocked signal may wake the thread. Check the
/// condition the handler records before waiting and after each wakeup.
pub fn suspend(set: &SignalSet) -> Result<()> {
    match raw::suspend(set.replacement()?) {
        Err(e) if e.kind() == ErrorKind::Interrupted => Ok(()),
        result => result,
    }
}

/// Waits for and consumes one signal in `set` on this thread (`sigwait`).
/// Returns its number without running its handler or changing the mask.
/// An ignored signal may be discarded before it becomes pending.
///
/// On macOS the system also checks other threads for pending signals in
/// `set`. A wait can thus consume a signal absent from this thread's
/// [`pending`] snapshot. Coordinate threads waiting on the same signals.
///
/// # Errors
///
/// [`ErrorKind::InvalidInput`] if the set is empty or any member is
/// unblocked on this thread. A handler for another signal can interrupt
/// the wait with [`ErrorKind::Interrupted`].
pub fn wait(set: &SignalSet) -> Result<i32> {
    set.check_wait()?;
    raw::wait(set.0)
}

/// Like [`wait`], returning `None` when the timeout expires
/// (`sigtimedwait`). A zero timeout checks once without sleeping.
#[cfg(any(target_os = "linux", target_os = "fullrust"))]
pub fn wait_timeout(set: &SignalSet, timeout: core::time::Duration) -> Result<Option<i32>> {
    set.check_wait()?;
    match raw::timed_wait(set.0, Some(timeout)) {
        Ok(signal) => Ok(Some(signal)),
        Err(e) if e.kind() == ErrorKind::WouldBlock => Ok(None),
        Err(e) => Err(e),
    }
}

/// Sends a signal to this thread. A blocked signal can be collected with
/// [`wait`]. An unblocked signal can stop or terminate the process.
///
/// Returns [`ErrorKind::InvalidInput`] for signal zero, unknown numbers
/// and Linux signals 32 to 34 reserved for the C library.
pub fn raise(signal: i32) -> Result<()> {
    if !raw::valid(signal) {
        return Err(ErrorKind::InvalidInput.into());
    }
    raw::raise_thread(signal)
}

/// What the system currently does on delivery of a signal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Disposition {
    /// The system's default action for this signal (`SIG_DFL`).
    Default,
    /// The process explicitly ignores the signal (`SIG_IGN`).
    Ignored,
    /// The process has installed a handler.
    Handler,
}

/// Queries the process-wide disposition of `signal` (`sigaction`).
/// Reports [`Disposition::Handler`] for a [`Signals`](crate::process::Signals)
/// subscription and for a handler left to discard signals by
/// [`ignore_signal`] or [`default_signal`] on macOS.
///
/// Returns [`ErrorKind::InvalidInput`] for signal zero, unknown numbers
/// and Linux signals 32 to 34 reserved for the C library.
pub fn disposition(signal: i32) -> Result<Disposition> {
    if !raw::valid(signal) {
        return Err(ErrorKind::InvalidInput.into());
    }
    raw::disposition(signal)
}

crate::macros::flags! {
    /// How the handler of [`set_signal_handler`] is run (`SA_*`).
    pub struct HandlerFlags: u32 {
        /// Restart interruptible system calls where possible after the
        /// handler returns (`SA_RESTART`). Some calls, such as
        /// `nanosleep`, still return [`ErrorKind::Interrupted`].
        const RESTART = 1;
        /// The handler runs on the alternate stack of the thread, if it
        /// has one (`SA_ONSTACK`), as a handler of `SIGSEGV` needs to
        /// run when the stack overflowed.
        const ON_STACK = 1 << 1;
        /// The signal is not blocked while its handler runs, so that the
        /// handler may be entered again (`SA_NODEFER`).
        const NO_DEFER = 1 << 2;
        /// The signal gets its default action back once the handler has
        /// been entered (`SA_RESETHAND`), handling the signal once.
        const RESET = 1 << 3;
    }
}

/// Installs a process-wide handler. The system calls it with the signal
/// number on whichever thread receives the signal. The signal is blocked
/// during the call unless [`HandlerFlags::NO_DEFER`] is set. To block
/// additional signals during the call use [`set_signal_handler_masked`].
///
/// [`default_signal`] and [`ignore_signal`] remove the handler. The old
/// action is lost. To receive notifications in ordinary code and restore
/// the previous action on drop, use [`Signals`](crate::process::Signals).
///
/// # Safety
///
/// The handler may interrupt any thread at any time. Use only operations
/// safe in a signal handler, such as atomics. Never allocate, lock, use
/// Rust thread-local storage, panic or unwind. Preserve `errno` across
/// calls that can change it. Ensure that other code, including the
/// runtime, can tolerate replacement of the previous action.
///
/// # Errors
///
/// [`ErrorKind::InvalidInput`] for an unknown signal, [`SIGKILL`],
/// [`SIGSTOP`] or Linux signals 32 to 34 reserved for the C library.
/// [`ErrorKind::ResourceBusy`] while a [`Signals`](crate::process::Signals)
/// listens for this signal.
pub unsafe fn set_signal_handler(
    signal: i32,
    handler: extern "C" fn(i32),
    flags: HandlerFlags,
) -> Result<()> {
    // SAFETY: the caller guarantees the handler can run on any thread.
    unsafe { set_signal_handler_masked(signal, handler, flags, &SignalSet::empty()) }
}

/// As [`set_signal_handler`], with additional signals blocked on the
/// receiving thread while the handler runs (`sa_mask`). The system
/// restores the previous mask when the handler returns.
///
/// # Safety
///
/// The safety requirements of [`set_signal_handler`] apply.
pub unsafe fn set_signal_handler_masked(
    signal: i32,
    handler: extern "C" fn(i32),
    flags: HandlerFlags,
    mask: &SignalSet,
) -> Result<()> {
    let mut sa_flags = 0;
    for (flag, sa) in [
        (HandlerFlags::RESTART, raw::HANDLER_RESTART),
        (HandlerFlags::ON_STACK, raw::HANDLER_ON_STACK),
        (HandlerFlags::NO_DEFER, raw::HANDLER_NO_DEFER),
        (HandlerFlags::RESET, raw::HANDLER_RESET),
    ] {
        if flags.contains(flag) {
            sa_flags |= sa;
        }
    }
    // SAFETY: the caller's contract.
    unsafe { raw::set_handler(signal, handler as *const () as usize, sa_flags, mask.0) }
}
