//! Waiting for sockets and handles to become ready.
//!
//! Two layers answer the same question — which of these sockets can be read
//! from or written to without waiting — at two scales:
//!
//! - [`poll`] is the simple one: the caller hands over a slice of
//!   [`PollEntry`] and gets it back with the answers. Nothing is registered
//!   and nothing is allocated; the cost of each call grows with the number
//!   of sockets.
//! - [`Poller`](self#the-poller) (with the `alloc` feature) scales to many
//!   sockets. Register each once with a token. `Poller::wait` returns the
//!   tokens of those that are ready, at a cost that does not depend on how
//!   many are registered. Another thread can call `Poller::wake`, and
//!   the same wait reports the other things an event
//!   loop sleeps on: [timers](self#timers), [signals, and child processes
//!   that exit](self#signals-and-child-processes).
//!
//! | System | [`poll`] | `Poller` |
//! |---|---|---|
//! | Linux | `ppoll` | `epoll`, `eventfd`, `timerfd` |
//! | macOS | `poll` | `kqueue` |
//! | Windows | `WSAPoll` | an I/O completion port, with `IOCTL_AFD_POLL` for sockets and wait completion packets for timers and handles |
//! | WASI | `poll_oneoff` | `poll_oneoff` |
//!
//! Both report *readiness*, not completion: the caller then makes the call
//! itself, on a socket in [non-blocking mode](crate::net::set_nonblocking).
//!
//! ```no_run
//! use core::time::Duration;
//! use oscall::event::{self, Interest, PollEntry};
//! use oscall::net::{self, Family, Protocol, Type};
//!
//! # fn main() -> oscall::Result<()> {
//! let socket = net::socket(Family::Ipv4, Type::Datagram, Protocol::Default)?;
//! let mut entries = [PollEntry::new(&socket, Interest::READABLE)];
//! if event::poll(&mut entries, Some(Duration::from_secs(1)))? == 0 {
//!     // Nothing arrived within a second.
//! } else if entries[0].readiness().is_readable() {
//!     // `net::recv` will not wait.
//! }
//! # Ok(())
//! # }
//! ```
//!
//! # Readiness is a hint
//!
//! An answer describes the socket at some moment before the call returned.
//! By the time the caller acts on it another thread may have taken the
//! data, or the system may have dropped it (a datagram with a bad checksum):
//! the operation can still fail with
//! [`WouldBlock`](crate::ErrorKind::WouldBlock), which is not an error but
//! the cue to wait again. Use non-blocking sockets with this module.
//!
//! # What the flags mean on each system
//!
//! [`Readiness`] has the conditions; the systems do not agree on which of
//! them accompany an event, and oscall reports what the system says rather
//! than guess. What holds everywhere is the rule
//! [`Readiness::is_readable`] and [`Readiness::is_writable`] encode: **when
//! the peer has closed, or an error is pending, the operation will not wait
//! either** — it returns the end of the stream or the error. Code that
//! tests those two predicates, attempts the operation and treats
//! `WouldBlock` as "not yet" is portable. In detail:
//!
//! | Condition | Linux | macOS | Windows |
//! |---|---|---|---|
//! | data, or a connection to accept | `READABLE` | `READABLE` | `READABLE` |
//! | room to send; connect succeeded | `WRITABLE` | `WRITABLE` | `WRITABLE` |
//! | peer shut down its sending side (FIN) | `READABLE`, `READ_CLOSED` | [`poll`]: `READABLE`, `HANGUP`; `Poller`: `READABLE`, `READ_CLOSED` | [`poll`]: `HANGUP`, with `READABLE` at the system's discretion; `Poller`: `READABLE`, `READ_CLOSED` |
//! | both directions closed, or reset by the peer | `READABLE`, `READ_CLOSED`, `HANGUP`, and `ERROR` for a reset | as above, and `HANGUP` (with `ERROR` for a reset) if writing was asked for | `HANGUP` |
//! | non-blocking connect failed | `ERROR`, `HANGUP`, with `READABLE` and `WRITABLE` | `HANGUP` ([`poll`]), `WRITABLE`, `HANGUP`, `ERROR` (`Poller`) | `ERROR`, `HANGUP` |
//!
//! `ERROR`, `HANGUP` and `INVALID` are reported whatever the interest was,
//! except on macOS, where the `Poller` only learns of them through the
//! directions it was asked to watch. After a failed connect,
//! [`net::take_error`](crate::net::take_error) has the reason.
//!
//! Windows before version 2004 (2020) does not report a failed connect to
//! [`poll`] at all (a defect of `WSAPoll` since fixed); the `Poller` is
//! not affected.
//!
//! # The poller
//!
#![cfg_attr(
    feature = "alloc",
    doc = "Use [`Poller`] to register sockets and [`Poller::wait`] to collect events.\n"
)]
//! A `Poller` keeps the set of sockets in the system, so that a wait does
//! not have to describe it again. Each registration has a *token*, any
//! number the caller likes (an index, a pointer), which is what events
//! carry; an [`Interest`]; and a `Mode`:
//!
//! - `Mode::LEVEL`: the socket is reported by every wait for as long as
//!   it is ready, like [`poll`] does.
//! - `Mode::ONESHOT`: the socket is reported once, and then not again
//!   until `Poller::modify` re-arms it. This is the mode for several
//!   threads waiting on one poller: a socket is given to one of them only.
//!
//! ```no_run
//! # #[cfg(feature = "alloc")]
//! # fn main() -> oscall::Result<()> {
//! use oscall::event::{Event, Interest, Mode, Poller};
//! use oscall::net::{self, Family, Protocol, Type};
//!
//! let socket = net::socket(Family::Ipv4, Type::Datagram, Protocol::Default)?;
//! net::set_nonblocking(&socket, true)?;
//!
//! let poller = Poller::new()?;
//! poller.register(&socket, 7, Interest::READABLE, Mode::LEVEL)?;
//! let mut events = [Event::EMPTY; 16];
//! loop {
//!     let count = poller.wait(&mut events, None)?;
//!     for event in &events[..count] {
//!         if event.is_wake() {
//!             // Another thread called `poller.wake()`.
//!             return Ok(());
//!         }
//!         assert_eq!(event.token(), 7);
//!         // `net::recv(&socket, ...)` until it fails with `WouldBlock`.
//!     }
//! }
//! # }
//! # #[cfg(not(feature = "alloc"))]
//! # fn main() {}
//! ```
//!
//! The rules that keep a program portable:
//!
//! - **A socket is registered once**, and the poller keeps count the same
//!   way everywhere: registering a socket that is registered already fails
//!   with [`AlreadyExists`](ErrorKind::AlreadyExists); modifying or
//!   deregistering one that is not fails with
//!   [`NotFound`](ErrorKind::NotFound).
//! - **Deregister a socket before closing it**, on every system. A
//!   registration is kept under the socket's number, which the system gives
//!   to the next socket once this one is closed. Breaking the rule is never
//!   unsound, but what follows differs:
//!   - Linux forgets the registration when the socket is closed, unless a
//!     duplicate of it is open somewhere (also in a child process): then
//!     events keep coming with its token, and nothing can remove the
//!     registration but closing the duplicates.
//!   - macOS stops reporting the socket, but the poller still counts its
//!     number as registered: registering the socket that gets the number
//!     next fails with `AlreadyExists`, until that number is deregistered.
//!   - Windows drops the registration if it was watching the socket at that
//!     moment (which it is between a wait and the socket's next event), and
//!     otherwise behaves like macOS; a wait in between may also report the
//!     new socket of that number under the old token.
//!   - WASI finds the closed descriptor at the next wait, which fails or
//!     reports [`ERROR`](Readiness::ERROR) for its token, as the host
//!     chooses, until it is deregistered.
//!
//!   Where a stale registration is in the way, deregistering the number
//!   (through whatever socket has it now) removes it.
//! - **Expect events that are no longer true**, as said above, and all the
//!   more on Windows, where readiness is learnt from operations that
//!   complete in the background: an event can describe the socket as it was
//!   before the caller's last read.
//! - **A socket that is ready in both directions** is one event with both
//!   flags on Linux and Windows, and may be two events with the same token
//!   on macOS, where each direction is a filter of its own with its own
//!   event. (They are not merged: an event is the system's structure,
//!   filled by the system, and finding the pairs would cost every wait a
//!   search of its buffer. A one-shot registration is the
//!   exception that is made: it reports once.) Accumulate the flags by
//!   token.
//!
//! # Timers
//!
//! Each timer has its own token. `Poller::register_timer` takes a `Timer`
//! that specifies the first expiry, as a delay or a time on the monotonic
//! clock, and optionally a repeat interval. `Poller::wait` reports the
//! token and the number of expirations since the last report.
//! `Poller::modify_timer` reschedules a timer even after it has expired.
//! `Poller::deregister_timer` cancels it.
#![cfg_attr(
    feature = "alloc",
    doc = "See [`Timer`], [`Event::is_timer`] and [`Event::expirations`]."
)]
//!
//! ```no_run
//! # #[cfg(feature = "alloc")]
//! # fn main() -> oscall::Result<()> {
//! use core::time::Duration;
//! use oscall::event::{Event, Poller, Timer};
//!
//! let poller = Poller::new()?;
//! poller.register_timer(1, Timer::after(Duration::from_millis(250)))?;
//! poller.register_timer(2, Timer::every(Duration::from_secs(1)))?;
//! let mut events = [Event::EMPTY; 16];
//! loop {
//!     let count = poller.wait(&mut events, None)?;
//!     for event in &events[..count] {
//!         if event.is_timer() && event.token() == 2 {
//!             // A second has passed, `event.expirations()` times.
//!         }
//!     }
//! }
//! # }
//! # #[cfg(not(feature = "alloc"))]
//! # fn main() {}
//! ```
//!
//! The timers of a poller are a queue in memory, the same on every system,
//! and the system is asked for one timer, armed for the earliest deadline:
//! a `timerfd` on Linux, an `EVFILT_TIMER` on macOS, a high-resolution
//! waitable timer on Windows, the timeout of `poll_oneoff` on WASI. A
//! thousand timers cost no more of the system than one. They are measured
//! on the clock [`Clock::Monotonic`](crate::time::Clock::Monotonic) reads,
//! never expire early, and expire as late as the system is at waking a
//! thread. They work with several threads waiting: an expiry goes to one of
//! them. On WASI, where nothing else can wake the one thread, timers are
//! what a wait with nothing registered and no timeout waits for.
//!
//! # Signals and child processes
//!
//! - `Poller::register_signals` takes a
//!   [`process::Signals`](crate::process::Signals): an event with its token
//!   comes each time a signal of the set (on Windows, a console control
//!   event) is delivered, and tells to call
//!   [`try_next`](crate::process::Signals::try_next) until it returns
//!   `None`.
//! - `Poller::register_child` takes a `process::Child`. One event with
//!   its token comes when the child has exited. `Child::try_wait` then
//!   returns its status.
//!
//! Both events have [`READABLE`](Readiness::READABLE) for their readiness,
//! and both registrations follow the rules of the sockets: registered once
//! (`AlreadyExists`), deregistered only if registered (`NotFound`), and
//! **deregistered before the `Signals` or the `Child` is dropped**. What a
//! registration left behind does is what a closed socket's does, never
//! unsound: it stays in the way of the object that next gets the same
//! handle (Linux: the system forgets it by itself, unless the descriptor
//! was duplicated), and reports nothing.
//!
//! On Linux a `Signals` and a `Child` are descriptors in the `epoll`, and
//! on macOS a `Signals` is one in the `kqueue` and a `Child` an
//! `EVFILT_PROC` filter on its process identifier. On Windows the handler
//! of console control events posts to the completion port of the pollers
//! that registered the `Signals`, and the process handle of a `Child` is
//! waited for by a *wait completion packet*, the mechanism with which
//! `windows::register` makes any waitable handle an event source there.
//! WebAssembly has neither signals nor processes.
//!
//! # Files and directories
//!
//! On macOS a `Poller` is also told what happens to files and directories:
//! see `macos` (kqueue's `EVFILT_VNODE`), which says what such events tell
//! and what they do not. On Linux, `fs::linux::inotify` makes a handle
//! that is registered as any other (`unix::register`).
//!
//! # Not here
//!
//! Out-of-band data is future work. Completion-based I/O, where the
//! system does the operation and tells when it is done, is not portable
//! and is each system's own: `io::linux` (io_uring) and `io::windows`
//! (overlapped I/O and completion ports). Pipes are event sources on
//! Linux, macOS and WASI (`unix`) and cannot be on Windows: an anonymous
//! pipe has no readiness to ask for, and no handle that is signaled when
//! there is something to read. (`io::windows::pipe` makes a pipe whose
//! reads and writes complete on a port instead.)
//!
//! # WebAssembly
//!
//! WASI has `poll_oneoff`, and both layers work on the descriptors a
//! program has (it cannot create a socket: see [`net`](crate::net)); the
//! conditions are `READABLE`, `WRITABLE` and `HANGUP`. A `Poller` there
//! is a table of registrations given to `poll_oneoff` by each wait. Without
//! WASI every function fails with
//! [`Unsupported`](crate::ErrorKind::Unsupported). Timers work on WASI;
//! signals and child processes do not exist, and cannot be registered: no
//! [`Signals`](crate::process::Signals) and no
//! `Child` can be made to begin with.
//!
//! What `poll_oneoff` answers is up to the host, and oscall reports it as
//! it is: one call is one `poll_oneoff`. An entry watched for both
//! directions is two subscriptions, whose answers are merged; hosts differ
//! in what they answer, as observed on regular files, the only descriptors
//! the tests can open:
//!
//! - **wasmtime answers what is ready at once, not everything that is
//!   ready.** It learns that a file is readable from a read it starts in
//!   the background, and that it is writable immediately. An entry for
//!   both directions is therefore answered `WRITABLE` alone, every time;
//!   and of many readable entries a call reports a few.
//! - **wasmtime does not find a file readable with a zero timeout**: the
//!   timeout is over before the background read is. With any other timeout,
//!   or none, the file is reported. A loop that only ever polls with a zero
//!   timeout can thus never see it; `Poller::wait` is affected alike, and
//!   in particular the wait that returns a wake-up (which
//!   collects what else is ready with a zero timeout) leaves such a
//!   descriptor to the next wait.
//! - **Node's WASI refuses to poll a regular file**
//!   ([`PermissionDenied`](crate::ErrorKind::PermissionDenied)), and says
//!   nothing of a descriptor that is not open, where wasmtime fails the
//!   call with [`BadHandle`](crate::ErrorKind::BadHandle).
//!
//! So on WASI, more than elsewhere: an entry that is not reported is not
//! proven unready, and a wait that has time is the one to trust.

use core::fmt;
use core::marker::PhantomData;
use core::time::Duration;

use crate::macros::flags;
use crate::net::{AsSocket, BorrowedSocket};
use crate::{ErrorKind, Result, sys};

#[cfg(feature = "alloc")]
#[allow(dead_code)] // not where there is no system, and no poller
pub(crate) mod timers;

flags! {
    /// What to wait for on a socket.
    pub struct Interest: u32 {
        /// The socket has something to read: data, the end of the stream,
        /// or, for a listener, a connection to accept.
        const READABLE = 1;
        /// The socket has room to send, or its non-blocking connect is
        /// over.
        const WRITABLE = 2;
    }
}

flags! {
    /// What is true of a socket: the answer to an [`Interest`].
    ///
    /// The [module documentation](self#what-the-flags-mean-on-each-system)
    /// says which flags each system sets in each situation. Portable code
    /// tests [`is_readable`](Self::is_readable) and
    /// [`is_writable`](Self::is_writable) and lets the operation itself
    /// report an end of stream or an error.
    pub struct Readiness: u32 {
        /// Reading will not wait: there is data, a connection to accept, or
        /// the end of the stream.
        const READABLE = 1;
        /// Sending will not wait: there is room, or the non-blocking connect
        /// succeeded.
        const WRITABLE = 2;
        /// An error is pending on the socket;
        /// [`take_error`](crate::net::take_error) returns it. For a pipe
        /// (see `unix`): the reading end is closed.
        const ERROR = 4;
        /// The connection is gone: closed in both directions, reset, or
        /// never established. For a pipe (see `unix`): the writing end is
        /// closed.
        const HANGUP = 8;
        /// The peer has shut down its sending side: once the data already
        /// received is read, reading returns the end of the stream. Sending
        /// may still be possible.
        const READ_CLOSED = 16;
        /// The entry given to [`poll`] is not an open socket. A `Poller`
        /// never reports it: registering such a socket fails.
        const INVALID = 32;
    }
}

impl Readiness {
    /// Whether an attempt to read will not wait: there is something to
    /// read, the peer has closed, or an error or a hang-up is pending and
    /// the attempt will report it.
    #[inline]
    pub const fn is_readable(self) -> bool {
        self.0 & (Self::READABLE.0 | Self::READ_CLOSED.0 | Self::HANGUP.0 | Self::ERROR.0) != 0
    }

    /// Whether an attempt to send will not wait: there is room, or an error
    /// or a hang-up is pending and the attempt will report it. This is also
    /// the sign that a non-blocking connect is over, one way or the other.
    ///
    /// On macOS [`poll`] cannot tell a peer that only shut down its sending
    /// side from a connection that is gone, and this is then `true` whether
    /// or not there is room to send.
    #[inline]
    pub const fn is_writable(self) -> bool {
        self.0 & (Self::WRITABLE.0 | Self::HANGUP.0 | Self::ERROR.0) != 0
    }

    #[inline]
    #[allow(dead_code)] // not every backend builds one from bits
    pub(crate) const fn from_bits(bits: u32) -> Self {
        Self(bits)
    }
}

// ---------------------------------------------------------------------------
// Stateless polling
// ---------------------------------------------------------------------------

/// A socket to watch with [`poll`], what to watch it for, and, after the
/// call, what was found.
///
/// It borrows the socket: the socket cannot be closed while an entry names
/// it. An entry is the system's own `pollfd` (WASI aside), so a slice of
/// them goes to the system as it is.
#[derive(Clone, Copy)]
#[repr(transparent)]
pub struct PollEntry<'a>(sys::event::PollFd, PhantomData<BorrowedSocket<'a>>);

impl<'a> PollEntry<'a> {
    /// An entry that watches `socket` for `interest`, with no readiness yet.
    ///
    /// The interest must not be empty: [`poll`] fails with
    /// [`InvalidInput`](ErrorKind::InvalidInput) otherwise.
    #[inline]
    pub fn new<S: AsSocket + ?Sized>(socket: &'a S, interest: Interest) -> Self {
        Self(
            sys::event::PollFd::new(socket.as_socket().as_raw(), interest),
            PhantomData,
        )
    }

    /// The socket of the entry.
    #[inline]
    pub fn socket(&self) -> BorrowedSocket<'a> {
        // SAFETY: the entry borrows the socket for 'a.
        unsafe { BorrowedSocket::borrow_raw(self.0.raw()) }
    }

    /// What the entry watches the socket for.
    #[inline]
    pub fn interest(&self) -> Interest {
        self.0.interest()
    }

    /// Changes what the entry watches the socket for, and forgets the
    /// readiness found by an earlier call.
    #[inline]
    pub fn set_interest(&mut self, interest: Interest) {
        self.0 = sys::event::PollFd::new(self.0.raw(), interest);
    }

    /// What the last [`poll`] this entry went through found: empty if the
    /// socket was not ready, if that call failed, or before any call.
    #[inline]
    pub fn readiness(&self) -> Readiness {
        self.0.readiness()
    }
}

impl fmt::Debug for PollEntry<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PollEntry")
            .field("socket", &self.0.raw())
            .field("interest", &self.interest())
            .field("readiness", &self.readiness())
            .finish()
    }
}

/// Waits until one of `entries` is ready or `timeout` passes, and returns
/// how many entries are ready: those whose
/// [`readiness`](PollEntry::readiness) is not empty. Zero means the timeout
/// passed.
///
/// Each entry is told everything that is true of its socket among what it
/// asked for; [`ERROR`](Readiness::ERROR), [`HANGUP`](Readiness::HANGUP) and
/// [`INVALID`](Readiness::INVALID) are told whether asked for or not. The
/// answer is the state of the sockets at the time of the call: nothing is
/// consumed, and a socket that is still readable is reported again by the
/// next call (*level-triggered*).
///
/// `timeout` is measured on the clock
/// [`Clock::Monotonic`](crate::time::Clock::Monotonic) reads, and never
/// ends early. `None` waits for as long as it takes, a zero timeout only
/// looks. A timeout longer than the system can count is never cut short and
/// reported as passed: it is waited for in pieces (Windows, WASI) or
/// becomes no timeout at all (Linux beyond 292 years, macOS beyond 24
/// days), which no caller can tell apart. With no entries the call sleeps
/// for the timeout; with no entries
/// and no timeout it would never return, and fails with
/// [`InvalidInput`](ErrorKind::InvalidInput).
///
/// On Linux and macOS a signal handler that runs in the thread ends the
/// wait with [`Interrupted`](ErrorKind::Interrupted).
///
/// Linux: `ppoll`. macOS: `poll`, which counts in milliseconds (rounded up
/// here). Windows: `WSAPoll`, called again for what is left when it
/// gives up before the timeout (it counts in timer ticks). WASI:
/// `poll_oneoff`, likewise; without the `alloc` feature it takes at most 64
/// subscriptions there (one for each direction of each entry, one for the
/// timeout), and fails with [`Unsupported`](ErrorKind::Unsupported) beyond.
///
/// Name a socket in one entry only: macOS answers one of the entries of a
/// socket and counts it once.
///
/// Only sockets can be polled portably: Windows has nothing of the kind for
/// other handles. See `unix` for the systems that do.
///
/// Fails with [`Unsupported`](ErrorKind::Unsupported) on WebAssembly without
/// WASI.
pub fn poll(entries: &mut [PollEntry<'_>], timeout: Option<Duration>) -> Result<usize> {
    if entries.is_empty() && timeout.is_none() {
        return Err(ErrorKind::InvalidInput.into());
    }
    if entries.iter().any(|entry| entry.interest().is_empty()) {
        return Err(ErrorKind::InvalidInput.into());
    }
    // SAFETY: `PollEntry` is a transparent wrapper of `PollFd`.
    let fds = unsafe {
        core::slice::from_raw_parts_mut(
            entries.as_mut_ptr().cast::<sys::event::PollFd>(),
            entries.len(),
        )
    };
    let result = sys::event::poll(fds, timeout);
    if result.is_err() {
        // Whatever an earlier call found is no longer true.
        fds.iter_mut().for_each(sys::event::PollFd::clear);
    }
    result
}

// ---------------------------------------------------------------------------
// The poller
// ---------------------------------------------------------------------------

/// The token of the event that reports a [`Poller::wake`]: no registration
/// can have it.
#[cfg(feature = "alloc")]
pub(crate) const WAKE_TOKEN: usize = usize::MAX;

/// When a registration of a [`Poller`] reports its socket.
#[cfg(feature = "alloc")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Mode(ModeKind);

#[cfg(feature = "alloc")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum ModeKind {
    Level,
    OneShot,
    /// Not on every system: see [`unix::EDGE`].
    #[allow(dead_code)]
    Edge,
}

#[cfg(feature = "alloc")]
impl Mode {
    /// *Level-triggered*: every [`wait`](Poller::wait) reports the socket
    /// for as long as it is ready. A reader that leaves data unread is told
    /// of it again.
    pub const LEVEL: Self = Self(ModeKind::Level);

    /// *One-shot*: once an event has reported the socket, the registration
    /// is disarmed and reports nothing, until [`Poller::modify`] arms it
    /// again (with the same or another token and interest). The socket
    /// stays registered meanwhile.
    ///
    /// When the socket is ready in both directions at once the one event
    /// tells both on Linux and Windows, and one of them on macOS: in all
    /// cases there is one event for each arming, so that of several threads
    /// that wait on the same poller only one is given the socket.
    pub const ONESHOT: Self = Self(ModeKind::OneShot);

    #[inline]
    pub(crate) const fn kind(self) -> ModeKind {
        self.0
    }
}

/// When a [timer](self#timers) of a [`Poller`] expires: once, or again and
/// again.
///
/// ```
/// use core::time::Duration;
/// use oscall::event::Timer;
///
/// // Once, in 100 ms.
/// let once = Timer::after(Duration::from_millis(100));
/// // Every second, the first time in a second.
/// let tick = Timer::every(Duration::from_secs(1));
/// // Every second, the first time now.
/// let now_and_then = Timer::after(Duration::ZERO).repeating(Duration::from_secs(1));
/// # let _ = (once, tick, now_and_then);
/// ```
#[cfg(feature = "alloc")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Timer {
    pub(crate) start: TimerStart,
    pub(crate) interval: Option<Duration>,
}

#[cfg(feature = "alloc")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum TimerStart {
    After(Duration),
    At(Duration),
}

#[cfg(feature = "alloc")]
impl Timer {
    /// A timer that expires once, `delay` after it is registered (or
    /// modified). With no delay it expires at once: the next wait reports
    /// it.
    ///
    /// A delay beyond what the clock counts in nanoseconds on 64 bits (584
    /// years from its origin) never ends.
    #[inline]
    pub const fn after(delay: Duration) -> Self {
        Self {
            start: TimerStart::After(delay),
            interval: None,
        }
    }

    /// A timer that expires once, when
    /// [`Clock::Monotonic`](crate::time::Clock::Monotonic) reads `deadline`
    /// or more; at once if it already does.
    #[inline]
    pub const fn at(deadline: Duration) -> Self {
        Self {
            start: TimerStart::At(deadline),
            interval: None,
        }
    }

    /// A periodic timer: it expires `interval` after it is registered, and
    /// from then on every `interval`. The same as
    /// `Timer::after(interval).repeating(interval)`.
    #[inline]
    pub const fn every(interval: Duration) -> Self {
        Self::after(interval).repeating(interval)
    }

    /// Makes the timer periodic: after its first expiry it expires again
    /// every `interval`, counted from the time the first one was due, not
    /// from the time it was reported. The schedule does not drift.
    ///
    /// A periodic timer is in one event at a time. If it is due again
    /// before a wait has reported it, the event says
    /// [how many times](Event::expirations) it expired, and the timer goes
    /// on from there.
    ///
    /// The interval must not be zero: registering the timer fails with
    /// [`InvalidInput`](ErrorKind::InvalidInput).
    #[inline]
    pub const fn repeating(mut self, interval: Duration) -> Self {
        self.interval = Some(interval);
        self
    }
}

/// What a [`Poller`] reports: a registered socket that is ready, named by
/// its token; a [timer](self#timers) that expired; a signal or a child
/// process to [look at](self#signals-and-child-processes); or a
/// [wake-up](Poller::wake).
///
/// It is the system's own structure (`epoll_event`, `kevent`): a slice of
/// them is filled by the system directly.
#[cfg(feature = "alloc")]
#[derive(Clone, Copy)]
#[repr(transparent)]
pub struct Event(sys::event::RawEvent);

#[cfg(feature = "alloc")]
impl Event {
    /// An event that says nothing, to make the buffer [`Poller::wait`]
    /// fills.
    pub const EMPTY: Self = Self(sys::event::RawEvent::EMPTY);

    /// The token the socket, the timer, the signals or the child was
    /// registered with. For a wake-up: `usize::MAX`, which no registration
    /// can have.
    #[inline]
    pub fn token(&self) -> usize {
        if self.is_wake() {
            WAKE_TOKEN
        } else {
            self.0.token()
        }
    }

    /// What is true of the socket; empty for a wake-up and for a timer.
    /// For signals, for a child process and for a file watched by
    /// `macos::register_vnode` it [is readable](Readiness::is_readable).
    ///
    /// See the [module documentation](self#what-the-flags-mean-on-each-system)
    /// for the flags each system sets.
    #[inline]
    pub fn readiness(&self) -> Readiness {
        if self.is_wake() || self.is_timer() {
            Readiness::empty()
        } else {
            self.0.readiness()
        }
    }

    /// Whether this event reports that a [timer](self#timers) expired: the
    /// one registered with [`token`](Self::token). Timers and sockets are
    /// counted apart, and may have the same tokens: this is what tells
    /// them from one another.
    #[inline]
    pub fn is_timer(&self) -> bool {
        !self.is_wake() && self.0.is_timer()
    }

    /// For a timer, how many times it expired since it was last reported:
    /// 1, or more for a [periodic](Timer::repeating) timer whose interval
    /// passed more than once before a wait collected it. 0 for an event
    /// that is not a timer's.
    ///
    /// Linux counts up to 2³¹ - 1 in an event.
    #[inline]
    pub fn expirations(&self) -> u64 {
        if self.is_timer() {
            self.0.expirations()
        } else {
            0
        }
    }

    /// Whether this event is not about a socket, but reports that
    /// [`Poller::wake`] was called.
    #[inline]
    pub fn is_wake(&self) -> bool {
        self.0.is_wake()
    }
}

#[cfg(feature = "alloc")]
impl Default for Event {
    fn default() -> Self {
        Self::EMPTY
    }
}

#[cfg(feature = "alloc")]
impl fmt::Debug for Event {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_wake() {
            f.write_str("Event(wake)")
        } else if self.is_timer() {
            f.debug_struct("Event")
                .field("token", &self.token())
                .field("timer", &self.expirations())
                .finish()
        } else {
            #[cfg(target_os = "macos")]
            if self.0.vnode().is_some() {
                return f
                    .debug_struct("Event")
                    .field("token", &self.token())
                    .field("vnode", &macos::vnode(self))
                    .finish();
            }
            f.debug_struct("Event")
                .field("token", &self.token())
                .field("readiness", &self.readiness())
                .finish()
        }
    }
}

/// A set of registered sockets, timers, signals and child processes, and
/// the means to wait for any of them.
///
/// See the [module documentation](self#the-poller) for an example and for
/// the rules of portable use. A poller is `Send` and `Sync`: every method
/// takes `&self`, and threads may register, modify, deregister, wake and
/// wait at the same time. The sockets are not borrowed: nothing is done to
/// a socket after the call that names it, but it must be deregistered before
/// it is closed.
///
/// Dropping a poller forgets every registration and every timer; the
/// sockets are untouched.
///
/// It needs the `alloc` feature on every system, because Windows and WASI
/// (and macOS, for one case) keep the registrations in memory of their own,
/// as every system does the timers. Linux allocates nothing for sockets.
#[cfg(feature = "alloc")]
pub struct Poller(sys::event::Poller);

#[cfg(feature = "alloc")]
fn check_registration(token: usize, interest: Interest) -> Result<()> {
    if token == WAKE_TOKEN || interest.is_empty() {
        return Err(ErrorKind::InvalidInput.into());
    }
    Ok(())
}

#[cfg(feature = "alloc")]
impl Poller {
    /// Creates a poller with no registration.
    ///
    /// Linux: `epoll_create1` and an `eventfd` for [`wake`](Self::wake),
    /// both close-on-exec; the first timer adds a `timerfd`. macOS:
    /// `kqueue`, close-on-exec. Windows: an I/O completion port; the first
    /// timer adds a waitable timer. WASI: nothing but memory.
    ///
    /// Fails with [`Unsupported`](ErrorKind::Unsupported) on WebAssembly
    /// without WASI.
    pub fn new() -> Result<Self> {
        sys::event::Poller::new().map(Self)
    }

    /// Registers `socket`: from now on [`wait`](Self::wait) reports it,
    /// with `token`, when it is ready for `interest`, as `mode` says.
    ///
    /// `token` is any value but `usize::MAX`, and need not be unique.
    /// `interest` must not be empty. Either mistake fails with
    /// [`InvalidInput`](ErrorKind::InvalidInput).
    /// [`ERROR`](Readiness::ERROR) and [`HANGUP`](Readiness::HANGUP) are
    /// reported whatever the interest (macOS: in the directions of the
    /// interest).
    ///
    /// A thread that is waiting takes the registration into account at
    /// once.
    ///
    /// Fails with [`AlreadyExists`](ErrorKind::AlreadyExists) if the socket
    /// is registered with this poller already: use [`modify`](Self::modify).
    /// (That is said of the socket's number: see the
    /// [module documentation](self#the-poller) for a socket closed while
    /// registered.)
    ///
    /// Linux: `epoll_ctl(EPOLL_CTL_ADD)`. macOS: `kevent(EV_ADD)`, one
    /// filter for each direction. Windows: the socket's base handle is
    /// found (`SIO_BASE_HANDLE`) and an `IOCTL_AFD_POLL` is started on it,
    /// by this call if a thread is waiting and by the next wait otherwise.
    /// On WASI the socket is only looked at by [`wait`](Self::wait), which
    /// is where a descriptor that is not open is found out.
    pub fn register<S: AsSocket + ?Sized>(
        &self,
        socket: &S,
        token: usize,
        interest: Interest,
        mode: Mode,
    ) -> Result<()> {
        check_registration(token, interest)?;
        self.0
            .register(socket.as_socket().as_raw(), token, interest, mode.kind())
    }

    /// Replaces the token, the interest and the mode of a registered
    /// socket, and arms the registration again if it was
    /// [one-shot](Mode::ONESHOT) and had fired.
    ///
    /// The arguments are those of [`register`](Self::register). A socket
    /// that is ready for the new interest is reported by the next wait,
    /// whether or not it was reported before.
    ///
    /// Fails with [`NotFound`](ErrorKind::NotFound) if the socket is not
    /// registered.
    pub fn modify<S: AsSocket + ?Sized>(
        &self,
        socket: &S,
        token: usize,
        interest: Interest,
        mode: Mode,
    ) -> Result<()> {
        check_registration(token, interest)?;
        self.0
            .modify(socket.as_socket().as_raw(), token, interest, mode.kind())
    }

    /// Removes the registration of `socket`.
    ///
    /// No wait that starts after this call reports the socket. A wait that
    /// is running in another thread may still do.
    ///
    /// Fails with [`NotFound`](ErrorKind::NotFound) if the socket is not
    /// registered.
    pub fn deregister<S: AsSocket + ?Sized>(&self, socket: &S) -> Result<()> {
        self.0.deregister(socket.as_socket().as_raw())
    }

    /// Waits until a registered socket is ready, a timer expires, a
    /// registered [`Signals`](crate::process::Signals) or
    /// [`Child`](crate::process::Child) has something to tell, the poller
    /// is [woken](Self::wake) or `timeout` passes. The events are written at
    /// the start of `events` and their count is returned: zero means the
    /// timeout passed.
    ///
    /// At most `events.len()` events are returned; what did not fit is
    /// returned by the next call. An empty buffer fails with
    /// [`InvalidInput`](ErrorKind::InvalidInput).
    ///
    /// `timeout` is measured on the clock
    /// [`Clock::Monotonic`](crate::time::Clock::Monotonic) reads, and never
    /// ends early. `None` waits for as long as it takes; a zero timeout only
    /// collects what is ready. Linux counts in milliseconds (rounded up
    /// here). A timeout longer than the system can count is never cut short
    /// and reported as passed: it is waited for in pieces (Windows, beyond
    /// 49 days; WASI) or becomes no timeout at all (Linux beyond 24 days,
    /// macOS beyond 136 years). Only [`wake`](Self::wake) or an event ends
    /// such a wait.
    ///
    /// Several threads may wait on the same poller. Each event goes to one
    /// of them, but a [level-triggered](Mode::LEVEL) socket that stays
    /// ready is reported to every thread that asks: give such threads
    /// [one-shot](Mode::ONESHOT) registrations.
    ///
    /// On Linux and macOS a signal handler that runs in the thread ends the
    /// wait with [`Interrupted`](ErrorKind::Interrupted).
    ///
    /// Linux: `epoll_pwait`. macOS: `kevent`. Windows:
    /// `GetQueuedCompletionStatusEx`, after starting the `IOCTL_AFD_POLL`
    /// operations that registrations and earlier events left to start, and
    /// again for as long as the completions it collects are not events to
    /// report. WASI: `poll_oneoff`; with nothing registered, no timer and
    /// no timeout the wait could never end, and fails with
    /// [`Deadlock`](ErrorKind::Deadlock).
    ///
    /// On every system the wait is made again, for the time that is left,
    /// when what ended it turns out not to be an event: the poller's own
    /// timer firing for a timer that was cancelled or moved meanwhile, a
    /// wake-up another thread has reported. When timers expire, the clock
    /// is read and the system's timer armed again (`timerfd_settime`,
    /// `kevent`, `SetWaitableTimer`) before the wait returns.
    pub fn wait(&self, events: &mut [Event], timeout: Option<Duration>) -> Result<usize> {
        if events.is_empty() {
            return Err(ErrorKind::InvalidInput.into());
        }
        // SAFETY: `Event` is a transparent wrapper of `RawEvent`.
        let raw = unsafe {
            core::slice::from_raw_parts_mut(
                events.as_mut_ptr().cast::<sys::event::RawEvent>(),
                events.len(),
            )
        };
        self.0.wait(raw, timeout)
    }

    /// Makes a [`wait`](Self::wait) return an event that
    /// [is a wake-up](Event::is_wake): the wait a thread is in now, or, if
    /// none is, the next one to start.
    ///
    /// A wake-up is not lost and not counted: it stays pending until a wait
    /// reports it, and several calls before that are reported once. With
    /// several threads waiting, one of them is woken.
    ///
    /// This is the one thing another thread can do to interrupt a wait, for
    /// instance to hand the waiting thread work that is not a socket's. It
    /// is safe to call from any thread, as often as wanted.
    ///
    /// Linux: a write to the `eventfd`. macOS: `kevent(EVFILT_USER,
    /// NOTE_TRIGGER)`. Windows: `PostQueuedCompletionStatus`. On WASI, where
    /// there is no other thread, it marks the poller so that the next wait
    /// returns the wake-up at once.
    pub fn wake(&self) -> Result<()> {
        self.0.wake()
    }

    /// Adds a [timer](self#timers): from now on [`wait`](Self::wait)
    /// reports, with `token`, an event that [is a timer's](Event::is_timer)
    /// when `timer` says.
    ///
    /// A timer is named by its token, which is any value but `usize::MAX`
    /// and belongs to one timer of the poller at a time. Timers and
    /// sockets are counted apart: a timer may have the token of a socket.
    ///
    /// A one-shot timer that has expired stays registered and reports
    /// nothing more, until [`modify_timer`](Self::modify_timer) gives it
    /// another schedule or [`deregister_timer`](Self::deregister_timer)
    /// removes it. A thread that is waiting takes the timer into account
    /// at once.
    ///
    /// Fails with [`AlreadyExists`](ErrorKind::AlreadyExists) if the poller
    /// has a timer of that token already, and with
    /// [`InvalidInput`](ErrorKind::InvalidInput) for the token `usize::MAX`
    /// or a periodic timer whose interval is zero.
    ///
    /// The clock is read (the timer is counted from that moment), and the
    /// system's timer armed if this timer is now the first to expire.
    /// Linux: `timerfd_settime`, after `timerfd_create` for the first timer
    /// of the poller. macOS: `kevent(EVFILT_TIMER)`. Windows:
    /// `SetWaitableTimer` and `NtAssociateWaitCompletionPacket`. WASI:
    /// nothing, the next wait counts with it.
    ///
    /// Fails with [`Unsupported`](ErrorKind::Unsupported) on WebAssembly
    /// without WASI, where no poller exists.
    pub fn register_timer(&self, token: usize, timer: Timer) -> Result<()> {
        check_timer(token, timer)?;
        self.0.timer(token, timers::Op::Insert(timer))
    }

    /// Gives the timer of `token` another schedule, counted from now,
    /// whether it has expired or not: this is how a one-shot timer is armed
    /// again, and how a deadline is moved.
    ///
    /// An expiry of the old schedule that no wait has collected yet is
    /// forgotten, with its count of expirations. As for
    /// [`deregister_timer`](Self::deregister_timer), a wait that is running
    /// in another thread may have collected it already.
    ///
    /// Fails with [`NotFound`](ErrorKind::NotFound) if the poller has no
    /// timer of that token, and with
    /// [`InvalidInput`](ErrorKind::InvalidInput) for a periodic timer whose
    /// interval is zero.
    pub fn modify_timer(&self, token: usize, timer: Timer) -> Result<()> {
        check_timer(token, timer)?;
        self.0.timer(token, timers::Op::Reset(timer))
    }

    /// Cancels and removes the timer of `token`.
    ///
    /// No wait reports the timer once this has returned, except one that
    /// was already returning it: expiries are taken from the queue of
    /// timers one thread at a time, and a thread that took this one before
    /// the call still hands it to its caller. A program with one thread
    /// never sees a timer it has removed.
    ///
    /// Fails with [`NotFound`](ErrorKind::NotFound) if the poller has no
    /// timer of that token.
    pub fn deregister_timer(&self, token: usize) -> Result<()> {
        self.0.timer(token, timers::Op::Remove)
    }

    /// Registers a [`Signals`](crate::process::Signals): from now on
    /// [`wait`](Self::wait) reports an event with `token`, whose readiness
    /// [is readable](Readiness::is_readable), each time a signal of the set
    /// is delivered, and at once if one is pending already.
    ///
    /// The event says that there may be something to take: call
    /// [`try_next`](crate::process::Signals::try_next) until it returns
    /// `None`, each time. It is reported when a signal arrives and not
    /// again while the signal waits to be taken, so with several threads
    /// waiting one of them is told. Like all readiness it is a hint: now
    /// and then there is an event and nothing to take (the signal was taken
    /// by an earlier `try_next`), and signals delivered in a burst may be
    /// one event or several.
    ///
    /// The `Signals` is not borrowed: **deregister it before dropping it**
    /// (see the [module documentation](self#signals-and-child-processes)).
    /// It can be registered with several pollers; each is told.
    ///
    /// Fails with [`AlreadyExists`](ErrorKind::AlreadyExists) if it is
    /// registered with this poller already, and with
    /// [`InvalidInput`](ErrorKind::InvalidInput) for the token
    /// `usize::MAX`.
    ///
    /// Linux and macOS: the handle of the `Signals` is registered,
    /// edge-triggered, as `unix::register` would (and counts as that
    /// handle: registering it both ways fails). Windows: the handler of
    /// console control events is given the completion port to post to;
    /// deregistering waits for a handler that is posting, so that none
    /// posts afterwards.
    ///
    /// On WebAssembly there is no `Signals` to register.
    pub fn register_signals(&self, signals: &crate::process::Signals, token: usize) -> Result<()> {
        if token == WAKE_TOKEN {
            return Err(ErrorKind::InvalidInput.into());
        }
        self.0.register_signals(signals.sys(), token)
    }

    /// Removes the registration of a [`Signals`](crate::process::Signals).
    ///
    /// No wait that starts after this call reports it. A wait that is
    /// running in another thread may still do.
    ///
    /// Fails with [`NotFound`](ErrorKind::NotFound) if it is not
    /// registered.
    pub fn deregister_signals(&self, signals: &crate::process::Signals) -> Result<()> {
        self.0.deregister_signals(signals.sys())
    }

    /// Registers a [`Child`](crate::process::Child):
    /// [`wait`](Self::wait) reports one event with `token`, whose readiness
    /// [is readable](Readiness::is_readable), when the child has exited,
    /// and at once if it already has (also if its status was collected
    /// already).
    ///
    /// [`try_wait`](crate::process::Child::try_wait) then returns the
    /// status without blocking. On macOS the event can come an instant
    /// before the system lets the status be collected (it tells of the exit
    /// before it has turned the process into one that can be waited for):
    /// `try_wait` may still return `None` for a moment, and
    /// [`wait`](crate::process::Child::wait) returns the status without
    /// delay.
    ///
    /// The event is reported once, to one thread; the child stays
    /// registered until it is deregistered. The `Child` is not borrowed:
    /// **deregister it before dropping it** (see the
    /// [module documentation](self#signals-and-child-processes)). macOS,
    /// which has no handle for a process, keeps the registration under the
    /// process identifier: there, also deregister a child whose status has
    /// been collected before registering another, as the system may give
    /// its identifier to a new child, whose registration would fail with
    /// `AlreadyExists`.
    ///
    /// Fails with [`AlreadyExists`](ErrorKind::AlreadyExists) if the child
    /// is registered with this poller already, and with
    /// [`InvalidInput`](ErrorKind::InvalidInput) for the token
    /// `usize::MAX`.
    ///
    /// Linux: the pidfd of the child is registered, one-shot, as
    /// `unix::register` would (and counts as that handle). macOS:
    /// `kevent(EVFILT_PROC, NOTE_EXIT)`; a child that has exited already is
    /// told by a user event made for the purpose. Windows: a wait
    /// completion packet on the process handle, as `windows::register`
    /// makes (and counts as that handle).
    ///
    /// On WebAssembly there is no `Child` to register.
    pub fn register_child(&self, child: &crate::process::Child, token: usize) -> Result<()> {
        if token == WAKE_TOKEN {
            return Err(ErrorKind::InvalidInput.into());
        }
        self.0.register_child(child.sys(), child.collected(), token)
    }

    /// Removes the registration of a [`Child`](crate::process::Child),
    /// whether its exit was reported or not. The child is untouched.
    ///
    /// No wait that starts after this call reports it. A wait that is
    /// running in another thread may still do.
    ///
    /// Fails with [`NotFound`](ErrorKind::NotFound) if it is not
    /// registered.
    pub fn deregister_child(&self, child: &crate::process::Child) -> Result<()> {
        self.0.deregister_child(child.sys())
    }
}

#[cfg(feature = "alloc")]
fn check_timer(token: usize, timer: Timer) -> Result<()> {
    if token == WAKE_TOKEN || timer.interval.is_some_and(|interval| interval.is_zero()) {
        return Err(ErrorKind::InvalidInput.into());
    }
    Ok(())
}

#[cfg(feature = "alloc")]
impl fmt::Debug for Poller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Poller").finish_non_exhaustive()
    }
}

/// A mutual exclusion lock for the tables some backends keep, built on
/// [`sync`](crate::sync): the crate has no `std` to take one from.
#[cfg(feature = "alloc")]
#[allow(dead_code)] // Linux keeps no table
pub(crate) mod lock {
    use core::cell::UnsafeCell;
    use core::ops::{Deref, DerefMut};
    use core::sync::atomic::{AtomicU32, Ordering};

    use crate::sys;

    const UNLOCKED: u32 = 0;
    const LOCKED: u32 = 1;
    /// Locked, and a thread may be waiting for it.
    const CONTENDED: u32 = 2;

    pub(crate) struct Lock<T> {
        state: AtomicU32,
        value: UnsafeCell<T>,
    }

    // SAFETY: the lock gives access to the value to one thread at a time.
    unsafe impl<T: Send> Send for Lock<T> {}
    // SAFETY: as above.
    unsafe impl<T: Send> Sync for Lock<T> {}

    pub(crate) struct Guard<'a, T>(&'a Lock<T>);

    impl<T> Lock<T> {
        pub(crate) const fn new(value: T) -> Self {
            Self {
                state: AtomicU32::new(UNLOCKED),
                value: UnsafeCell::new(value),
            }
        }

        pub(crate) fn lock(&self) -> Guard<'_, T> {
            if self
                .state
                .compare_exchange(UNLOCKED, LOCKED, Ordering::Acquire, Ordering::Relaxed)
                .is_err()
            {
                // Whoever finds the lock taken marks it contended, so that
                // the holder wakes a waiter when it is done.
                while self.state.swap(CONTENDED, Ordering::Acquire) != UNLOCKED {
                    // A failure to wait (there is none to expect) only
                    // makes this a spin lock.
                    let _ = sys::sync::wait(&self.state, CONTENDED, None);
                }
            }
            Guard(self)
        }
    }

    impl<T> Deref for Guard<'_, T> {
        type Target = T;

        fn deref(&self) -> &T {
            // SAFETY: the guard holds the lock.
            unsafe { &*self.0.value.get() }
        }
    }

    impl<T> DerefMut for Guard<'_, T> {
        fn deref_mut(&mut self) -> &mut T {
            // SAFETY: the guard holds the lock, and is borrowed mutably.
            unsafe { &mut *self.0.value.get() }
        }
    }

    impl<T> Drop for Guard<'_, T> {
        fn drop(&mut self) {
            if self.0.state.swap(UNLOCKED, Ordering::Release) == CONTENDED {
                sys::sync::wake(&self.0.state, false);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Extensions
// ---------------------------------------------------------------------------

/// What Linux, macOS and WASI have and Windows has not: polling any handle,
/// not only sockets.
///
/// There a socket is a handle like any other, and what [`poll`] does for
/// sockets it does for pipes, terminals, and whatever else the system can
/// wait on (Linux: event, timer, signal and process descriptors). A regular
/// file is always ready. macOS refuses some devices: the entry then reads
/// [`INVALID`](Readiness::INVALID).
#[cfg(any(
    target_os = "linux",
    target_os = "fullrust",
    target_os = "macos",
    target_os = "wasi"
))]
pub mod unix {
    use super::*;
    use crate::AsHandle;

    /// An entry for [`poll`] that watches a handle instead of a socket.
    ///
    /// For the reading end of a pipe, [`HANGUP`](Readiness::HANGUP) says the
    /// writing end is closed; for the writing end,
    /// [`ERROR`](Readiness::ERROR) says the reading end is.
    #[inline]
    pub fn poll_entry<H: AsHandle + ?Sized>(handle: &H, interest: Interest) -> PollEntry<'_> {
        PollEntry(
            sys::event::PollFd::new(handle.as_handle().as_raw(), interest),
            PhantomData,
        )
    }

    /// *Edge-triggered*, for Linux and macOS only (`EPOLLET`, `EV_CLEAR`):
    /// the socket is reported when it *becomes* ready, and not again while
    /// it stays so. An event means: read, or write, until the call fails
    /// with `WouldBlock`; only then does the next event come.
    ///
    /// Windows has nothing of the kind, which is why this mode is here and
    /// not next to [`Mode::LEVEL`].
    #[cfg(all(feature = "alloc", not(target_os = "wasi")))]
    pub const EDGE: Mode = Mode(ModeKind::Edge);

    /// [`Poller::register`] for a handle instead of a socket: a pipe, a
    /// terminal, and on Linux an event, timer, signal or process
    /// descriptor.
    ///
    /// A handle the system cannot wait on is refused: a regular file or a
    /// directory fails with
    /// [`PermissionDenied`](ErrorKind::PermissionDenied) on Linux. (WASI
    /// only finds out in [`Poller::wait`].) On macOS, registering the
    /// writing end of a pipe whose reading end is closed fails with
    /// [`BrokenPipe`](ErrorKind::BrokenPipe).
    #[cfg(feature = "alloc")]
    pub fn register<H: AsHandle + ?Sized>(
        poller: &Poller,
        handle: &H,
        token: usize,
        interest: Interest,
        mode: Mode,
    ) -> Result<()> {
        check_registration(token, interest)?;
        poller
            .0
            .register(handle.as_handle().as_raw(), token, interest, mode.kind())
    }

    /// [`Poller::modify`] for a handle.
    #[cfg(feature = "alloc")]
    pub fn modify<H: AsHandle + ?Sized>(
        poller: &Poller,
        handle: &H,
        token: usize,
        interest: Interest,
        mode: Mode,
    ) -> Result<()> {
        check_registration(token, interest)?;
        poller
            .0
            .modify(handle.as_handle().as_raw(), token, interest, mode.kind())
    }

    /// [`Poller::deregister`] for a handle.
    #[cfg(feature = "alloc")]
    pub fn deregister<H: AsHandle + ?Sized>(poller: &Poller, handle: &H) -> Result<()> {
        poller.0.deregister(handle.as_handle().as_raw())
    }
}

/// What Windows alone has: waiting, with a [`Poller`], for any handle the
/// system can wait on.
///
/// Many kernel objects are *waitable*: they are signaled or not, and
/// `WaitForSingleObject` waits until they are. Events, processes, threads,
/// semaphores, waitable timers, change notifications and console input
/// are. A [`Poller`] waits for them through *wait completion packets*
/// (`NtCreateWaitCompletionPacket`, `NtAssociateWaitCompletionPacket`:
/// what the system's thread pool is made of, in every Windows oscall
/// supports), which queue a packet to its completion port when the handle
/// is signaled.
///
/// Not everything with a handle is waitable in that sense. **Pipes are
/// not event sources on Windows**: an anonymous pipe has no state to wait
/// for, and its handle is not signaled when there is something to read
/// (files and pipes are signaled when *an operation* on them completes,
/// which says nothing useful to several users of a handle). Sockets go
/// through [`Poller::register`].
#[cfg(all(windows, feature = "alloc"))]
pub mod windows {
    use super::*;
    use crate::AsHandle;

    /// Registers a waitable handle: [`Poller::wait`] reports one event
    /// with `token`, whose readiness
    /// [is readable](Readiness::is_readable), when the handle is signaled,
    /// and at once if it already is.
    ///
    /// The registration is one-shot, like [`Mode::ONESHOT`]: once it has
    /// reported, it stays registered and reports nothing until [`modify`]
    /// arms it again. The wait is satisfied as `WaitForSingleObject`'s
    /// would be: an auto-reset event is reset by being reported, a
    /// semaphore is counted down, a process stays signaled. (A mutex would
    /// be acquired by nobody in particular: do not register one.)
    ///
    /// The handle needs the `SYNCHRONIZE` access right. It is not
    /// borrowed: **deregister it before closing it**. A registration left
    /// behind is never unsound; it stays in the way of the handle that
    /// next gets the same value, and may or may not report.
    ///
    /// Fails with [`AlreadyExists`](ErrorKind::AlreadyExists) if the handle
    /// is registered with this poller already (a
    /// [`Child`](crate::process::Child) registered with
    /// [`Poller::register_child`] is its process handle), with
    /// [`InvalidInput`](ErrorKind::InvalidInput) for the token
    /// `usize::MAX`, and with the system's error for a handle that cannot
    /// be waited on.
    pub fn register<H: AsHandle + ?Sized>(poller: &Poller, handle: &H, token: usize) -> Result<()> {
        if token == WAKE_TOKEN {
            return Err(ErrorKind::InvalidInput.into());
        }
        poller
            .0
            .register_handle(handle.as_handle().as_raw(), token, false)
    }

    /// Replaces the token of a registered handle and arms the registration
    /// again: the handle is reported once more when it is signaled, at
    /// once if it is now.
    ///
    /// Fails with [`NotFound`](ErrorKind::NotFound) if the handle is not
    /// registered.
    pub fn modify<H: AsHandle + ?Sized>(poller: &Poller, handle: &H, token: usize) -> Result<()> {
        if token == WAKE_TOKEN {
            return Err(ErrorKind::InvalidInput.into());
        }
        poller
            .0
            .register_handle(handle.as_handle().as_raw(), token, true)
    }

    /// Removes the registration of a handle.
    ///
    /// No wait that starts after this call reports it. A wait that is
    /// running in another thread may still do.
    ///
    /// Fails with [`NotFound`](ErrorKind::NotFound) if the handle is not
    /// registered.
    pub fn deregister<H: AsHandle + ?Sized>(poller: &Poller, handle: &H) -> Result<()> {
        poller.0.deregister_handle(handle.as_handle().as_raw())
    }
}

/// What macOS alone has: being told, by a [`Poller`], what happens to a
/// file or a directory (kqueue's `EVFILT_VNODE` filter).
///
/// A handle of the file or directory is registered with a token and the
/// [`Vnode`](macos::Vnode) changes to tell of; [`Poller::wait`] then
/// reports an event with the token when one of them happens, and
/// [`vnode`](macos::vnode) says which.
///
/// ```no_run
/// # fn main() -> oscall::Result<()> {
/// use oscall::event::macos::{self, O_EVTONLY, Vnode};
/// use oscall::event::{Event, Poller};
/// use oscall::fs::{self, OpenOptions, unix::OpenOptionsExt};
///
/// let options = OpenOptions::new()
///     .read(true)
///     .directory(true)
///     .custom_flags(O_EVTONLY);
/// let dir = fs::open("/tmp", &options)?;
/// let poller = Poller::new()?;
/// let changes = Vnode::WRITE | Vnode::DELETE | Vnode::RENAME;
/// macos::register_vnode(&poller, &dir, 1, changes)?;
/// let mut events = [Event::EMPTY; 16];
/// let count = poller.wait(&mut events, None)?;
/// for event in &events[..count] {
///     if macos::vnode(event).contains(Vnode::WRITE) {
///         // An entry was added, removed or renamed: list the directory.
///     }
/// }
/// macos::deregister_vnode(&poller, &dir)?;
/// # Ok(())
/// # }
/// ```
///
/// What the events tell, and what they do not:
///
/// - **A registration is of the vnode**, the file the handle is open on,
///   and not of a path: it follows the file through renames
///   ([`Vnode::RENAME`](macos::Vnode::RENAME) says one happened, not to
///   what name), and goes on after the file is deleted, for as long as
///   the handle is open. A file
///   that is replaced (written to another name, then renamed over this
///   one) is another vnode, and is not watched.
/// - **No names are given.** For a directory,
///   [`Vnode::WRITE`](macos::Vnode::WRITE) says that an entry was
///   created, removed or renamed in it, and
///   [`Vnode::LINK`](macos::Vnode::LINK) that a subdirectory was (its
///   count of links changed); what the entry is has to be found by
///   listing the directory again.
/// - **Nothing is recursive.** A directory is told of its own entries,
///   not of what happens inside them: writing to a file of the directory,
///   or changing its attributes, is no event of the directory. Each file
///   to follow needs a handle and a registration of its own.
/// - **Changes are gathered, not queued.** The registration is
///   edge-triggered (`EV_CLEAR`): the system gathers what happened until a
///   wait reports it, as one event with the flags of everything since the
///   last report, and then starts afresh. Ten writes before a wait are one
///   event with [`Vnode::WRITE`](macos::Vnode::WRITE); none is lost, and
///   none is counted.
/// - **Who did it, and when, is not told**; the process's own changes are
///   told as well.
///
/// A handle of any kind of file works, a regular file, a directory, a
/// symbolic link opened as itself (macOS's `O_SYMLINK`, through
/// [`custom_flags`](crate::fs::unix::OpenOptionsExt::custom_flags)); one
/// that is not a file's (a socket, a pipe, a kqueue) is refused. A
/// handle opened with [`O_EVTONLY`](macos::O_EVTONLY) is what macOS has
/// for the purpose: it does not keep the volume of the file from being
/// unmounted.
/// A registration counts apart from those of `unix::register`: the same
/// handle can have both.
///
/// The rules of the sockets hold: a handle is registered once
/// ([`AlreadyExists`](ErrorKind::AlreadyExists)), modified and
/// deregistered only if registered ([`NotFound`](ErrorKind::NotFound)),
/// and **deregistered before it is closed**: the system drops the filter
/// when the handle is closed, and the poller still counts the number as
/// registered until it is deregistered.
#[cfg(all(target_os = "macos", feature = "alloc"))]
pub mod macos {
    use super::*;
    use crate::AsHandle;

    /// The flag of [`open`](crate::fs::open) that opens a file for being
    /// told of its changes only (`O_EVTONLY`, `<sys/fcntl.h>`), to give to
    /// [`custom_flags`](crate::fs::unix::OpenOptionsExt::custom_flags)
    /// with [`read`](crate::fs::OpenOptions::read) access.
    ///
    /// A handle opened so does not keep the volume of the file from being
    /// unmounted or ejected: the registration is then told
    /// [`Vnode::REVOKE`].
    pub const O_EVTONLY: i32 = 0x8000;

    flags! {
        /// What happens to a file or a directory, as [`register_vnode`]
        /// asks for it and [`vnode`] tells it: the `NOTE_*` bits of
        /// `EVFILT_VNODE`, with the values of `<sys/event.h>`.
        pub struct Vnode: u32 {
            /// The file was deleted: a name of it was removed, by
            /// `unlink`, `rmdir` or a rename over it (`NOTE_DELETE`). It
            /// may have other names still, and is there for as long as a
            /// handle is open.
            const DELETE = 0x0000_0001;
            /// What the file holds changed (`NOTE_WRITE`): for a file, a
            /// write; for a directory, an entry created, removed or
            /// renamed in it.
            const WRITE = 0x0000_0002;
            /// The file grew (`NOTE_EXTEND`).
            const EXTEND = 0x0000_0004;
            /// Its attributes changed: permissions, owners, times, flags or
            /// extended attributes (`NOTE_ATTRIB`).
            const ATTRIB = 0x0000_0008;
            /// Its count of links changed (`NOTE_LINK`): a name of the file
            /// added or removed; for a directory, a subdirectory created,
            /// removed or moved in or out.
            const LINK = 0x0000_0010;
            /// The file was renamed (`NOTE_RENAME`), or moved to another
            /// directory.
            const RENAME = 0x0000_0020;
            /// The file can no longer be reached through the handle
            /// (`NOTE_REVOKE`): `revoke` was called on it, or its
            /// filesystem was unmounted. [`vnode`] reports it whether it
            /// was asked for or not, and the system has then removed the
            /// filter: nothing more is told of the file.
            const REVOKE = 0x0000_0040;
            /// A lock taken by `flock` on the file was released
            /// (`NOTE_FUNLOCK`), by an unlock or by the closing of the
            /// handle that held it: the locks of
            /// [`fs::lock`](crate::fs::lock) are. Those of ranges
            /// ([`fs::lock_range`](crate::fs::lock_range), `fcntl`) are not
            /// told.
            const FUNLOCK = 0x0000_0100;
        }
    }

    impl Vnode {
        /// Every change: what a registration that wants to be told of
        /// anything asks for.
        pub const ALL: Self = Self(0x0000_017f);
    }

    fn check(token: usize, events: Vnode) -> Result<()> {
        if token == WAKE_TOKEN || events.is_empty() {
            return Err(ErrorKind::InvalidInput.into());
        }
        Ok(())
    }

    /// Registers `handle`, open on a file or a directory: from now on
    /// [`Poller::wait`] reports an event with `token` when one of `events`
    /// happens to it, whose [`vnode`] tells which, and whose readiness
    /// [is readable](Readiness::is_readable).
    ///
    /// What happened between two waits is one event (see the
    /// [module documentation](self)). Only what happens after this call is
    /// told. A thread that is waiting takes the registration into account
    /// at once. The handle is not borrowed: **deregister it before closing
    /// it**.
    ///
    /// `kevent(EVFILT_VNODE, EV_ADD | EV_CLEAR)`.
    ///
    /// # Errors
    ///
    /// [`InvalidInput`](ErrorKind::InvalidInput) for no event or the token
    /// `usize::MAX`; [`AlreadyExists`](ErrorKind::AlreadyExists) if the
    /// handle has a registration of this kind with this poller already
    /// (use [`modify_vnode`]); [`InvalidInput`](ErrorKind::InvalidInput)
    /// (`EINVAL`) for a handle that is not a file's, a socket or a pipe;
    /// [`BadHandle`](ErrorKind::BadHandle) for one that is not open.
    pub fn register_vnode<H: AsHandle + ?Sized>(
        poller: &Poller,
        handle: &H,
        token: usize,
        events: Vnode,
    ) -> Result<()> {
        check(token, events)?;
        poller
            .0
            .register_vnode(handle.as_handle().as_raw(), token, events.bits(), false)
    }

    /// Replaces the token and the events of a registration of
    /// [`register_vnode`]. (After a [`Vnode::REVOKE`] it adds the filter
    /// again, which the system had removed.)
    ///
    /// What happened before the call and was not reported yet may be
    /// reported after it.
    ///
    /// `kevent(EVFILT_VNODE, EV_ADD | EV_CLEAR)`, on the filter that
    /// exists.
    ///
    /// # Errors
    ///
    /// [`NotFound`](ErrorKind::NotFound) if the handle has no such
    /// registration with this poller; otherwise those of
    /// [`register_vnode`], and the registration is then left as it was.
    pub fn modify_vnode<H: AsHandle + ?Sized>(
        poller: &Poller,
        handle: &H,
        token: usize,
        events: Vnode,
    ) -> Result<()> {
        check(token, events)?;
        poller
            .0
            .register_vnode(handle.as_handle().as_raw(), token, events.bits(), true)
    }

    /// Removes the registration of [`register_vnode`] of `handle`.
    ///
    /// No wait that starts after this call reports it. A wait that is
    /// running in another thread may still do.
    ///
    /// `kevent(EVFILT_VNODE, EV_DELETE)`; a filter the system removed
    /// already (the handle was closed, or the file revoked) is no failure.
    ///
    /// # Errors
    ///
    /// [`NotFound`](ErrorKind::NotFound) if the handle has no such
    /// registration with this poller.
    pub fn deregister_vnode<H: AsHandle + ?Sized>(poller: &Poller, handle: &H) -> Result<()> {
        poller.0.deregister_vnode(handle.as_handle().as_raw())
    }

    /// What happened to the file of an event of a [`register_vnode`]
    /// registration, since the last event of it: some of the events it
    /// asked for, and [`Vnode::REVOKE`] if the file was revoked. Empty for
    /// any other event (a socket's, a timer's, a wake-up), which is what
    /// tells the two kinds apart when they share tokens.
    ///
    /// Reads the `fflags` of the `kevent`; no system call.
    #[inline]
    pub fn vnode(event: &Event) -> Vnode {
        event
            .0
            .vnode()
            .map_or(Vnode::empty(), |bits| Vnode(bits & Vnode::ALL.0))
    }
}
