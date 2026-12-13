//! `event` on WASI preview 1: `poll_oneoff`, with one subscription for each
//! direction of each entry and one on the monotonic clock for the timeout.

use core::time::Duration;

use crate::event::{Interest, Readiness};
use crate::sys::{RawHandle, cvt, errno};
use crate::time::Clock;
use crate::{Error, ErrorKind, Result};

/// `clockid::monotonic`.
const CLOCK_MONOTONIC: u32 = 1;
/// `eventtype`, the tag of a subscription and of its event.
const EVENTTYPE_CLOCK: u8 = 0;
const EVENTTYPE_FD_READ: u8 = 1;
const EVENTTYPE_FD_WRITE: u8 = 2;
/// `eventrwflags::fd_readwrite_hangup`.
const EVENT_HANGUP: u16 = 1;

/// The `userdata` of the subscription on the clock; the others have the
/// index of their entry.
const TIMEOUT: u64 = u64::MAX;
/// The longest timeout of one `poll_oneoff`, in nanoseconds: 136 years.
const MAX_WAIT: u64 = (u32::MAX as u64) * 1_000_000_000;
/// How many subscriptions fit on the stack.
const INLINE: usize = 64;

/// `subscription`. The union that follows the tag is laid out as its
/// largest variant, `clock`; the `fd_read` and `fd_write` variants are a
/// descriptor, where the clock has its identifier.
#[repr(C)]
#[derive(Clone, Copy)]
struct Subscription {
    userdata: u64,
    tag: u8,
    /// The union starts at its own alignment, 8.
    padding: [u8; 7],
    /// The clock, or the descriptor.
    id: u32,
    timeout: u64,
    precision: u64,
    flags: u16,
}

/// `event`.
#[repr(C)]
#[derive(Clone, Copy)]
struct Event {
    userdata: u64,
    error: u16,
    kind: u8,
    nbytes: u64,
    flags: u16,
}

// The layouts of the witx definition.
const _: () = {
    assert!(size_of::<Subscription>() == 48);
    assert!(core::mem::offset_of!(Subscription, id) == 16);
    assert!(core::mem::offset_of!(Subscription, timeout) == 24);
    assert!(size_of::<Event>() == 32);
    assert!(core::mem::offset_of!(Event, kind) == 10);
    assert!(core::mem::offset_of!(Event, flags) == 24);
};

impl Subscription {
    const EMPTY: Self = Self {
        userdata: 0,
        tag: 0,
        padding: [0; 7],
        id: 0,
        timeout: 0,
        precision: 0,
        flags: 0,
    };
}

impl Event {
    const EMPTY: Self = Self {
        userdata: 0,
        error: 0,
        kind: 0,
        nbytes: 0,
        flags: 0,
    };
}

#[link(wasm_import_module = "wasi_snapshot_preview1")]
unsafe extern "C" {
    fn poll_oneoff(
        subscriptions: *const Subscription,
        events: *mut Event,
        count: usize,
        stored: *mut usize,
    ) -> i32;
}

/// The entry of a poll: WASI has no `pollfd`.
#[derive(Clone, Copy)]
pub(crate) struct PollFd {
    fd: RawHandle,
    interest: Interest,
    readiness: Readiness,
}

impl PollFd {
    pub(crate) fn new(fd: RawHandle, interest: Interest) -> Self {
        Self {
            fd,
            interest,
            readiness: Readiness::empty(),
        }
    }

    pub(crate) fn raw(&self) -> RawHandle {
        self.fd
    }

    pub(crate) fn interest(&self) -> Interest {
        self.interest
    }

    pub(crate) fn readiness(&self) -> Readiness {
        self.readiness
    }

    pub(crate) fn clear(&mut self) {
        self.readiness = Readiness::empty();
    }
}

fn monotonic() -> Result<u64> {
    let now = crate::sys::time::clock(Clock::Monotonic)?;
    Ok(u64::try_from(now.as_nanos()).unwrap_or(u64::MAX))
}

pub(crate) fn poll(fds: &mut [PollFd], timeout: Option<Duration>) -> Result<usize> {
    let needed = fds
        .iter()
        .map(|fd| fd.interest.bits().count_ones() as usize)
        .sum::<usize>()
        + usize::from(timeout.is_some());
    if needed <= INLINE {
        let mut subscriptions = [Subscription::EMPTY; INLINE];
        let mut events = [Event::EMPTY; INLINE];
        return poll_with(
            fds,
            timeout,
            &mut subscriptions[..needed],
            &mut events[..needed],
        );
    }
    #[cfg(feature = "alloc")]
    {
        let mut subscriptions = alloc::vec![Subscription::EMPTY; needed];
        let mut events = alloc::vec![Event::EMPTY; needed];
        poll_with(fds, timeout, &mut subscriptions, &mut events)
    }
    #[cfg(not(feature = "alloc"))]
    Err(ErrorKind::Unsupported.into())
}

/// Polls with the buffers given, which have room for every subscription.
///
/// This loops, checking the clock: hosts are free to round the timeout of
/// `poll_oneoff`, and some round it down (Node, to a millisecond).
fn poll_with(
    fds: &mut [PollFd],
    timeout: Option<Duration>,
    subscriptions: &mut [Subscription],
    events: &mut [Event],
) -> Result<usize> {
    let deadline = match timeout {
        Some(timeout) => {
            let nanos = u64::try_from(timeout.as_nanos()).unwrap_or(u64::MAX);
            Some(monotonic()?.saturating_add(nanos))
        }
        None => None,
    };
    loop {
        let mut count = 0;
        for (index, fd) in fds.iter_mut().enumerate() {
            fd.clear();
            for (interest, tag) in [
                (Interest::READABLE, EVENTTYPE_FD_READ),
                (Interest::WRITABLE, EVENTTYPE_FD_WRITE),
            ] {
                if fd.interest.contains(interest) {
                    subscriptions[count] = Subscription {
                        userdata: index as u64,
                        tag,
                        id: fd.fd as u32,
                        ..Subscription::EMPTY
                    };
                    count += 1;
                }
            }
        }
        if let Some(deadline) = deadline {
            // A relative timeout: `flags` has no `abstime`.
            subscriptions[count] = Subscription {
                userdata: TIMEOUT,
                tag: EVENTTYPE_CLOCK,
                id: CLOCK_MONOTONIC,
                // In pieces if it is very long: the loop goes on until the
                // deadline, and no host is asked to add centuries to its
                // clock.
                timeout: deadline.saturating_sub(monotonic()?).min(MAX_WAIT),
                ..Subscription::EMPTY
            };
            count += 1;
        }
        if count == 0 {
            // Nothing to wait for and no timeout: only entries with no
            // interest, which the portable layer refuses.
            return Err(ErrorKind::InvalidInput.into());
        }
        let mut stored = 0;
        // SAFETY: the host reads `count` subscriptions and writes at most
        // as many events, and the count of events stored.
        cvt(unsafe {
            poll_oneoff(
                subscriptions.as_ptr(),
                events.as_mut_ptr(),
                count,
                &raw mut stored,
            )
        })?;
        for event in &events[..stored.min(count)] {
            if event.userdata == TIMEOUT {
                if event.error != 0 {
                    return Err(Error::from_raw_os_error(event.error.into()));
                }
                continue;
            }
            let Some(fd) = fds.get_mut(event.userdata as usize) else {
                continue;
            };
            if event.error != 0 {
                fd.readiness |= if i32::from(event.error) == errno::EBADF {
                    Readiness::INVALID
                } else {
                    Readiness::ERROR
                };
                continue;
            }
            match event.kind {
                EVENTTYPE_FD_READ => fd.readiness |= Readiness::READABLE,
                EVENTTYPE_FD_WRITE => fd.readiness |= Readiness::WRITABLE,
                _ => {}
            }
            if event.flags & EVENT_HANGUP != 0 {
                fd.readiness |= Readiness::HANGUP;
            }
        }
        let ready = fds.iter().filter(|fd| !fd.readiness.is_empty()).count();
        if ready > 0 {
            return Ok(ready);
        }
        if let Some(deadline) = deadline
            && monotonic()? >= deadline
        {
            return Ok(0);
        }
    }
}

// ---------------------------------------------------------------------------
// The poller: a table of registrations, polled by each wait
// ---------------------------------------------------------------------------

#[cfg(feature = "alloc")]
pub(crate) use poller::{Poller, RawEvent};

#[cfg(feature = "alloc")]
mod poller {
    use alloc::vec::Vec;
    use core::time::Duration;

    use super::PollFd;
    use crate::event::lock::Lock;
    use crate::event::timers::{Op, Timers};
    use crate::event::{Interest, ModeKind, Readiness};
    use crate::sys::RawHandle;
    use crate::{ErrorKind, Result};

    /// The event of a poller: WASI has no structure for it.
    #[derive(Clone, Copy)]
    pub(crate) struct RawEvent {
        token: usize,
        readiness: Readiness,
        wake: bool,
        /// For a timer, how many times it expired; 0 for another event.
        expirations: u64,
    }

    impl RawEvent {
        pub(crate) const EMPTY: Self = Self {
            token: 0,
            readiness: Readiness::empty(),
            wake: false,
            expirations: 0,
        };

        pub(crate) fn is_timer(&self) -> bool {
            self.expirations != 0
        }

        pub(crate) fn expirations(&self) -> u64 {
            self.expirations
        }

        pub(crate) fn token(&self) -> usize {
            self.token
        }

        pub(crate) fn is_wake(&self) -> bool {
            self.wake
        }

        pub(crate) fn readiness(&self) -> Readiness {
            self.readiness
        }
    }

    struct Registration {
        fd: RawHandle,
        token: usize,
        interest: Interest,
        oneshot: bool,
        /// Cleared when a one-shot registration has fired.
        armed: bool,
    }

    struct State {
        registrations: Vec<Registration>,
        /// A wake-up to report.
        woken: bool,
        /// The timers: no timer of the system is behind them, the wait
        /// lasts no longer than the earliest of them.
        timers: Timers,
        /// Where the last wait stopped reporting: the next one starts
        /// there, so that a small buffer does not starve the last
        /// registrations.
        next: usize,
        /// A full buffer left no room to check the timers last time.
        timers_first: bool,
    }

    impl State {
        fn expire(&mut self, events: &mut [RawEvent]) -> Result<usize> {
            let now = super::monotonic()?;
            Ok(self
                .timers
                .expire(now, events.len(), |index, token, expirations| {
                    events[index] = RawEvent {
                        token,
                        expirations,
                        ..RawEvent::EMPTY
                    };
                }))
        }
    }

    pub(crate) struct Poller(Lock<State>);

    impl Poller {
        pub(crate) fn new() -> Result<Self> {
            Ok(Self(Lock::new(State {
                registrations: Vec::new(),
                woken: false,
                timers: Timers::new(),
                next: 0,
                timers_first: false,
            })))
        }

        pub(crate) fn register(
            &self,
            fd: RawHandle,
            token: usize,
            interest: Interest,
            mode: ModeKind,
        ) -> Result<()> {
            let mut state = self.0.lock();
            if state.registrations.iter().any(|r| r.fd == fd) {
                return Err(ErrorKind::AlreadyExists.into());
            }
            state
                .registrations
                .try_reserve(1)
                .map_err(|_| ErrorKind::OutOfMemory)?;
            state.registrations.push(Registration {
                fd,
                token,
                interest,
                oneshot: matches!(mode, ModeKind::OneShot),
                armed: true,
            });
            Ok(())
        }

        pub(crate) fn modify(
            &self,
            fd: RawHandle,
            token: usize,
            interest: Interest,
            mode: ModeKind,
        ) -> Result<()> {
            let mut state = self.0.lock();
            let Some(registration) = state.registrations.iter_mut().find(|r| r.fd == fd) else {
                return Err(ErrorKind::NotFound.into());
            };
            registration.token = token;
            registration.interest = interest;
            registration.oneshot = matches!(mode, ModeKind::OneShot);
            registration.armed = true;
            Ok(())
        }

        pub(crate) fn deregister(&self, fd: RawHandle) -> Result<()> {
            let mut state = self.0.lock();
            let Some(index) = state.registrations.iter().position(|r| r.fd == fd) else {
                return Err(ErrorKind::NotFound.into());
            };
            // In order: `next` keeps its meaning.
            state.registrations.remove(index);
            Ok(())
        }

        pub(crate) fn register_signals(
            &self,
            signals: &crate::sys::process::signal::Signals,
            _token: usize,
        ) -> Result<()> {
            match *signals {}
        }

        pub(crate) fn deregister_signals(
            &self,
            signals: &crate::sys::process::signal::Signals,
        ) -> Result<()> {
            match *signals {}
        }

        pub(crate) fn register_child(
            &self,
            child: &crate::sys::process::Child,
            _collected: bool,
            _token: usize,
        ) -> Result<()> {
            match *child {}
        }

        pub(crate) fn deregister_child(&self, child: &crate::sys::process::Child) -> Result<()> {
            match *child {}
        }

        pub(crate) fn timer(&self, token: usize, op: Op) -> Result<()> {
            let mut state = self.0.lock();
            let now = super::monotonic()?;
            // Nothing to arm: the next wait looks at the queue.
            state.timers.apply(token, op, now, |_| Ok(()))
        }

        pub(crate) fn wait(
            &self,
            events: &mut [RawEvent],
            timeout: Option<Duration>,
        ) -> Result<usize> {
            // There is one thread: nobody waits for the lock meanwhile.
            let mut state = self.0.lock();
            let deadline = match timeout {
                Some(timeout) => {
                    let nanos = u64::try_from(timeout.as_nanos()).unwrap_or(u64::MAX);
                    Some(super::monotonic()?.saturating_add(nanos))
                }
                None => None,
            };
            loop {
                let count = self.wait_once(&mut state, events, deadline)?;
                if count > 0 {
                    return Ok(count);
                }
                // Nothing: the time is up, or the host ended the wait
                // before a timer was due.
                if let Some(deadline) = deadline
                    && super::monotonic()? >= deadline
                {
                    return Ok(0);
                }
            }
        }

        /// When descriptors or wake-ups fill the buffer, give the timers
        /// first turn next time. Alternate so a busy periodic timer cannot
        /// in turn keep a descriptor waiting forever.
        fn wait_once(
            &self,
            state: &mut State,
            events: &mut [RawEvent],
            deadline: Option<u64>,
        ) -> Result<usize> {
            let first = if state.timers_first {
                state.expire(events)?
            } else {
                0
            };
            state.timers_first = false;
            if first == events.len() {
                return Ok(first);
            }
            let mut count = self.poll_io(state, events, deadline, first)?;
            // Expire at most once per wait, even for periodic timers.
            if first == 0 && state.timers.next().is_some() {
                if count == events.len() {
                    state.timers_first = true;
                } else {
                    match state.expire(&mut events[count..]) {
                        Ok(expired) => count += expired,
                        // What was collected is not lost to an error.
                        Err(_) if count > 0 => {}
                        Err(err) => return Err(err),
                    }
                }
            }
            Ok(count)
        }

        /// Append wake-ups and ready descriptors to the events so far.
        fn poll_io(
            &self,
            state: &mut State,
            events: &mut [RawEvent],
            deadline: Option<u64>,
            mut count: usize,
        ) -> Result<usize> {
            if state.woken {
                state.woken = false;
                events[count] = RawEvent {
                    wake: true,
                    ..RawEvent::EMPTY
                };
                count += 1;
                if count == events.len() {
                    return Ok(count);
                }
            }
            let total = state.registrations.len();
            let start = if state.next < total { state.next } else { 0 };
            // The armed registrations, from `start` round.
            let order = (start..total).chain(0..start);
            let armed: Vec<usize> = order
                .filter(|&index| state.registrations[index].armed)
                .collect();
            let mut fds: Vec<PollFd> = armed
                .iter()
                .map(|&index| {
                    let registration = &state.registrations[index];
                    PollFd::new(registration.fd, registration.interest)
                })
                .collect();
            // Until the deadline or the earliest timer, whichever is first.
            let until = match (deadline, state.timers.next()) {
                (Some(deadline), Some(timer)) => Some(deadline.min(timer)),
                (deadline, timer) => deadline.or(timer),
            };
            let timeout = if count > 0 {
                // A wake-up or timer is already in the buffer.
                Some(Duration::ZERO)
            } else {
                match until {
                    Some(until) => Some(Duration::from_nanos(
                        until.saturating_sub(super::monotonic()?),
                    )),
                    None => None,
                }
            };
            if fds.is_empty() && timeout.is_none() {
                // Nothing can happen, and nobody can wake.
                return Err(ErrorKind::Deadlock.into());
            }
            match super::poll(&mut fds, timeout) {
                Ok(_) => {}
                // The events already collected are not lost to an error.
                Err(_) if count > 0 => return Ok(count),
                Err(err) => return Err(err),
            }
            for (fd, &index) in fds.iter().zip(&armed) {
                let mut readiness = fd.readiness();
                if readiness.is_empty() {
                    continue;
                }
                if count == events.len() {
                    // The rest is for the next wait, starting here.
                    state.next = index;
                    break;
                }
                if readiness.contains(Readiness::INVALID) {
                    // A poller does not say `INVALID`: the descriptor was
                    // closed while registered.
                    readiness = (readiness - Readiness::INVALID) | Readiness::ERROR;
                }
                let registration = &mut state.registrations[index];
                events[count] = RawEvent {
                    token: registration.token,
                    readiness,
                    wake: false,
                    expirations: 0,
                };
                count += 1;
                if registration.oneshot {
                    registration.armed = false;
                }
            }
            Ok(count)
        }

        pub(crate) fn wake(&self) -> Result<()> {
            self.0.lock().woken = true;
            Ok(())
        }
    }

    #[test]
    fn timers_get_a_turn_with_a_single_slot() {
        use crate::event::Timer;

        let poller = Poller::new().unwrap();
        let mut events = [RawEvent::EMPTY];
        for token in [10, 20] {
            poller
                .timer(token, Op::Insert(Timer::after(Duration::ZERO)))
                .unwrap();
        }
        // A wake-up fills the buffer just as a ready descriptor would,
        // including on hosts that cannot poll regular files.
        for token in [10, 20] {
            poller.wake().unwrap();
            assert_eq!(poller.wait(&mut events, None).unwrap(), 1);
            assert!(events[0].is_wake());
            poller.wake().unwrap();
            assert_eq!(poller.wait(&mut events, None).unwrap(), 1);
            assert!(events[0].is_timer());
            assert_eq!(events[0].token(), token);
        }
        // The last wake-up is still pending.
        assert_eq!(poller.wait(&mut events, None).unwrap(), 1);
        assert!(events[0].is_wake());
    }
}
