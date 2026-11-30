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
    use crate::event::{Interest, ModeKind, Readiness};
    use crate::sys::RawHandle;
    use crate::{ErrorKind, Result};

    /// The event of a poller: WASI has no structure for it.
    #[derive(Clone, Copy)]
    pub(crate) struct RawEvent {
        token: usize,
        readiness: Readiness,
        wake: bool,
    }

    impl RawEvent {
        pub(crate) const EMPTY: Self = Self {
            token: 0,
            readiness: Readiness::empty(),
            wake: false,
        };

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
        /// Where the last wait stopped reporting: the next one starts
        /// there, so that a small buffer does not starve the last
        /// registrations.
        next: usize,
    }

    pub(crate) struct Poller(Lock<State>);

    impl Poller {
        pub(crate) fn new() -> Result<Self> {
            Ok(Self(Lock::new(State {
                registrations: Vec::new(),
                woken: false,
                next: 0,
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

        pub(crate) fn wait(
            &self,
            events: &mut [RawEvent],
            timeout: Option<Duration>,
        ) -> Result<usize> {
            // There is one thread: nobody waits for the lock meanwhile.
            let mut state = self.0.lock();
            let mut count = 0;
            if state.woken {
                state.woken = false;
                events[0] = RawEvent {
                    wake: true,
                    ..RawEvent::EMPTY
                };
                count = 1;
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
            let timeout = if count > 0 {
                // Only collect what is ready besides the wake-up.
                Some(Duration::ZERO)
            } else {
                timeout
            };
            if fds.is_empty() && timeout.is_none() {
                // Nothing can happen, and nobody can wake.
                return Err(ErrorKind::Deadlock.into());
            }
            if count == events.len() {
                return Ok(count);
            }
            match super::poll(&mut fds, timeout) {
                Ok(_) => {}
                // The wake-up is not lost to an error.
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
}
