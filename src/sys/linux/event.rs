//! `event` on Linux and fullrust: `ppoll`, in its 64-bit time variant on
//! 32-bit architectures.
//!
//! Constants are those of `include/uapi/asm-generic/poll.h`, which every
//! architecture oscall supports uses.

use core::time::Duration;

use crate::Result;
use crate::event::{Interest, Readiness};
use crate::sys::RawHandle;
use crate::sys::syscall;
use crate::sys::time::Timespec;

const POLLIN: i16 = 0x0001;
const POLLOUT: i16 = 0x0004;
const POLLERR: i16 = 0x0008;
const POLLHUP: i16 = 0x0010;
const POLLNVAL: i16 = 0x0020;
const POLLRDHUP: i16 = 0x2000;

/// The size of the kernel's signal set, which `ppoll` wants even with no
/// set: 64 signals on every architecture oscall supports.
const SIGSET_SIZE: usize = 8;

/// `struct pollfd`.
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

impl PollFd {
    pub(crate) fn new(fd: RawHandle, interest: Interest) -> Self {
        let mut events = 0;
        if interest.contains(Interest::READABLE) {
            // The peer's shutdown is part of what a reader waits for.
            events |= POLLIN | POLLRDHUP;
        }
        if interest.contains(Interest::WRITABLE) {
            events |= POLLOUT;
        }
        Self {
            fd,
            events,
            revents: 0,
        }
    }

    pub(crate) fn raw(&self) -> RawHandle {
        self.fd
    }

    pub(crate) fn interest(&self) -> Interest {
        let mut interest = Interest::empty();
        if self.events & POLLIN != 0 {
            interest |= Interest::READABLE;
        }
        if self.events & POLLOUT != 0 {
            interest |= Interest::WRITABLE;
        }
        interest
    }

    pub(crate) fn readiness(&self) -> Readiness {
        let mut readiness = Readiness::empty();
        for (bit, flag) in [
            (POLLIN, Readiness::READABLE),
            (POLLOUT, Readiness::WRITABLE),
            (POLLERR, Readiness::ERROR),
            (POLLHUP, Readiness::HANGUP),
            (POLLRDHUP, Readiness::READ_CLOSED),
            (POLLNVAL, Readiness::INVALID),
        ] {
            if self.revents & bit != 0 {
                readiness |= flag;
            }
        }
        readiness
    }

    pub(crate) fn clear(&mut self) {
        self.revents = 0;
    }
}

pub(crate) fn poll(fds: &mut [PollFd], timeout: Option<Duration>) -> Result<usize> {
    // A relative timeout, on CLOCK_MONOTONIC; seconds beyond what the kernel
    // counts saturate to its "never". The kernel writes the time left back.
    let mut timeout = timeout.map(Timespec::from_duration);
    let timeout = timeout
        .as_mut()
        .map_or(core::ptr::null_mut(), core::ptr::from_mut);
    let (ptr, len) = (fds.as_mut_ptr(), fds.len());
    // SAFETY: the kernel reads and writes `len` entries of the slice, and
    // one `__kernel_timespec` if the pointer is not null; there is no
    // signal mask.
    #[cfg(target_pointer_width = "32")]
    let ready = unsafe { syscall!(PPOLL_TIME64, ptr, len, timeout, 0, SIGSET_SIZE) };
    // SAFETY: as above; `timespec` has that layout on 64-bit architectures.
    #[cfg(target_pointer_width = "64")]
    let ready = unsafe { syscall!(PPOLL, ptr, len, timeout, 0, SIGSET_SIZE) };
    ready
}

// ---------------------------------------------------------------------------
// The poller: epoll, and an eventfd to wake it
// ---------------------------------------------------------------------------

#[cfg(feature = "alloc")]
pub(crate) use poller::{Poller, RawEvent};

#[cfg(feature = "alloc")]
mod poller {
    use core::time::Duration;

    use super::SIGSET_SIZE;
    use crate::Result;
    use crate::event::{Interest, ModeKind, Readiness};
    use crate::sys::{RawHandle, close, errno, syscall};

    // include/uapi/linux/eventpoll.h
    const EPOLL_CTL_ADD: u32 = 1;
    const EPOLL_CTL_DEL: u32 = 2;
    const EPOLL_CTL_MOD: u32 = 3;
    const EPOLLIN: u32 = 0x0001;
    const EPOLLOUT: u32 = 0x0004;
    const EPOLLERR: u32 = 0x0008;
    const EPOLLHUP: u32 = 0x0010;
    const EPOLLRDHUP: u32 = 0x2000;
    const EPOLLONESHOT: u32 = 1 << 30;
    const EPOLLET: u32 = 1 << 31;
    /// `EPOLL_CLOEXEC` and `EFD_CLOEXEC` are `O_CLOEXEC`, `EFD_NONBLOCK` is
    /// `O_NONBLOCK`: the same values on every supported architecture.
    const O_CLOEXEC: u32 = 0o2000000;
    const O_NONBLOCK: u32 = 0o4000;

    /// The `data` of the eventfd's registration.
    const WAKE: u64 = u64::MAX;

    /// `struct epoll_event`, which is packed on x86_64 alone (so that the
    /// 32-bit and the 64-bit layouts are the same there).
    #[cfg_attr(target_arch = "x86_64", repr(C, packed))]
    #[cfg_attr(not(target_arch = "x86_64"), repr(C))]
    #[derive(Clone, Copy)]
    pub(crate) struct RawEvent {
        events: u32,
        data: u64,
    }

    // 12 bytes where a 64-bit integer is aligned on 4 (x86) or the structure
    // is packed (x86_64), 16 elsewhere.
    const _: () = {
        let size = if cfg!(any(target_arch = "x86_64", target_arch = "x86")) {
            12
        } else {
            16
        };
        assert!(size_of::<RawEvent>() == size);
    };

    impl RawEvent {
        pub(crate) const EMPTY: Self = Self { events: 0, data: 0 };

        pub(crate) fn token(&self) -> usize {
            self.data as usize
        }

        pub(crate) fn is_wake(&self) -> bool {
            self.data == WAKE
        }

        pub(crate) fn readiness(&self) -> Readiness {
            let events = self.events;
            let mut readiness = Readiness::empty();
            for (bit, flag) in [
                (EPOLLIN, Readiness::READABLE),
                (EPOLLOUT, Readiness::WRITABLE),
                (EPOLLERR, Readiness::ERROR),
                (EPOLLHUP, Readiness::HANGUP),
                (EPOLLRDHUP, Readiness::READ_CLOSED),
            ] {
                if events & bit != 0 {
                    readiness |= flag;
                }
            }
            readiness
        }
    }

    pub(crate) struct Poller {
        epoll: RawHandle,
        /// Registered edge-triggered and never read: each write is an edge,
        /// which one wait reports.
        wake: RawHandle,
    }

    impl Poller {
        pub(crate) fn new() -> Result<Self> {
            // SAFETY: creates a descriptor.
            let epoll = unsafe { syscall!(EPOLL_CREATE1, O_CLOEXEC) }? as RawHandle;
            // SAFETY: creates a descriptor.
            let wake = match unsafe { syscall!(EVENTFD2, 0, O_CLOEXEC | O_NONBLOCK) } {
                Ok(wake) => wake as RawHandle,
                Err(err) => {
                    // SAFETY: `epoll` was just opened and is not used again.
                    unsafe { close(epoll) };
                    return Err(err);
                }
            };
            // From here the descriptors are closed by `drop`.
            let poller = Self { epoll, wake };
            poller.ctl(EPOLL_CTL_ADD, wake, EPOLLIN | EPOLLET, WAKE)?;
            Ok(poller)
        }

        fn ctl(&self, op: u32, fd: RawHandle, events: u32, data: u64) -> Result<()> {
            let mut event = RawEvent { events, data };
            // SAFETY: the kernel reads one `epoll_event` (`EPOLL_CTL_DEL`
            // ignores it).
            unsafe { syscall!(EPOLL_CTL, self.epoll, op, fd, &raw mut event) }?;
            Ok(())
        }

        pub(crate) fn register(
            &self,
            fd: RawHandle,
            token: usize,
            interest: Interest,
            mode: ModeKind,
        ) -> Result<()> {
            self.ctl(EPOLL_CTL_ADD, fd, events(interest, mode), token as u64)
        }

        pub(crate) fn modify(
            &self,
            fd: RawHandle,
            token: usize,
            interest: Interest,
            mode: ModeKind,
        ) -> Result<()> {
            self.ctl(EPOLL_CTL_MOD, fd, events(interest, mode), token as u64)
        }

        pub(crate) fn deregister(&self, fd: RawHandle) -> Result<()> {
            self.ctl(EPOLL_CTL_DEL, fd, 0, 0)
        }

        pub(crate) fn wait(
            &self,
            events: &mut [RawEvent],
            timeout: Option<Duration>,
        ) -> Result<usize> {
            // Milliseconds, rounded up so that the wait never ends early; -1
            // for no timeout, which is also what a timeout beyond what an
            // `int` counts (24 days) becomes: shortened, it would be
            // reported as passed when it has not. (`epoll_pwait2` counts
            // in nanoseconds, but needs Linux 5.11.)
            let timeout = timeout.map_or(-1, |timeout| {
                i32::try_from(timeout.as_nanos().div_ceil(1_000_000)).unwrap_or(-1)
            });
            let max = i32::try_from(events.len()).unwrap_or(i32::MAX);
            // SAFETY: the kernel writes at most `max` events to the slice;
            // there is no signal mask.
            unsafe {
                syscall!(
                    EPOLL_PWAIT,
                    self.epoll,
                    events.as_mut_ptr(),
                    max,
                    timeout,
                    0,
                    SIGSET_SIZE
                )
            }
        }

        pub(crate) fn wake(&self) -> Result<()> {
            let one = 1u64;
            // SAFETY: the kernel reads the eight bytes of `one`.
            match unsafe { syscall!(WRITE, self.wake, &raw const one, 8) } {
                Ok(_) => Ok(()),
                // The counter is full: 2^64 wake-ups are pending already.
                Err(err) if err.raw_os_error() == errno::EAGAIN => Ok(()),
                Err(err) => Err(err),
            }
        }
    }

    impl Drop for Poller {
        fn drop(&mut self) {
            // SAFETY: the descriptors are open, owned and not used again.
            unsafe {
                close(self.wake);
                close(self.epoll);
            }
        }
    }

    fn events(interest: Interest, mode: ModeKind) -> u32 {
        let mut events = 0;
        if interest.contains(Interest::READABLE) {
            // The peer's shutdown is part of what a reader waits for.
            events |= EPOLLIN | EPOLLRDHUP;
        }
        if interest.contains(Interest::WRITABLE) {
            events |= EPOLLOUT;
        }
        events
            | match mode {
                ModeKind::Level => 0,
                ModeKind::OneShot => EPOLLONESHOT,
                ModeKind::Edge => EPOLLET,
            }
    }
}
