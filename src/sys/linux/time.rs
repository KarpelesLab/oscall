//! `time` on Linux: `clock_gettime`, `clock_getres` and `clock_nanosleep`,
//! in their 64-bit time variants on 32-bit architectures.

use core::time::Duration;

use crate::sys::syscall;
use crate::time::{Clock, Timestamp};
use crate::{ErrorKind, Result};

// include/uapi/linux/time.h
const CLOCK_REALTIME: u32 = 0;
const CLOCK_MONOTONIC: u32 = 1;
const CLOCK_PROCESS_CPUTIME_ID: u32 = 2;
const CLOCK_THREAD_CPUTIME_ID: u32 = 3;
const CLOCK_BOOTTIME: u32 = 7;
const TIMER_ABSTIME: u32 = 1;

/// `struct __kernel_timespec`: what the `*_time64` calls of 32-bit
/// architectures take, and the layout of `struct timespec` on 64-bit ones.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(crate) struct Timespec {
    pub(crate) sec: i64,
    pub(crate) nsec: i64,
}

impl Timespec {
    /// The duration as a `timespec`; seconds beyond `i64` saturate, and the
    /// kernel saturates what it cannot count in turn.
    pub(crate) fn from_duration(duration: Duration) -> Self {
        Self {
            sec: i64::try_from(duration.as_secs()).unwrap_or(i64::MAX),
            nsec: duration.subsec_nanos().into(),
        }
    }

    fn to_duration(self) -> Result<Duration> {
        match (u64::try_from(self.sec), u32::try_from(self.nsec)) {
            (Ok(sec), Ok(nsec)) if nsec < 1_000_000_000 => Ok(Duration::new(sec, nsec)),
            _ => Err(ErrorKind::Other.into()),
        }
    }
}

fn gettime(id: u32) -> Result<Timespec> {
    let mut ts = Timespec::default();
    // SAFETY: the kernel writes one `__kernel_timespec` to `ts`.
    #[cfg(target_pointer_width = "32")]
    unsafe { syscall!(CLOCK_GETTIME64, id, &raw mut ts) }?;
    // SAFETY: as above; `timespec` has that layout on 64-bit architectures.
    #[cfg(target_pointer_width = "64")]
    unsafe { syscall!(CLOCK_GETTIME, id, &raw mut ts) }?;
    Ok(ts)
}

fn clock_id(clock: Clock) -> u32 {
    match clock {
        Clock::Monotonic => CLOCK_MONOTONIC,
        Clock::Boottime => CLOCK_BOOTTIME,
        Clock::ProcessCpu => CLOCK_PROCESS_CPUTIME_ID,
        Clock::ThreadCpu => CLOCK_THREAD_CPUTIME_ID,
    }
}

pub(crate) fn now() -> Result<Timestamp> {
    let ts = gettime(CLOCK_REALTIME)?;
    match u32::try_from(ts.nsec) {
        Ok(nanos) if nanos < 1_000_000_000 => Ok(Timestamp {
            secs: ts.sec,
            nanos,
        }),
        _ => Err(ErrorKind::Other.into()),
    }
}

pub(crate) fn clock(clock: Clock) -> Result<Duration> {
    gettime(clock_id(clock))?.to_duration()
}

pub(crate) fn resolution(clock: Clock) -> Result<Duration> {
    let mut ts = Timespec::default();
    // SAFETY: the kernel writes one `__kernel_timespec` to `ts`.
    #[cfg(target_pointer_width = "32")]
    unsafe { syscall!(CLOCK_GETRES_TIME64, clock_id(clock), &raw mut ts) }?;
    // SAFETY: as above; `timespec` has that layout on 64-bit architectures.
    #[cfg(target_pointer_width = "64")]
    unsafe { syscall!(CLOCK_GETRES, clock_id(clock), &raw mut ts) }?;
    ts.to_duration()
}

fn nanosleep(flags: u32, time: Duration) -> Result<()> {
    let ts = Timespec::from_duration(time);
    // SAFETY: the kernel reads one `__kernel_timespec` from `ts`; no
    // remaining time is asked for.
    #[cfg(target_pointer_width = "32")]
    unsafe {
        syscall!(
            CLOCK_NANOSLEEP_TIME64,
            CLOCK_MONOTONIC,
            flags,
            &raw const ts,
            0
        )
    }?;
    // SAFETY: as above; `timespec` has that layout on 64-bit architectures.
    #[cfg(target_pointer_width = "64")]
    unsafe { syscall!(CLOCK_NANOSLEEP, CLOCK_MONOTONIC, flags, &raw const ts, 0) }?;
    Ok(())
}

pub(crate) fn sleep(duration: Duration) -> Result<()> {
    nanosleep(0, duration)
}

pub(crate) fn sleep_until(deadline: Duration) -> Result<()> {
    nanosleep(TIMER_ABSTIME, deadline)
}
