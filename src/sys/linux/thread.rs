//! `thread` on Linux: `gettid`, `sched_yield`, the affinity calls,
//! `prctl` for the name, the nice value and the I/O priority.

use crate::sys::syscall;
use crate::thread::linux::{self, IoClass, IoPriority, IoPriorityOf};
use crate::thread::{IoPolicy, IoPolicyScope};
use crate::{ErrorKind, Result};

// include/uapi/linux/prctl.h
const PR_SET_NAME: u32 = 15;
const PR_GET_NAME: u32 = 16;

/// `TASK_COMM_LEN`: the size of a task's name, with its NUL.
const COMM_LEN: usize = 16;

pub(crate) const NAME_MAX: usize = COMM_LEN - 1;

/// The most processors a kernel can be built for (`CONFIG_NR_CPUS`).
const MAX_CPUS: usize = 8192;

pub(crate) mod spawn;

/// `ioprio_get`: the value of a thread, or the highest of a process group
/// or of a user's threads. `which` is an `IOPRIO_WHO_*`.
pub(crate) fn io_priority(which: u32, who: u32) -> Result<u16> {
    // SAFETY: ioprio_get takes two integers.
    let raw = unsafe { syscall!(IOPRIO_GET, which, who) }?;
    // The value is the 16 bits the kernel keeps.
    u16::try_from(raw).map_err(|_| ErrorKind::Other.into())
}

/// `ioprio_set`, with the same `which` and `who`.
pub(crate) fn set_io_priority(which: u32, who: u32, priority: u16) -> Result<()> {
    // SAFETY: ioprio_set takes three integers.
    unsafe { syscall!(IOPRIO_SET, which, who, priority) }?;
    Ok(())
}

pub(crate) fn io_policy(scope: IoPolicyScope) -> Result<IoPolicy> {
    if scope == IoPolicyScope::Process {
        return Err(ErrorKind::Unsupported.into());
    }
    let priority = linux::io_priority(IoPriorityOf::CALLING_THREAD)?;
    Ok(match priority.class().ok_or(ErrorKind::Other)? {
        IoClass::None => IoPolicy::Default,
        IoClass::RealTime => IoPolicy::Important,
        IoClass::BestEffort => match priority.level() {
            0..=3 => IoPolicy::Important,
            4 => IoPolicy::Standard,
            _ => IoPolicy::Utility,
        },
        IoClass::Idle => IoPolicy::Throttle,
    })
}

pub(crate) fn set_io_policy(scope: IoPolicyScope, policy: IoPolicy) -> Result<()> {
    // IOPRIO_WHO_PROCESS names one thread, even when given a PID.
    if scope == IoPolicyScope::Process {
        return Err(ErrorKind::Unsupported.into());
    }
    let priority = match policy {
        IoPolicy::Default => IoPriority::NONE,
        IoPolicy::Important => IoPriority::new(IoClass::BestEffort, 0)?,
        IoPolicy::Standard => IoPriority::new(IoClass::BestEffort, 4)?,
        IoPolicy::Utility => IoPriority::new(IoClass::BestEffort, 7)?,
        IoPolicy::Throttle => IoPriority::IDLE,
        IoPolicy::Passive => return Err(ErrorKind::Unsupported.into()),
    };
    linux::set_io_priority(IoPriorityOf::CALLING_THREAD, priority)
}

pub(crate) fn id() -> u64 {
    // SAFETY: gettid takes nothing and cannot fail.
    unsafe { syscall!(GETTID) }.unwrap_or(0) as u64
}

pub(crate) fn yield_now() {
    // SAFETY: sched_yield takes nothing and cannot fail.
    let _ = unsafe { syscall!(SCHED_YIELD) };
}

/// The stack the calling thread runs on: one `spawn_raw` made, which it
/// knows, or that of the first thread, which the kernel names
/// `[stack]` in `/proc/self/maps`, with the room `RLIMIT_STACK` leaves it
/// to grow.
pub(crate) fn stack_bounds() -> Result<core::ops::Range<usize>> {
    let here = 0u8;
    let address = core::ptr::from_ref(&here).addr();
    if let Some(stack) = spawn::stack_of(address) {
        return Ok(stack);
    }
    let mut name = [0u8; 16];
    let region = match crate::mem::linux::query(&raw const here, &mut name) {
        Ok(Some(region)) => region,
        // A path that does not fit is no `[stack]`.
        Ok(None) => return Err(ErrorKind::Other.into()),
        Err(error) if error.kind() == ErrorKind::BufferTooSmall => {
            return Err(ErrorKind::Unsupported.into());
        }
        Err(error) => return Err(error),
    };
    if region.path != b"[stack]" {
        return Err(ErrorKind::Unsupported.into());
    }
    let start = region.base.addr();
    let end = start + region.len;
    let limit = crate::sys::process::limit(crate::process::unix::Resource::Stack)?;
    // The kernel grows the stack down to the soft limit, as it is when the
    // stack grows; with none, down to whatever is mapped below.
    let lowest = match limit.soft.map(usize::try_from) {
        Some(Ok(limit)) => end.saturating_sub(limit).min(start),
        _ => start,
    };
    Ok(lowest..end)
}

pub(crate) fn affinity(mask: &mut [usize]) -> Result<()> {
    // SAFETY: the kernel writes at most the size given, the whole of
    // `mask`; 0 is the calling thread.
    let written = unsafe { syscall!(SCHED_GETAFFINITY, 0, size_of_val(mask), mask.as_mut_ptr()) }?;
    // The system call returns the size of the kernel's own mask, in bytes
    // and whole words, and leaves the rest of the buffer alone.
    let words = written / size_of::<usize>();
    mask.get_mut(words..).ok_or(ErrorKind::Other)?.fill(0);
    Ok(())
}

pub(crate) fn set_affinity(mask: &[usize]) -> Result<()> {
    // SAFETY: the kernel reads the size given, the whole of `mask`; 0 is
    // the calling thread.
    unsafe { syscall!(SCHED_SETAFFINITY, 0, size_of_val(mask), mask.as_ptr()) }?;
    Ok(())
}

pub(crate) fn available_parallelism() -> Result<usize> {
    let mut mask = [0usize; MAX_CPUS / usize::BITS as usize];
    affinity(&mut mask)?;
    Ok(mask.iter().map(|word| word.count_ones() as usize).sum())
}

pub(crate) fn set_name(name: &str) -> Result<()> {
    // The caller cut the name to `NAME_MAX` bytes: there is a NUL after it.
    let mut comm = [0u8; COMM_LEN];
    comm.get_mut(..name.len())
        .ok_or(ErrorKind::InvalidInput)?
        .copy_from_slice(name.as_bytes());
    // SAFETY: the kernel reads a NUL-terminated string of at most 16 bytes.
    unsafe { syscall!(PRCTL, PR_SET_NAME, comm.as_ptr(), 0, 0, 0) }?;
    Ok(())
}

pub(crate) fn name(buf: &mut [u8]) -> Result<usize> {
    let mut comm = [0u8; COMM_LEN];
    // SAFETY: the kernel writes 16 bytes, NUL included.
    unsafe { syscall!(PRCTL, PR_GET_NAME, comm.as_mut_ptr(), 0, 0, 0) }?;
    let len = comm.iter().position(|&b| b == 0).unwrap_or(COMM_LEN);
    buf.get_mut(..len)
        .ok_or(ErrorKind::BufferTooSmall)?
        .copy_from_slice(&comm[..len]);
    Ok(len)
}
