//! Job objects.

use core::ffi::c_void;
use core::ptr;
use core::time::Duration;

use crate::process::windows::{JobAccounting, JobLimits};
use crate::sys::{cvt, dll, last_error};
use crate::{BorrowedHandle, OwnedHandle, Result};

/// `JOBOBJECT_BASIC_LIMIT_INFORMATION`. The two times are `LARGE_INTEGER`s,
/// which align the structure to 8 bytes on 32-bit Windows too.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct BasicLimits {
    per_process_user_time_limit: i64,
    per_job_user_time_limit: i64,
    limit_flags: u32,
    minimum_working_set_size: usize,
    maximum_working_set_size: usize,
    active_process_limit: u32,
    affinity: usize,
    priority_class: u32,
    scheduling_class: u32,
}

/// `JOBOBJECT_EXTENDED_LIMIT_INFORMATION`: the basic limits, an
/// `IO_COUNTERS` (six 64-bit counts) and four sizes.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct ExtendedLimits {
    basic: BasicLimits,
    io: [u64; 6],
    process_memory_limit: usize,
    job_memory_limit: usize,
    peak_process_memory_used: usize,
    peak_job_memory_used: usize,
}

/// `JOBOBJECT_BASIC_ACCOUNTING_INFORMATION`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct BasicAccounting {
    total_user_time: i64,
    total_kernel_time: i64,
    this_period_total_user_time: i64,
    this_period_total_kernel_time: i64,
    total_page_fault_count: u32,
    total_processes: u32,
    active_processes: u32,
    total_terminated_processes: u32,
}

#[cfg(target_pointer_width = "64")]
const _: () = {
    assert!(size_of::<BasicLimits>() == 64);
    assert!(size_of::<ExtendedLimits>() == 144);
};
#[cfg(target_pointer_width = "32")]
const _: () = {
    assert!(size_of::<BasicLimits>() == 48);
    assert!(size_of::<ExtendedLimits>() == 112);
};
const _: () = assert!(size_of::<BasicAccounting>() == 48);

dll!("kernel32.dll" {
    fn CreateJobObjectW(attributes: *const c_void, name: *const u16) -> *mut c_void;
    fn AssignProcessToJobObject(job: *mut c_void, process: *mut c_void) -> i32;
    fn SetInformationJobObject(job: *mut c_void, class: u32, info: *const c_void, len: u32) -> i32;
    fn QueryInformationJobObject(
        job: *mut c_void,
        class: u32,
        info: *mut c_void,
        len: u32,
        returned: *mut u32,
    ) -> i32;
    fn TerminateJobObject(job: *mut c_void, code: u32) -> i32;
});

/// `JobObjectBasicAccountingInformation`.
const BASIC_ACCOUNTING_INFORMATION: u32 = 1;
/// `JobObjectExtendedLimitInformation`.
const EXTENDED_LIMIT_INFORMATION: u32 = 9;

const JOB_OBJECT_LIMIT_PROCESS_TIME: u32 = 0x0002;
const JOB_OBJECT_LIMIT_JOB_TIME: u32 = 0x0004;
const JOB_OBJECT_LIMIT_ACTIVE_PROCESS: u32 = 0x0008;
const JOB_OBJECT_LIMIT_PROCESS_MEMORY: u32 = 0x0100;
const JOB_OBJECT_LIMIT_JOB_MEMORY: u32 = 0x0200;
const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x2000;

/// A count of 100 nanoseconds as a duration.
fn duration(units: i64) -> Duration {
    let units = units.max(0) as u64;
    Duration::new(units / 10_000_000, (units % 10_000_000) as u32 * 100)
}

/// A duration as a count of 100 nanoseconds, at most what fits.
fn units(duration: Duration) -> i64 {
    i64::try_from(duration.as_nanos() / 100).unwrap_or(i64::MAX)
}

pub(crate) fn create() -> Result<OwnedHandle> {
    // SAFETY: no attributes (the handle is not inheritable) and no name.
    let handle = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
    if handle.is_null() {
        return Err(last_error());
    }
    // SAFETY: the handle was just created.
    Ok(unsafe { OwnedHandle::from_raw(handle) })
}

pub(crate) fn assign(job: BorrowedHandle<'_>, process: BorrowedHandle<'_>) -> Result<()> {
    // SAFETY: no memory is involved.
    cvt(unsafe { AssignProcessToJobObject(job.as_raw(), process.as_raw()) })
}

pub(crate) fn set_limits(job: BorrowedHandle<'_>, limits: &JobLimits) -> Result<()> {
    let size = |bytes: u64| usize::try_from(bytes).unwrap_or(usize::MAX);
    let mut info = ExtendedLimits::default();
    let mut flags = 0;
    if let Some(bytes) = limits.process_memory {
        flags |= JOB_OBJECT_LIMIT_PROCESS_MEMORY;
        info.process_memory_limit = size(bytes);
    }
    if let Some(bytes) = limits.job_memory {
        flags |= JOB_OBJECT_LIMIT_JOB_MEMORY;
        info.job_memory_limit = size(bytes);
    }
    if let Some(count) = limits.active_processes {
        flags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        info.basic.active_process_limit = count;
    }
    if let Some(time) = limits.process_time {
        flags |= JOB_OBJECT_LIMIT_PROCESS_TIME;
        info.basic.per_process_user_time_limit = units(time);
    }
    if let Some(time) = limits.job_time {
        flags |= JOB_OBJECT_LIMIT_JOB_TIME;
        info.basic.per_job_user_time_limit = units(time);
    }
    if limits.kill_on_close {
        flags |= JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    }
    info.basic.limit_flags = flags;
    // SAFETY: `info` is readable for the length given.
    cvt(unsafe {
        SetInformationJobObject(
            job.as_raw(),
            EXTENDED_LIMIT_INFORMATION,
            (&raw const info).cast(),
            size_of::<ExtendedLimits>() as u32,
        )
    })
}

pub(crate) fn limits(job: BorrowedHandle<'_>) -> Result<JobLimits> {
    let mut info = ExtendedLimits::default();
    // SAFETY: `info` is writable for the length given.
    cvt(unsafe {
        QueryInformationJobObject(
            job.as_raw(),
            EXTENDED_LIMIT_INFORMATION,
            (&raw mut info).cast(),
            size_of::<ExtendedLimits>() as u32,
            ptr::null_mut(),
        )
    })?;
    let flags = info.basic.limit_flags;
    let mut limits = JobLimits::new();
    if flags & JOB_OBJECT_LIMIT_PROCESS_MEMORY != 0 {
        limits.process_memory = Some(info.process_memory_limit as u64);
    }
    if flags & JOB_OBJECT_LIMIT_JOB_MEMORY != 0 {
        limits.job_memory = Some(info.job_memory_limit as u64);
    }
    if flags & JOB_OBJECT_LIMIT_ACTIVE_PROCESS != 0 {
        limits.active_processes = Some(info.basic.active_process_limit);
    }
    if flags & JOB_OBJECT_LIMIT_PROCESS_TIME != 0 {
        limits.process_time = Some(duration(info.basic.per_process_user_time_limit));
    }
    if flags & JOB_OBJECT_LIMIT_JOB_TIME != 0 {
        limits.job_time = Some(duration(info.basic.per_job_user_time_limit));
    }
    limits.kill_on_close = flags & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE != 0;
    Ok(limits)
}

pub(crate) fn terminate(job: BorrowedHandle<'_>, code: u32) -> Result<()> {
    // SAFETY: no memory is involved.
    cvt(unsafe { TerminateJobObject(job.as_raw(), code) })
}

pub(crate) fn accounting(job: BorrowedHandle<'_>) -> Result<JobAccounting> {
    let mut info = BasicAccounting::default();
    // SAFETY: `info` is writable for the length given.
    cvt(unsafe {
        QueryInformationJobObject(
            job.as_raw(),
            BASIC_ACCOUNTING_INFORMATION,
            (&raw mut info).cast(),
            size_of::<BasicAccounting>() as u32,
            ptr::null_mut(),
        )
    })?;
    Ok(JobAccounting {
        user_time: duration(info.total_user_time),
        system_time: duration(info.total_kernel_time),
        total_processes: info.total_processes,
        active_processes: info.active_processes,
        terminated_processes: info.total_terminated_processes,
    })
}
