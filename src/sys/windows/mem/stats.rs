//! `mem::windows`: the memory of the system as `GlobalMemoryStatusEx` and
//! `GetPerformanceInfo` count it, and that of the process as
//! `GetProcessMemoryInfo` does.
//!
//! The two functions of `psapi` are those `kernel32.dll` exports under a
//! `K32` prefix since Windows 7, which is what the headers call when
//! `PSAPI_VERSION` is 2.

use core::mem::MaybeUninit;

use crate::Result;
use crate::mem::windows::{Performance, ProcessMemory, SystemMemory};
use crate::sys::{RawHandle, cvt, dll};

/// `MEMORYSTATUSEX`: two `DWORD`s and seven `DWORDLONG`s, 64 bytes on
/// every architecture.
#[repr(C)]
struct MemoryStatusEx {
    length: u32,
    memory_load: u32,
    total_phys: u64,
    avail_phys: u64,
    total_page_file: u64,
    avail_page_file: u64,
    total_virtual: u64,
    avail_virtual: u64,
    avail_extended_virtual: u64,
}

const _: () = assert!(size_of::<MemoryStatusEx>() == 64);

/// `PERFORMANCE_INFORMATION`: a `DWORD`, ten `SIZE_T`s and three
/// `DWORD`s.
#[repr(C)]
struct PerformanceInformation {
    cb: u32,
    commit_total: usize,
    commit_limit: usize,
    commit_peak: usize,
    physical_total: usize,
    physical_available: usize,
    system_cache: usize,
    kernel_total: usize,
    kernel_paged: usize,
    kernel_nonpaged: usize,
    page_size: usize,
    handle_count: u32,
    process_count: u32,
    thread_count: u32,
}

const _: () =
    assert!(size_of::<PerformanceInformation>() == if size_of::<usize>() == 8 { 104 } else { 56 });

/// `PROCESS_MEMORY_COUNTERS_EX`: two `DWORD`s and nine `SIZE_T`s.
#[repr(C)]
struct ProcessMemoryCountersEx {
    cb: u32,
    page_fault_count: u32,
    peak_working_set_size: usize,
    working_set_size: usize,
    quota_peak_paged_pool_usage: usize,
    quota_paged_pool_usage: usize,
    quota_peak_non_paged_pool_usage: usize,
    quota_non_paged_pool_usage: usize,
    pagefile_usage: usize,
    peak_pagefile_usage: usize,
    private_usage: usize,
}

const _: () =
    assert!(size_of::<ProcessMemoryCountersEx>() == if size_of::<usize>() == 8 { 80 } else { 44 });

dll!("kernel32.dll" {
    fn GlobalMemoryStatusEx(status: *mut MemoryStatusEx) -> i32;
    fn K32GetPerformanceInfo(info: *mut PerformanceInformation, cb: u32) -> i32;
    fn K32GetProcessMemoryInfo(
        process: RawHandle,
        counters: *mut ProcessMemoryCountersEx,
        cb: u32,
    ) -> i32;
    fn GetCurrentProcess() -> RawHandle;
});

fn memory_status() -> Result<MemoryStatusEx> {
    let mut status = MaybeUninit::<MemoryStatusEx>::zeroed();
    // SAFETY: the function fills the structure it is given, whose first
    // member says its size; zeroes are a value of it, and so is what the
    // function leaves.
    unsafe {
        (*status.as_mut_ptr()).length = size_of::<MemoryStatusEx>() as u32;
        cvt(GlobalMemoryStatusEx(status.as_mut_ptr()))?;
        Ok(status.assume_init())
    }
}

pub(crate) fn physical_memory() -> Result<u64> {
    Ok(memory_status()?.total_phys)
}

pub(crate) fn system_memory() -> Result<SystemMemory> {
    let status = memory_status()?;
    Ok(SystemMemory {
        load: status.memory_load,
        total: status.total_phys,
        available: status.avail_phys,
        commit_limit: status.total_page_file,
        commit_available: status.avail_page_file,
        virtual_total: status.total_virtual,
        virtual_available: status.avail_virtual,
    })
}

pub(crate) fn performance() -> Result<Performance> {
    let mut info = MaybeUninit::<PerformanceInformation>::zeroed();
    // SAFETY: the function fills the structure it is given, of the size
    // it is told; zeroes are a value of it, and so is what the function
    // leaves.
    let info = unsafe {
        cvt(K32GetPerformanceInfo(
            info.as_mut_ptr(),
            size_of::<PerformanceInformation>() as u32,
        ))?;
        info.assume_init()
    };
    // The structure counts pages, and says of what size.
    let page = info.page_size as u64;
    let bytes = |pages: usize| (pages as u64).saturating_mul(page);
    Ok(Performance {
        page_size: info.page_size,
        commit_total: bytes(info.commit_total),
        commit_limit: bytes(info.commit_limit),
        commit_peak: bytes(info.commit_peak),
        physical_total: bytes(info.physical_total),
        physical_available: bytes(info.physical_available),
        system_cache: bytes(info.system_cache),
        kernel_total: bytes(info.kernel_total),
        kernel_paged: bytes(info.kernel_paged),
        kernel_nonpaged: bytes(info.kernel_nonpaged),
        handles: info.handle_count,
        processes: info.process_count,
        threads: info.thread_count,
    })
}

pub(crate) fn process_memory() -> Result<ProcessMemory> {
    let mut counters = MaybeUninit::<ProcessMemoryCountersEx>::zeroed();
    // SAFETY: the function fills the structure it is given, of the size
    // it is told, for the pseudo-handle of this process, which is always
    // valid; zeroes are a value of the structure, and so is what the
    // function leaves.
    let counters = unsafe {
        cvt(K32GetProcessMemoryInfo(
            GetCurrentProcess(),
            counters.as_mut_ptr(),
            size_of::<ProcessMemoryCountersEx>() as u32,
        ))?;
        counters.assume_init()
    };
    Ok(ProcessMemory {
        page_faults: counters.page_fault_count,
        working_set: counters.working_set_size as u64,
        working_set_peak: counters.peak_working_set_size as u64,
        paged_pool: counters.quota_paged_pool_usage as u64,
        paged_pool_peak: counters.quota_peak_paged_pool_usage as u64,
        nonpaged_pool: counters.quota_non_paged_pool_usage as u64,
        nonpaged_pool_peak: counters.quota_peak_non_paged_pool_usage as u64,
        pagefile_usage: counters.pagefile_usage as u64,
        pagefile_usage_peak: counters.peak_pagefile_usage as u64,
        private_usage: counters.private_usage as u64,
    })
}
