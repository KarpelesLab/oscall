//! How much memory there is: the system's as `GlobalMemoryStatusEx` and
//! `GetPerformanceInfo` count it, the process's as `GetProcessMemoryInfo`
//! does.

use crate::{Result, sys};

/// The memory of the system and the address space of the calling
/// process, in bytes: `MEMORYSTATUSEX`. See [`system_memory`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct SystemMemory {
    /// How much of the physical memory is in use, from 0 to 100
    /// (`dwMemoryLoad`).
    pub load: u32,
    /// The physical memory the system manages (`ullTotalPhys`).
    pub total: u64,
    /// The physical memory that can be given to a program without
    /// writing anything to disk first (`ullAvailPhys`): the free pages,
    /// the zeroed ones and the standby list, which holds what was cached.
    pub available: u64,
    /// The most memory that may be committed (`ullTotalPageFile`): by the
    /// system, physical memory and paging files together, or by this
    /// process if it is limited to less.
    pub commit_limit: u64,
    /// What this process may still commit (`ullAvailPageFile`).
    pub commit_available: u64,
    /// The size of the address space of this process
    /// (`ullTotalVirtual`).
    pub virtual_total: u64,
    /// What of it is neither reserved nor committed
    /// (`ullAvailVirtual`).
    pub virtual_available: u64,
}

/// What `GlobalMemoryStatusEx` says of the memory of the system, and of
/// what this process may have of it.
///
/// The figures of physical memory are the system's; those of committed
/// memory are capped by the limits of the job the process is in, if any.
///
/// ```
/// # #[cfg(windows)] {
/// let memory = oscall::mem::windows::system_memory()?;
/// assert!(memory.available <= memory.total && memory.load <= 100);
/// # }
/// # Ok::<(), oscall::Error>(())
/// ```
pub fn system_memory() -> Result<SystemMemory> {
    sys::mem::stats::system_memory()
}

/// The memory of the system by what it is used for, and how much runs on
/// it: `PERFORMANCE_INFORMATION`. See [`performance`].
///
/// The system counts pages; the amounts of memory are given here in
/// bytes, each the system's count times [`page_size`](Self::page_size).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Performance {
    /// The size in bytes of the pages the system counts in (`PageSize`).
    pub page_size: usize,
    /// The memory that is committed, by every process and the system
    /// (`CommitTotal`).
    pub commit_total: u64,
    /// The most that may be committed without growing the paging files
    /// (`CommitLimit`).
    pub commit_limit: u64,
    /// The most that was committed at one time since the system started
    /// (`CommitPeak`).
    pub commit_peak: u64,
    /// The physical memory the system manages (`PhysicalTotal`).
    pub physical_total: u64,
    /// The physical memory that can be given to a program without
    /// writing anything to disk first (`PhysicalAvailable`).
    pub physical_available: u64,
    /// The memory of the system cache (`SystemCache`).
    pub system_cache: u64,
    /// The memory of the kernel's two pools together (`KernelTotal`).
    pub kernel_total: u64,
    /// The memory of the paged pool (`KernelPaged`).
    pub kernel_paged: u64,
    /// The memory of the nonpaged pool (`KernelNonpaged`).
    pub kernel_nonpaged: u64,
    /// The number of open handles (`HandleCount`).
    pub handles: u32,
    /// The number of processes (`ProcessCount`).
    pub processes: u32,
    /// The number of threads (`ThreadCount`).
    pub threads: u32,
}

/// What `GetPerformanceInfo` says of the system: its memory, committed,
/// physical and the kernel's, and how many handles, processes and
/// threads there are.
///
/// Unlike [`system_memory`], everything here is the system's as a whole,
/// whatever job the process is in.
pub fn performance() -> Result<Performance> {
    sys::mem::stats::performance()
}

/// The memory of the calling process, in bytes:
/// `PROCESS_MEMORY_COUNTERS_EX`. See [`process_memory`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct ProcessMemory {
    /// The number of page faults (`PageFaultCount`).
    pub page_faults: u32,
    /// The physical memory the process has pages in (`WorkingSetSize`),
    /// a page shared with other processes being counted whole.
    pub working_set: u64,
    /// The most it has been (`PeakWorkingSetSize`).
    pub working_set_peak: u64,
    /// The paged pool the process is charged with
    /// (`QuotaPagedPoolUsage`).
    pub paged_pool: u64,
    /// The most it has been (`QuotaPeakPagedPoolUsage`).
    pub paged_pool_peak: u64,
    /// The nonpaged pool the process is charged with
    /// (`QuotaNonPagedPoolUsage`).
    pub nonpaged_pool: u64,
    /// The most it has been (`QuotaPeakNonPagedPoolUsage`).
    pub nonpaged_pool_peak: u64,
    /// The memory the process committed (`PagefileUsage`): what the
    /// system promised to keep for it, in memory or in a paging file,
    /// whether it was touched or not.
    pub pagefile_usage: u64,
    /// The most it has been (`PeakPagefileUsage`).
    pub pagefile_usage_peak: u64,
    /// The committed memory that cannot be shared with another process
    /// (`PrivateUsage`).
    pub private_usage: u64,
}

/// What `GetProcessMemoryInfo` says of the memory of the calling
/// process.
///
/// ```
/// # #[cfg(windows)] {
/// let memory = oscall::mem::windows::process_memory()?;
/// assert!(memory.working_set > 0);
/// # }
/// # Ok::<(), oscall::Error>(())
/// ```
pub fn process_memory() -> Result<ProcessMemory> {
    sys::mem::stats::process_memory()
}
