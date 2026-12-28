//! How much memory there is: the system's as the kernel counts its pages
//! and its swap space, the process's as its task does.

use crate::{Result, sys};

/// The pages of the system and what happened to them since it started:
/// `struct vm_statistics64`. See [`vm_statistics`].
///
/// The kernel counts pages; the amounts of memory are given here in
/// bytes, each the kernel's count times [`page_size`](Self::page_size).
/// The events are counts, as the kernel has them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct VmStatistics {
    /// The size in bytes of the pages the kernel counts in
    /// (`host_page_size`): 16 KiB on Apple silicon, 4 KiB on Intel. It is
    /// not [`mem::page_size`](crate::mem::page_size) in an x86_64
    /// program that Rosetta translates, whose pages are 4 KiB on a
    /// kernel that counts in 16.
    pub page_size: u64,
    /// The memory nothing uses (`free_count`), **and** the speculative
    /// pages, which the kernel counts as free too: see
    /// [`speculative`](Self::speculative).
    pub free: u64,
    /// The memory in use that was used lately (`active_count`).
    pub active: u64,
    /// The memory in use that was not used lately (`inactive_count`),
    /// which is taken first when memory is needed.
    pub inactive: u64,
    /// The memory that cannot be paged out (`wire_count`): the kernel's
    /// own, and what programs locked.
    pub wired: u64,
    /// The memory programs marked as theirs to lose (`purgeable_count`).
    pub purgeable: u64,
    /// The memory that holds what was read ahead from files and that
    /// nothing has used yet (`speculative_count`). It is part of `free`.
    pub speculative: u64,
    /// The memory the compressor uses to hold what it compressed
    /// (`compressor_page_count`).
    pub compressor: u64,
    /// The memory of throttled pages (`throttled_count`).
    pub throttled: u64,
    /// The memory in use that holds the contents of files
    /// (`external_page_count`).
    pub external: u64,
    /// The memory in use that is anonymous (`internal_page_count`).
    pub internal: u64,
    /// The size, before it was compressed, of what the compressor holds
    /// (`total_uncompressed_pages_in_compressor`).
    pub compressed: u64,
    /// The size, before it was compressed, of what the compressor wrote
    /// to the swap files (`swapped_count`); `None` on an older system,
    /// which does not count it.
    pub swapped: Option<u64>,
    /// Pages filled with zeroes (`zero_fill_count`).
    pub zero_fills: u64,
    /// Pages that went from inactive back to active (`reactivations`).
    pub reactivations: u64,
    /// Pages read from their file or from swap (`pageins`).
    pub pageins: u64,
    /// Pages written to their file or to swap (`pageouts`).
    pub pageouts: u64,
    /// Page faults (`faults`).
    pub faults: u64,
    /// Faults that copied a page that was written to (`cow_faults`).
    pub cow_faults: u64,
    /// Lookups in the cache of objects (`lookups`).
    pub lookups: u64,
    /// Those that found what they looked for (`hits`).
    pub hits: u64,
    /// Purgeable pages that were taken (`purges`).
    pub purges: u64,
    /// Pages the compressor gave back (`decompressions`).
    pub decompressions: u64,
    /// Pages the compressor took (`compressions`).
    pub compressions: u64,
    /// Pages read back from the swap files (`swapins`).
    pub swapins: u64,
    /// Pages written to the swap files (`swapouts`).
    pub swapouts: u64,
}

/// The pages of the system, by what they are used for, and the events
/// counted since it started: `host_statistics64` with `HOST_VM_INFO64`,
/// and `host_page_size` for the size of the pages counted.
///
/// These are the figures of `vm_stat`. The kernel reports no "available"
/// memory and none is made up here; the categories overlap (speculative
/// pages are free ones, purgeable ones are active or inactive) and do not
/// add up to the memory of the machine, which is
/// [`mem::physical_memory`](crate::mem::physical_memory). The swap space
/// is [`swap_usage`].
///
/// The kernel limits how often a program is answered afresh: one that
/// asks many times a second is given the same figures again for up to a
/// second.
///
/// A failure of the Mach call is [`Other`](crate::ErrorKind::Other),
/// its error not being an `errno`.
///
/// ```
/// # #[cfg(target_os = "macos")] {
/// let stats = oscall::mem::macos::vm_statistics()?;
/// assert!(stats.speculative <= stats.free);
/// # }
/// # Ok::<(), oscall::Error>(())
/// ```
pub fn vm_statistics() -> Result<VmStatistics> {
    sys::mem::stats::vm_statistics()
}

/// The swap space of the system: `struct xsw_usage`. See [`swap_usage`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct SwapUsage {
    /// The size in bytes of the swap files there are now (`xsu_total`).
    /// The system makes and removes them as it needs: none is 0.
    pub total: u64,
    /// What of it is not in use (`xsu_avail`).
    pub available: u64,
    /// What of it is in use (`xsu_used`).
    pub used: u64,
    /// The size in bytes of a page of swap space (`xsu_pagesize`).
    pub page_size: u32,
    /// Whether what is swapped is encrypted (`xsu_encrypted`).
    pub encrypted: bool,
}

/// The swap space of the system: the `vm.swapusage` of `sysctl`.
pub fn swap_usage() -> Result<SwapUsage> {
    sys::mem::stats::swap_usage()
}

/// The memory of the calling process, in bytes: the first part of
/// `struct task_vm_info`. See [`process_memory`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct ProcessMemory {
    /// The address space that is mapped (`virtual_size`), reservations
    /// included.
    pub virtual_size: u64,
    /// The number of regions it is made of (`region_count`).
    pub regions: u32,
    /// The size in bytes of a page of the process (`page_size`).
    pub page_size: u32,
    /// The physical memory the process has pages in (`resident_size`), a
    /// page shared with other processes being counted whole.
    pub resident: u64,
    /// The most `resident` has been (`resident_size_peak`).
    pub resident_peak: u64,
    /// The resident memory that is anonymous (`internal`).
    pub internal: u64,
    /// The most it has been (`internal_peak`).
    pub internal_peak: u64,
    /// The resident memory that holds the contents of files
    /// (`external`).
    pub external: u64,
    /// The most it has been (`external_peak`).
    pub external_peak: u64,
    /// The memory the process said it can do without for now
    /// (`reusable`).
    pub reusable: u64,
    /// The most it has been (`reusable_peak`).
    pub reusable_peak: u64,
    /// The size, before it was compressed, of the memory of the process
    /// that the compressor holds (`compressed`).
    pub compressed: u64,
    /// The most it has been (`compressed_peak`).
    pub compressed_peak: u64,
    /// All that was ever compressed of the process
    /// (`compressed_lifetime`).
    pub compressed_lifetime: u64,
    /// The memory the system charges the process with
    /// (`phys_footprint`): what it wrote to, in memory or compressed,
    /// with its page tables and what drivers mapped for it, and without
    /// the pages of files, which cost nothing to take back. It is the
    /// "Memory" of Activity Monitor, and what the system's limits are
    /// set on.
    pub footprint: u64,
}

/// What the task of the calling process says of its memory: `task_info`
/// with `TASK_VM_INFO`.
///
/// A failure of the Mach call is [`Other`](crate::ErrorKind::Other),
/// its error not being an `errno`.
///
/// ```
/// # #[cfg(target_os = "macos")] {
/// let memory = oscall::mem::macos::process_memory()?;
/// assert!(memory.footprint > 0);
/// # }
/// # Ok::<(), oscall::Error>(())
/// ```
pub fn process_memory() -> Result<ProcessMemory> {
    sys::mem::stats::process_memory()
}
