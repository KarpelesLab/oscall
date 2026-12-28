//! How much memory there is: the system's as `sysinfo` counts it and as
//! `/proc/meminfo` does, the process's as `/proc/self/statm` does.

use crate::{Result, sys};

/// The memory of the system, in bytes: what `sysinfo` says of it. See
/// [`system_memory`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct SystemMemory {
    /// The physical memory the kernel manages (`totalram`): what is
    /// installed, less what the firmware and the kernel kept for
    /// themselves at boot. It is `MemTotal` in `/proc/meminfo`.
    pub total: u64,
    /// The memory nothing uses (`freeram`, `MemFree`). It is not what a
    /// program may still get: see [`system_memory`].
    pub free: u64,
    /// The memory of shared mappings and of `tmpfs` (`sharedram`,
    /// `Shmem`).
    pub shared: u64,
    /// The memory that holds blocks of block devices (`bufferram`,
    /// `Buffers`). The cache of the contents of files is not counted
    /// here, nor anywhere else in the answer.
    pub buffers: u64,
    /// The size of the swap space (`totalswap`).
    pub swap_total: u64,
    /// The swap space that is not in use (`freeswap`).
    pub swap_free: u64,
    /// The memory the kernel cannot address directly (`totalhigh`): none
    /// but on 32-bit kernels.
    pub high_total: u64,
    /// What of it nothing uses (`freehigh`).
    pub high_free: u64,
}

/// What `sysinfo` says of the memory of the system.
///
/// The figures are those of the machine, or of the virtual machine: a
/// container sees the same as its host, whatever its control group
/// limits it to.
///
/// **There is no "available" memory here.** `sysinfo` does not report
/// it: [`free`](SystemMemory::free) leaves out the cache of files and
/// the memory the kernel can take back, which is most of what a program
/// may still get on a system that has run for a while. The kernel's own
/// estimate of that is `MemAvailable`, a line of `/proc/meminfo`, which
/// this function does not read: [`meminfo`] does.
///
/// ```
/// # #[cfg(any(target_os = "linux", target_os = "fullrust"))] {
/// let memory = oscall::mem::linux::system_memory()?;
/// assert!(memory.total > 0);
/// # }
/// # Ok::<(), oscall::Error>(())
/// ```
pub fn system_memory() -> Result<SystemMemory> {
    sys::mem::stats::system_memory()
}

/// The memory of the system, in bytes: lines of `/proc/meminfo`. See
/// [`meminfo`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct MemInfo {
    /// The physical memory the kernel manages (`MemTotal`): the
    /// [`total`](SystemMemory::total) of `sysinfo`.
    pub total: u64,
    /// The memory nothing uses (`MemFree`).
    pub free: u64,
    /// The kernel's estimate of what programs may still get without the
    /// system swapping (`MemAvailable`): the free memory, and what of
    /// the cache of files and of the kernel's own caches it can take
    /// back, less what it keeps in reserve. `None` before Linux 3.14,
    /// which has no such line.
    pub available: Option<u64>,
    /// The memory that holds blocks of block devices (`Buffers`).
    pub buffers: u64,
    /// The cache of the contents of files (`Cached`), `tmpfs` and shared
    /// memory included, which cannot be dropped as the rest can; without
    /// [`buffers`](Self::buffers) and without the pages that are also in
    /// the swap space.
    pub cached: u64,
    /// The size of the swap space (`SwapTotal`).
    pub swap_total: u64,
    /// The swap space that is not in use (`SwapFree`).
    pub swap_free: u64,
}

/// What `/proc/meminfo` says of the memory of the system: the file is
/// opened, read and closed, and nothing is allocated.
///
/// It is another source than [`system_memory`], and not a cheaper one:
/// text the kernel writes for the occasion, which is parsed here, where
/// `sysinfo` is one system call that fills a structure. What it has
/// that `sysinfo` lacks is [`available`](MemInfo::available), and the
/// cache of files. The amounts are whole kibibytes, as the file counts
/// them. The two are read at two instants, and only the totals are sure
/// to agree.
///
/// `/proc` must be mounted. In a container the file may be one put
/// there in its place (`lxcfs`), with the figures of the container's
/// control group: what is read is then what the container is shown, not
/// what the machine has.
///
/// # Errors
///
/// [`NotFound`](crate::ErrorKind::NotFound) where `/proc` is not
/// mounted, and [`Other`](crate::ErrorKind::Other) for a file that
/// lacks one of the lines above, `MemAvailable` aside, or where one of
/// them is not a number of `kB`.
///
/// ```
/// # #[cfg(any(target_os = "linux", target_os = "fullrust"))] {
/// let memory = oscall::mem::linux::meminfo()?;
/// if let Some(available) = memory.available {
///     assert!(available <= memory.total);
/// }
/// # }
/// # Ok::<(), oscall::Error>(())
/// ```
pub fn meminfo() -> Result<MemInfo> {
    sys::mem::stats::meminfo()
}

/// The memory of the calling process, in bytes: what `/proc/self/statm`
/// says of it. See [`process_memory`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct ProcessMemory {
    /// The address space that is mapped (`size`, `VmSize`), reservations
    /// included.
    pub virtual_size: u64,
    /// The physical memory the process has pages in (`resident`,
    /// `VmRSS`): anonymous memory, pages of files and shared memory, a
    /// page shared with other processes being counted whole.
    pub resident: u64,
    /// What of `resident` is pages of files and shared memory (`shared`,
    /// `RssFile` and `RssShmem`).
    pub shared: u64,
    /// The size of the code of the program (`text`).
    pub text: u64,
    /// The size of the writable private mappings and of the stacks
    /// (`data`, `VmData` and `VmStk`): address space, not memory in use.
    pub data: u64,
}

/// What `/proc/self/statm` says of the memory of the calling process:
/// the file is opened, read and closed, and nothing is allocated.
///
/// The kernel keeps these counts per thread and adds them up from time
/// to time: `resident` and `shared` may lag behind by a few dozen pages
/// for each thread. `/proc/self/smaps_rollup` is exact, and costs a walk
/// of every page of the process.
///
/// # Errors
///
/// [`NotFound`](crate::ErrorKind::NotFound) where `/proc` is not
/// mounted, and [`Other`](crate::ErrorKind::Other) for a file that is
/// not seven numbers.
///
/// ```
/// # #[cfg(any(target_os = "linux", target_os = "fullrust"))] {
/// let memory = oscall::mem::linux::process_memory()?;
/// assert!(memory.resident > 0);
/// # }
/// # Ok::<(), oscall::Error>(())
/// ```
pub fn process_memory() -> Result<ProcessMemory> {
    sys::mem::stats::process_memory()
}
