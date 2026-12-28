//! `mem::macos`: the memory of the system as the host port and `sysctl`
//! count it, and that of the process as its task port does.
//!
//! The structures are those of `<mach/vm_statistics.h>`,
//! `<mach/task_info.h>` and `<sys/sysctl.h>`, the same on x86_64 and on
//! aarch64. Both Mach calls take the length of the structure as a number
//! of `natural_t`, 32 bits each, fill what of it they know and say how
//! much that was: a kernel that knows less than oscall leaves the tail as
//! it was, and one that knows more is asked for no more than this.

use core::ffi::{c_char, c_int, c_void};
use core::ptr::null_mut;

use super::{KERN_SUCCESS, mach_task_self_};
use crate::mem::macos::{ProcessMemory, SwapUsage, VmStatistics};
use crate::sys::cvt;
use crate::{ErrorKind, Result};

unsafe extern "C" {
    // <mach/mach_init.h>: a send right to the host port, which the caller
    // owns.
    fn mach_host_self() -> u32;
    // <mach/mach_port.h>
    fn mach_port_deallocate(task: u32, name: u32) -> c_int;
    // <mach/mach_host.h>
    fn host_statistics64(host: u32, flavor: c_int, info: *mut c_int, count: *mut u32) -> c_int;
    fn host_page_size(host: u32, size: *mut usize) -> c_int;
    // <mach/task.h>
    fn task_info(task: u32, flavor: u32, info: *mut c_int, count: *mut u32) -> c_int;
    // <sys/sysctl.h>
    fn sysctlbyname(
        name: *const c_char,
        old: *mut c_void,
        old_len: *mut usize,
        new: *mut c_void,
        new_len: usize,
    ) -> c_int;
}

// <mach/host_info.h>
const HOST_VM_INFO64: c_int = 4;
// <mach/task_info.h>
const TASK_VM_INFO: u32 = 22;

/// `struct vm_statistics64`, as of its second revision. Every
/// member is at a multiple of its size: the structure has no padding, and
/// is aligned on 8 bytes as the header says.
#[repr(C)]
#[derive(Default)]
struct VmStatistics64 {
    free_count: u32,
    active_count: u32,
    inactive_count: u32,
    wire_count: u32,
    zero_fill_count: u64,
    reactivations: u64,
    pageins: u64,
    pageouts: u64,
    faults: u64,
    cow_faults: u64,
    lookups: u64,
    hits: u64,
    purges: u64,
    purgeable_count: u32,
    speculative_count: u32,
    // Revision 1, OS X 10.9.
    decompressions: u64,
    compressions: u64,
    swapins: u64,
    swapouts: u64,
    compressor_page_count: u32,
    throttled_count: u32,
    external_page_count: u32,
    internal_page_count: u32,
    total_uncompressed_pages_in_compressor: u64,
    // Revision 2.
    swapped_count: u64,
}

/// `HOST_VM_INFO64_REV2_COUNT`, the length of the whole structure, and
/// `HOST_VM_INFO64_REV1_COUNT`, its length without `swapped_count`.
const HOST_VM_INFO64_REV2_COUNT: u32 = (size_of::<VmStatistics64>() / size_of::<u32>()) as u32;
const HOST_VM_INFO64_REV1_COUNT: u32 = HOST_VM_INFO64_REV2_COUNT - 2;

const _: () = assert!(
    size_of::<VmStatistics64>() == 160
        && align_of::<VmStatistics64>() == 8
        && HOST_VM_INFO64_REV1_COUNT == 38
);

/// `struct task_vm_info`, as of its first revision (OS X 10.11): what
/// comes after `phys_footprint` is not asked for. The header packs the
/// structure on 4 bytes, which moves nothing in this part of it and
/// leaves it an alignment of 4.
#[repr(C, packed(4))]
#[derive(Default)]
struct TaskVmInfo {
    virtual_size: u64,
    region_count: i32,
    page_size: i32,
    resident_size: u64,
    resident_size_peak: u64,
    /// Always zero.
    _device: [u64; 2],
    internal: u64,
    internal_peak: u64,
    external: u64,
    external_peak: u64,
    reusable: u64,
    reusable_peak: u64,
    /// What only `TASK_VM_INFO_PURGEABLE` fills, by a walk of the
    /// address space.
    _purgeable_volatile: [u64; 3],
    compressed: u64,
    compressed_peak: u64,
    compressed_lifetime: u64,
    // Revision 1.
    phys_footprint: u64,
}

/// `TASK_VM_INFO_REV1_COUNT`.
const TASK_VM_INFO_REV1_COUNT: u32 = (size_of::<TaskVmInfo>() / size_of::<u32>()) as u32;

const _: () = assert!(size_of::<TaskVmInfo>() == 152 && TASK_VM_INFO_REV1_COUNT == 38);

/// `struct xsw_usage`.
#[repr(C)]
#[derive(Default)]
struct XswUsage {
    total: u64,
    avail: u64,
    used: u64,
    page_size: u32,
    encrypted: c_int,
}

const _: () = assert!(size_of::<XswUsage>() == 32);

/// A Mach call's result: its errors are not `errno`s.
fn kern(result: c_int) -> Result<()> {
    if result == KERN_SUCCESS {
        Ok(())
    } else {
        Err(ErrorKind::Other.into())
    }
}

/// Reads a value of `sysctl` by name, which must be exactly a `T`.
fn sysctl<T: Default>(name: &core::ffi::CStr) -> Result<T> {
    let mut value = T::default();
    let mut len = size_of::<T>();
    // SAFETY: the name is NUL-terminated, and the function writes at most
    // `len` bytes to `value`, which is that long. `T` is an integer or a
    // structure of integers: any bytes are a value of it.
    cvt(unsafe {
        sysctlbyname(
            name.as_ptr(),
            (&raw mut value).cast(),
            &raw mut len,
            null_mut(),
            0,
        )
    })?;
    if len == size_of::<T>() {
        Ok(value)
    } else {
        Err(ErrorKind::Other.into())
    }
}

pub(crate) fn physical_memory() -> Result<u64> {
    sysctl::<u64>(c"hw.memsize")
}

pub(crate) fn swap_usage() -> Result<SwapUsage> {
    let usage = sysctl::<XswUsage>(c"vm.swapusage")?;
    Ok(SwapUsage {
        total: usage.total,
        available: usage.avail,
        used: usage.used,
        page_size: usage.page_size,
        encrypted: usage.encrypted != 0,
    })
}

pub(crate) fn vm_statistics() -> Result<VmStatistics> {
    let mut stats = VmStatistics64::default();
    let mut count = HOST_VM_INFO64_REV2_COUNT;
    let mut page_size = 0usize;
    // SAFETY: `mach_host_self` returns a send right this function owns
    // and gives back before it returns. `host_statistics64` writes at most
    // `count` 32-bit words to `stats`, which is that long and aligned for
    // them, and `host_page_size` one `vm_size_t`. The port of this task
    // is always valid.
    let (result, page_result) = unsafe {
        let host = mach_host_self();
        let result = host_statistics64(
            host,
            HOST_VM_INFO64,
            (&raw mut stats).cast(),
            &raw mut count,
        );
        let page_result = host_page_size(host, &raw mut page_size);
        mach_port_deallocate(mach_task_self_, host);
        (result, page_result)
    };
    kern(result)?;
    kern(page_result)?;
    // The kernel counts in pages of its own, which a translated program
    // (an x86_64 one on Apple silicon) has a quarter of: `host_page_size`
    // is the kernel's, and `getpagesize` the program's.
    let page = page_size as u64;
    let bytes = |pages: u32| u64::from(pages) * page;
    Ok(VmStatistics {
        page_size: page,
        free: bytes(stats.free_count),
        active: bytes(stats.active_count),
        inactive: bytes(stats.inactive_count),
        wired: bytes(stats.wire_count),
        purgeable: bytes(stats.purgeable_count),
        speculative: bytes(stats.speculative_count),
        compressor: bytes(stats.compressor_page_count),
        throttled: bytes(stats.throttled_count),
        external: bytes(stats.external_page_count),
        internal: bytes(stats.internal_page_count),
        compressed: stats
            .total_uncompressed_pages_in_compressor
            .saturating_mul(page),
        // A kernel that does not know the member says so in the length
        // it filled.
        swapped: (count >= HOST_VM_INFO64_REV2_COUNT)
            .then(|| stats.swapped_count.saturating_mul(page)),
        zero_fills: stats.zero_fill_count,
        reactivations: stats.reactivations,
        pageins: stats.pageins,
        pageouts: stats.pageouts,
        faults: stats.faults,
        cow_faults: stats.cow_faults,
        lookups: stats.lookups,
        hits: stats.hits,
        purges: stats.purges,
        decompressions: stats.decompressions,
        compressions: stats.compressions,
        swapins: stats.swapins,
        swapouts: stats.swapouts,
    })
}

pub(crate) fn process_memory() -> Result<ProcessMemory> {
    let mut info = TaskVmInfo::default();
    let mut count = TASK_VM_INFO_REV1_COUNT;
    // SAFETY: the call writes at most `count` 32-bit words to `info`,
    // which is that long and aligned for them; the port of this task is
    // always valid.
    kern(unsafe {
        task_info(
            mach_task_self_,
            TASK_VM_INFO,
            (&raw mut info).cast(),
            &raw mut count,
        )
    })?;
    Ok(ProcessMemory {
        virtual_size: info.virtual_size,
        regions: info.region_count as u32,
        page_size: info.page_size as u32,
        resident: info.resident_size,
        resident_peak: info.resident_size_peak,
        internal: info.internal,
        internal_peak: info.internal_peak,
        external: info.external,
        external_peak: info.external_peak,
        reusable: info.reusable,
        reusable_peak: info.reusable_peak,
        compressed: info.compressed,
        compressed_peak: info.compressed_peak,
        compressed_lifetime: info.compressed_lifetime,
        footprint: info.phys_footprint,
    })
}
