//! `mem` on macOS: `mmap` and its family, from `libSystem`.
//!
//! The constants are those of `<sys/mman.h>`; none of these functions has a
//! symbol variant on x86_64 or aarch64.

use core::ffi::{c_int, c_void};

use crate::mem::{Advice, MapOptions, Place, Protection, Sharing};
use crate::sys::{cvt, last_error};
use crate::{BorrowedHandle, ErrorKind, Result};

unsafe extern "C" {
    fn getpagesize() -> c_int;
    fn mmap(
        addr: *mut c_void,
        len: usize,
        prot: c_int,
        flags: c_int,
        fd: c_int,
        offset: i64,
    ) -> *mut c_void;
    fn munmap(addr: *mut c_void, len: usize) -> c_int;
    fn mprotect(addr: *mut c_void, len: usize, prot: c_int) -> c_int;
    fn msync(addr: *mut c_void, len: usize, flags: c_int) -> c_int;
    fn madvise(addr: *mut c_void, len: usize, advice: c_int) -> c_int;
    fn mlock(addr: *const c_void, len: usize) -> c_int;
    fn munlock(addr: *const c_void, len: usize) -> c_int;
    // <libkern/OSCacheControl.h>
    fn sys_icache_invalidate(start: *mut c_void, len: usize);
    // <pthread.h>, macOS 11.0 on both architectures.
    fn pthread_jit_write_protect_supported_np() -> c_int;
    fn pthread_jit_write_protect_np(enabled: c_int);
}

const PROT_NONE: c_int = 0;
const PROT_READ: c_int = 1;
const PROT_WRITE: c_int = 2;
const PROT_EXEC: c_int = 4;

const MAP_SHARED: c_int = 0x0001;
const MAP_PRIVATE: c_int = 0x0002;
const MAP_FIXED: c_int = 0x0010;
const MAP_NORESERVE: c_int = 0x0040;
const MAP_JIT: c_int = 0x0800;
const MAP_ANON: c_int = 0x1000;
const MAP_FAILED: *mut c_void = !0 as *mut c_void;

const MS_SYNC: c_int = 0x0010;

/// `MapOptionsExt::jit`, in the `extra` of `MapOptions`.
pub(crate) const EXTRA_JIT: u32 = 1;

/// The `mmap` flags of the options that only macOS has.
fn extra(options: &MapOptions) -> c_int {
    if options.extra & EXTRA_JIT != 0 {
        MAP_JIT
    } else {
        0
    }
}

const MADV_WILLNEED: c_int = 3;
const MADV_FREE: c_int = 5;

pub(crate) fn page_size() -> usize {
    // SAFETY: getpagesize takes nothing, cannot fail, and only reads a
    // value the kernel shares with every process.
    unsafe { getpagesize() as usize }
}

pub(crate) fn allocation_granularity() -> usize {
    page_size()
}

/// `mmap`, with its result as a `Result`.
///
/// # Safety
///
/// As `mmap`: with `MAP_FIXED`, the range must be the caller's to replace.
unsafe fn map(
    addr: *mut u8,
    len: usize,
    prot: c_int,
    flags: c_int,
    fd: c_int,
    offset: u64,
) -> Result<*mut u8> {
    let Ok(offset) = i64::try_from(offset) else {
        return Err(ErrorKind::InvalidInput.into());
    };
    // SAFETY: the caller's contract.
    let ptr = unsafe { mmap(addr.cast(), len, prot, flags, fd, offset) };
    if ptr == MAP_FAILED {
        Err(last_error())
    } else {
        Ok(ptr.cast())
    }
}

fn prot(protection: Protection) -> c_int {
    let mut prot = PROT_NONE;
    if protection.contains(Protection::READ) {
        prot |= PROT_READ;
    }
    if protection.contains(Protection::WRITE) {
        prot |= PROT_WRITE;
    }
    if protection.contains(Protection::EXECUTE) {
        prot |= PROT_EXEC;
    }
    prot
}

/// `mmap` where `place` says.
fn map_placed(
    place: Place,
    len: usize,
    prot: c_int,
    flags: c_int,
    fd: c_int,
    offset: u64,
) -> Result<*mut u8> {
    match place {
        // SAFETY: a new mapping, wherever the kernel likes.
        Place::Anywhere => unsafe { map(core::ptr::null_mut(), len, prot, flags, fd, offset) },
        Place::At(addr) => {
            // There is no request for an address that fails when it is
            // taken, short of Mach calls that know nothing of files. The
            // address is a hint: the kernel starts looking for free space
            // there, so that a free range is the one it finds.
            // SAFETY: a new mapping, wherever the kernel likes.
            let ptr = unsafe { map(addr as *mut u8, len, prot, flags, fd, offset) }?;
            if ptr.addr() != addr {
                // SAFETY: the mapping was made above and nothing knows it.
                unsafe { munmap(ptr.cast(), len) };
                return Err(ErrorKind::AlreadyExists.into());
            }
            Ok(ptr)
        }
        Place::In(addr) => {
            // SAFETY: the caller of `MapOptions::in_placeholder` owns the
            // range, which MAP_FIXED replaces.
            let result = unsafe { map(addr as *mut u8, len, prot, flags | MAP_FIXED, fd, offset) };
            if result.is_err() {
                // The kernel refuses nearly everything before it touches
                // the range; in case it did not, make it a placeholder
                // again rather than leave a hole for others to fall in.
                // SAFETY: as above.
                let _ = unsafe {
                    map(
                        addr as *mut u8,
                        len,
                        PROT_NONE,
                        MAP_PRIVATE | MAP_ANON | MAP_NORESERVE | MAP_FIXED,
                        -1,
                        0,
                    )
                };
            }
            result
        }
    }
}

pub(crate) fn map_anonymous(len: usize, options: &MapOptions) -> Result<*mut u8> {
    map_placed(
        options.place,
        len,
        prot(options.protection),
        MAP_PRIVATE | MAP_ANON | extra(options),
        -1,
        0,
    )
}

pub(crate) fn map_file(
    file: BorrowedHandle<'_>,
    offset: u64,
    len: usize,
    sharing: Sharing,
    options: &MapOptions,
) -> Result<*mut u8> {
    let flags = match sharing {
        Sharing::Shared => MAP_SHARED,
        Sharing::Private => MAP_PRIVATE,
    };
    map_placed(
        options.place,
        len,
        prot(options.protection),
        flags | extra(options),
        file.as_raw(),
        offset,
    )
}

/// A placeholder is a reservation: any mapping can be mapped over.
pub(crate) fn reserve(len: usize, options: &MapOptions, _placeholder: bool) -> Result<*mut u8> {
    map_placed(
        options.place,
        len,
        PROT_NONE,
        MAP_PRIVATE | MAP_ANON | MAP_NORESERVE | extra(options),
        -1,
        0,
    )
}

/// # Safety
///
/// The range must be a whole mapping that nothing uses afterwards.
pub(crate) unsafe fn unmap(ptr: *mut u8, len: usize) -> Result<()> {
    // SAFETY: the caller's contract.
    cvt(unsafe { munmap(ptr.cast(), len) }).map(drop)
}

/// # Safety
///
/// The range must be the caller's, and the new protection must suit those
/// who use it.
pub(crate) unsafe fn protect(ptr: *mut u8, len: usize, protection: Protection) -> Result<()> {
    // SAFETY: the caller's contract.
    cvt(unsafe { mprotect(ptr.cast(), len, prot(protection)) }).map(drop)
}

/// # Safety
///
/// As [`protect`].
pub(crate) unsafe fn commit(ptr: *mut u8, len: usize, protection: Protection) -> Result<()> {
    // A reservation is a mapping like any other, only inaccessible.
    // SAFETY: the caller's contract.
    unsafe { protect(ptr, len, protection) }
}

/// # Safety
///
/// The range must be anonymous memory of the caller's that nothing uses
/// afterwards.
pub(crate) unsafe fn decommit(ptr: *mut u8, len: usize) -> Result<()> {
    // Mapping over the range frees its pages in one atomic step.
    // SAFETY: the caller owns the range, which MAP_FIXED replaces.
    unsafe {
        map(
            ptr,
            len,
            PROT_NONE,
            MAP_PRIVATE | MAP_ANON | MAP_NORESERVE | MAP_FIXED,
            -1,
            0,
        )
    }
    .map(drop)
}

/// # Safety
///
/// The range must be the caller's, with contents nothing relies on if they
/// are discarded.
pub(crate) unsafe fn advise(ptr: *mut u8, len: usize, advice: Advice) -> Result<()> {
    let advice = match advice {
        Advice::WillNeed => MADV_WILLNEED,
        Advice::Discard => MADV_FREE,
    };
    // SAFETY: the caller's contract.
    cvt(unsafe { madvise(ptr.cast(), len, advice) }).map(drop)
}

pub(crate) fn flush(ptr: *const u8, len: usize, _file: BorrowedHandle<'_>) -> Result<()> {
    // SAFETY: msync only writes pages to their file; a range that is not
    // mapped makes it fail.
    cvt(unsafe { msync(ptr.cast_mut().cast(), len, MS_SYNC) }).map(drop)
}

pub(crate) fn lock(ptr: *const u8, len: usize) -> Result<()> {
    // SAFETY: locking changes nothing a program can observe in its memory; a
    // range that is not mapped makes it fail.
    cvt(unsafe { mlock(ptr.cast(), len) }).map(drop)
}

pub(crate) fn unlock(ptr: *const u8, len: usize) -> Result<()> {
    // SAFETY: as `lock`.
    cvt(unsafe { munlock(ptr.cast(), len) }).map(drop)
}

/// # Safety
///
/// The range must be readable memory.
pub(crate) unsafe fn flush_instruction_cache(ptr: *const u8, len: usize) -> Result<()> {
    // SAFETY: the caller's contract. The function does nothing on Intel
    // processors, and cannot fail.
    unsafe { sys_icache_invalidate(ptr.cast_mut().cast(), len) };
    Ok(())
}

pub(crate) fn jit_write_protect_supported() -> bool {
    // SAFETY: the function takes nothing and only reads what the system
    // knows of the processor.
    unsafe { pthread_jit_write_protect_supported_np() != 0 }
}

/// # Safety
///
/// The thread must use the `MAP_JIT` mappings as the new state allows.
pub(crate) unsafe fn jit_write_protect(protect: bool) {
    // SAFETY: the caller's contract.
    unsafe { pthread_jit_write_protect_np(protect as c_int) };
}
