//! `mem` on Linux and fullrust: `mmap` and its family, as raw system calls.
//!
//! The constants are those of `include/uapi/asm-generic/mman-common.h`,
//! `asm-generic/mman.h` and `linux/mman.h`, which every architecture oscall
//! supports uses unchanged.

use core::sync::atomic::{AtomicUsize, Ordering};

use crate::mem::{Advice, MapOptions, Place, Protection, Sharing};
use crate::sys::syscall;
use crate::{BorrowedHandle, ErrorKind, Result};

const PROT_NONE: usize = 0;
const PROT_READ: usize = 1;
const PROT_WRITE: usize = 2;
const PROT_EXEC: usize = 4;

const MAP_SHARED: usize = 0x01;
const MAP_PRIVATE: usize = 0x02;
const MAP_FIXED: usize = 0x10;
const MAP_ANONYMOUS: usize = 0x20;
const MAP_NORESERVE: usize = 0x4000;
const MAP_FIXED_NOREPLACE: usize = 0x10_0000;

const MS_SYNC: usize = 4;

const MADV_WILLNEED: usize = 3;
const MADV_FREE: usize = 8;
const MADV_HUGEPAGE: usize = 14;
const MADV_NOHUGEPAGE: usize = 15;

const MREMAP_MAYMOVE: usize = 1;

/// `AT_PAGESZ`, the entry of the auxiliary vector that holds the page size.
const AT_PAGESZ: usize = 6;
const AT_FDCWD: i32 = -100;
const O_RDONLY: usize = 0;
/// The same on every architecture oscall supports.
const O_CLOEXEC: usize = 0o2000000;

/// The smallest and the largest page size of the architectures supported.
const MIN_PAGE_SIZE: usize = 1 << 12;
const MAX_PAGE_SIZE: usize = 1 << 16;

/// The page size, once known: it cannot change while the process runs.
static PAGE_SIZE: AtomicUsize = AtomicUsize::new(0);

pub(crate) fn page_size() -> usize {
    match PAGE_SIZE.load(Ordering::Relaxed) {
        0 => {
            // Racing threads find the same value.
            let size = auxv_page_size()
                .or_else(probe_page_size)
                .unwrap_or(MIN_PAGE_SIZE);
            PAGE_SIZE.store(size, Ordering::Relaxed);
            size
        }
        size => size,
    }
}

pub(crate) fn allocation_granularity() -> usize {
    page_size()
}

/// The page size the kernel gave the process at startup, in the auxiliary
/// vector. Without a libc there is no pointer to the vector itself, but the
/// kernel serves a copy as `/proc/self/auxv`: pairs of words, type then
/// value.
fn auxv_page_size() -> Option<usize> {
    // The kernel passes some twenty entries; 64 leaves room.
    let mut words = [0usize; 128];
    let capacity = size_of_val(&words);
    // SAFETY: the path is NUL-terminated, and opening a file for reading
    // has no effect on the process but the descriptor returned.
    let fd = unsafe {
        syscall!(
            OPENAT,
            AT_FDCWD,
            c"/proc/self/auxv".as_ptr(),
            O_RDONLY | O_CLOEXEC,
            0
        )
    }
    .ok()?;
    let mut filled = 0;
    while filled < capacity {
        // SAFETY: the destination is the unfilled end of `words`, and any
        // bytes make valid `usize`s.
        let read = unsafe {
            syscall!(
                READ,
                fd,
                words.as_mut_ptr().cast::<u8>().add(filled),
                capacity - filled
            )
        };
        match read {
            Ok(0) | Err(_) => break,
            Ok(n) => filled += n,
        }
    }
    // SAFETY: `fd` was opened above and is used by nothing else.
    unsafe { crate::sys::close(fd as i32) };

    words[..filled / size_of::<usize>()]
        .as_chunks::<2>()
        .0
        .iter()
        .find(|entry| entry[0] == AT_PAGESZ)
        .map(|entry| entry[1])
        .filter(|size| size.is_power_of_two())
}

/// The page size found by experiment, for when `/proc` is not there (a
/// chroot, a sandbox, a process that is not dumpable): the kernel refuses to
/// change the protection of a range that does not start on a page boundary,
/// so the smallest power of two that it accepts as an offset into a mapping
/// is the size of a page.
fn probe_page_size() -> Option<usize> {
    let len = 2 * MAX_PAGE_SIZE;
    // SAFETY: a new mapping, wherever the kernel likes.
    let base = unsafe {
        mmap(
            0,
            len,
            PROT_NONE,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE,
            -1,
            0,
        )
    }
    .ok()? as usize;
    let mut found = None;
    let mut size = MIN_PAGE_SIZE;
    while size <= MAX_PAGE_SIZE {
        // SAFETY: the range is inside the mapping made above, which nothing
        // else knows of, and its protection does not change.
        if unsafe { syscall!(MPROTECT, base + size, size, PROT_NONE) }.is_ok() {
            found = Some(size);
            break;
        }
        size <<= 1;
    }
    // SAFETY: unmapping the mapping made above.
    let _ = unsafe { syscall!(MUNMAP, base, len) };
    found
}

/// `mmap`, with a 64-bit offset on every target.
///
/// # Safety
///
/// As `mmap`: with `MAP_FIXED`, the range must be the caller's to replace.
unsafe fn mmap(
    addr: usize,
    len: usize,
    prot: usize,
    flags: usize,
    fd: i32,
    offset: u64,
) -> Result<*mut u8> {
    // 32-bit targets only have `mmap2`, whose offset is in units of 4096
    // bytes whatever the page size, which lets it reach 2^44 bytes.
    #[cfg(target_pointer_width = "32")]
    let ret = {
        let units = offset >> 12;
        if offset & 0xfff != 0 || units > u32::MAX as u64 {
            return Err(ErrorKind::InvalidInput.into());
        }
        // SAFETY: the caller's contract.
        unsafe { syscall!(MMAP2, addr, len, prot, flags, fd, units) }
    };
    #[cfg(target_pointer_width = "64")]
    // SAFETY: the caller's contract.
    let ret = unsafe { syscall!(MMAP, addr, len, prot, flags, fd, offset) };
    ret.map(|addr| addr as *mut u8)
}

fn prot(protection: Protection) -> usize {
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
fn mmap_placed(
    place: Place,
    len: usize,
    prot: usize,
    flags: usize,
    fd: i32,
    offset: u64,
) -> Result<*mut u8> {
    match place {
        // SAFETY: a new mapping, wherever the kernel likes.
        Place::Anywhere => unsafe { mmap(0, len, prot, flags, fd, offset) },
        Place::At(addr) => {
            // SAFETY: a new mapping, that replaces nothing: the kernel
            // refuses a range that is not free (EEXIST).
            let ptr = unsafe { mmap(addr, len, prot, flags | MAP_FIXED_NOREPLACE, fd, offset) }?;
            if ptr.addr() != addr {
                // A kernel older than 4.17, or an emulator, that does not
                // know the flag: the address was a hint, and not followed.
                // SAFETY: the mapping was made above and nothing knows it.
                let _ = unsafe { syscall!(MUNMAP, ptr, len) };
                return Err(ErrorKind::AlreadyExists.into());
            }
            Ok(ptr)
        }
        Place::In(addr) => {
            // SAFETY: the caller of `MapOptions::in_placeholder` owns the
            // range, which MAP_FIXED replaces.
            let result = unsafe { mmap(addr, len, prot, flags | MAP_FIXED, fd, offset) };
            if result.is_err() {
                // The kernel refuses nearly everything before it touches
                // the range; in case it did not, make it a placeholder
                // again rather than leave a hole for others to fall in.
                // SAFETY: as above.
                let _ = unsafe {
                    mmap(
                        addr,
                        len,
                        PROT_NONE,
                        MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED,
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
    mmap_placed(
        options.place,
        len,
        prot(options.protection),
        MAP_PRIVATE | MAP_ANONYMOUS,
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
    mmap_placed(
        options.place,
        len,
        prot(options.protection),
        flags,
        file.as_raw(),
        offset,
    )
}

/// A placeholder is a reservation: any mapping can be mapped over.
pub(crate) fn reserve(len: usize, options: &MapOptions, _placeholder: bool) -> Result<*mut u8> {
    // MAP_NORESERVE keeps the mapping out of the kernel's memory accounting
    // until it is committed.
    mmap_placed(
        options.place,
        len,
        PROT_NONE,
        MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE,
        -1,
        0,
    )
}

/// # Safety
///
/// The range must be a whole mapping that nothing uses afterwards.
pub(crate) unsafe fn unmap(ptr: *mut u8, len: usize) -> Result<()> {
    // SAFETY: the caller's contract.
    unsafe { syscall!(MUNMAP, ptr, len) }.map(drop)
}

/// # Safety
///
/// The range must be the caller's, and the new protection must suit those
/// who use it.
pub(crate) unsafe fn protect(ptr: *mut u8, len: usize, protection: Protection) -> Result<()> {
    // SAFETY: the caller's contract.
    unsafe { syscall!(MPROTECT, ptr, len, prot(protection)) }.map(drop)
}

/// # Safety
///
/// As [`protect`].
pub(crate) unsafe fn commit(ptr: *mut u8, len: usize, protection: Protection) -> Result<()> {
    // A reservation is a mapping like any other, only inaccessible: the
    // kernel provides (and accounts for) memory once it can be written.
    // SAFETY: the caller's contract.
    unsafe { protect(ptr, len, protection) }
}

/// # Safety
///
/// The range must be anonymous memory of the caller's that nothing uses
/// afterwards.
pub(crate) unsafe fn decommit(ptr: *mut u8, len: usize) -> Result<()> {
    // Mapping over the range frees its pages and takes it out of the
    // memory accounting in one atomic step.
    // SAFETY: the caller owns the range, which MAP_FIXED replaces.
    unsafe {
        mmap(
            ptr as usize,
            len,
            PROT_NONE,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED,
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
    unsafe { syscall!(MADVISE, ptr, len, advice) }.map(drop)
}

pub(crate) fn flush(ptr: *const u8, len: usize, _file: BorrowedHandle<'_>) -> Result<()> {
    // SAFETY: msync only writes pages to their file; a range that is not
    // mapped makes it fail.
    unsafe { syscall!(MSYNC, ptr, len, MS_SYNC) }.map(drop)
}

pub(crate) fn lock(ptr: *const u8, len: usize) -> Result<()> {
    // SAFETY: locking changes nothing a program can observe in its memory; a
    // range that is not mapped makes it fail.
    unsafe { syscall!(MLOCK, ptr, len) }.map(drop)
}

pub(crate) fn unlock(ptr: *const u8, len: usize) -> Result<()> {
    // SAFETY: as `lock`.
    unsafe { syscall!(MUNLOCK, ptr, len) }.map(drop)
}

/// # Safety
///
/// The range must be a whole mapping, of which nothing uses the old address
/// if it moves nor the end if it shrinks.
pub(crate) unsafe fn remap(
    ptr: *mut u8,
    old_len: usize,
    new_len: usize,
    may_move: bool,
) -> Result<*mut u8> {
    let flags = if may_move { MREMAP_MAYMOVE } else { 0 };
    // SAFETY: the caller's contract.
    unsafe { syscall!(MREMAP, ptr, old_len, new_len, flags) }.map(|addr| addr as *mut u8)
}

pub(crate) fn huge_pages(ptr: *const u8, len: usize, enable: bool) -> Result<()> {
    let advice = if enable {
        MADV_HUGEPAGE
    } else {
        MADV_NOHUGEPAGE
    };
    // SAFETY: the hint changes how the kernel backs the range, not its
    // contents; a range that is not mapped makes it fail.
    unsafe { syscall!(MADVISE, ptr, len, advice) }.map(drop)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_size_sources_agree() {
        let probed = probe_page_size().unwrap();
        assert!(probed.is_power_of_two());
        assert!((MIN_PAGE_SIZE..=MAX_PAGE_SIZE).contains(&probed));
        assert_eq!(page_size(), probed);
        // `/proc` is mounted wherever the tests run.
        assert_eq!(auxv_page_size(), Some(probed));
    }
}
