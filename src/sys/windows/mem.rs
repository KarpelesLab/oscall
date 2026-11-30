//! `mem` on Windows: `VirtualAlloc` and its family for anonymous memory,
//! section objects (`CreateFileMappingW`) and their views for files.
//!
//! The two kinds are released differently (`VirtualFree`, `UnmapViewOfFile`):
//! [`unmap`] asks `VirtualQuery` which one it was given.

use core::ffi::c_void;
use core::mem::MaybeUninit;
use core::ptr::{null, null_mut};
use core::sync::atomic::{AtomicUsize, Ordering};

use crate::mem::{Advice, Protection, Sharing};
use crate::sys::{RawHandle, cvt, dll, last_error};
use crate::{BorrowedHandle, ErrorKind, Result};

/// `SYSTEM_INFO`.
#[repr(C)]
struct SystemInfo {
    _oem_id: u32,
    page_size: u32,
    _minimum_application_address: *mut c_void,
    _maximum_application_address: *mut c_void,
    _active_processor_mask: usize,
    _number_of_processors: u32,
    _processor_type: u32,
    allocation_granularity: u32,
    _processor_level: u16,
    _processor_revision: u16,
}

/// `MEMORY_BASIC_INFORMATION`.
#[repr(C)]
struct MemoryBasicInformation {
    _base_address: *mut c_void,
    allocation_base: *mut c_void,
    /// `AllocationProtect`, a `DWORD`, and the padding after it, which on
    /// 64-bit targets also holds the `WORD` `PartitionId`: `RegionSize` is
    /// pointer-aligned.
    _allocation_protect: usize,
    _region_size: usize,
    state: u32,
    _protect: u32,
    kind: u32,
}

/// `WIN32_MEMORY_RANGE_ENTRY`.
#[repr(C)]
struct MemoryRangeEntry {
    virtual_address: *mut c_void,
    number_of_bytes: usize,
}

dll!("kernel32.dll" {
    fn GetSystemInfo(info: *mut SystemInfo);
    fn GetCurrentProcess() -> RawHandle;
    fn VirtualAlloc(addr: *mut c_void, size: usize, kind: u32, protect: u32) -> *mut c_void;
    fn VirtualFree(addr: *mut c_void, size: usize, kind: u32) -> i32;
    fn VirtualProtect(addr: *mut c_void, size: usize, protect: u32, old: *mut u32) -> i32;
    fn VirtualQuery(addr: *const c_void, info: *mut MemoryBasicInformation, len: usize) -> usize;
    fn VirtualLock(addr: *mut c_void, size: usize) -> i32;
    fn VirtualUnlock(addr: *mut c_void, size: usize) -> i32;
    fn PrefetchVirtualMemory(
        process: RawHandle,
        entries: usize,
        ranges: *mut MemoryRangeEntry,
        flags: u32,
    ) -> i32;
    fn CreateFileMappingW(
        file: RawHandle,
        attributes: *mut c_void,
        protect: u32,
        maximum_size_high: u32,
        maximum_size_low: u32,
        name: *const u16,
    ) -> RawHandle;
    fn MapViewOfFile(
        mapping: RawHandle,
        access: u32,
        offset_high: u32,
        offset_low: u32,
        size: usize,
    ) -> *mut c_void;
    fn UnmapViewOfFile(addr: *const c_void) -> i32;
    fn FlushViewOfFile(addr: *const c_void, size: usize) -> i32;
    fn FlushFileBuffers(file: RawHandle) -> i32;
    fn CloseHandle(handle: RawHandle) -> i32;
});

const INVALID_HANDLE_VALUE: RawHandle = -1isize as RawHandle;

const ERROR_INVALID_PARAMETER: i32 = 87;

const MEM_COMMIT: u32 = 0x1000;
const MEM_RESERVE: u32 = 0x2000;
const MEM_DECOMMIT: u32 = 0x4000;
const MEM_RELEASE: u32 = 0x8000;
const MEM_FREE: u32 = 0x1_0000;
const MEM_PRIVATE: u32 = 0x2_0000;
const MEM_RESET: u32 = 0x8_0000;

const PAGE_NOACCESS: u32 = 0x01;
const PAGE_READONLY: u32 = 0x02;
const PAGE_READWRITE: u32 = 0x04;
const PAGE_WRITECOPY: u32 = 0x08;
const PAGE_EXECUTE: u32 = 0x10;
const PAGE_EXECUTE_READ: u32 = 0x20;
const PAGE_EXECUTE_READWRITE: u32 = 0x40;
const PAGE_EXECUTE_WRITECOPY: u32 = 0x80;

const FILE_MAP_COPY: u32 = 0x01;
const FILE_MAP_WRITE: u32 = 0x02;
const FILE_MAP_READ: u32 = 0x04;
const FILE_MAP_EXECUTE: u32 = 0x20;

/// The page size and the allocation granularity, once known.
static PAGE_SIZE: AtomicUsize = AtomicUsize::new(0);
static GRANULARITY: AtomicUsize = AtomicUsize::new(0);

#[cold]
fn system_info() -> (usize, usize) {
    let mut info = MaybeUninit::<SystemInfo>::zeroed();
    // SAFETY: GetSystemInfo fills the structure it is given, and cannot
    // fail.
    let info = unsafe {
        GetSystemInfo(info.as_mut_ptr());
        info.assume_init()
    };
    let sizes = (
        info.page_size as usize,
        info.allocation_granularity as usize,
    );
    // Racing threads store the same values.
    PAGE_SIZE.store(sizes.0, Ordering::Relaxed);
    GRANULARITY.store(sizes.1, Ordering::Relaxed);
    sizes
}

pub(crate) fn page_size() -> usize {
    match PAGE_SIZE.load(Ordering::Relaxed) {
        0 => system_info().0,
        size => size,
    }
}

pub(crate) fn allocation_granularity() -> usize {
    match GRANULARITY.load(Ordering::Relaxed) {
        0 => system_info().1,
        size => size,
    }
}

/// The page protection that grants `protection`, or the least that does:
/// there is no write-only page, nor a writable and executable one that
/// cannot be read.
fn page(protection: Protection) -> u32 {
    let read = protection.contains(Protection::READ);
    let write = protection.contains(Protection::WRITE);
    let execute = protection.contains(Protection::EXECUTE);
    match (execute, write, read) {
        (false, false, false) => PAGE_NOACCESS,
        (false, false, true) => PAGE_READONLY,
        (false, true, _) => PAGE_READWRITE,
        (true, false, false) => PAGE_EXECUTE,
        (true, false, true) => PAGE_EXECUTE_READ,
        (true, true, _) => PAGE_EXECUTE_READWRITE,
    }
}

/// Converts the address a function returned, null on failure.
fn cvt_ptr(ptr: *mut c_void) -> Result<*mut u8> {
    if ptr.is_null() {
        Err(last_error())
    } else {
        Ok(ptr.cast())
    }
}

pub(crate) fn map_anonymous(len: usize, protection: Protection) -> Result<*mut u8> {
    // SAFETY: a new allocation, wherever the system likes.
    cvt_ptr(unsafe { VirtualAlloc(null_mut(), len, MEM_RESERVE | MEM_COMMIT, page(protection)) })
}

pub(crate) fn map_file(
    file: BorrowedHandle<'_>,
    offset: u64,
    len: usize,
    protection: Protection,
    sharing: Sharing,
) -> Result<*mut u8> {
    let file = file.as_raw();
    if file == INVALID_HANDLE_VALUE {
        // CreateFileMappingW takes it to mean the paging file.
        return Err(ErrorKind::BadHandle.into());
    }
    let write = protection.contains(Protection::WRITE);
    let execute = protection.contains(Protection::EXECUTE);
    // The protection of the section is the most its views can ever have;
    // `access` is what this view asks of it, and `granted` the protection
    // its pages get as a result.
    let (section, mut access, granted) = match (sharing, write, execute) {
        (Sharing::Shared, false, false) => (PAGE_READONLY, FILE_MAP_READ, PAGE_READONLY),
        (Sharing::Shared, false, true) => (PAGE_EXECUTE_READ, FILE_MAP_READ, PAGE_EXECUTE_READ),
        (Sharing::Shared, true, false) => (
            PAGE_READWRITE,
            FILE_MAP_READ | FILE_MAP_WRITE,
            PAGE_READWRITE,
        ),
        (Sharing::Shared, true, true) => (
            PAGE_EXECUTE_READWRITE,
            FILE_MAP_READ | FILE_MAP_WRITE,
            PAGE_EXECUTE_READWRITE,
        ),
        // A copy-on-write view is always made writable, so that `protect`
        // can make it so later; the file only needs to be readable.
        (Sharing::Private, _, false) => (PAGE_WRITECOPY, FILE_MAP_COPY, PAGE_READWRITE),
        (Sharing::Private, _, true) => (
            PAGE_EXECUTE_WRITECOPY,
            FILE_MAP_COPY,
            PAGE_EXECUTE_READWRITE,
        ),
    };
    if execute {
        access |= FILE_MAP_EXECUTE;
    }

    // A maximum size of zero is the current size of the file: a larger one
    // would grow the file.
    // SAFETY: the name and the security attributes are optional; a handle
    // that is not a file makes the call fail.
    let mapping = unsafe { CreateFileMappingW(file, null_mut(), section, 0, 0, null()) };
    if mapping.is_null() {
        return Err(last_error());
    }
    // SAFETY: `mapping` is the section created above.
    let view = cvt_ptr(unsafe {
        MapViewOfFile(mapping, access, (offset >> 32) as u32, offset as u32, len)
    });
    // The view keeps the section alive.
    // SAFETY: `mapping` is open and used by nothing else.
    unsafe { CloseHandle(mapping) };
    let view = view?;

    let wanted = page(protection);
    if wanted != granted {
        let mut old = 0;
        // SAFETY: the view was made above and nothing knows of it yet.
        if let Err(error) = cvt(unsafe { VirtualProtect(view.cast(), len, wanted, &mut old) }) {
            // SAFETY: as above.
            unsafe { UnmapViewOfFile(view.cast()) };
            return Err(error);
        }
    }
    Ok(view)
}

pub(crate) fn reserve(len: usize) -> Result<*mut u8> {
    // SAFETY: a new reservation, wherever the system likes.
    cvt_ptr(unsafe { VirtualAlloc(null_mut(), len, MEM_RESERVE, PAGE_NOACCESS) })
}

/// # Safety
///
/// The range must be a whole mapping that nothing uses afterwards.
pub(crate) unsafe fn unmap(ptr: *mut u8, _len: usize) -> Result<()> {
    let mut info = MaybeUninit::<MemoryBasicInformation>::zeroed();
    // SAFETY: VirtualQuery fills the structure it is given, whose size it is
    // told, for any address.
    let info = unsafe {
        if VirtualQuery(ptr.cast(), info.as_mut_ptr(), size_of_val(&info)) == 0 {
            return Err(last_error());
        }
        info.assume_init()
    };
    if info.state == MEM_FREE || info.allocation_base != ptr.cast() {
        return Err(ErrorKind::InvalidInput.into());
    }
    if info.kind == MEM_PRIVATE {
        // SAFETY: the caller's contract; a release takes no size.
        cvt(unsafe { VirtualFree(ptr.cast(), 0, MEM_RELEASE) })
    } else {
        // SAFETY: the caller's contract.
        cvt(unsafe { UnmapViewOfFile(ptr.cast()) })
    }
}

/// # Safety
///
/// The range must be the caller's, and the new protection must suit those
/// who use it.
pub(crate) unsafe fn protect(ptr: *mut u8, len: usize, protection: Protection) -> Result<()> {
    let mut old = 0;
    let wanted = page(protection);
    // SAFETY: the caller's contract; `old` receives the former protection.
    let result = cvt(unsafe { VirtualProtect(ptr.cast(), len, wanted, &mut old) });
    // The pages of a copy-on-write view cannot be made writable under that
    // name, only copy-on-write, a protection that nothing else accepts.
    // Which one the range belongs to is not known here, short of asking
    // VirtualQuery before every change: the refusal is what tells.
    let copy = match wanted {
        PAGE_READWRITE => PAGE_WRITECOPY,
        PAGE_EXECUTE_READWRITE => PAGE_EXECUTE_WRITECOPY,
        _ => return result,
    };
    match result {
        Err(error) if error.raw_os_error() == ERROR_INVALID_PARAMETER => {
            // SAFETY: as above.
            cvt(unsafe { VirtualProtect(ptr.cast(), len, copy, &mut old) })
        }
        result => result,
    }
}

/// # Safety
///
/// As [`protect`], in a reservation or an anonymous mapping.
pub(crate) unsafe fn commit(ptr: *mut u8, len: usize, protection: Protection) -> Result<()> {
    // SAFETY: the caller's contract.
    cvt_ptr(unsafe { VirtualAlloc(ptr.cast(), len, MEM_COMMIT, page(protection)) }).map(drop)
}

/// # Safety
///
/// The range must be anonymous memory of the caller's that nothing uses
/// afterwards.
pub(crate) unsafe fn decommit(ptr: *mut u8, len: usize) -> Result<()> {
    // SAFETY: the caller's contract.
    cvt(unsafe { VirtualFree(ptr.cast(), len, MEM_DECOMMIT) })
}

/// # Safety
///
/// The range must be the caller's, with contents nothing relies on if they
/// are discarded.
pub(crate) unsafe fn advise(ptr: *mut u8, len: usize, advice: Advice) -> Result<()> {
    match advice {
        Advice::WillNeed => {
            let mut range = MemoryRangeEntry {
                virtual_address: ptr.cast(),
                number_of_bytes: len,
            };
            // SAFETY: one range is passed, as announced; the pseudo-handle
            // of the current process is always valid.
            cvt(unsafe { PrefetchVirtualMemory(GetCurrentProcess(), 1, &mut range, 0) })
        }
        Advice::Discard => {
            // MEM_RESET spares a page that is only partly in the range,
            // where every other operation rounds the range up.
            let Some(len) = len.checked_next_multiple_of(page_size()) else {
                return Err(ErrorKind::InvalidInput.into());
            };
            // The protection is required to be valid, and ignored.
            // SAFETY: the caller's contract.
            cvt_ptr(unsafe { VirtualAlloc(ptr.cast(), len, MEM_RESET, PAGE_NOACCESS) }).map(drop)
        }
    }
}

pub(crate) fn flush(ptr: *const u8, len: usize, file: BorrowedHandle<'_>) -> Result<()> {
    // SAFETY: the pages of a view are written to its file; a range that is
    // not one makes the call fail.
    cvt(unsafe { FlushViewOfFile(ptr.cast(), len) })?;
    // FlushViewOfFile hands the pages to the file system and returns:
    // flushing the file is what waits for them to be on the storage.
    // SAFETY: the handle is open for as long as it is borrowed.
    cvt(unsafe { FlushFileBuffers(file.as_raw()) })
}

pub(crate) fn lock(ptr: *const u8, len: usize) -> Result<()> {
    // SAFETY: locking changes nothing a program can observe in its memory; a
    // range that is not committed makes it fail.
    cvt(unsafe { VirtualLock(ptr.cast_mut().cast(), len) })
}

pub(crate) fn unlock(ptr: *const u8, len: usize) -> Result<()> {
    // SAFETY: as `lock`.
    cvt(unsafe { VirtualUnlock(ptr.cast_mut().cast(), len) })
}
