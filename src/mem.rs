//! Memory: pages, mappings and their protection.
//!
//! The module works on *mappings*: ranges of pages of the address space,
//! obtained from the system and given back to it whole.
//!
//! - [`map_anonymous`] maps zero-filled memory, [`map_file`] the contents of
//!   a file (shared with the file, or copy-on-write), and [`reserve`] address
//!   space with nothing behind it, of which [`commit`] and [`decommit`] then
//!   turn ranges into memory and back: what allocators and JIT compilers are
//!   built from.
//! - [`protect`], [`advise`], [`lock`], [`unlock`] and [`flush`] act on any
//!   range of pages inside one mapping.
//! - [`unmap`] releases a mapping.
//!
//! These functions take and return raw pointers. [`Mapping`] owns a mapping
//! and unmaps it when dropped.
//!
//! # Ranges
//!
//! A range is a pointer and a length in bytes. Wherever a function takes a
//! range inside a mapping, the pointer must be a multiple of [`page_size`]
//! and the length is rounded up to the next page; a null length, or a
//! pointer that is not on a page boundary, is refused with
//! [`ErrorKind::InvalidInput`] before the system is asked anything. A range
//! must lie within a single mapping: Windows cannot operate across two.
//!
//! # WebAssembly
//!
//! WebAssembly has a single linear memory and no control over its pages:
//! [`page_size`] and [`allocation_granularity`] work (64 KiB), and every
//! other function fails with [`ErrorKind::Unsupported`].
//!
//! # Example
//!
//! ```
//! use oscall::mem::{self, Mapping, Protection};
//!
//! # fn main() -> oscall::Result<()> {
//! # if cfg!(target_family = "wasm") { return Ok(()); }
//! let mut map = Mapping::anonymous(mem::page_size(), Protection::READ_WRITE)?;
//! // SAFETY: the mapping is readable, writable and not shared.
//! let bytes = unsafe { map.as_mut_slice() };
//! assert_eq!(bytes[0], 0);
//! bytes[0] = 1;
//! # Ok(())
//! # }
//! ```

use core::fmt;
use core::mem::ManuallyDrop;
use core::ptr::NonNull;

use crate::macros::flags;
use crate::{AsHandle, ErrorKind, Result, sys};

/// The size in bytes of a page of memory, the unit of protection and of
/// every range in this module. It is a power of two.
///
/// It is a property of the running system, not of the target: 4 KiB on x86,
/// but 4, 16 or 64 KiB on aarch64 depending on the kernel (16 KiB on Apple
/// silicon). On WebAssembly it is the 64 KiB page of linear memory.
///
/// On Linux it is read once from the auxiliary vector
/// (`/proc/self/auxv`), or, where `/proc` is not available, found by
/// probing how the kernel aligns a mapping; on macOS it is `getpagesize`,
/// on Windows `GetSystemInfo`.
#[inline]
pub fn page_size() -> usize {
    sys::mem::page_size()
}

/// The alignment of the addresses at which mappings are placed, and of the
/// offsets at which a file can be mapped: [`map_file`] takes offsets that
/// are multiples of it.
///
/// It is 64 KiB on Windows and on WebAssembly, and [`page_size`] everywhere
/// else. It is a power of two, and a multiple of the page size.
#[inline]
pub fn allocation_granularity() -> usize {
    sys::mem::allocation_granularity()
}

flags! {
    /// How the pages of a mapping may be accessed. No flag at all
    /// ([`Protection::NONE`]) makes them inaccessible: any access faults.
    ///
    /// Hardware cannot express every combination, and the system grants at
    /// least what is asked: write access comes with read access nearly
    /// everywhere, and execute access often does too.
    ///
    /// Asking for [`WRITE`](Self::WRITE) and [`EXECUTE`](Self::EXECUTE)
    /// together can be refused with [`ErrorKind::PermissionDenied`]: macOS
    /// on Apple silicon does not allow it, nor do hardened Linux systems.
    /// Code generators that must run everywhere write the code with
    /// [`READ_WRITE`](Self::READ_WRITE), then [`protect`] it as
    /// [`READ_EXECUTE`](Self::READ_EXECUTE).
    pub struct Protection: u32 {
        /// No access.
        const NONE = 0;
        /// The pages can be read.
        const READ = 1;
        /// The pages can be written.
        const WRITE = 2;
        /// The pages can be executed.
        const EXECUTE = 4;
        /// [`READ`](Self::READ) and [`WRITE`](Self::WRITE).
        const READ_WRITE = 3;
        /// [`READ`](Self::READ) and [`EXECUTE`](Self::EXECUTE).
        const READ_EXECUTE = 5;
    }
}

/// What becomes of the changes made to a file mapping.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Sharing {
    /// Changes are made to the file itself: they are visible to every other
    /// mapping of the file and to those who read it, and reach the storage
    /// eventually (see [`flush`]). A writable shared mapping needs a file
    /// opened for reading and writing.
    Shared,
    /// Copy-on-write: a page that is written is first copied, and the copy
    /// belongs to this mapping alone. The file is never modified, and only
    /// needs to be opened for reading. Whether changes made to the file by
    /// others after the mapping was made show in the pages not yet written
    /// is unspecified.
    Private,
}

/// What a program expects of a range of memory: see [`advise`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Advice {
    /// The range is about to be used: the system may read it ahead from the
    /// file or from swap (`MADV_WILLNEED`, `PrefetchVirtualMemory`).
    WillNeed,
    /// The contents of the range are no longer needed, though the range
    /// will be used again: the system may take the memory back whenever it
    /// is short of it, without writing it to swap (`MADV_FREE`,
    /// `MEM_RESET`). The range stays accessible, with **unspecified
    /// contents**: each page holds either what it held or zeroes, until it
    /// is next written. Only for anonymous memory ([`map_anonymous`],
    /// [`commit`]).
    ///
    /// To give the memory back at once and be sure to read zeroes
    /// afterwards, use [`decommit`] then [`commit`].
    Discard,
}

/// Refuses the ranges no system call would take the same way everywhere.
fn check_range(ptr: *const u8, len: usize) -> Result<()> {
    if len == 0 || !ptr.addr().is_multiple_of(page_size()) {
        return Err(ErrorKind::InvalidInput.into());
    }
    Ok(())
}

/// Maps `len` bytes of new, zero-filled memory that belongs to this process
/// alone, and returns its address: never null, and a multiple of
/// [`allocation_granularity`].
///
/// `len` is rounded up to the next page; a null `len` fails with
/// [`ErrorKind::InvalidInput`]. The memory is released with [`unmap`].
///
/// This is `mmap` with `MAP_PRIVATE | MAP_ANONYMOUS`, and `VirtualAlloc`
/// with `MEM_RESERVE | MEM_COMMIT` on Windows.
///
/// Fails with [`ErrorKind::Unsupported`] on WebAssembly.
pub fn map_anonymous(len: usize, protection: Protection) -> Result<*mut u8> {
    if len == 0 {
        return Err(ErrorKind::InvalidInput.into());
    }
    sys::mem::map_anonymous(len, protection)
}

/// Maps `len` bytes of `file`, starting at `offset`, and returns the address
/// of the mapping: never null, and a multiple of [`allocation_granularity`].
///
/// `offset` must be a multiple of [`allocation_granularity`] and `len` must
/// not be null, or the call fails with [`ErrorKind::InvalidInput`]. The
/// mapping stays valid after `file` is closed, and is released with
/// [`unmap`].
///
/// A [`Sharing::Shared`] mapping can only be given the access `file` was
/// opened with: asking for [`Protection::WRITE`] on a file opened for
/// reading only fails with [`ErrorKind::PermissionDenied`].
///
/// This is `mmap` on Linux and macOS, `CreateFileMappingW` and
/// `MapViewOfFile` on Windows.
///
/// # What is not the same everywhere
///
/// - **The range must lie within the file.** Linux and macOS let a mapping
///   extend past the end of the file, and deliver a fatal signal (`SIGBUS`)
///   when a page wholly beyond it is touched; Windows refuses to make the
///   mapping, and cannot map an empty file at all. The bytes between the end
///   of the file and the end of its last page read as zero, and writing them
///   does not grow the file.
/// - **Truncating a mapped file** makes the pages past its new end fault on
///   Linux and macOS; on Windows the truncation itself fails while a mapping
///   exists.
/// - **[`Protection::EXECUTE`]** needs, on Windows, a file opened with the
///   right to execute it (`FILE_EXECUTE`), which is not part of the usual
///   read access.
/// - **Raising the protection later** with [`protect`] is only portable up
///   to the protection the mapping was made with (Windows fixes the maximum
///   then; Linux and macOS allow whatever the file's access allows).
///
/// Fails with [`ErrorKind::Unsupported`] on WebAssembly.
pub fn map_file<H: AsHandle + ?Sized>(
    file: &H,
    offset: u64,
    len: usize,
    protection: Protection,
    sharing: Sharing,
) -> Result<*mut u8> {
    if len == 0 || !offset.is_multiple_of(allocation_granularity() as u64) {
        return Err(ErrorKind::InvalidInput.into());
    }
    sys::mem::map_file(file.as_handle(), offset, len, protection, sharing)
}

/// Reserves `len` bytes of address space, with no memory behind it, and
/// returns its address: never null, and a multiple of
/// [`allocation_granularity`].
///
/// Nothing in the range can be accessed until [`commit`] has made it memory;
/// reserving costs address space only, so a reservation can be far larger
/// than the memory of the machine. `len` is rounded up to the next page; a
/// null `len` fails with [`ErrorKind::InvalidInput`]. The reservation, with
/// whatever was committed in it, is released with [`unmap`].
///
/// This is `VirtualAlloc` with `MEM_RESERVE` on Windows, and an inaccessible
/// mapping (`PROT_NONE`, `MAP_NORESERVE`) on Linux and macOS.
///
/// Fails with [`ErrorKind::Unsupported`] on WebAssembly.
pub fn reserve(len: usize) -> Result<*mut u8> {
    if len == 0 {
        return Err(ErrorKind::InvalidInput.into());
    }
    sys::mem::reserve(len)
}

/// Releases a whole mapping: one made by [`map_anonymous`], [`map_file`] or
/// [`reserve`].
///
/// `ptr` and `len` must be the address the mapping was made at and the
/// length it was made with: a mapping cannot be released in parts (Windows
/// has no such operation). A null `len` fails with
/// [`ErrorKind::InvalidInput`], as does, on Windows, a `ptr` that is not the
/// start of a mapping.
///
/// This is `munmap`, and on Windows `UnmapViewOfFile` or `VirtualFree` with
/// `MEM_RELEASE`, according to what `VirtualQuery` says the mapping is.
///
/// Fails with [`ErrorKind::Unsupported`] on WebAssembly.
///
/// # Safety
///
/// `ptr` and `len` must describe a whole mapping made by this module, and
/// nothing may use the range afterwards: the system is free to place
/// something else there.
pub unsafe fn unmap(ptr: *mut u8, len: usize) -> Result<()> {
    check_range(ptr, len)?;
    // SAFETY: the caller's contract.
    unsafe { sys::mem::unmap(ptr, len) }
}

/// Changes the protection of the pages of a range (`mprotect`,
/// `VirtualProtect`).
///
/// The range must be memory: in a reservation, the pages must have been
/// committed ([`commit`] is also how their protection is first set). For a
/// file mapping, see the limits in [`map_file`].
///
/// Fails with [`ErrorKind::Unsupported`] on WebAssembly.
///
/// # Safety
///
/// The range must lie within a mapping this process owns, and taking an
/// access away must not break the code that still uses the pages: no
/// reference may exist to memory that becomes inaccessible, no `&mut` to
/// memory that becomes read-only.
pub unsafe fn protect(ptr: *mut u8, len: usize, protection: Protection) -> Result<()> {
    check_range(ptr, len)?;
    // SAFETY: the caller's contract.
    unsafe { sys::mem::protect(ptr, len, protection) }
}

/// Turns a range of a reservation into memory, accessible as `protection`
/// says.
///
/// The pages that were not committed yet read as zero; those that already
/// were keep their contents and take the new protection. The system
/// accounts for the memory from now on, so this can fail with
/// [`ErrorKind::OutOfMemory`] where reserving did not.
///
/// This is `VirtualAlloc` with `MEM_COMMIT` on Windows and `mprotect` on
/// Linux and macOS.
///
/// Fails with [`ErrorKind::Unsupported`] on WebAssembly.
///
/// # Safety
///
/// The range must lie within a mapping made by [`reserve`] or
/// [`map_anonymous`], and the change of protection must respect the rules of
/// [`protect`].
pub unsafe fn commit(ptr: *mut u8, len: usize, protection: Protection) -> Result<()> {
    check_range(ptr, len)?;
    // SAFETY: the caller's contract.
    unsafe { sys::mem::commit(ptr, len, protection) }
}

/// Gives the memory of a range back to the system, keeping the address
/// space: the opposite of [`commit`].
///
/// The contents are lost and the pages become inaccessible, as they were
/// when reserved; committing them again gives zero-filled memory. Pages of
/// the range that are not committed are left as they are.
///
/// This is `VirtualFree` with `MEM_DECOMMIT` on Windows; on Linux and macOS
/// a fresh inaccessible mapping replaces the range (`mmap` with
/// `MAP_FIXED`), which frees the memory at once.
///
/// Fails with [`ErrorKind::Unsupported`] on WebAssembly.
///
/// # Safety
///
/// The range must lie within a mapping made by [`reserve`] or
/// [`map_anonymous`], and nothing may use its contents afterwards.
pub unsafe fn decommit(ptr: *mut u8, len: usize) -> Result<()> {
    check_range(ptr, len)?;
    // SAFETY: the caller's contract.
    unsafe { sys::mem::decommit(ptr, len) }
}

/// Tells the system what to expect of a range of memory, so that it can
/// manage it better (`madvise`; on Windows `PrefetchVirtualMemory` and
/// `VirtualAlloc` with `MEM_RESET`).
///
/// Only the hints that mean the same on every system are offered.
///
/// Fails with [`ErrorKind::Unsupported`] on WebAssembly.
///
/// # Safety
///
/// The range must lie within a mapping this process owns and, for
/// [`Advice::Discard`], nothing may rely on its contents afterwards: they
/// are unspecified, and can change (to zeroes) at any time until the pages
/// are written again.
pub unsafe fn advise(ptr: *mut u8, len: usize, advice: Advice) -> Result<()> {
    check_range(ptr, len)?;
    // SAFETY: the caller's contract.
    unsafe { sys::mem::advise(ptr, len, advice) }
}

/// Writes the modified pages of a range of a [`Sharing::Shared`] mapping of
/// `file` to the storage, and returns once they are there.
///
/// Without it, the changes are written at a time of the system's choosing;
/// they are never lost when the mapping or the file is closed, only when the
/// system crashes.
///
/// This is `msync` with `MS_SYNC` on Linux and macOS, which do not need
/// `file`. On Windows it is `FlushViewOfFile`, which only hands the pages to
/// the file system, followed by `FlushFileBuffers` on `file`, which must
/// therefore be the mapped file, open for writing; all of the file's pending
/// writes are flushed with it. On macOS the data reaches the drive, but as
/// with every synchronisation there the drive may still hold it in its own
/// cache.
///
/// Fails with [`ErrorKind::Unsupported`] on WebAssembly.
pub fn flush<H: AsHandle + ?Sized>(ptr: *const u8, len: usize, file: &H) -> Result<()> {
    check_range(ptr, len)?;
    sys::mem::flush(ptr, len, file.as_handle())
}

/// Locks the pages of a range in physical memory: they are brought in, and
/// are not written to swap until unlocked or unmapped (`mlock`,
/// `VirtualLock`).
///
/// The range must be accessible memory: whether locking reserved or
/// inaccessible pages fails depends on the system (macOS accepts it). Locks
/// do not nest: one [`unlock`]
/// undoes any number of locks. The amount a process may lock is small by
/// default (`RLIMIT_MEMLOCK`; on Windows, the minimum working set), and
/// exceeding it fails with [`ErrorKind::OutOfMemory`] or
/// [`ErrorKind::WouldBlock`] according to the system.
///
/// Fails with [`ErrorKind::Unsupported`] on WebAssembly.
pub fn lock(ptr: *const u8, len: usize) -> Result<()> {
    check_range(ptr, len)?;
    sys::mem::lock(ptr, len)
}

/// Unlocks the pages of a range locked by [`lock`] (`munlock`,
/// `VirtualUnlock`).
///
/// Unlocking pages that are not locked is an error on Windows and succeeds
/// elsewhere.
///
/// Fails with [`ErrorKind::Unsupported`] on WebAssembly.
pub fn unlock(ptr: *const u8, len: usize) -> Result<()> {
    check_range(ptr, len)?;
    sys::mem::unlock(ptr, len)
}

/// An owned mapping: unmapped when dropped.
///
/// It is the pointer and length of a mapping made by [`map_anonymous`],
/// [`map_file`] or [`reserve`], and nothing more: every function of the
/// module can be used on (ranges of) it through [`as_ptr`](Self::as_ptr).
pub struct Mapping {
    ptr: NonNull<u8>,
    len: usize,
}

// SAFETY: a mapping is plain memory owned by the value, like a `Box<[u8]>`;
// access to its bytes goes through raw pointers or `unsafe` methods whose
// callers answer for data races.
unsafe impl Send for Mapping {}
// SAFETY: as above.
unsafe impl Sync for Mapping {}

impl Mapping {
    fn new(ptr: *mut u8, len: usize) -> Result<Self> {
        match NonNull::new(ptr) {
            Some(ptr) => Ok(Self { ptr, len }),
            // No system returns a null mapping; never panic on its word.
            None => Err(ErrorKind::Other.into()),
        }
    }

    /// Maps new zero-filled memory: see [`map_anonymous`].
    pub fn anonymous(len: usize, protection: Protection) -> Result<Self> {
        Self::new(map_anonymous(len, protection)?, len)
    }

    /// Maps part of a file: see [`map_file`].
    pub fn file<H: AsHandle + ?Sized>(
        file: &H,
        offset: u64,
        len: usize,
        protection: Protection,
        sharing: Sharing,
    ) -> Result<Self> {
        Self::new(map_file(file, offset, len, protection, sharing)?, len)
    }

    /// Reserves address space: see [`reserve`].
    pub fn reserve(len: usize) -> Result<Self> {
        Self::new(reserve(len)?, len)
    }

    /// Takes ownership of a mapping.
    ///
    /// # Safety
    ///
    /// `ptr` and `len` must be a whole mapping made by this module, as
    /// [`unmap`] requires, that nothing else will unmap; `ptr` must not be
    /// null.
    #[inline]
    pub const unsafe fn from_raw(ptr: *mut u8, len: usize) -> Self {
        // SAFETY: the caller guarantees `ptr` is not null.
        let ptr = unsafe { NonNull::new_unchecked(ptr) };
        Self { ptr, len }
    }

    /// Releases ownership: the caller is now responsible for [`unmap`]ping
    /// the pointer and length returned.
    #[inline]
    pub fn into_raw(self) -> (*mut u8, usize) {
        let this = ManuallyDrop::new(self);
        (this.ptr.as_ptr(), this.len)
    }

    /// The address of the mapping. It is a multiple of
    /// [`allocation_granularity`].
    #[inline]
    pub const fn as_ptr(&self) -> *mut u8 {
        self.ptr.as_ptr()
    }

    /// The length of the mapping in bytes, as it was asked for: the mapping
    /// extends to the end of the page of its last byte.
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether the mapping is empty, which it never is.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The contents of the mapping.
    ///
    /// # Safety
    ///
    /// The whole mapping must be readable memory (committed, and not
    /// protected against reading), and nothing may modify it while the
    /// slice is alive: not this process through another pointer, and for a
    /// file mapping not another process through the file. A mapped file
    /// must not be truncated either.
    #[inline]
    pub const unsafe fn as_slice(&self) -> &[u8] {
        // SAFETY: the mapping is `len` bytes, initialised by the system; the
        // caller answers for the rest.
        unsafe { core::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }

    /// The contents of the mapping, to modify.
    ///
    /// # Safety
    ///
    /// The whole mapping must be readable and writable memory, and nothing
    /// else may read or modify it while the slice is alive: see
    /// [`as_slice`](Self::as_slice).
    #[inline]
    pub const unsafe fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: as in `as_slice`, and `&mut self` makes the slice unique
        // among the users of this value.
        unsafe { core::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        // SAFETY: the mapping is whole and owned by `self`. A failure to
        // unmap is ignored: there is nothing to do about it.
        let _ = unsafe { unmap(self.ptr.as_ptr(), self.len) };
    }
}

impl fmt::Debug for Mapping {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Mapping")
            .field("ptr", &self.ptr)
            .field("len", &self.len)
            .finish()
    }
}

/// What only Linux offers.
#[cfg(any(target_os = "linux", target_os = "fullrust"))]
pub mod linux {
    use super::check_range;
    use crate::{ErrorKind, Result, sys};

    /// Changes the length of a mapping, in place or by moving it, and
    /// returns its address (`mremap`).
    ///
    /// The mapping keeps its contents, up to the shorter of the two lengths;
    /// new pages of an anonymous mapping read as zero. Growing in place is
    /// only possible when the address space after the mapping is free: with
    /// `may_move`, the kernel otherwise moves the mapping to a new address,
    /// by remapping its pages rather than copying them; without it, the
    /// call fails with [`ErrorKind::OutOfMemory`].
    ///
    /// `ptr` must be on a page boundary, and neither length may be null, or
    /// the call fails with [`ErrorKind::InvalidInput`]. The mapping is then
    /// released with [`unmap`](super::unmap) and its new address and length.
    ///
    /// # Safety
    ///
    /// `ptr` and `old_len` must be a whole mapping made by this module. When
    /// the mapping shrinks, nothing may use what is cut off; when it moves,
    /// nothing may use the old address.
    pub unsafe fn remap(
        ptr: *mut u8,
        old_len: usize,
        new_len: usize,
        may_move: bool,
    ) -> Result<*mut u8> {
        check_range(ptr, old_len)?;
        if new_len == 0 {
            return Err(ErrorKind::InvalidInput.into());
        }
        // SAFETY: the caller's contract.
        unsafe { sys::mem::remap(ptr, old_len, new_len, may_move) }
    }

    /// Asks for a range to be backed by huge pages when the kernel can
    /// (`enable`), or never (`!enable`): `madvise` with `MADV_HUGEPAGE` or
    /// `MADV_NOHUGEPAGE`.
    ///
    /// This is the transparent kind: nothing changes for the program but
    /// the speed of address translation, and the memory used by a range
    /// that is only sparsely touched. Whether the hint is needed, honoured
    /// or ignored depends on `/sys/kernel/mm/transparent_hugepage/enabled`;
    /// a kernel built without transparent huge pages fails with
    /// [`ErrorKind::InvalidInput`].
    ///
    /// The range follows the rules of the [module](super#ranges).
    pub fn huge_pages(ptr: *const u8, len: usize, enable: bool) -> Result<()> {
        check_range(ptr, len)?;
        sys::mem::huge_pages(ptr, len, enable)
    }
}
