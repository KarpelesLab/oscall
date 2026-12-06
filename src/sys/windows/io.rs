//! `io` on Windows.

use core::ffi::c_void;
use core::ptr;

use crate::io::{IoSlice, IoSliceMut, SeekFrom};
use crate::sys::{cvt, dll, nt_error};
use crate::{BorrowedHandle, ErrorKind, OwnedHandle, Result};

/// `OVERLAPPED`. Its first two members are the `IO_STATUS_BLOCK` of the
/// operation: `internal` is its status, `STATUS_PENDING` until the
/// operation is complete.
///
/// A handle may be open for overlapped (asynchronous) operation without
/// oscall knowing: a call that takes this structure can then return while
/// the operation is pending, and the system writes to the structure when it
/// completes. Whoever passes one must not return before that: see
/// [`wait_completion`].
#[repr(C)]
pub(crate) struct Overlapped {
    pub(crate) internal: usize,
    pub(crate) internal_high: usize,
    pub(crate) offset: u32,
    pub(crate) offset_high: u32,
    pub(crate) event: *mut c_void,
}

impl Overlapped {
    pub(crate) fn at(offset: u64) -> Self {
        Self {
            internal: 0,
            internal_high: 0,
            offset: offset as u32,
            offset_high: (offset >> 32) as u32,
            event: ptr::null_mut(),
        }
    }
}

/// `OVERLAPPED_ENTRY`: a packet taken from an I/O completion port.
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct OverlappedEntry {
    pub(crate) key: usize,
    pub(crate) overlapped: *mut c_void,
    /// The status of the operation, an `NTSTATUS`.
    pub(crate) internal: usize,
    pub(crate) bytes: u32,
}

impl OverlappedEntry {
    pub(crate) const EMPTY: Self = Self {
        key: 0,
        overlapped: ptr::null_mut(),
        internal: 0,
        bytes: 0,
    };
}

const _: () = {
    assert!(size_of::<OverlappedEntry>() == 4 * size_of::<usize>());
    assert!(size_of::<Overlapped>() == 3 * size_of::<usize>() + 8);
};

dll!("kernel32.dll" {
    pub(crate) fn WaitForSingleObject(handle: *mut c_void, milliseconds: u32) -> u32;
    pub(crate) fn Sleep(milliseconds: u32);
    fn SetFilePointerEx(handle: *mut c_void, distance: i64, pos: *mut i64, method: u32) -> i32;
    fn CreatePipe(
        read: *mut *mut c_void,
        write: *mut *mut c_void,
        attributes: *const c_void,
        size: u32,
    ) -> i32;
    fn DuplicateHandle(
        source_process: *mut c_void,
        source: *mut c_void,
        target_process: *mut c_void,
        target: *mut *mut c_void,
        access: u32,
        inherit: i32,
        options: u32,
    ) -> i32;
    fn GetCurrentProcess() -> *mut c_void;
    fn GetStdHandle(which: u32) -> *mut c_void;
    fn GetConsoleMode(handle: *mut c_void, mode: *mut u32) -> i32;
    fn GetConsoleScreenBufferInfo(handle: *mut c_void, info: *mut ConsoleScreenBufferInfo) -> i32;
    fn SetHandleInformation(handle: *mut c_void, mask: u32, flags: u32) -> i32;
    fn GetHandleInformation(handle: *mut c_void, flags: *mut u32) -> i32;
    fn GetNamedPipeHandleStateW(
        handle: *mut c_void,
        state: *mut u32,
        instances: *mut u32,
        max_collection: *mut u32,
        collect_timeout: *mut u32,
        user_name: *mut u16,
        user_name_len: u32,
    ) -> i32;
    fn SetNamedPipeHandleState(
        handle: *mut c_void,
        mode: *const u32,
        max_collection: *const u32,
        collect_timeout: *const u32,
    ) -> i32;
});

/// `IO_STATUS_BLOCK`. Its first member is a union of the status and a
/// pointer: pointer-sized, with the status in its low 32 bits.
#[repr(C)]
pub(crate) struct IoStatusBlock {
    pub(crate) status: usize,
    pub(crate) information: usize,
}

impl IoStatusBlock {
    /// The block of an operation that is not complete.
    pub(crate) const PENDING: Self = Self {
        status: STATUS_PENDING as usize,
        information: 0,
    };
}

/// `FILE_PIPE_LOCAL_INFORMATION`.
#[derive(Default)]
#[repr(C)]
struct FilePipeLocalInformation {
    pipe_type: u32,
    configuration: u32,
    maximum_instances: u32,
    current_instances: u32,
    inbound_quota: u32,
    read_data_available: u32,
    outbound_quota: u32,
    write_quota_available: u32,
    state: u32,
    end: u32,
}

dll!("ntdll.dll" {
    // What `ReadFile` and `WriteFile` are made of. `offset` is null for the
    // position of the handle.
    pub(crate) fn NtReadFile(
        handle: *mut c_void,
        event: *mut c_void,
        apc_routine: *const c_void,
        apc_context: *const c_void,
        status: *mut IoStatusBlock,
        buf: *mut u8,
        len: u32,
        offset: *const i64,
        key: *const u32,
    ) -> i32;
    pub(crate) fn NtWriteFile(
        handle: *mut c_void,
        event: *mut c_void,
        apc_routine: *const c_void,
        apc_context: *const c_void,
        status: *mut IoStatusBlock,
        buf: *const u8,
        len: u32,
        offset: *const i64,
        key: *const u32,
    ) -> i32;
    fn NtQueryInformationFile(
        handle: *mut c_void,
        status: *mut IoStatusBlock,
        info: *mut c_void,
        len: u32,
        class: i32,
    ) -> i32;
});

// FILE_INFORMATION_CLASS
const FILE_PIPE_LOCAL_INFORMATION: i32 = 24;

pub(crate) const STATUS_PENDING: i32 = 0x103;
/// The buffer was too small for a whole message: it holds the start of it.
const STATUS_BUFFER_OVERFLOW: i32 = 0x8000_0005u32 as i32;

const INFINITE: u32 = u32::MAX;
const WAIT_TIMEOUT: u32 = 258;

const ERROR_HANDLE_EOF: i32 = 38;
const ERROR_BROKEN_PIPE: i32 = 109;
const ERROR_NO_DATA: i32 = 232;

const PIPE_NOWAIT: u32 = 1;
const PIPE_READMODE_MESSAGE: u32 = 2;

const DUPLICATE_SAME_ACCESS: u32 = 2;
const HANDLE_FLAG_INHERIT: u32 = 1;

const STD_INPUT_HANDLE: u32 = -10i32 as u32;
const STD_OUTPUT_HANDLE: u32 = -11i32 as u32;
const STD_ERROR_HANDLE: u32 = -12i32 as u32;

/// `WSABUF`: the length comes first, and is 32 bits wide.
#[derive(Clone, Copy)]
#[repr(C)]
pub(crate) struct RawIoSlice {
    len: u32,
    base: *mut u8,
}

impl RawIoSlice {
    #[allow(dead_code)] // `io::windows` alone
    pub(crate) const EMPTY: Self = Self {
        len: 0,
        base: ptr::null_mut(),
    };

    #[inline]
    pub(crate) fn new(base: *mut u8, len: usize) -> Self {
        Self {
            len: len.min(u32::MAX as usize) as u32,
            base,
        }
    }

    #[inline]
    pub(crate) fn ptr(&self) -> *mut u8 {
        self.base
    }

    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.len as usize
    }
}

fn len32(len: usize) -> u32 {
    len.min(u32::MAX as usize) as u32
}

/// How long a wait for the completion of an operation relies on the signal
/// of the handle the operation was made on, which other operations on the
/// handle share, before looking at the status again.
const SHARED_SIGNAL_MS: u32 = 20;

/// Waits until the operation whose status the system writes to `status` is
/// complete, and returns its status.
///
/// An operation that was started must not be left: the system writes to the
/// status block, and to the buffers of the operation, when it completes,
/// wherever the thread has gone by then. So this returns only once it is
/// complete, whatever happens to the wait itself.
///
/// `signal` is what the system signals at completion: an event given to the
/// operation alone (`own`), or the handle the operation was made on. The
/// latter is signalled by every operation that completes on the handle, and
/// reset by every one that starts: it cannot be relied upon when several
/// threads use the handle. The status is what tells, and it is polled
/// when the signal does not help: when it is set but the operation is not
/// complete, when it may have been reset after the operation completed, and
/// when it cannot be waited for at all (a handle without `SYNCHRONIZE`).
///
/// # Safety
///
/// `status` must point to the status of an `IO_STATUS_BLOCK` (or to the
/// first member of an `OVERLAPPED`) that lives until this returns, and that
/// was pending before the operation was started.
pub(crate) unsafe fn wait_completion(signal: *mut c_void, own: bool, status: *const usize) -> i32 {
    // The system writes the status from outside of what the compiler sees.
    // SAFETY: `status` is valid, as the caller promised.
    let current = || unsafe { ptr::read_volatile(status) } as i32;
    loop {
        let status = current();
        if status != STATUS_PENDING {
            return status;
        }
        let timeout = if own { INFINITE } else { SHARED_SIGNAL_MS };
        // SAFETY: no memory is involved.
        let waited = unsafe { WaitForSingleObject(signal, timeout) };
        if waited != WAIT_TIMEOUT && current() == STATUS_PENDING {
            // Signalled for something else, or the wait failed: do not spin.
            // SAFETY: Sleep has no requirement; the wait is not alertable.
            unsafe { Sleep(1) };
        }
    }
}

/// An offset as the system takes it. Negative values have meanings of their
/// own to it (the end of the file, the position of the handle).
fn file_offset(offset: u64) -> Result<i64> {
    i64::try_from(offset).map_err(|_| ErrorKind::InvalidInput.into())
}

/// The outcome of a call that starts an operation on `handle` and was given
/// no event (`NtReadFile`, `NtWriteFile`, `NtQueryDirectoryFile`), which
/// returned `status`: the final status, once the operation is complete, and
/// the count of bytes transferred.
///
/// # Safety
///
/// `block` must be the block the call was given, pending before the call,
/// and live.
pub(crate) unsafe fn completed(
    handle: BorrowedHandle<'_>,
    status: i32,
    block: *const IoStatusBlock,
) -> (i32, usize) {
    let status = if status == STATUS_PENDING {
        // The handle is open for overlapped operation: the call does not
        // wait for the operation, so wait here. The handle is the only
        // signal there is, as the call was given no event.
        // SAFETY: the block was pending before the call, and lives.
        unsafe { wait_completion(handle.as_raw(), false, &raw const (*block).status) }
    } else {
        status
    };
    // SAFETY: the operation is complete: nothing writes to the block any
    // more. An operation that failed at once has not written to it.
    (status, unsafe {
        ptr::read_volatile(&raw const (*block).information)
    })
}

fn nt_read(handle: BorrowedHandle<'_>, buf: &mut [u8], offset: Option<u64>) -> Result<usize> {
    let offset = offset.map(file_offset).transpose()?;
    let mut block = IoStatusBlock::PENDING;
    // SAFETY: `buf` is writable for the length given, and `offset` is null
    // or points to a value that lives until the call returns, which is when
    // the system has read it. `buf` and `block` are written until the
    // operation is complete, which `completed` waits for.
    let (status, done) = unsafe {
        let status = NtReadFile(
            handle.as_raw(),
            ptr::null_mut(),
            ptr::null(),
            ptr::null(),
            &raw mut block,
            buf.as_mut_ptr(),
            len32(buf.len()),
            offset.as_ref().map_or(ptr::null(), ptr::from_ref),
            ptr::null(),
        );
        completed(handle, status, &raw const block)
    };
    // The start of a message that is longer than the buffer was read, and
    // the rest of it is for the next read: this is not a failure.
    if status >= 0 || status == STATUS_BUFFER_OVERFLOW {
        return Ok(done);
    }
    let error = nt_error(status);
    match error.raw_os_error() {
        // The end of a file or of a pipe is an error on some handles: make
        // it the `Ok(0)` it is everywhere else.
        ERROR_HANDLE_EOF | ERROR_BROKEN_PIPE => Ok(0),
        // What a pipe that does not wait answers when it is empty; a write
        // gets the same code for a pipe that is closed, which is what the
        // code is classified as.
        ERROR_NO_DATA => Err(ErrorKind::WouldBlock.into()),
        _ => Err(error),
    }
}

fn nt_write(handle: BorrowedHandle<'_>, buf: &[u8], offset: Option<u64>) -> Result<usize> {
    let offset = offset.map(file_offset).transpose()?;
    let mut block = IoStatusBlock::PENDING;
    // SAFETY: `buf` is readable for the length given, and `offset` is null
    // or points to a value that lives until the call returns, which is when
    // the system has read it. `buf` is read and `block` written until the
    // operation is complete, which `completed` waits for.
    let (status, done) = unsafe {
        let status = NtWriteFile(
            handle.as_raw(),
            ptr::null_mut(),
            ptr::null(),
            ptr::null(),
            &raw mut block,
            buf.as_ptr(),
            len32(buf.len()),
            offset.as_ref().map_or(ptr::null(), ptr::from_ref),
            ptr::null(),
        );
        completed(handle, status, &raw const block)
    };
    if status >= 0 {
        Ok(done)
    } else {
        Err(nt_error(status))
    }
}

// `ReadFile` and `WriteFile` would do on a handle that is known to be
// synchronous. On one open for overlapped operation, which safe code can
// hand over (a `std` file opened with `FILE_FLAG_OVERLAPPED`, the pipe of a
// child process), they return while the operation is pending, and the
// system later writes to the buffer and to a status block that are no
// longer there. Like `std`, make the calls they are made of, and wait.

pub(crate) fn read(handle: BorrowedHandle<'_>, buf: &mut [u8]) -> Result<usize> {
    nt_read(handle, buf, None)
}

fn write_file(handle: BorrowedHandle<'_>, buf: &[u8]) -> Result<usize> {
    nt_write(handle, buf, None)
}

/// How many bytes the pipe `handle` writes to has room for, if the system
/// tells.
fn pipe_room(handle: BorrowedHandle<'_>) -> Option<usize> {
    let mut info = FilePipeLocalInformation::default();
    let mut status_block = IoStatusBlock {
        status: 0,
        information: 0,
    };
    // SAFETY: `info` is the structure of this class, of the size given.
    let status = unsafe {
        NtQueryInformationFile(
            handle.as_raw(),
            &raw mut status_block,
            (&raw mut info).cast(),
            size_of::<FilePipeLocalInformation>() as u32,
            FILE_PIPE_LOCAL_INFORMATION,
        )
    };
    (status >= 0).then_some(info.write_quota_available as usize)
}

pub(crate) fn write(handle: BorrowedHandle<'_>, buf: &[u8]) -> Result<usize> {
    let done = write_file(handle, buf)?;
    if done > 0 || buf.is_empty() {
        return Ok(done);
    }
    // Writing nothing of something, with success, is what a pipe that does
    // not wait does when the data does not fit: all of it, as the pipe
    // takes a write whole or not at all. Elsewhere such a pipe takes what
    // fits: write as much as it has room for.
    if let Some(room) = pipe_room(handle)
        && room > 0
        && room < buf.len()
    {
        let done = write_file(handle, &buf[..room])?;
        if done > 0 {
            return Ok(done);
        }
    }
    // No room, as far as the system tells. But it counts what a reader is
    // waiting for as room taken, when that is the very room a write would
    // go to: shorter and shorter writes find out, so that a writer that
    // does not wait and a reader that does cannot starve each other.
    let mut len = buf.len() / 2;
    while len > 0 {
        let done = write_file(handle, &buf[..len])?;
        if done > 0 {
            return Ok(done);
        }
        len /= 2;
    }
    Err(ErrorKind::WouldBlock.into())
}

pub(crate) fn read_at(handle: BorrowedHandle<'_>, buf: &mut [u8], offset: u64) -> Result<usize> {
    nt_read(handle, buf, Some(offset))
}

pub(crate) fn write_at(handle: BorrowedHandle<'_>, buf: &[u8], offset: u64) -> Result<usize> {
    nt_write(handle, buf, Some(offset))
}

// There is no vectored I/O on a synchronous file or pipe handle
// (`ReadFileScatter` wants page-aligned buffers and an unbuffered,
// overlapped handle). Like `std`: transfer the first buffer that is not
// empty, which is a valid short read or write.

pub(crate) fn read_vectored(
    handle: BorrowedHandle<'_>,
    bufs: &mut [IoSliceMut<'_>],
) -> Result<usize> {
    match bufs.iter_mut().find(|buf| !buf.is_empty()) {
        Some(buf) => read(handle, buf),
        None => read(handle, &mut []),
    }
}

pub(crate) fn write_vectored(handle: BorrowedHandle<'_>, bufs: &[IoSlice<'_>]) -> Result<usize> {
    match bufs.iter().find(|buf| !buf.is_empty()) {
        Some(buf) => write(handle, buf),
        None => write(handle, &[]),
    }
}

pub(crate) fn seek(handle: BorrowedHandle<'_>, pos: SeekFrom) -> Result<u64> {
    let (offset, method) = match pos {
        SeekFrom::Start(offset) => (offset as i64, 0),
        SeekFrom::Current(offset) => (offset, 1),
        SeekFrom::End(offset) => (offset, 2),
    };
    let mut pos = 0;
    // SAFETY: `pos` is the `LARGE_INTEGER` the call writes.
    cvt(unsafe { SetFilePointerEx(handle.as_raw(), offset, &raw mut pos, method) })?;
    Ok(pos as u64)
}

pub(crate) fn pipe() -> Result<(OwnedHandle, OwnedHandle)> {
    let mut read = ptr::null_mut();
    let mut write = ptr::null_mut();
    // SAFETY: the two handles are written by the call. Without security
    // attributes they are not inheritable.
    cvt(unsafe { CreatePipe(&raw mut read, &raw mut write, ptr::null(), 0) })?;
    // SAFETY: both handles were just created and are owned by nobody.
    Ok(unsafe { (OwnedHandle::from_raw(read), OwnedHandle::from_raw(write)) })
}

pub(crate) fn duplicate(handle: BorrowedHandle<'_>) -> Result<OwnedHandle> {
    let mut new = ptr::null_mut();
    // SAFETY: `new` is written by the call; the pseudo-handle of the
    // current process needs no closing.
    cvt(unsafe {
        let process = GetCurrentProcess();
        DuplicateHandle(
            process,
            handle.as_raw(),
            process,
            &raw mut new,
            0,
            0,
            DUPLICATE_SAME_ACCESS,
        )
    })?;
    // SAFETY: the handle was just created.
    Ok(unsafe { OwnedHandle::from_raw(new) })
}

fn std_handle(which: u32) -> Option<BorrowedHandle<'static>> {
    // SAFETY: no memory is involved.
    let handle = unsafe { GetStdHandle(which) };
    // NULL: the process has no such handle. INVALID_HANDLE_VALUE: the call
    // failed.
    if handle.is_null() || handle as isize == -1 {
        return None;
    }
    // SAFETY: nothing is done to the handle here; if the program closes it,
    // the calls made with it fail.
    Some(unsafe { BorrowedHandle::borrow_raw(handle) })
}

pub(crate) fn stdin() -> Option<BorrowedHandle<'static>> {
    std_handle(STD_INPUT_HANDLE)
}

pub(crate) fn stdout() -> Option<BorrowedHandle<'static>> {
    std_handle(STD_OUTPUT_HANDLE)
}

pub(crate) fn stderr() -> Option<BorrowedHandle<'static>> {
    std_handle(STD_ERROR_HANDLE)
}

pub(crate) fn is_terminal(handle: BorrowedHandle<'_>) -> bool {
    let mut mode = 0;
    // SAFETY: `mode` is written by the call, which fails on anything but a
    // console.
    unsafe { GetConsoleMode(handle.as_raw(), &raw mut mode) != 0 }
}

/// `CONSOLE_SCREEN_BUFFER_INFO`: the `COORD`s and the `SMALL_RECT` are
/// pairs and quadruples of `SHORT`.
#[repr(C)]
struct ConsoleScreenBufferInfo {
    size: [i16; 2],
    cursor_position: [i16; 2],
    attributes: u16,
    /// Left, top, right, bottom, all of them included.
    window: [i16; 4],
    maximum_window_size: [i16; 2],
}

pub(crate) fn terminal_size(handle: BorrowedHandle<'_>) -> Result<crate::io::TerminalSize> {
    let mut info = ConsoleScreenBufferInfo {
        size: [0; 2],
        cursor_position: [0; 2],
        attributes: 0,
        window: [0; 4],
        maximum_window_size: [0; 2],
    };
    // SAFETY: `info` is written by the call, which fails on anything but
    // an output console.
    cvt(unsafe { GetConsoleScreenBufferInfo(handle.as_raw(), &raw mut info) })?;
    let [left, top, right, bottom] = info.window;
    let span = |from: i16, to: i16| (i32::from(to) - i32::from(from) + 1).clamp(0, 0xFFFF) as u16;
    Ok(crate::io::TerminalSize {
        rows: span(top, bottom),
        columns: span(left, right),
    })
}

pub(crate) fn set_inheritable(handle: BorrowedHandle<'_>, inheritable: bool) -> Result<()> {
    let flags = if inheritable { HANDLE_FLAG_INHERIT } else { 0 };
    // SAFETY: no memory is involved.
    cvt(unsafe { SetHandleInformation(handle.as_raw(), HANDLE_FLAG_INHERIT, flags) })
}

pub(crate) fn is_inheritable(handle: BorrowedHandle<'_>) -> Result<bool> {
    let mut flags = 0;
    // SAFETY: `flags` is written by the call.
    cvt(unsafe { GetHandleInformation(handle.as_raw(), &raw mut flags) })?;
    Ok(flags & HANDLE_FLAG_INHERIT != 0)
}

pub(crate) fn set_nonblocking(handle: BorrowedHandle<'_>, nonblocking: bool) -> Result<()> {
    // The mode is set as a whole: keep how the pipe is read. A write end
    // may not be allowed to ask, and has nothing to keep.
    let mut state = 0;
    // SAFETY: `state` is written by the call; the other results are not
    // asked for.
    let known = unsafe {
        GetNamedPipeHandleStateW(
            handle.as_raw(),
            &raw mut state,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        )
    } != 0;
    let mut mode = if known {
        state & PIPE_READMODE_MESSAGE
    } else {
        0
    };
    if nonblocking {
        mode |= PIPE_NOWAIT;
    }
    // SAFETY: `mode` is read by the call; the other settings are left.
    cvt(unsafe {
        SetNamedPipeHandleState(handle.as_raw(), &raw const mode, ptr::null(), ptr::null())
    })
}
