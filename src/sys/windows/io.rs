//! `io` on Windows.

use core::ffi::c_void;
use core::ptr;

use crate::io::{IoSlice, IoSliceMut, SeekFrom};
use crate::sys::{cvt, dll, last_error};
use crate::{BorrowedHandle, ErrorKind, OwnedHandle, Result};

/// `OVERLAPPED`. On a synchronous handle it only carries the file offset.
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

dll!("kernel32.dll" {
    fn ReadFile(
        handle: *mut c_void,
        buf: *mut u8,
        len: u32,
        done: *mut u32,
        overlapped: *mut Overlapped,
    ) -> i32;
    fn WriteFile(
        handle: *mut c_void,
        buf: *const u8,
        len: u32,
        done: *mut u32,
        overlapped: *mut Overlapped,
    ) -> i32;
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

/// `IO_STATUS_BLOCK`.
#[repr(C)]
struct IoStatusBlock {
    status: usize,
    information: usize,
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

/// The end of a file or of a pipe is an error for `ReadFile` on some
/// handles: make it the `Ok(0)` it is everywhere else.
fn read_result(ok: i32, done: u32) -> Result<usize> {
    if ok != 0 {
        return Ok(done as usize);
    }
    let error = last_error();
    match error.raw_os_error() {
        ERROR_HANDLE_EOF | ERROR_BROKEN_PIPE => Ok(0),
        // What a pipe that does not wait answers when it is empty; a write
        // gets the same code for a pipe that is closed, which is what the
        // code is classified as.
        ERROR_NO_DATA => Err(ErrorKind::WouldBlock.into()),
        _ => Err(error),
    }
}

pub(crate) fn read(handle: BorrowedHandle<'_>, buf: &mut [u8]) -> Result<usize> {
    let mut done = 0;
    // SAFETY: `buf` is writable for the length given.
    let ok = unsafe {
        ReadFile(
            handle.as_raw(),
            buf.as_mut_ptr(),
            len32(buf.len()),
            &raw mut done,
            ptr::null_mut(),
        )
    };
    read_result(ok, done)
}

fn write_file(handle: BorrowedHandle<'_>, buf: &[u8]) -> Result<usize> {
    let mut done = 0;
    // SAFETY: `buf` is readable for the length given.
    cvt(unsafe {
        WriteFile(
            handle.as_raw(),
            buf.as_ptr(),
            len32(buf.len()),
            &raw mut done,
            ptr::null_mut(),
        )
    })?;
    Ok(done as usize)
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
    let mut done = 0;
    let mut overlapped = Overlapped::at(offset);
    // SAFETY: `buf` is writable for the length given; on a synchronous
    // handle the call completes before it returns, so `overlapped` and
    // `done` outlive the operation.
    let ok = unsafe {
        ReadFile(
            handle.as_raw(),
            buf.as_mut_ptr(),
            len32(buf.len()),
            &raw mut done,
            &raw mut overlapped,
        )
    };
    read_result(ok, done)
}

pub(crate) fn write_at(handle: BorrowedHandle<'_>, buf: &[u8], offset: u64) -> Result<usize> {
    let mut done = 0;
    let mut overlapped = Overlapped::at(offset);
    // SAFETY: `buf` is readable for the length given; on a synchronous
    // handle the call completes before it returns, so `overlapped` and
    // `done` outlive the operation.
    cvt(unsafe {
        WriteFile(
            handle.as_raw(),
            buf.as_ptr(),
            len32(buf.len()),
            &raw mut done,
            &raw mut overlapped,
        )
    })?;
    Ok(done as usize)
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
