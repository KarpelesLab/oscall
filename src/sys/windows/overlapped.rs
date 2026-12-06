//! Overlapped I/O and completion ports: what `io::windows` is made of.
//!
//! An operation started with an `OVERLAPPED` on a handle open for
//! overlapped operation returns at once; the system writes the status
//! block at the head of the structure, and the buffers, when the operation
//! completes, then sets the event the structure names and queues a packet
//! to the completion port of the handle, if it has one.

// Without `alloc` there is no `Operation`, and nothing starts an operation.
#![cfg_attr(not(feature = "alloc"), allow(dead_code))]

use core::ffi::c_void;
use core::mem::MaybeUninit;
use core::ptr;
use core::sync::atomic::{AtomicPtr, AtomicU32, Ordering};
use core::time::Duration;

use crate::sys::io::{
    IoStatusBlock, NtReadFile, NtWriteFile, Overlapped, OverlappedEntry, STATUS_PENDING, Sleep,
    WaitForSingleObject,
};
use crate::sys::time::{to_units, unbiased};
use crate::sys::{RawHandle, cvt, dll, last_error};
use crate::{BorrowedHandle, Error, ErrorKind, OwnedHandle, Result};

dll!("kernel32.dll" {
    fn CreateIoCompletionPort(
        file: *mut c_void,
        port: *mut c_void,
        key: usize,
        threads: u32,
    ) -> *mut c_void;
    fn GetQueuedCompletionStatusEx(
        port: *mut c_void,
        entries: *mut OverlappedEntry,
        count: u32,
        removed: *mut u32,
        milliseconds: u32,
        alertable: i32,
    ) -> i32;
    fn PostQueuedCompletionStatus(
        port: *mut c_void,
        bytes: u32,
        key: usize,
        overlapped: *const c_void,
    ) -> i32;
    fn CancelIoEx(handle: *mut c_void, overlapped: *const Overlapped) -> i32;
    fn CreateEventW(
        security: *const c_void,
        manual_reset: i32,
        initial_state: i32,
        name: *const u16,
    ) -> *mut c_void;
    fn CreateNamedPipeW(
        name: *const u16,
        open_mode: u32,
        pipe_mode: u32,
        max_instances: u32,
        out_buffer_size: u32,
        in_buffer_size: u32,
        default_timeout: u32,
        security: *const c_void,
    ) -> *mut c_void;
    fn GetCurrentProcessId() -> u32;
    fn LocalFree(memory: *mut c_void) -> *mut c_void;
    fn GetNamedPipeClientProcessId(pipe: *mut c_void, id: *mut u32) -> i32;
    fn GetNamedPipeClientSessionId(pipe: *mut c_void, id: *mut u32) -> i32;
    fn GetNamedPipeServerProcessId(pipe: *mut c_void, id: *mut u32) -> i32;
    fn GetNamedPipeServerSessionId(pipe: *mut c_void, id: *mut u32) -> i32;
    fn GetModuleHandleW(name: *const u16) -> *mut c_void;
    fn GetProcAddress(module: *mut c_void, name: *const u8) -> *mut c_void;
    fn SetFileCompletionNotificationModes(handle: *mut c_void, flags: u8) -> i32;
    fn ConnectNamedPipe(pipe: *mut c_void, overlapped: *mut Overlapped) -> i32;
    fn DisconnectNamedPipe(pipe: *mut c_void) -> i32;
    fn WaitNamedPipeW(name: *const u16, milliseconds: u32) -> i32;
    fn SetNamedPipeHandleState(
        handle: *mut c_void,
        mode: *const u32,
        max_collection: *const u32,
        collect_timeout: *const u32,
    ) -> i32;
});

dll!("advapi32.dll" {
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl: *const u16,
        revision: u32,
        descriptor: *mut *mut c_void,
        size: *mut u32,
    ) -> i32;
    fn ImpersonateNamedPipeClient(pipe: *mut c_void) -> i32;
    fn RevertToSelf() -> i32;
    fn OpenProcessToken(process: *mut c_void, access: u32, token: *mut *mut c_void) -> i32;
    fn GetTokenInformation(
        token: *mut c_void,
        class: u32,
        info: *mut c_void,
        len: u32,
        returned: *mut u32,
    ) -> i32;
    fn IsValidSecurityDescriptor(descriptor: *const c_void) -> i32;
});

dll!("kernel32.dll" {
    fn LocalAlloc(flags: u32, len: usize) -> *mut c_void;
    fn GetCurrentProcess() -> *mut c_void;
});

dll!("ntdll.dll" {
    // As `NtReadFile` and `NtWriteFile`, with an array of pages
    // (`FILE_SEGMENT_ELEMENT`, eight bytes each) in the place of the buffer.
    fn NtReadFileScatter(
        handle: *mut c_void,
        event: *mut c_void,
        apc_routine: *const c_void,
        apc_context: *const c_void,
        status: *mut IoStatusBlock,
        segments: *const u64,
        len: u32,
        offset: *const i64,
        key: *const u32,
    ) -> i32;
    fn NtWriteFileGather(
        handle: *mut c_void,
        event: *mut c_void,
        apc_routine: *const c_void,
        apc_context: *const c_void,
        status: *mut IoStatusBlock,
        segments: *const u64,
        len: u32,
        offset: *const i64,
        key: *const u32,
    ) -> i32;
    // What `ReadDirectoryChangesW` is made of, which does not tell an
    // operation that is pending from one that is complete.
    fn NtNotifyChangeDirectoryFile(
        handle: *mut c_void,
        event: *mut c_void,
        apc_routine: *const c_void,
        apc_context: *const c_void,
        status: *mut IoStatusBlock,
        buf: *mut c_void,
        len: u32,
        filter: u32,
        subtree: u8,
    ) -> i32;
});

const INVALID_HANDLE_VALUE: *mut c_void = usize::MAX as *mut c_void;
const INFINITE: u32 = u32::MAX;
const WAIT_TIMEOUT: u32 = 258;
/// The interrupt time counts in units of 100 ns.
const UNITS_PER_MS: u64 = 10_000;

const ERROR_ACCESS_DENIED: i32 = 5;
const ERROR_SEM_TIMEOUT: i32 = 121;
const ERROR_PIPE_BUSY: i32 = 231;
const ERROR_PIPE_CONNECTED: i32 = 535;
const ERROR_IO_PENDING: i32 = 997;
const ERROR_NOT_FOUND: i32 = 1168;

const PIPE_ACCESS_INBOUND: u32 = 1;
const PIPE_ACCESS_OUTBOUND: u32 = 2;
const PIPE_TYPE_MESSAGE: u32 = 4;
const PIPE_READMODE_MESSAGE: u32 = 2;
const PIPE_UNLIMITED_INSTANCES: u32 = 255;
const GENERIC_READ: u32 = 0x8000_0000;
const FILE_WRITE_ATTRIBUTES: u32 = 0x100;
/// The server of the pipe may learn who the client is, and not act as it;
/// or, with the client's leave, act as it.
const SECURITY_SQOS_PRESENT: u32 = 0x0010_0000;
const SECURITY_IDENTIFICATION: u32 = 0x0001_0000;
const SECURITY_IMPERSONATION: u32 = 0x0002_0000;
const SDDL_REVISION_1: u32 = 1;
const NMPWAIT_WAIT_FOREVER: u32 = u32::MAX;
const FILE_FLAG_FIRST_PIPE_INSTANCE: u32 = 0x0008_0000;
const PIPE_REJECT_REMOTE_CLIENTS: u32 = 8;
const GENERIC_WRITE: u32 = 0x4000_0000;
const FILE_READ_ATTRIBUTES: u32 = 0x80;
const OPEN_EXISTING: u32 = 3;
/// What `CreatePipe` gives its pipes too.
const PIPE_BUFFER: u32 = 64 * 1024;

/// Whether a status returned by the call that starts an operation means
/// that nothing was started: an error (the two top bits set). Then no
/// event is set, no packet queued and the status block is left alone.
/// Success, a warning or "pending" all mean the operation will complete.
pub(crate) fn failed_to_start(status: i32) -> bool {
    (status as u32) >> 30 == 3
}

/// A new completion port, with as many threads running at once as there
/// are processors.
pub(crate) fn port_new() -> Result<OwnedHandle> {
    // SAFETY: no memory is involved.
    let port = unsafe { CreateIoCompletionPort(INVALID_HANDLE_VALUE, ptr::null_mut(), 0, 0) };
    if port.is_null() {
        return Err(last_error());
    }
    // SAFETY: the handle was just created.
    Ok(unsafe { OwnedHandle::from_raw(port) })
}

/// Binds a file handle (a socket is one, to this call) to the port for
/// good: the operations that complete on it queue a packet with `key`.
pub(crate) fn port_associate(
    port: BorrowedHandle<'_>,
    handle: RawHandle,
    key: usize,
) -> Result<()> {
    // SAFETY: no memory is involved.
    let bound = unsafe { CreateIoCompletionPort(handle, port.as_raw(), key, 0) };
    if bound.is_null() {
        return Err(last_error());
    }
    Ok(())
}

pub(crate) fn port_post(
    port: BorrowedHandle<'_>,
    key: usize,
    overlapped: usize,
    bytes: u32,
) -> Result<()> {
    // SAFETY: the "pointer" is a number to the port, which hands it back.
    cvt(unsafe { PostQueuedCompletionStatus(port.as_raw(), bytes, key, overlapped as *const _) })
}

/// Takes packets from the port, waiting for the first if there is none.
/// The deadline is on the unbiased interrupt time, the clock
/// `Clock::Monotonic` reads: the port counts in milliseconds and in timer
/// ticks, and gives up early by as much as a tick.
pub(crate) fn port_wait(
    port: BorrowedHandle<'_>,
    entries: &mut [OverlappedEntry],
    timeout: Option<Duration>,
) -> Result<usize> {
    let deadline = timeout.map(|timeout| unbiased().saturating_add(to_units(timeout)));
    let want = u32::try_from(entries.len()).unwrap_or(u32::MAX);
    loop {
        let (milliseconds, last) = match deadline {
            None => (INFINITE, false),
            Some(deadline) => {
                let left = deadline.saturating_sub(unbiased()).div_ceil(UNITS_PER_MS);
                // In pieces if it is more than the port counts (49 days;
                // the largest value means no timeout).
                match u32::try_from(left) {
                    Ok(left) if left < INFINITE => (left, left == 0),
                    _ => (INFINITE - 1, false),
                }
            }
        };
        let mut removed = 0;
        // SAFETY: the function writes at most `want` entries, and how many
        // it wrote.
        let collected = unsafe {
            GetQueuedCompletionStatusEx(
                port.as_raw(),
                entries.as_mut_ptr(),
                want,
                &raw mut removed,
                milliseconds,
                0,
            )
        };
        if collected != 0 {
            return Ok((removed as usize).min(entries.len()));
        }
        let error = last_error();
        if error.raw_os_error() != WAIT_TIMEOUT as i32 {
            return Err(error);
        }
        if last {
            return Ok(0);
        }
    }
}

/// An event that stays set until it is reset, not set: what an operation
/// signals when it completes.
pub(crate) fn event_new() -> Result<OwnedHandle> {
    // SAFETY: no memory is involved.
    let event = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
    if event.is_null() {
        return Err(last_error());
    }
    // SAFETY: the handle was just created.
    Ok(unsafe { OwnedHandle::from_raw(event) })
}

/// Starts a read (`NtReadFile`, which `ReadFile` is made of) and returns
/// the status of the call: see [`failed_to_start`].
///
/// # Safety
///
/// `overlapped` must point to an `OVERLAPPED` whose status is pending and
/// whose event is an event, and that lives, with the `len` writable bytes
/// at `buf`, until the operation is complete.
pub(crate) unsafe fn read(
    handle: RawHandle,
    overlapped: *mut Overlapped,
    buf: *mut u8,
    len: u32,
    offset: Option<i64>,
) -> i32 {
    // SAFETY: the caller's contract. The structure starts with the status
    // block of the operation, and is also what the completion packet
    // names; the offset is read by the call.
    unsafe {
        NtReadFile(
            handle,
            (*overlapped).event,
            ptr::null(),
            overlapped.cast(),
            overlapped.cast::<IoStatusBlock>(),
            buf,
            len,
            offset.as_ref().map_or(ptr::null(), ptr::from_ref),
            ptr::null(),
        )
    }
}

/// Starts a write (`NtWriteFile`): as [`read`].
///
/// # Safety
///
/// As [`read`]; the bytes are read.
pub(crate) unsafe fn write(
    handle: RawHandle,
    overlapped: *mut Overlapped,
    buf: *const u8,
    len: u32,
    offset: Option<i64>,
) -> i32 {
    // SAFETY: as in `read`.
    unsafe {
        NtWriteFile(
            handle,
            (*overlapped).event,
            ptr::null(),
            overlapped.cast(),
            overlapped.cast::<IoStatusBlock>(),
            buf,
            len,
            offset.as_ref().map_or(ptr::null(), ptr::from_ref),
            ptr::null(),
        )
    }
}

/// Asks for the operation of `overlapped` on `handle` to be cancelled.
/// `false` if the system found no such operation: it is complete, or about
/// to be.
///
/// # Safety
///
/// None about memory: the pointer is only compared. It is `unsafe` for the
/// handle, which must be open or be nothing.
pub(crate) unsafe fn cancel(handle: RawHandle, overlapped: *const Overlapped) -> Result<bool> {
    // SAFETY: the caller's contract.
    if unsafe { CancelIoEx(handle, overlapped) } != 0 {
        return Ok(true);
    }
    let error = last_error();
    if error.raw_os_error() == ERROR_NOT_FOUND {
        Ok(false)
    } else {
        Err(error)
    }
}

/// Waits until the status at `status` is no longer pending and returns it,
/// or `None` if `limit` passes first. `event` is what the operation sets
/// when it completes; the status is what tells.
///
/// # Safety
///
/// `status` must point to the status of an `OVERLAPPED` that lives until
/// this returns, and that was pending before its operation was started.
pub(crate) unsafe fn wait_status(
    event: RawHandle,
    status: *const usize,
    limit: Option<Duration>,
) -> Option<i32> {
    // The system writes the status from outside of what the compiler sees.
    // SAFETY: `status` is valid, as the caller promised.
    let current = || unsafe { ptr::read_volatile(status) } as i32;
    let deadline = limit.map(|limit| unbiased().saturating_add(to_units(limit)));
    loop {
        let status = current();
        if status != STATUS_PENDING {
            return Some(status);
        }
        let milliseconds = match deadline {
            None => INFINITE,
            Some(deadline) => {
                let left = deadline.saturating_sub(unbiased()).div_ceil(UNITS_PER_MS);
                if left == 0 {
                    return None;
                }
                u32::try_from(left).unwrap_or(INFINITE).min(INFINITE - 1)
            }
        };
        // SAFETY: no memory is involved.
        let waited = unsafe { WaitForSingleObject(event, milliseconds) };
        if waited != WAIT_TIMEOUT && current() == STATUS_PENDING {
            // The event of an earlier operation, or a wait that failed: do
            // not spin.
            // SAFETY: Sleep has no requirement; the wait is not alertable.
            unsafe { Sleep(1) };
        }
    }
}

/// Waits until `event` is set or `limit` passes, whichever comes first, in
/// one wait (of at least a millisecond when there is a limit), which may
/// end early: the caller looks again.
pub(crate) fn wait_event(event: RawHandle, limit: Option<Duration>) {
    let milliseconds = match limit {
        None => INFINITE,
        Some(limit) => u32::try_from(limit.as_nanos().div_ceil(1_000_000))
            .unwrap_or(INFINITE)
            .clamp(1, INFINITE - 1),
    };
    // SAFETY: no memory is involved.
    unsafe { WaitForSingleObject(event, milliseconds) };
}

/// Starts a read into whole pages (`NtReadFileScatter`): as [`read`].
///
/// # Safety
///
/// As [`read`]; `segments` must be an array of addresses of pages, ended
/// by a zero, that lives as long as the pages, which are written.
pub(crate) unsafe fn read_scatter(
    handle: RawHandle,
    overlapped: *mut Overlapped,
    segments: *const u64,
    len: u32,
    offset: i64,
) -> i32 {
    // SAFETY: as in `read`.
    unsafe {
        NtReadFileScatter(
            handle,
            (*overlapped).event,
            ptr::null(),
            overlapped.cast(),
            overlapped.cast::<IoStatusBlock>(),
            segments,
            len,
            &raw const offset,
            ptr::null(),
        )
    }
}

/// Starts a write from whole pages (`NtWriteFileGather`): as
/// [`read_scatter`].
///
/// # Safety
///
/// As [`read_scatter`]; the pages are read.
pub(crate) unsafe fn write_gather(
    handle: RawHandle,
    overlapped: *mut Overlapped,
    segments: *const u64,
    len: u32,
    offset: i64,
) -> i32 {
    // SAFETY: as in `read`.
    unsafe {
        NtWriteFileGather(
            handle,
            (*overlapped).event,
            ptr::null(),
            overlapped.cast(),
            overlapped.cast::<IoStatusBlock>(),
            segments,
            len,
            &raw const offset,
            ptr::null(),
        )
    }
}

/// Starts waiting for changes in a directory
/// (`NtNotifyChangeDirectoryFile`, which `ReadDirectoryChangesW` is made
/// of): as [`read`]. The records are written to `buf`.
///
/// # Safety
///
/// As [`read`]; `buf` must be aligned as a `u32`.
pub(crate) unsafe fn watch(
    handle: RawHandle,
    overlapped: *mut Overlapped,
    buf: *mut u32,
    len: u32,
    filter: u32,
    subtree: bool,
) -> i32 {
    // SAFETY: as in `read`.
    unsafe {
        NtNotifyChangeDirectoryFile(
            handle,
            (*overlapped).event,
            ptr::null(),
            overlapped.cast(),
            overlapped.cast::<IoStatusBlock>(),
            buf.cast(),
            len,
            filter,
            subtree.into(),
        )
    }
}

/// `NtNotifyChangeDirectoryFileEx`, which came with Windows 10 version
/// 1709: as `NtNotifyChangeDirectoryFile`, and the kind of the records.
type NotifyChangeDirectoryFileEx = unsafe extern "system" fn(
    handle: *mut c_void,
    event: *mut c_void,
    apc_routine: *const c_void,
    apc_context: *const c_void,
    status: *mut IoStatusBlock,
    buf: *mut c_void,
    len: u32,
    filter: u32,
    subtree: u8,
    class: i32,
) -> i32;

/// `DirectoryNotifyExtendedInformation`: `FILE_NOTIFY_EXTENDED_INFORMATION`
/// records.
const DIRECTORY_NOTIFY_EXTENDED_INFORMATION: i32 = 2;

static NTDLL: [u16; 10] = {
    let ascii = b"ntdll.dll\0";
    let mut wide = [0; 10];
    let mut i = 0;
    while i < wide.len() {
        wide[i] = ascii[i] as u16;
        i += 1;
    }
    wide
};

/// The function, once found.
static NOTIFY_EX: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());

/// Looks up `NtNotifyChangeDirectoryFileEx`, which not every Windows 10
/// has, so that importing it would keep the program from starting there.
fn notify_ex() -> Result<NotifyChangeDirectoryFileEx> {
    let mut function = NOTIFY_EX.load(Ordering::Relaxed);
    if function.is_null() {
        // SAFETY: both names are NUL-terminated; ntdll is loaded in every
        // process, and never unloaded.
        function = unsafe {
            let ntdll = GetModuleHandleW(NTDLL.as_ptr());
            if ntdll.is_null() {
                return Err(ErrorKind::Unsupported.into());
            }
            GetProcAddress(ntdll, c"NtNotifyChangeDirectoryFileEx".as_ptr().cast())
        };
        if function.is_null() {
            return Err(ErrorKind::Unsupported.into());
        }
        // Racing threads store the same address.
        NOTIFY_EX.store(function, Ordering::Relaxed);
    }
    // SAFETY: the address of the function of that name, which has the type
    // its header declares.
    Ok(unsafe { core::mem::transmute::<*mut c_void, NotifyChangeDirectoryFileEx>(function) })
}

/// `DirectoryNotifyFullInformation`: `FILE_NOTIFY_FULL_INFORMATION`
/// records, which came with Windows 11 version 22H2.
const DIRECTORY_NOTIFY_FULL_INFORMATION: i32 = 3;

/// What a version of the system that does not know a class of records
/// answers: `STATUS_INVALID_INFO_CLASS`, `STATUS_INVALID_PARAMETER` or
/// `STATUS_NOT_SUPPORTED`.
const UNKNOWN_CLASS: [i32; 3] = [
    0xC000_0003u32 as i32,
    0xC000_000Du32 as i32,
    0xC000_00BBu32 as i32,
];

/// Set once the system answered `STATUS_INVALID_INFO_CLASS` to the full
/// records: it has none, and is not asked again.
static NO_FULL_RECORDS: AtomicU32 = AtomicU32::new(0);

/// [`watch`], for records of the extended kind
/// (`FILE_NOTIFY_EXTENDED_INFORMATION`), or with `full` of the full kind
/// (`FILE_NOTIFY_FULL_INFORMATION`) where the system has them and of the
/// extended kind where it does not: the status, and whether the records
/// are full ones. Both are aligned as `u64`s.
/// [`Unsupported`](ErrorKind::Unsupported) where the system has no such
/// call.
///
/// A system that does not know the full records refuses them at the
/// start, which starts nothing: the extended ones are then asked for.
///
/// # Safety
///
/// As [`watch`].
pub(crate) unsafe fn watch_extended(
    handle: RawHandle,
    overlapped: *mut Overlapped,
    buf: *mut u64,
    len: u32,
    filter: u32,
    subtree: bool,
    full: bool,
) -> Result<(i32, bool)> {
    let notify = notify_ex()?;
    // SAFETY: as in `read`.
    let call = |class| unsafe {
        notify(
            handle,
            (*overlapped).event,
            ptr::null(),
            overlapped.cast(),
            overlapped.cast::<IoStatusBlock>(),
            buf.cast(),
            len,
            filter,
            subtree.into(),
            class,
        )
    };
    if full && NO_FULL_RECORDS.load(Ordering::Relaxed) == 0 {
        let status = call(DIRECTORY_NOTIFY_FULL_INFORMATION);
        if !UNKNOWN_CLASS.contains(&status) {
            return Ok((status, true));
        }
        if status == UNKNOWN_CLASS[0] {
            NO_FULL_RECORDS.store(1, Ordering::Relaxed);
        }
    }
    Ok((call(DIRECTORY_NOTIFY_EXTENDED_INFORMATION), false))
}

/// `SetFileCompletionNotificationModes`.
pub(crate) fn set_completion_modes(handle: RawHandle, flags: u8) -> Result<()> {
    // SAFETY: no memory is involved.
    cvt(unsafe { SetFileCompletionNotificationModes(handle, flags) })
}

/// What starting to wait for a client of a pipe came to.
pub(crate) enum PipeConnect {
    /// The operation was started and is complete.
    Complete,
    /// The operation was started.
    Pending,
    /// A client is connected already: nothing was started.
    Connected,
}

/// Starts waiting for a client to connect to the instance of a pipe
/// (`ConnectNamedPipe`).
///
/// # Safety
///
/// `overlapped` must point to an `OVERLAPPED` whose status is pending and
/// whose event is an event, and that lives until the operation is complete.
pub(crate) unsafe fn connect_pipe(
    pipe: RawHandle,
    overlapped: *mut Overlapped,
) -> Result<PipeConnect> {
    // SAFETY: the caller's contract.
    if unsafe { ConnectNamedPipe(pipe, overlapped) } != 0 {
        return Ok(PipeConnect::Complete);
    }
    let error = last_error();
    match error.raw_os_error() {
        ERROR_IO_PENDING => Ok(PipeConnect::Pending),
        ERROR_PIPE_CONNECTED => Ok(PipeConnect::Connected),
        _ => Err(error),
    }
}

/// `DisconnectNamedPipe`.
pub(crate) fn disconnect_pipe(pipe: RawHandle) -> Result<()> {
    // SAFETY: no memory is involved.
    cvt(unsafe { DisconnectNamedPipe(pipe) })
}

/// What a named pipe is opened with, on either side.
#[derive(Clone, Copy)]
pub(crate) struct PipeSettings {
    pub(crate) read: bool,
    pub(crate) write: bool,
    pub(crate) message: bool,
    pub(crate) first: bool,
    pub(crate) remote: bool,
    /// How many instances the pipe may have, 0 for no limit.
    pub(crate) instances: u8,
    pub(crate) buffer: u32,
    /// For a client: whether the server may act as it.
    pub(crate) impersonation: bool,
}

/// `SECURITY_ATTRIBUTES`.
#[repr(C)]
struct SecurityAttributes {
    len: u32,
    descriptor: *mut c_void,
    inherit: i32,
}

/// `CreateNamedPipeW`: an instance of the pipe `name`, open for overlapped
/// operation and not inheritable, with the security descriptor `security`
/// or, null, the default one.
///
/// # Safety
///
/// `security` is null or a valid security descriptor.
pub(crate) unsafe fn pipe_server(
    name: &[u16],
    settings: PipeSettings,
    security: *mut c_void,
) -> Result<OwnedHandle> {
    let mut open_mode = crate::sys::fs::FILE_FLAG_OVERLAPPED;
    if settings.read {
        open_mode |= PIPE_ACCESS_INBOUND;
    }
    if settings.write {
        open_mode |= PIPE_ACCESS_OUTBOUND;
    }
    if settings.first {
        open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    }
    let mut pipe_mode = 0;
    if settings.message {
        pipe_mode |= PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE;
    }
    if !settings.remote {
        pipe_mode |= PIPE_REJECT_REMOTE_CLIENTS;
    }
    let instances = match settings.instances {
        0 | 255 => PIPE_UNLIMITED_INSTANCES,
        instances => instances.into(),
    };
    let attributes = SecurityAttributes {
        len: size_of::<SecurityAttributes>() as u32,
        descriptor: security,
        inherit: 0,
    };
    // SAFETY: the name is NUL-terminated, the attributes are read by the
    // call and their descriptor is the caller's to vouch for. The handle is
    // not inheritable.
    let pipe = unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            open_mode,
            pipe_mode,
            instances,
            settings.buffer,
            settings.buffer,
            0,
            (&raw const attributes).cast(),
        )
    };
    if pipe == INVALID_HANDLE_VALUE {
        return Err(last_error());
    }
    // SAFETY: the handle was just created.
    Ok(unsafe { OwnedHandle::from_raw(pipe) })
}

/// Opens the client end of the pipe `name`, for overlapped operation.
pub(crate) fn pipe_client(name: &[u16], settings: PipeSettings) -> Result<OwnedHandle> {
    // The state of a pipe is asked through an end that cannot read it
    // otherwise, and its mode set through one that cannot write to it.
    let mut access = if settings.read {
        GENERIC_READ
    } else {
        FILE_READ_ATTRIBUTES
    };
    if settings.write {
        access |= GENERIC_WRITE;
    } else if settings.message {
        access |= FILE_WRITE_ATTRIBUTES;
    }
    let pipe = crate::sys::fs::create_file(
        name,
        access,
        OPEN_EXISTING,
        crate::sys::fs::FILE_FLAG_OVERLAPPED
            | SECURITY_SQOS_PRESENT
            | if settings.impersonation {
                SECURITY_IMPERSONATION
            } else {
                SECURITY_IDENTIFICATION
            },
    )?;
    if settings.message && settings.read {
        let mode = PIPE_READMODE_MESSAGE;
        // SAFETY: the call reads the mode.
        cvt(unsafe {
            SetNamedPipeHandleState(pipe.as_raw(), &raw const mode, ptr::null(), ptr::null())
        })?;
    }
    Ok(pipe)
}

/// Waits until an instance of the pipe `name` waits for a client
/// (`WaitNamedPipeW`): whether one does before `timeout` passes.
///
/// The deadline is on the unbiased interrupt time, as in [`port_wait`]: the
/// call counts in milliseconds and gives up early (a wait of 60 ms was seen
/// to end before 50 had passed), so it is made again for what is left.
pub(crate) fn wait_pipe(name: &[u16], timeout: Option<Duration>) -> Result<bool> {
    let deadline = timeout.map(|timeout| unbiased().saturating_add(to_units(timeout)));
    let mut first = true;
    loop {
        let milliseconds = match deadline {
            None => NMPWAIT_WAIT_FOREVER,
            Some(deadline) => {
                let left = deadline.saturating_sub(unbiased()).div_ceil(UNITS_PER_MS);
                if left == 0 && !first {
                    return Ok(false);
                }
                // Zero means the default of the pipe to this call, and the
                // largest value no limit.
                u32::try_from(left)
                    .unwrap_or(NMPWAIT_WAIT_FOREVER)
                    .clamp(1, NMPWAIT_WAIT_FOREVER - 1)
            }
        };
        first = false;
        // SAFETY: the name is NUL-terminated.
        if unsafe { WaitNamedPipeW(name.as_ptr(), milliseconds) } != 0 {
            return Ok(true);
        }
        let error = last_error();
        if error.raw_os_error() != ERROR_SEM_TIMEOUT {
            return Err(error);
        }
    }
}

/// A security descriptor made from its form in text, SDDL
/// (`ConvertStringSecurityDescriptorToSecurityDescriptorW`): to be freed
/// with [`local_free`].
pub(crate) fn security_from_sddl(sddl: &[u16]) -> Result<*mut c_void> {
    let mut descriptor = ptr::null_mut();
    // SAFETY: the text is NUL-terminated; the call writes one pointer, and
    // no size is asked for.
    cvt(unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &raw mut descriptor,
            ptr::null_mut(),
        )
    })?;
    if descriptor.is_null() {
        return Err(ErrorKind::InvalidInput.into());
    }
    Ok(descriptor)
}

/// `LocalFree`.
///
/// # Safety
///
/// `memory` was allocated by the system for the process to free with
/// `LocalFree`, and is not used afterwards.
pub(crate) unsafe fn local_free(memory: *mut c_void) {
    // SAFETY: the caller's contract.
    unsafe { LocalFree(memory) };
}

/// `len` bytes of memory, zeroed, to be freed with [`local_free`]
/// (`LocalAlloc`, `LMEM_ZEROINIT`), aligned as the system's heap aligns:
/// on eight bytes at least.
pub(crate) fn local_alloc(len: usize) -> Result<*mut c_void> {
    const LMEM_ZEROINIT: u32 = 0x40;
    // SAFETY: no memory is involved but what the call returns.
    let memory = unsafe { LocalAlloc(LMEM_ZEROINIT, len) };
    if memory.is_null() {
        return Err(last_error());
    }
    Ok(memory)
}

/// Whether the system takes the security descriptor at `descriptor` for
/// one (`IsValidSecurityDescriptor`).
///
/// # Safety
///
/// `descriptor` points to as many bytes as the descriptor says it has.
pub(crate) unsafe fn is_valid_security_descriptor(descriptor: *const c_void) -> bool {
    // SAFETY: the caller's contract.
    unsafe { IsValidSecurityDescriptor(descriptor) != 0 }
}

/// The largest SID: eight bytes and fifteen sub-authorities
/// (`SECURITY_MAX_SID_SIZE`).
pub(crate) const MAX_SID: usize = 68;

/// `TOKEN_USER`, and room for the SID it points to.
#[repr(C)]
struct TokenUser {
    sid: *mut u8,
    attributes: u32,
    room: [u64; MAX_SID.div_ceil(8)],
}

const _: () = {
    #[cfg(target_pointer_width = "64")]
    assert!(core::mem::offset_of!(TokenUser, room) == 16);
    #[cfg(target_pointer_width = "32")]
    assert!(core::mem::offset_of!(TokenUser, room) == 8);
};

/// Writes the SID of the user of the process to `sid`, and returns its
/// length (`GetTokenInformation`, `TokenUser`).
pub(crate) fn current_user_sid(sid: &mut [u8; MAX_SID]) -> Result<usize> {
    const TOKEN_QUERY: u32 = 0x8;
    const TOKEN_USER: u32 = 1;
    let mut token = ptr::null_mut();
    // SAFETY: the pseudo-handle of the process needs no closing, and the
    // call writes one handle.
    cvt(unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) })?;
    // SAFETY: the handle was just opened, and is this function's.
    let token = unsafe { OwnedHandle::from_raw(token) };
    let mut user = MaybeUninit::<TokenUser>::zeroed();
    let mut returned = 0;
    // SAFETY: the call writes at most as many bytes as it is told the
    // structure has.
    cvt(unsafe {
        GetTokenInformation(
            token.as_raw(),
            TOKEN_USER,
            user.as_mut_ptr().cast(),
            size_of::<TokenUser>() as u32,
            &raw mut returned,
        )
    })?;
    let base = user.as_ptr().cast::<u8>();
    // SAFETY: zeroed, then written by the system.
    let at = unsafe { (*user.as_ptr()).sid };
    let offset = at.addr().wrapping_sub(base.addr());
    // The SID is within what the system wrote, after the structure, as
    // its header and as many sub-authorities as it says.
    let written = (returned as usize).min(size_of::<TokenUser>());
    if offset < 2 * size_of::<usize>() || offset + 8 > written {
        return Err(ErrorKind::Other.into());
    }
    // SAFETY: within the structure, as just checked.
    let count = unsafe { *base.add(offset + 1) } as usize;
    let len = 8 + 4 * count;
    if len > MAX_SID || offset + len > written {
        return Err(ErrorKind::Other.into());
    }
    // SAFETY: as above; the two do not overlap.
    unsafe { ptr::copy_nonoverlapping(base.add(offset), sid.as_mut_ptr(), len) };
    Ok(len)
}

/// `ImpersonateNamedPipeClient`: the calling thread acts as the client of
/// the pipe of `server`.
pub(crate) fn impersonate_pipe_client(server: RawHandle) -> Result<()> {
    // SAFETY: no memory is involved.
    cvt(unsafe { ImpersonateNamedPipeClient(server) })
}

/// `RevertToSelf`: the calling thread acts as its process again.
pub(crate) fn revert_to_self() -> Result<()> {
    // SAFETY: no memory is involved.
    cvt(unsafe { RevertToSelf() })
}

/// What [`pipe_peer`] asks of a pipe.
#[derive(Clone, Copy)]
pub(crate) enum PipePeer {
    ClientProcess,
    ClientSession,
    ServerProcess,
    ServerSession,
}

/// The process or the session of either end of a named pipe
/// (`GetNamedPipeClientProcessId` and the three others).
pub(crate) fn pipe_peer(pipe: RawHandle, what: PipePeer) -> Result<u32> {
    let mut id = 0;
    // SAFETY: each writes one `ULONG`.
    cvt(unsafe {
        match what {
            PipePeer::ClientProcess => GetNamedPipeClientProcessId(pipe, &raw mut id),
            PipePeer::ClientSession => GetNamedPipeClientSessionId(pipe, &raw mut id),
            PipePeer::ServerProcess => GetNamedPipeServerProcessId(pipe, &raw mut id),
            PipePeer::ServerSession => GetNamedPipeServerSessionId(pipe, &raw mut id),
        }
    })?;
    Ok(id)
}

/// A name for a pipe, that nothing else has: the process, a count, and
/// random bits against guessing. NUL-terminated.
fn pipe_name() -> Result<[u16; 64]> {
    static COUNT: AtomicU32 = AtomicU32::new(0);
    let mut random = [MaybeUninit::<u8>::uninit(); 8];
    crate::sys::rand::fill(&mut random)?;
    // SAFETY: `fill` wrote every byte.
    let random = u64::from_ne_bytes(random.map(|byte| unsafe { byte.assume_init() }));
    // SAFETY: takes nothing and cannot fail.
    let process = unsafe { GetCurrentProcessId() };
    let count = COUNT.fetch_add(1, Ordering::Relaxed);

    let mut name = [0u16; 64];
    let mut len = 0;
    let mut push = |unit: u8| {
        name[len] = u16::from(unit);
        len += 1;
    };
    for &unit in b"\\\\.\\pipe\\oscall." {
        push(unit);
    }
    for (value, digits) in [(u64::from(process), 8), (u64::from(count), 8), (random, 16)] {
        for digit in (0..digits).rev() {
            push(b"0123456789abcdef"[(value >> (digit * 4)) as usize & 15]);
        }
        push(b'.');
    }
    // 16 + 8 + 8 + 16 + 3 units, and the NUL the array ends with.
    Ok(name)
}

/// A pipe both ends of which are open for overlapped operation, which
/// those of `CreatePipe` are not: a named pipe with one instance, and a
/// client connected to it. The read end comes first.
pub(crate) fn pipe() -> Result<(OwnedHandle, OwnedHandle)> {
    let mut tries = 0;
    let (name, read) = loop {
        let name = pipe_name()?;
        // SAFETY: the name is NUL-terminated. Without security attributes
        // the handle is not inheritable.
        let read = unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                PIPE_ACCESS_INBOUND
                    | FILE_FLAG_FIRST_PIPE_INSTANCE
                    | crate::sys::fs::FILE_FLAG_OVERLAPPED,
                // A stream of bytes, which waits.
                PIPE_REJECT_REMOTE_CLIENTS,
                1,
                PIPE_BUFFER,
                PIPE_BUFFER,
                0,
                ptr::null(),
            )
        };
        if read != INVALID_HANDLE_VALUE {
            // SAFETY: the handle was just created.
            break (name, unsafe { OwnedHandle::from_raw(read) });
        }
        let error = last_error();
        // The name is taken, however unlikely: another one.
        tries += 1;
        if tries > 8 || !matches!(error.raw_os_error(), ERROR_ACCESS_DENIED | ERROR_PIPE_BUSY) {
            return Err(error);
        }
    };
    let write = crate::sys::fs::create_file(
        &name,
        GENERIC_WRITE | FILE_READ_ATTRIBUTES,
        OPEN_EXISTING,
        crate::sys::fs::FILE_FLAG_OVERLAPPED,
    )?;
    Ok((read, write))
}

/// The error of a status, for callers that have no use of the `sys` path.
pub(crate) fn status_error(status: i32) -> Error {
    crate::sys::nt_error(status)
}
