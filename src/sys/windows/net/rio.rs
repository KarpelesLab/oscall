//! Registered I/O (RIO): the functions the socket's provider gives in a
//! table (`SIO_GET_MULTIPLE_EXTENSION_FUNCTION_POINTER`), and their
//! structures, as `<mswsock.h>` and `<mswsockdef.h>` declare them.

use core::ffi::c_void;
use core::mem::size_of;
use core::ptr;

use super::overlapped::Guid;
use super::{RawSocket, cvt, last_error, ws2};
use crate::{ErrorKind, Result};

/// `WSA_FLAG_REGISTERED_IO`: a socket that registered I/O can be done on.
pub(crate) const WSA_FLAG_REGISTERED_IO: u32 = 0x100;

const SIO_GET_MULTIPLE_EXTENSION_FUNCTION_POINTER: u32 = 0xC800_0024;

/// `WSAID_MULTIPLE_RIO`: {8509e081-96dd-4005-b165-9e2ee8c79e3f}.
static WSAID_MULTIPLE_RIO: Guid = Guid(
    0x8509_e081,
    0x96dd,
    0x4005,
    [0xb1, 0x65, 0x9e, 0x2e, 0xe8, 0xc7, 0x9e, 0x3f],
);

/// `RIO_INVALID_BUFFERID`: `0xFFFFFFFF` as a pointer, zero-extended in
/// 64-bit code.
const RIO_INVALID_BUFFERID: usize = 0xFFFF_FFFF;
/// `RIO_CORRUPT_CQ`.
const RIO_CORRUPT_CQ: u32 = 0xFFFF_FFFF;
/// `RIO_EVENT_COMPLETION`.
const RIO_EVENT_COMPLETION: i32 = 1;

/// `RIO_BUF`: a part of a registered buffer.
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct RioBuf {
    pub(crate) id: *mut c_void,
    pub(crate) offset: u32,
    pub(crate) len: u32,
}

/// `RIORESULT`: one completion.
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct RioResult {
    /// A Winsock error code, 0 for success.
    pub(crate) status: i32,
    pub(crate) bytes: u32,
    pub(crate) socket_context: u64,
    pub(crate) request_context: u64,
}

impl RioResult {
    pub(crate) const EMPTY: Self = Self {
        status: 0,
        bytes: 0,
        socket_context: 0,
        request_context: 0,
    };
}

/// The `Event` member of `RIO_NOTIFICATION_COMPLETION`.
#[repr(C)]
#[derive(Clone, Copy)]
struct EventNotification {
    handle: *mut c_void,
    notify_reset: i32,
}

/// The `Iocp` member, which is not used and is the larger of the two.
#[repr(C)]
#[derive(Clone, Copy)]
struct IocpNotification {
    handle: *mut c_void,
    key: *mut c_void,
    overlapped: *mut c_void,
}

#[repr(C)]
union NotificationUnion {
    event: EventNotification,
    iocp: IocpNotification,
}

/// `RIO_NOTIFICATION_COMPLETION`.
#[repr(C)]
struct Notification {
    kind: i32,
    how: NotificationUnion,
}

const _: () = {
    assert!(size_of::<RioResult>() == 24);
    #[cfg(target_pointer_width = "64")]
    assert!(size_of::<RioBuf>() == 16 && size_of::<Notification>() == 32);
    #[cfg(target_pointer_width = "32")]
    assert!(size_of::<RioBuf>() == 12 && size_of::<Notification>() == 16);
};

type Receive = unsafe extern "system" fn(
    queue: *mut c_void,
    data: *const RioBuf,
    count: u32,
    flags: u32,
    context: *mut c_void,
) -> i32;
type CloseCompletionQueue = unsafe extern "system" fn(queue: *mut c_void);
type CreateCompletionQueue =
    unsafe extern "system" fn(size: u32, notification: *const Notification) -> *mut c_void;
type CreateRequestQueue = unsafe extern "system" fn(
    socket: usize,
    max_receives: u32,
    max_receive_buffers: u32,
    max_sends: u32,
    max_send_buffers: u32,
    receive_queue: *mut c_void,
    send_queue: *mut c_void,
    context: *mut c_void,
) -> *mut c_void;
type DequeueCompletion =
    unsafe extern "system" fn(queue: *mut c_void, results: *mut RioResult, size: u32) -> u32;
type DeregisterBuffer = unsafe extern "system" fn(id: *mut c_void);
type Notify = unsafe extern "system" fn(queue: *mut c_void) -> i32;
type RegisterBuffer = unsafe extern "system" fn(buf: *mut u8, len: u32) -> *mut c_void;

/// `RIO_EXTENSION_FUNCTION_TABLE`. The functions this crate does not call
/// are kept as addresses.
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct RioTable {
    size: u32,
    receive: Option<Receive>,
    _receive_ex: *const c_void,
    send: Option<Receive>,
    _send_ex: *const c_void,
    close_completion_queue: Option<CloseCompletionQueue>,
    create_completion_queue: Option<CreateCompletionQueue>,
    create_request_queue: Option<CreateRequestQueue>,
    dequeue_completion: Option<DequeueCompletion>,
    deregister_buffer: Option<DeregisterBuffer>,
    notify: Option<Notify>,
    register_buffer: Option<RegisterBuffer>,
    _resize_completion_queue: *const c_void,
    _resize_request_queue: *const c_void,
}

const _: () = assert!(size_of::<RioTable>() == 14 * size_of::<usize>());

/// The functions of a table, all of which the provider must have given.
pub(crate) struct Rio {
    receive: Receive,
    send: Receive,
    close_completion_queue: CloseCompletionQueue,
    create_completion_queue: CreateCompletionQueue,
    create_request_queue: CreateRequestQueue,
    dequeue_completion: DequeueCompletion,
    deregister_buffer: DeregisterBuffer,
    notify: Notify,
    register_buffer: RegisterBuffer,
}

impl Rio {
    /// The table of the provider of `socket`.
    pub(crate) fn of(socket: RawSocket) -> Result<Self> {
        // SAFETY: a table of addresses, for which zero is a valid value.
        let mut table: RioTable = unsafe { core::mem::zeroed() };
        table.size = size_of::<RioTable>() as u32;
        let mut returned = 0;
        // SAFETY: the call reads a GUID and fills the table, whose size it
        // is told twice.
        cvt(unsafe {
            ws2::WSAIoctl(
                socket,
                SIO_GET_MULTIPLE_EXTENSION_FUNCTION_POINTER,
                ptr::from_ref(&WSAID_MULTIPLE_RIO).cast(),
                size_of::<Guid>() as u32,
                (&raw mut table).cast(),
                size_of::<RioTable>() as u32,
                &raw mut returned,
                ptr::null_mut(),
                ptr::null(),
            )
        })?;
        let missing = || ErrorKind::Unsupported;
        Ok(Self {
            receive: table.receive.ok_or_else(missing)?,
            send: table.send.ok_or_else(missing)?,
            close_completion_queue: table.close_completion_queue.ok_or_else(missing)?,
            create_completion_queue: table.create_completion_queue.ok_or_else(missing)?,
            create_request_queue: table.create_request_queue.ok_or_else(missing)?,
            dequeue_completion: table.dequeue_completion.ok_or_else(missing)?,
            deregister_buffer: table.deregister_buffer.ok_or_else(missing)?,
            notify: table.notify.ok_or_else(missing)?,
            register_buffer: table.register_buffer.ok_or_else(missing)?,
        })
    }

    /// `RIORegisterBuffer`.
    ///
    /// # Safety
    ///
    /// The `len` bytes at `buf` live, and are not used otherwise than by
    /// the system while it may, until [`deregister`](Self::deregister).
    pub(crate) unsafe fn register(&self, buf: *mut u8, len: u32) -> Result<*mut c_void> {
        // SAFETY: the caller's contract.
        let id = unsafe { (self.register_buffer)(buf, len) };
        if id.addr() == RIO_INVALID_BUFFERID {
            return Err(last_error());
        }
        Ok(id)
    }

    /// `RIODeregisterBuffer`.
    ///
    /// # Safety
    ///
    /// No request in flight uses the buffer.
    pub(crate) unsafe fn deregister(&self, id: *mut c_void) {
        // SAFETY: the caller's contract.
        unsafe { (self.deregister_buffer)(id) }
    }

    /// `RIOCreateCompletionQueue`, of `size` entries, that sets `event`
    /// when it is told to notify and has a completion; the event is reset
    /// when it is told to.
    pub(crate) fn create_completion_queue(
        &self,
        size: u32,
        event: *mut c_void,
    ) -> Result<*mut c_void> {
        let notification = Notification {
            kind: RIO_EVENT_COMPLETION,
            how: NotificationUnion {
                event: EventNotification {
                    handle: event,
                    notify_reset: 1,
                },
            },
        };
        // SAFETY: the structure is read by the call.
        let queue = unsafe { (self.create_completion_queue)(size, &raw const notification) };
        if queue.is_null() {
            return Err(last_error());
        }
        Ok(queue)
    }

    /// `RIOCloseCompletionQueue`.
    ///
    /// # Safety
    ///
    /// No request in flight completes to the queue, and it is not used
    /// afterwards.
    pub(crate) unsafe fn close_completion_queue(&self, queue: *mut c_void) {
        // SAFETY: the caller's contract.
        unsafe { (self.close_completion_queue)(queue) }
    }

    /// `RIOCreateRequestQueue`: `slots` requests in flight each way, of
    /// one buffer each, that complete to `queue`. It is closed with the
    /// socket.
    pub(crate) fn create_request_queue(
        &self,
        socket: RawSocket,
        slots: u32,
        queue: *mut c_void,
    ) -> Result<*mut c_void> {
        // SAFETY: no memory is involved; the queue is valid.
        let requests = unsafe {
            (self.create_request_queue)(socket, slots, 1, slots, 1, queue, queue, ptr::null_mut())
        };
        if requests.is_null() {
            return Err(last_error());
        }
        Ok(requests)
    }

    /// `RIOReceive` (`send` false) or `RIOSend` of one part of a
    /// registered buffer, whose completion carries `context`.
    ///
    /// # Safety
    ///
    /// The request queue is valid; the part is of a buffer registered and
    /// left to the system until the completion is taken.
    pub(crate) unsafe fn post(
        &self,
        requests: *mut c_void,
        buf: &RioBuf,
        send: bool,
        context: usize,
    ) -> Result<()> {
        let function = if send { self.send } else { self.receive };
        // SAFETY: the caller's contract; the description of the part is
        // read by the call.
        let ok = unsafe { function(requests, buf, 1, 0, context as *mut c_void) };
        if ok == 0 {
            return Err(last_error());
        }
        Ok(())
    }

    /// `RIODequeueCompletion`: takes completions into `results`.
    ///
    /// # Safety
    ///
    /// The queue is valid.
    pub(crate) unsafe fn dequeue(
        &self,
        queue: *mut c_void,
        results: &mut [RioResult],
    ) -> Result<usize> {
        let size = u32::try_from(results.len()).unwrap_or(u32::MAX);
        // SAFETY: the caller's contract; at most `size` results are
        // written.
        let count = unsafe { (self.dequeue_completion)(queue, results.as_mut_ptr(), size) };
        if count == RIO_CORRUPT_CQ {
            return Err(ErrorKind::InvalidInput.into());
        }
        Ok((count as usize).min(results.len()))
    }

    /// `RIONotify`: the event of the queue is set when it has a
    /// completion. One notification at a time: asking again while one is
    /// pending is `WSAEALREADY`, which is no failure here.
    ///
    /// # Safety
    ///
    /// The queue is valid.
    pub(crate) unsafe fn notify(&self, queue: *mut c_void) -> Result<()> {
        const WSAEALREADY: i32 = 10037;
        // SAFETY: the caller's contract.
        match unsafe { (self.notify)(queue) } {
            0 | WSAEALREADY => Ok(()),
            code => Err(crate::Error::from_raw_os_error(code)),
        }
    }
}
