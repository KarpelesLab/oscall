//! An overlapped operation on memory the caller places: no allocation.

use core::ffi::c_void;
use core::fmt;
use core::marker::PhantomPinned;
use core::pin::Pin;
use core::ptr;
use core::time::Duration;

use super::{outcome, sys};
use crate::io::{IoSlice, IoSliceMut};
use crate::net::{Address, AsSocket, RawAddr, RecvFlags, SendFlags};
use crate::sys::io::{Overlapped, RawIoSlice, STATUS_PENDING};
use crate::sys::net as sys_net;
use crate::{AsHandle, ErrorKind, OwnedHandle, Result};

/// An overlapped operation whose memory is where the caller puts it, on
/// the stack or in a structure of its own, and **pinned** there: the one
/// kind of operation that needs no allocator (it is there without the
/// `alloc` feature). It reads and writes files and pipes, and receives
/// and sends on sockets, with or without an address, on memory the caller
/// keeps.
///
/// ```no_run
/// # fn main() -> oscall::Result<()> {
/// use core::pin::pin;
///
/// use oscall::fs::OpenOptions;
/// use oscall::io::windows::{self, PinnedOperation};
///
/// let file = windows::open("data", &OpenOptions::new().read(true))?;
/// let mut buf = [0u8; 4096];
/// let mut read = pin!(PinnedOperation::new()?);
/// // SAFETY: `buf` outlives the operation, which is waited for before
/// // `buf` is looked at.
/// unsafe { read.as_mut().read(&file, buf.as_mut_ptr(), buf.len(), Some(0)) }?;
/// let count = read.wait(None).expect("an operation was started")?;
/// println!("{:?}", &buf[..count]);
/// # Ok(())
/// # }
/// ```
///
/// What an [`Operation`](super::Operation) keeps on the heap, the
/// `OVERLAPPED`, the event it is signalled by and the address of a
/// datagram, is in this value itself, and the system writes there while
/// an operation is in flight. That is why an operation is started on a
/// `Pin<&mut PinnedOperation>` ([`pin!`](core::pin::pin), or
/// `Box::pin` with an allocator): the value is
/// then never moved, and its memory never reused before it is dropped,
/// which Rust guarantees of pinned values. And **dropped in flight, it
/// cancels its operation and waits for it, for as long as it takes**:
/// unlike an `Operation`, which leaks its memory to the system after a few
/// seconds, it cannot give up memory that is not its own. A driver that
/// never completes a cancelled operation keeps the thread that drops this
/// waiting.
///
/// The buffers are the caller's, and the starts are `unsafe` for them
/// alone, as the forms on kept memory of `Operation` are: they must stay
/// valid until the operation is complete. What is said of an `Operation`
/// otherwise holds: the completion of the operation names it by
/// [`id`](Self::id), it belongs to the thread that started it, and the
/// handle should stay open until it is over.
pub struct PinnedOperation {
    /// First: its address is the operation's, to the system.
    overlapped: Overlapped,
    /// Signaled by the system when the operation is complete.
    event: OwnedHandle,
    /// Whether an operation was started.
    started: bool,
    /// Whether the call that started it returned with it complete.
    at_start: bool,
    /// The handle or the socket of the operation, for `CancelIoEx`.
    target: *mut c_void,
    /// Whether `addr` is for the system to write.
    has_source: bool,
    /// The address a datagram goes to, or where the system writes the one
    /// it came from, and its length.
    addr: RawAddr,
    _pinned: PhantomPinned,
}

// SAFETY: as for `Operation`: the system does not care which thread
// started an operation or looks at it.
unsafe impl Send for PinnedOperation {}
// SAFETY: what `&self` gives is reads of a status the system writes once
// and of what it wrote before that, and a request to cancel.
unsafe impl Sync for PinnedOperation {}

impl PinnedOperation {
    /// Makes an operation that has not started anything: an event
    /// (`CreateEventW`) and nothing on the heap.
    pub fn new() -> Result<Self> {
        let event = sys::event_new()?;
        Ok(Self {
            overlapped: Overlapped {
                internal: 0,
                internal_high: 0,
                offset: 0,
                offset_high: 0,
                event: event.as_raw(),
            },
            event,
            started: false,
            at_start: false,
            target: ptr::null_mut(),
            has_source: false,
            addr: RawAddr::new(),
            _pinned: PhantomPinned,
        })
    }

    /// The number that names this operation in a
    /// [`Completion`](super::Completion): the address of its `OVERLAPPED`,
    /// which is the same for as long as it is pinned.
    #[inline]
    pub fn id(self: Pin<&Self>) -> usize {
        ptr::from_ref(&self.overlapped).addr()
    }

    fn status(&self) -> i32 {
        // SAFETY: the system writes the status from outside of what the
        // compiler sees.
        (unsafe { ptr::read_volatile(&raw const self.overlapped.internal) }) as i32
    }

    /// Whether an operation was started and is not complete yet.
    #[inline]
    pub fn is_pending(&self) -> bool {
        self.started && self.status() == STATUS_PENDING
    }

    /// Whether the operation was complete when the call that started it
    /// returned: see
    /// [`Operation::completed_at_start`](super::Operation::completed_at_start).
    #[inline]
    pub fn completed_at_start(&self) -> bool {
        self.started && self.at_start
    }

    /// The outcome of the operation: `None` while it is in flight, or if
    /// none was started; then the count of bytes transferred, or the
    /// error.
    pub fn result(&self) -> Option<Result<usize>> {
        if !self.started {
            return None;
        }
        let status = self.status();
        if status == STATUS_PENDING {
            return None;
        }
        // SAFETY: the operation is complete: the system writes nothing
        // any more.
        let bytes = unsafe { ptr::read_volatile(&raw const self.overlapped.internal_high) };
        Some(outcome(status, bytes))
    }

    /// Waits until the operation is complete and returns its outcome, or
    /// `None` if `timeout` passes first, or if no operation was started:
    /// see [`Operation::wait`](super::Operation::wait).
    pub fn wait(&self, timeout: Option<Duration>) -> Option<Result<usize>> {
        if !self.started {
            return None;
        }
        // SAFETY: the structure lives while `self` is borrowed; its status
        // was pending before the operation was started, and the event is
        // the operation's.
        unsafe {
            sys::wait_status(
                self.event.as_raw(),
                &raw const self.overlapped.internal,
                timeout,
            )
        }?;
        self.result()
    }

    /// Asks the system to cancel the operation in flight: see
    /// [`Operation::cancel`](super::Operation::cancel). `CancelIoEx`.
    pub fn cancel(&self) -> Result<bool> {
        if !self.is_pending() {
            return Ok(false);
        }
        // SAFETY: the target was a handle when the operation was started;
        // if it has been closed since, the call fails or finds nothing of
        // this operation on whatever has the number.
        unsafe { sys::cancel(self.target, &raw const self.overlapped) }
    }

    /// The address the datagram of a [`recv_from`](Self::recv_from) came
    /// from: `None` while it is in flight, if it failed or was another
    /// kind of operation, and for a socket that is connected.
    pub fn source(&self) -> Option<Address> {
        self.result()?.ok()?;
        if !self.has_source {
            return None;
        }
        self.addr.decode()
    }

    /// Gets ready to start an operation on `target`.
    fn prepare(self: Pin<&mut Self>, target: *mut c_void) -> Result<&mut Self> {
        if self.is_pending() {
            return Err(ErrorKind::ResourceBusy.into());
        }
        // SAFETY: nothing is moved out of the value, which stays where it
        // is pinned.
        let this = unsafe { self.get_unchecked_mut() };
        this.started = false;
        this.at_start = false;
        this.has_source = false;
        this.target = target;
        this.overlapped.internal = STATUS_PENDING as usize;
        this.overlapped.internal_high = 0;
        this.overlapped.offset = 0;
        this.overlapped.offset_high = 0;
        Ok(this)
    }

    fn started(&mut self, started: Result<bool>) -> Result<()> {
        let at_start = started?;
        self.started = true;
        self.at_start = at_start;
        Ok(())
    }

    fn started_status(&mut self, status: i32) -> Result<()> {
        let started = if sys::failed_to_start(status) {
            Err(sys::status_error(status))
        } else {
            Ok(status != STATUS_PENDING)
        };
        self.started(started)
    }

    /// Starts reading from `handle` into the `len` bytes at `ptr`, at
    /// `offset` in a file or with `None` for a handle that has no
    /// positions: see [`Operation::read`](super::Operation::read), whose
    /// errors are these. Fails with
    /// [`ResourceBusy`](ErrorKind::ResourceBusy) while an operation is in
    /// flight.
    ///
    /// `NtReadFile`.
    ///
    /// # Safety
    ///
    /// As [`Operation::read_kept`](super::Operation::read_kept): the
    /// memory is writable, and nothing else reads or writes it, until the
    /// operation is complete. Dropping this waits for that.
    pub unsafe fn read(
        self: Pin<&mut Self>,
        handle: impl AsHandle,
        ptr: *mut u8,
        len: usize,
        offset: Option<u64>,
    ) -> Result<()> {
        let handle = handle.as_handle().as_raw();
        let offset = file_offset(offset)?;
        let this = self.prepare(handle)?;
        // SAFETY: the structure is pinned and lives until the operation
        // is complete; the memory is the caller's to keep until then.
        let status =
            unsafe { sys::read(handle, &raw mut this.overlapped, ptr, len32(len), offset) };
        this.started_status(status)
    }

    /// Starts writing the `len` bytes at `ptr` to `handle`: see
    /// [`Operation::write`](super::Operation::write).
    ///
    /// `NtWriteFile`.
    ///
    /// # Safety
    ///
    /// As [`Operation::write_kept`](super::Operation::write_kept).
    pub unsafe fn write(
        self: Pin<&mut Self>,
        handle: impl AsHandle,
        ptr: *const u8,
        len: usize,
        offset: Option<u64>,
    ) -> Result<()> {
        let handle = handle.as_handle().as_raw();
        let offset = file_offset(offset)?;
        let this = self.prepare(handle)?;
        // SAFETY: as in `read`.
        let status =
            unsafe { sys::write(handle, &raw mut this.overlapped, ptr, len32(len), offset) };
        this.started_status(status)
    }

    fn receive(
        self: Pin<&mut Self>,
        socket: impl AsSocket,
        bufs: &mut [IoSliceMut<'_>],
        flags: RecvFlags,
        source: bool,
    ) -> Result<()> {
        let socket = socket.as_socket().as_raw();
        let mut empty = RawIoSlice::EMPTY;
        // `IoSliceMut` is a `WSABUF`; none at all is one empty buffer.
        let (slices, count) = match bufs.len() {
            0 => (&raw mut empty, 1),
            count => (
                bufs.as_mut_ptr().cast::<RawIoSlice>(),
                u32::try_from(count).map_err(|_| ErrorKind::InvalidInput)?,
            ),
        };
        let this = self.prepare(socket as *mut c_void)?;
        this.has_source = source;
        this.addr = RawAddr::new();
        let from = source.then_some(&raw mut this.addr);
        // SAFETY: the structure and the address are pinned and live until
        // the operation is complete; the memory the buffers describe is
        // the caller's to keep until then, and the array of them is read
        // by the call.
        let started = unsafe {
            sys_net::recv_vectored_overlapped(
                socket,
                slices,
                count,
                flags,
                from,
                (&raw mut this.overlapped).cast(),
            )
        };
        this.started(started)
    }

    /// Starts receiving from `socket` into the buffers `bufs` describe,
    /// each filled before the next is used, as
    /// [`net::recv_vectored`](crate::net::recv_vectored) does: see
    /// [`Operation::recv_vectored_kept`](super::Operation::recv_vectored_kept).
    ///
    /// `WSARecv`.
    ///
    /// # Safety
    ///
    /// As [`Operation::recv_vectored_kept`](super::Operation::recv_vectored_kept).
    pub unsafe fn recv(
        self: Pin<&mut Self>,
        socket: impl AsSocket,
        bufs: &mut [IoSliceMut<'_>],
        flags: RecvFlags,
    ) -> Result<()> {
        self.receive(socket, bufs, flags, false)
    }

    /// [`recv`](Self::recv) for a datagram, whose address
    /// [`source`](Self::source) then has.
    ///
    /// `WSARecvFrom`.
    ///
    /// # Safety
    ///
    /// As [`recv`](Self::recv).
    pub unsafe fn recv_from(
        self: Pin<&mut Self>,
        socket: impl AsSocket,
        bufs: &mut [IoSliceMut<'_>],
        flags: RecvFlags,
    ) -> Result<()> {
        self.receive(socket, bufs, flags, true)
    }

    fn transmit(
        self: Pin<&mut Self>,
        socket: impl AsSocket,
        bufs: &[IoSlice<'_>],
        addr: Option<&Address>,
        flags: SendFlags,
    ) -> Result<()> {
        let socket = socket.as_socket().as_raw();
        let addr = addr.map(RawAddr::encode).transpose()?;
        let mut empty = RawIoSlice::EMPTY;
        // `IoSlice` is a `WSABUF`, which the call only reads.
        let (slices, count) = match bufs.len() {
            0 => (&raw mut empty, 1),
            count => (
                bufs.as_ptr().cast_mut().cast::<RawIoSlice>(),
                u32::try_from(count).map_err(|_| ErrorKind::InvalidInput)?,
            ),
        };
        let this = self.prepare(socket as *mut c_void)?;
        let to = addr.map(|addr| {
            this.addr = addr;
            &raw const this.addr
        });
        // SAFETY: as in `receive`; the memory is read.
        let started = unsafe {
            sys_net::send_vectored_overlapped(
                socket,
                slices,
                count,
                flags,
                to,
                (&raw mut this.overlapped).cast(),
            )
        };
        this.started(started)
    }

    /// Starts sending what the buffers of `bufs` describe, one after the
    /// other, on `socket`: see
    /// [`Operation::send_vectored_kept`](super::Operation::send_vectored_kept).
    ///
    /// `WSASend`.
    ///
    /// # Safety
    ///
    /// As [`Operation::send_vectored_kept`](super::Operation::send_vectored_kept).
    pub unsafe fn send(
        self: Pin<&mut Self>,
        socket: impl AsSocket,
        bufs: &[IoSlice<'_>],
        flags: SendFlags,
    ) -> Result<()> {
        self.transmit(socket, bufs, None, flags)
    }

    /// [`send`](Self::send) as one datagram to `addr`.
    ///
    /// `WSASendTo`.
    ///
    /// # Safety
    ///
    /// As [`send`](Self::send).
    pub unsafe fn send_to(
        self: Pin<&mut Self>,
        socket: impl AsSocket,
        bufs: &[IoSlice<'_>],
        addr: &Address,
        flags: SendFlags,
    ) -> Result<()> {
        self.transmit(socket, bufs, Some(addr), flags)
    }
}

impl Drop for PinnedOperation {
    fn drop(&mut self) {
        if self.is_pending() {
            // Whatever this says, the operation has to be over before the
            // memory goes, however long that takes: it is not this
            // value's to leak.
            let _ = self.cancel();
            // SAFETY: the structure lives until this returns; its status
            // was pending before the operation was started.
            unsafe {
                sys::wait_status(
                    self.event.as_raw(),
                    &raw const self.overlapped.internal,
                    None,
                )
            };
        }
    }
}

impl fmt::Debug for PinnedOperation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinnedOperation")
            .field("result", &self.result())
            .finish_non_exhaustive()
    }
}

/// An offset as the system takes it. Negative values have meanings of
/// their own to it.
fn file_offset(offset: Option<u64>) -> Result<Option<i64>> {
    offset
        .map(|offset| i64::try_from(offset).map_err(|_| ErrorKind::InvalidInput.into()))
        .transpose()
}

/// The system counts the bytes of one operation on 32 bits.
fn len32(len: usize) -> u32 {
    len.min(u32::MAX as usize) as u32
}
