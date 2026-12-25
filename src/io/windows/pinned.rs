//! An overlapped operation on memory the caller places: no allocation.

use core::ffi::c_void;
use core::fmt;
use core::marker::PhantomPinned;
use core::pin::Pin;
use core::ptr;
use core::sync::atomic::AtomicPtr;
use core::time::Duration;

use super::{
    Changes, ControlMessages, ExtendedChanges, FilePart, KeptPacket, MessageFlags, PacketInfo,
    Records, ReusableSocket, TransmitFlags, Watch, outcome, sys,
};
use crate::io::{IoSlice, IoSliceMut};
use crate::net::{Address, AsSocket, OwnedSocket, RawAddr, RecvFlags, SendFlags, UnixAddr};
use crate::sys::io::{Overlapped, RawIoSlice, STATUS_PENDING};
use crate::sys::net::{self as sys_net, ACCEPT_ADDR};
use crate::{AsHandle, Error, ErrorKind, OwnedHandle, Result};

/// What an operation was started as, which says what its completion
/// leaves to do and which of its outcomes can be read.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// Bytes that went one way or the other, or nothing at all.
    Transfer,
    Accept,
    Connect,
    /// A watch, which wrote records of this kind.
    Watch(Records),
    /// A datagram received with its control data.
    Message,
    /// A send whose socket is to be handed back for reuse.
    Reuse,
}

/// An overlapped operation whose memory is where the caller puts it, on
/// the stack or in a structure of its own, and **pinned** there: the one
/// kind of operation that needs no allocator (it is there without the
/// `alloc` feature). It reads and writes files and pipes, and receives
/// and sends on sockets, with or without an address, on memory the caller
/// keeps; it connects sockets, sends files, and with *room* of its own
/// (`R`, below) accepts connections, sends files with what comes before
/// and after them and packets, receives and sends datagrams with their
/// control data, watches directories, and reads into pages scattered and
/// writes pages gathered.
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
/// The `OVERLAPPED`, its event and the address of a datagram live in
/// this value. The system writes there while an operation is in flight.
/// That is why an operation is started on a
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
/// # Room
///
/// What some operations need besides the `OVERLAPPED` is in `R`, the
/// *room* of the operation, which is part of the value and pinned with
/// it: made with [`with_room`](Self::with_room), it is what the system
/// writes to or reads from while such an operation runs.
///
/// | room | for |
/// |---|---|
/// | `()` ([`new`](Self::new)) | reads, writes, receives, sends, [`connect`](Self::connect), [`connect_pipe`](Self::connect_pipe), [`send_file`](Self::send_file), [`send_file_and_reuse`](Self::send_file_and_reuse) |
/// | [`AcceptRoom`] | [`accept`](PinnedOperation::accept): the two addresses `AcceptEx` writes |
/// | [`TransmitRoom<N>`](TransmitRoom) | [`send_file_with`](PinnedOperation::send_file_with) and [`send_packets`](PinnedOperation::send_packets) of up to `N` elements |
/// | [`MessageRoom<BUFS, CONTROL>`](MessageRoom) | [`recv_msg`](PinnedOperation::recv_msg), [`send_msg`](PinnedOperation::send_msg): the message, up to `BUFS` buffers and `CONTROL` bytes of control data |
/// | [`WatchRoom<N>`](WatchRoom) | [`watch`](PinnedOperation::watch) and the others: `N` bytes of records |
/// | [`ScatterRoom<N>`](ScatterRoom) | [`read_scatter`](PinnedOperation::read_scatter) and [`write_gather`](PinnedOperation::write_gather) of up to `N` pages: their addresses |
///
/// What every operation does is there whatever the room.
///
/// # What is unsafe
///
/// The buffers of reads, writes, receives and sends are the caller's, as
/// are the pages of scattered reads and gathered writes, and those starts
/// are `unsafe` for them alone, as the forms on kept
/// memory of `Operation` are: they must stay valid until the operation
/// is complete. What needs no memory but the room (accepting,
/// connecting, sending a file, watching) is safe. What is said of an
/// `Operation` otherwise holds: the completion of the operation names it
/// by [`id`](Self::id), it belongs to the thread that started it, and
/// the handle should stay open until it is over. The files it sends are
/// its own to keep: the system is given a duplicate of the handle of
/// each, which the operation closes once it knows it is over, when the
/// next operation starts, or when it is dropped.
#[cfg_attr(
    feature = "alloc",
    doc = "\nSee also the heap-backed [`Operation`](super::Operation)."
)]
pub struct PinnedOperation<R = ()> {
    /// First: its address is the operation's, to the system.
    overlapped: Overlapped,
    /// Signaled by the system when the operation is complete.
    event: OwnedHandle,
    /// What was started last, if anything was.
    kind: Option<Kind>,
    /// Whether the call that started it returned with it complete.
    at_start: bool,
    /// The handle or the socket of the operation, for `CancelIoEx`.
    target: *mut c_void,
    /// Whether `addr` is for the system to write.
    has_source: bool,
    /// The address a datagram goes to, or where the system writes the one
    /// it came from, and its length.
    addr: RawAddr,
    /// Where a receive of a message has the length of the address: in the
    /// room, which is pinned with the rest.
    name_len: *const i32,
    /// The socket a connection is accepted on, or that is reused.
    socket: Option<OwnedSocket>,
    /// Whether what is left to do of an accept or a connect was done.
    finished: bool,
    /// Whether `finish_connect` has told the outcome.
    connect_taken: bool,
    /// What finishing an accept or a connect failed with.
    finish_error: Option<Error>,
    /// The duplicate of the handle of the file `TransmitFile` reads,
    /// which the system is given: null once closed, which is done as
    /// soon as the operation is known to be over.
    file: AtomicPtr<c_void>,
    /// Those of the files of `TransmitPackets`, in the room (pinned with
    /// the rest), or empty.
    files: *const [AtomicPtr<c_void>],
    room: R,
    _pinned: PhantomPinned,
}

// SAFETY: as for `Operation`: the system does not care which thread
// started an operation or looks at it. The room is the caller's type.
unsafe impl<R: Send> Send for PinnedOperation<R> {}
// SAFETY: what `&self` gives is reads of a status the system writes once
// and of what it wrote before that, and a request to cancel.
unsafe impl<R: Sync> Sync for PinnedOperation<R> {}

impl PinnedOperation {
    /// Makes an operation that has not started anything, and has no room:
    /// an event (`CreateEventW`) and nothing on the heap.
    pub fn new() -> Result<Self> {
        Self::with_room(())
    }
}

impl<R> PinnedOperation<R> {
    /// Makes an operation that has not started anything, with `room` for
    /// the operations that need it: see [above](Self#room).
    pub fn with_room(room: R) -> Result<Self> {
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
            kind: None,
            at_start: false,
            target: ptr::null_mut(),
            has_source: false,
            addr: RawAddr::new(),
            name_len: ptr::null(),
            socket: None,
            finished: false,
            connect_taken: false,
            finish_error: None,
            file: AtomicPtr::new(ptr::null_mut()),
            files: ptr::slice_from_raw_parts(ptr::null(), 0),
            room,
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
        self.kind.is_some() && self.status() == STATUS_PENDING
    }

    /// Whether the operation was complete when the call that started it
    /// returned.
    #[inline]
    pub fn completed_at_start(&self) -> bool {
        self.kind.is_some() && self.at_start
    }

    /// The outcome of the operation: `None` while it is in flight, or if
    /// none was started; then the count of bytes transferred, or the
    /// error.
    pub fn result(&self) -> Option<Result<usize>> {
        self.kind?;
        let status = self.status();
        if status == STATUS_PENDING {
            return None;
        }
        // The system uses the files no more.
        self.release_files();
        // SAFETY: the operation is complete: the system writes nothing
        // any more.
        let bytes = unsafe { ptr::read_volatile(&raw const self.overlapped.internal_high) };
        Some(outcome(status, bytes))
    }

    /// Closes the duplicates of the handles of the files of an operation
    /// that is over, or that was not started.
    fn release_files(&self) {
        super::release_files(core::slice::from_ref(&self.file));
        // SAFETY: empty, or slots of the room, which is pinned with
        // `self` and lives as long.
        super::release_files(unsafe { &*self.files });
    }

    /// Waits until the operation is complete and returns its outcome, or
    /// `None` if `timeout` passes first, or if no operation was started.
    pub fn wait(&self, timeout: Option<Duration>) -> Option<Result<usize>> {
        self.kind?;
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

    /// Asks the system to cancel the operation in flight (`CancelIoEx`).
    pub fn cancel(&self) -> Result<bool> {
        if !self.is_pending() {
            return Ok(false);
        }
        // SAFETY: the target was a handle when the operation was started;
        // if it has been closed since, the call fails or finds nothing of
        // this operation on whatever has the number.
        unsafe { sys::cancel(self.target, &raw const self.overlapped) }
    }

    /// The address the datagram of a [`recv_from`](Self::recv_from) or a
    /// [`recv_msg`](PinnedOperation::recv_msg) came from: `None` while it
    /// is in flight, if it failed or was another kind of operation, and
    /// for a socket that is connected.
    pub fn source(&self) -> Option<Address> {
        self.result()?.ok()?;
        if !self.has_source {
            return None;
        }
        if self.kind != Some(Kind::Message) {
            return self.addr.decode();
        }
        // The length is in the message.
        // SAFETY: `recv_msg` pointed to the message of the room, which is
        // pinned with `self`, and the operation is complete: the system
        // writes nothing any more.
        let len = unsafe { self.name_len.read() };
        let mut copy = RawAddr::new();
        // SAFETY: the two are distinct, and as large.
        unsafe {
            ptr::copy_nonoverlapping(self.addr.as_ptr(), copy.as_mut_ptr(), RawAddr::CAPACITY)
        };
        copy.set_len(len.max(0) as usize);
        copy.decode()
    }

    /// Gets ready to start an operation on `target`.
    fn prepare(self: Pin<&mut Self>, target: *mut c_void) -> Result<&mut Self> {
        if self.is_pending() {
            return Err(ErrorKind::ResourceBusy.into());
        }
        // SAFETY: nothing is moved out of the value, which stays where it
        // is pinned.
        let this = unsafe { self.get_unchecked_mut() };
        this.kind = None;
        this.at_start = false;
        this.has_source = false;
        this.socket = None;
        this.finished = false;
        this.connect_taken = false;
        this.finish_error = None;
        this.release_files();
        this.files = ptr::slice_from_raw_parts(ptr::null(), 0);
        this.target = target;
        this.overlapped.internal = STATUS_PENDING as usize;
        this.overlapped.internal_high = 0;
        this.overlapped.offset = 0;
        this.overlapped.offset_high = 0;
        Ok(this)
    }

    /// Records that an operation of `kind` was started, or that nothing
    /// was, which leaves nothing to own.
    fn started(&mut self, kind: Kind, started: Result<bool>) -> Result<()> {
        match started {
            Ok(at_start) => {
                self.kind = Some(kind);
                self.at_start = at_start;
                Ok(())
            }
            Err(error) => {
                self.socket = None;
                self.release_files();
                Err(error)
            }
        }
    }

    fn started_status(&mut self, kind: Kind, status: i32) -> Result<()> {
        let started = if sys::failed_to_start(status) {
            Err(sys::status_error(status))
        } else {
            Ok(status != STATUS_PENDING)
        };
        self.started(kind, started)
    }

    /// The members the system knows nothing of, when it is not in flight:
    /// `None` while it is.
    fn idle(self: Pin<&mut Self>) -> Option<&mut Self> {
        if self.is_pending() {
            return None;
        }
        // SAFETY: nothing is moved out of the value.
        Some(unsafe { self.get_unchecked_mut() })
    }

    /// Starts reading from `handle` into the `len` bytes at `ptr`, at
    /// `offset` in a file or with `None` for a handle that has no
    /// positions. Fails with
    /// [`ResourceBusy`](ErrorKind::ResourceBusy) while an operation is in
    /// flight.
    ///
    /// `NtReadFile`.
    ///
    /// # Safety
    ///
    /// The `len` bytes at `ptr` must stay writable and exclusively available
    /// to the system until the operation completes. Dropping this waits
    /// for completion.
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
        this.started_status(Kind::Transfer, status)
    }

    /// Starts writing the `len` bytes at `ptr` to `handle`. The offset
    /// has the same meaning as for [`read`](Self::read).
    ///
    /// `NtWriteFile`.
    ///
    /// # Safety
    ///
    /// The `len` bytes at `ptr` must stay readable and unchanged until
    /// the operation completes.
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
        this.started_status(Kind::Transfer, status)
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
        this.started(Kind::Transfer, started)
    }

    /// Starts receiving from `socket` into the buffers `bufs` describe,
    /// each filled before the next is used, as
    /// [`net::recv_vectored`](crate::net::recv_vectored) does.
    ///
    /// `WSARecv`.
    ///
    /// # Safety
    ///
    /// Each buffer must stay writable, and nothing else may read or
    /// write it until the operation completes. The array of descriptors
    /// itself is only needed during this call.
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
        this.started(Kind::Transfer, started)
    }

    /// Starts sending what the buffers of `bufs` describe, one after the
    /// other, on `socket`.
    ///
    /// `WSASend`.
    ///
    /// # Safety
    ///
    /// Each buffer must stay readable and unchanged until the operation
    /// completes. The array of descriptors itself is only needed during
    /// this call.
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

    /// Starts connecting a bound `socket` to `addr`. On success the
    /// outcome is 0. Call [`finish_connect`](Self::finish_connect)
    /// after completion to update the socket's connection context.
    ///
    /// `socket` stays open, the same socket, until the connect is
    /// finished: as `Operation::connect`, the update is made on the
    /// number it had, which may name another socket once it is closed.
    ///
    /// `ConnectEx`.
    pub fn connect(self: Pin<&mut Self>, socket: impl AsSocket, addr: &Address) -> Result<()> {
        let socket = socket.as_socket().as_raw();
        let addr = RawAddr::encode(addr)?;
        let this = self.prepare(socket as *mut c_void)?;
        // SAFETY: the structure is pinned and lives until the operation is
        // complete; the address is read by the call.
        let started = unsafe {
            sys_net::connect_overlapped(socket, &addr, (&raw mut this.overlapped).cast())
        };
        this.started(Kind::Connect, started)
    }

    /// Starts waiting for a client to connect to `server`, an instance
    /// of a named pipe. Returns `Ok(false)` if a client is connected
    /// already and nothing was started.
    ///
    /// `ConnectNamedPipe`.
    pub fn connect_pipe(self: Pin<&mut Self>, server: impl AsHandle) -> Result<bool> {
        let server = server.as_handle().as_raw();
        let this = self.prepare(server)?;
        // SAFETY: the structure is pinned and lives until the operation
        // is complete.
        match unsafe { sys::connect_pipe(server, &raw mut this.overlapped) } {
            Ok(sys::PipeConnect::Complete) => this.started(Kind::Transfer, Ok(true)).map(|()| true),
            Ok(sys::PipeConnect::Pending) => this.started(Kind::Transfer, Ok(false)).map(|()| true),
            Ok(sys::PipeConnect::Connected) => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// What is left to do once an accept or a connect has completed.
    fn finish(self: Pin<&mut Self>) {
        let status = self.status();
        let Some(this) = self.idle() else { return };
        if this.finished {
            return;
        }
        this.finished = true;
        if status < 0 {
            return;
        }
        let finished = match (this.kind, &this.socket) {
            (Some(Kind::Accept), Some(socket)) => {
                sys_net::accept_finish(this.target as usize, socket.as_raw())
            }
            (Some(Kind::Connect), _) => sys_net::connect_finish(this.target as usize),
            _ => Ok(()),
        };
        this.finish_error = finished.err();
    }

    /// Updates the socket after a [connect](Self::connect) and returns
    /// the outcome once. Returns `None` until the operation completes.
    pub fn finish_connect(mut self: Pin<&mut Self>) -> Option<Result<()>> {
        if self.kind != Some(Kind::Connect) {
            return None;
        }
        let outcome = self.result()?;
        self.as_mut().finish();
        let this = self.idle()?;
        if core::mem::replace(&mut this.connect_taken, true) {
            return None;
        }
        outcome
            .err()
            .or(this.finish_error.take())
            .map_or(Some(Ok(())), |error| Some(Err(error)))
    }

    /// Starts sending a file on `socket`, a connected stream, with `flags`.
    /// With no `file` nothing is sent, which with
    /// [`DISCONNECT`](TransmitFlags::DISCONNECT) is a disconnect. The
    /// system is given a duplicate of the handle of `file`, which the
    /// operation keeps until it is over, as `Operation::send_file` does:
    /// `file` may be closed once this has returned.
    ///
    /// `TransmitFile` (and `DuplicateHandle`).
    pub fn send_file(
        self: Pin<&mut Self>,
        socket: impl AsSocket,
        file: Option<FilePart<'_>>,
        flags: TransmitFlags,
    ) -> Result<()> {
        let flags = super::transmit_flags(flags, false, false)?;
        let socket = socket.as_socket().as_raw();
        let this = self.prepare(socket as *mut c_void)?;
        // SAFETY: there are no buffers.
        unsafe { this.transmit_file(socket, file, None, flags) }
    }

    /// [`send_file`](Self::send_file), and then the socket is
    /// disconnected for reuse: the operation owns `socket` until
    /// [`take_reusable`](Self::take_reusable) hands it back.
    ///
    /// `TransmitFile`, with `TF_REUSE_SOCKET`.
    pub fn send_file_and_reuse(
        self: Pin<&mut Self>,
        socket: impl Into<OwnedSocket>,
        file: Option<FilePart<'_>>,
        flags: TransmitFlags,
    ) -> Result<()> {
        let socket = socket.into();
        let flags = super::transmit_flags(flags, false, true)?;
        let raw = socket.as_raw();
        let this = self.prepare(raw as *mut c_void)?;
        this.socket = Some(socket);
        // SAFETY: there are no buffers.
        unsafe { this.transmit_file(raw, file, None, flags) }
    }

    /// `TransmitFile` of `file` with the buffers `buffers` describe, and
    /// `flags` with `TF_REUSE_SOCKET` if the operation owns the socket.
    ///
    /// # Safety
    ///
    /// The structure is prepared; `buffers` is the operation's and lives
    /// with it, and the memory it describes until the operation is
    /// complete.
    unsafe fn transmit_file(
        &mut self,
        socket: sys_net::RawSocket,
        file: Option<FilePart<'_>>,
        buffers: Option<*const sys_net::TransmitBuffers>,
        flags: u32,
    ) -> Result<()> {
        let kind = if self.socket.is_some() {
            Kind::Reuse
        } else {
            Kind::Transfer
        };
        let (handle, offset, len) = match file {
            Some(part) => match super::hold_file(part.file, &self.file) {
                Ok(held) => (
                    held,
                    part.offset,
                    part.len.map_or(0, core::num::NonZeroU32::get),
                ),
                Err(error) => return self.started(kind, Err(error)),
            },
            None => (ptr::null_mut(), 0, 0),
        };
        self.overlapped.offset = offset as u32;
        self.overlapped.offset_high = (offset >> 32) as u32;
        // SAFETY: the structure is pinned and lives until the operation
        // is complete, as do a socket to reuse and the duplicate of the
        // file; the rest is the caller's contract.
        let started = unsafe {
            sys_net::transmit_file(
                socket,
                handle,
                len,
                buffers,
                (&raw mut self.overlapped).cast(),
                flags,
            )
        };
        self.started(kind, started)
    }

    /// Takes the socket once [`send_file_and_reuse`](Self::send_file_and_reuse)
    /// completes.
    pub fn take_reusable(self: Pin<&mut Self>) -> Option<Result<ReusableSocket>> {
        if self.kind != Some(Kind::Reuse) {
            return None;
        }
        let outcome = self.result()?;
        let socket = self.idle()?.socket.take()?;
        Some(outcome.map(|_| ReusableSocket(socket)))
    }
}

impl<R> Drop for PinnedOperation<R> {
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
        self.release_files();
    }
}

impl<R> fmt::Debug for PinnedOperation<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinnedOperation")
            .field("result", &self.result())
            .finish_non_exhaustive()
    }
}

/// The room of a [`PinnedOperation`] that accepts connections: the two
/// addresses `AcceptEx` writes.
pub struct AcceptRoom {
    addresses: [u8; 2 * ACCEPT_ADDR],
}

impl AcceptRoom {
    /// Room for one accept at a time.
    pub const fn new() -> Self {
        Self {
            addresses: [0; 2 * ACCEPT_ADDR],
        }
    }
}

impl Default for AcceptRoom {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for AcceptRoom {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AcceptRoom").finish_non_exhaustive()
    }
}

impl PinnedOperation<AcceptRoom> {
    /// Starts accepting a connection on `listener` into `socket`.
    /// The operation owns the socket until [`take_accepted`](Self::take_accepted)
    /// hands it back, connected.
    ///
    /// `listener` stays open, the same socket, until the accepted one is
    /// taken: as for `Operation::take_accepted`, the accepted socket is
    /// given the context of whatever the number of the listener names
    /// then.
    ///
    /// `AcceptEx`.
    pub fn accept(
        self: Pin<&mut Self>,
        listener: impl AsSocket,
        socket: impl Into<OwnedSocket>,
    ) -> Result<()> {
        let socket = socket.into();
        let listener = listener.as_socket().as_raw();
        let this = self.prepare(listener as *mut c_void)?;
        let accepting = socket.as_raw();
        this.socket = Some(socket);
        let output = this.room.addresses.as_mut_ptr();
        // SAFETY: the structure and the room for the addresses are pinned
        // and live until the operation is complete, as does the socket.
        let started = unsafe {
            sys_net::accept_overlapped(
                listener,
                accepting,
                output,
                (&raw mut this.overlapped).cast(),
            )
        };
        this.started(Kind::Accept, started)
    }

    /// The socket of an [accept](Self::accept) that has completed, and
    /// the address of its peer.
    pub fn take_accepted(mut self: Pin<&mut Self>) -> Option<Result<(OwnedSocket, Address)>> {
        if self.kind != Some(Kind::Accept) {
            return None;
        }
        let outcome = self.result()?;
        self.as_mut().finish();
        let this = self.idle()?;
        let socket = this.socket.take()?;
        if let Err(error) = outcome {
            return Some(Err(error));
        }
        if let Some(error) = this.finish_error.take() {
            return Some(Err(error));
        }
        let mut peer = RawAddr::new();
        if let Err(error) = sys_net::peer_addr(socket.as_raw(), &mut peer) {
            return Some(Err(error));
        }
        let peer = peer.decode().unwrap_or(Address::Unix(UnixAddr::unnamed()));
        Some(Ok((socket, peer)))
    }
}

/// The room of a [`PinnedOperation`] that sends files with buffers before
/// and after them, and packets: the description of the two buffers, and
/// up to `N` elements, with the duplicates of the handles of their files.
pub struct TransmitRoom<const N: usize> {
    buffers: sys_net::TransmitBuffers,
    elements: [sys_net::PacketElement; N],
    /// The duplicates of the handles of the files of the elements.
    files: [AtomicPtr<c_void>; N],
}

// SAFETY: what the pointers name is the caller's to keep while an
// operation runs, from whichever thread; nothing reads them otherwise.
unsafe impl<const N: usize> Send for TransmitRoom<N> {}
// SAFETY: as above; `&self` reads nothing.
unsafe impl<const N: usize> Sync for TransmitRoom<N> {}

impl<const N: usize> TransmitRoom<N> {
    /// Room for two buffers and `N` elements.
    pub const fn new() -> Self {
        Self {
            buffers: sys_net::TransmitBuffers::NONE,
            elements: [sys_net::PacketElement {
                flags: 0,
                len: 0,
                place: sys_net::PacketPlace { offset: 0 },
                file: ptr::null_mut(),
            }; N],
            files: [const { AtomicPtr::new(ptr::null_mut()) }; N],
        }
    }
}

impl<const N: usize> Default for TransmitRoom<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> fmt::Debug for TransmitRoom<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransmitRoom")
            .field("elements", &N)
            .finish_non_exhaustive()
    }
}

impl<const N: usize> PinnedOperation<TransmitRoom<N>> {
    /// Starts sending `head`, a file and `tail` on `socket`, with `flags`.
    ///
    /// `TransmitFile`, with `TRANSMIT_FILE_BUFFERS`.
    ///
    /// # Safety
    ///
    /// The bytes described by `head` and `tail` must stay readable and
    /// unchanged until the operation completes.
    pub unsafe fn send_file_with(
        self: Pin<&mut Self>,
        socket: impl AsSocket,
        file: Option<FilePart<'_>>,
        head: IoSlice<'_>,
        tail: IoSlice<'_>,
        flags: TransmitFlags,
    ) -> Result<()> {
        let flags = super::transmit_flags(flags, false, false)?;
        let socket = socket.as_socket().as_raw();
        let head_len = u32::try_from(head.len()).map_err(|_| ErrorKind::InvalidInput)?;
        let tail_len = u32::try_from(tail.len()).map_err(|_| ErrorKind::InvalidInput)?;
        let this = self.prepare(socket as *mut c_void)?;
        this.room.buffers = sys_net::TransmitBuffers {
            head: head.as_ptr(),
            head_len,
            tail: tail.as_ptr(),
            tail_len,
        };
        let buffers = (head_len != 0 || tail_len != 0).then_some(&raw const this.room.buffers);
        // SAFETY: the description is the room's, pinned; the memory is
        // the caller's to keep.
        unsafe { this.transmit_file(socket, file, buffers, flags) }
    }

    /// Starts sending `packets` (at most `N`) on `socket`, with `flags`.
    /// Fails with [`InvalidInput`](ErrorKind::InvalidInput) for more than
    /// `N` of them.
    ///
    /// `TransmitPackets`.
    ///
    /// # Safety
    ///
    /// The memory described by every packet must stay readable and
    /// unchanged until the operation completes. The array of packet
    /// descriptors is copied on this call.
    pub unsafe fn send_packets(
        self: Pin<&mut Self>,
        socket: impl AsSocket,
        packets: &[KeptPacket<'_>],
        flags: TransmitFlags,
    ) -> Result<()> {
        let flags = super::transmit_flags(flags, true, false)?;
        let socket = socket.as_socket().as_raw();
        // SAFETY: the caller's contract.
        unsafe { self.transmit_packets(socket, None, packets, flags) }
    }

    /// [`send_packets`](Self::send_packets), and then the socket is
    /// disconnected for reuse: the operation owns `socket` until
    /// [`take_reusable`](Self::take_reusable) hands it back.
    ///
    /// `TransmitPackets`, with `TF_REUSE_SOCKET`.
    ///
    /// # Safety
    ///
    /// As [`send_packets`](Self::send_packets).
    pub unsafe fn send_packets_and_reuse(
        self: Pin<&mut Self>,
        socket: impl Into<OwnedSocket>,
        packets: &[KeptPacket<'_>],
        flags: TransmitFlags,
    ) -> Result<()> {
        let socket = socket.into();
        let flags = super::transmit_flags(flags, true, true)?;
        // SAFETY: the caller's contract.
        unsafe { self.transmit_packets(socket.as_raw(), Some(socket), packets, flags) }
    }

    /// # Safety
    ///
    /// As [`send_packets`](Self::send_packets).
    unsafe fn transmit_packets(
        self: Pin<&mut Self>,
        socket: sys_net::RawSocket,
        reused: Option<OwnedSocket>,
        packets: &[KeptPacket<'_>],
        flags: u32,
    ) -> Result<()> {
        if packets.len() > N {
            return Err(ErrorKind::InvalidInput.into());
        }
        let mut elements = [sys_net::PacketElement {
            flags: 0,
            len: 0,
            place: sys_net::PacketPlace { offset: 0 },
            file: ptr::null_mut(),
        }; N];
        for (element, packet) in elements.iter_mut().zip(packets) {
            *element = packet.element()?;
        }
        let this = self.prepare(socket as *mut c_void)?;
        let kind = if reused.is_some() {
            Kind::Reuse
        } else {
            Kind::Transfer
        };
        this.socket = reused;
        let files: &[AtomicPtr<c_void>] = &this.room.files;
        this.files = files;
        if let Err(error) = super::hold_packet_files(&mut elements, files) {
            return this.started(kind, Err(error));
        }
        this.room.elements = elements;
        // SAFETY: the structure, the elements and the duplicates of the
        // files are pinned and live until the operation is complete, as
        // does a socket to reuse; the memory they name is the caller's to
        // keep until then.
        let started = unsafe {
            sys_net::transmit_packets(
                socket,
                this.room.elements.as_ptr(),
                packets.len() as u32,
                (&raw mut this.overlapped).cast(),
                flags,
            )
        };
        this.started(kind, started)
    }
}

/// `CONTROL` bytes, aligned for control messages and for records of
/// changes alike.
#[repr(C, align(8))]
struct Aligned<const N: usize>([u8; N]);

/// The room of a [`PinnedOperation`] that receives and sends datagrams
/// with their control data: the message (`WSAMSG`), up to `BUFS` buffers
/// and `CONTROL` bytes of control data.
pub struct MessageRoom<const BUFS: usize, const CONTROL: usize> {
    msg: sys_net::WsaMsg,
    slices: [RawIoSlice; BUFS],
    control: Aligned<CONTROL>,
}

// SAFETY: as for `TransmitRoom`.
unsafe impl<const BUFS: usize, const CONTROL: usize> Send for MessageRoom<BUFS, CONTROL> {}
// SAFETY: as for `TransmitRoom`; the control data is read through `&self`
// only once the system is done writing it.
unsafe impl<const BUFS: usize, const CONTROL: usize> Sync for MessageRoom<BUFS, CONTROL> {}

impl<const BUFS: usize, const CONTROL: usize> MessageRoom<BUFS, CONTROL> {
    /// Room for a message of up to `BUFS` buffers and `CONTROL` bytes of
    /// control data.
    pub const fn new() -> Self {
        Self {
            msg: sys_net::WsaMsg::EMPTY,
            slices: [RawIoSlice::EMPTY; BUFS],
            control: Aligned([0; CONTROL]),
        }
    }
}

impl<const BUFS: usize, const CONTROL: usize> Default for MessageRoom<BUFS, CONTROL> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const BUFS: usize, const CONTROL: usize> fmt::Debug for MessageRoom<BUFS, CONTROL> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MessageRoom")
            .field("bufs", &BUFS)
            .field("control", &CONTROL)
            .finish_non_exhaustive()
    }
}

impl<const BUFS: usize, const CONTROL: usize> PinnedOperation<MessageRoom<BUFS, CONTROL>> {
    /// Copies the buffers into the room, or one empty buffer for none.
    fn message_slices(&mut self, slices: impl ExactSizeIterator<Item = RawIoSlice>) -> Result<u32> {
        if slices.len() > BUFS || BUFS == 0 && slices.len() == 0 {
            return Err(ErrorKind::InvalidInput.into());
        }
        let mut count = 0;
        for (room, slice) in self.room.slices.iter_mut().zip(slices) {
            *room = slice;
            count += 1;
        }
        if count == 0 {
            self.room.slices[0] = RawIoSlice::EMPTY;
            count = 1;
        }
        Ok(count)
    }

    /// Starts receiving a datagram from `socket` into the buffers `bufs`
    /// describe (at most `BUFS`), with its control data in the room (all
    /// `CONTROL` bytes of it). Once it is complete,
    /// [`control_messages`](Self::control_messages),
    /// [`message_flags`](Self::message_flags) and
    /// [`source`](PinnedOperation::source) tell what came.
    ///
    /// Fails with [`InvalidInput`](ErrorKind::InvalidInput) for more
    /// than `BUFS` buffers, and for none when `BUFS` is 0.
    ///
    /// `WSARecvMsg`.
    ///
    /// # Safety
    ///
    /// The buffers have the same requirements as for
    /// [`recv`](PinnedOperation::recv). The descriptors in `bufs` are copied.
    pub unsafe fn recv_msg(
        self: Pin<&mut Self>,
        socket: impl AsSocket,
        bufs: &mut [IoSliceMut<'_>],
        flags: RecvFlags,
    ) -> Result<()> {
        let socket = socket.as_socket().as_raw();
        let control_len = u32::try_from(CONTROL).map_err(|_| ErrorKind::InvalidInput)?;
        let this = self.prepare(socket as *mut c_void)?;
        let slices = bufs
            .iter_mut()
            .map(|buf| RawIoSlice::new(buf.as_mut_ptr(), buf.len()));
        let count = this.message_slices(slices)?;
        this.has_source = true;
        this.addr = RawAddr::new();
        this.room.control.0.fill(0);
        this.room.msg = sys_net::WsaMsg {
            name: this.addr.as_mut_ptr(),
            name_len: RawAddr::CAPACITY as i32,
            bufs: this.room.slices.as_mut_ptr(),
            count,
            control: RawIoSlice::new(this.room.control.0.as_mut_ptr(), control_len as usize),
            flags: 0,
        };
        this.name_len = &raw const this.room.msg.name_len;
        let msg = &raw mut this.room.msg;
        // SAFETY: the structure, the message, the array of buffers, the
        // address and the control data are pinned and live until the
        // operation is complete; the memory of the buffers is the
        // caller's to keep until then.
        let started = unsafe {
            sys_net::recv_msg_overlapped(socket, msg, flags, (&raw mut this.overlapped).cast())
        };
        this.started(Kind::Message, started)
    }

    /// Starts sending what the buffers of `bufs` describe (at most
    /// `BUFS`) as one datagram, to `addr` or to the peer of a connected
    /// socket, with the control messages `control` holds (at most
    /// `CONTROL` bytes, copied into the room). See
    /// [`ControlBuilder`](super::ControlBuilder).
    ///
    /// `WSASendMsg`.
    ///
    /// # Safety
    ///
    /// The buffers have the same requirements as for
    /// [`send`](PinnedOperation::send). The descriptors in `bufs` and
    /// the control data are copied.
    pub unsafe fn send_msg(
        self: Pin<&mut Self>,
        socket: impl AsSocket,
        bufs: &[IoSlice<'_>],
        addr: Option<&Address>,
        control: &[u8],
        flags: SendFlags,
    ) -> Result<()> {
        let socket = socket.as_socket().as_raw();
        let addr = addr.map(RawAddr::encode).transpose()?;
        if control.len() > CONTROL {
            return Err(ErrorKind::InvalidInput.into());
        }
        let this = self.prepare(socket as *mut c_void)?;
        let slices = bufs
            .iter()
            .map(|buf| RawIoSlice::new(buf.as_ptr().cast_mut(), buf.len()));
        let count = this.message_slices(slices)?;
        let (name, name_len) = match addr {
            Some(addr) => {
                this.addr = addr;
                (this.addr.as_mut_ptr(), this.addr.len() as i32)
            }
            None => (ptr::null_mut(), 0),
        };
        this.room.control.0[..control.len()].copy_from_slice(control);
        let control = if control.is_empty() {
            RawIoSlice::EMPTY
        } else {
            RawIoSlice::new(this.room.control.0.as_mut_ptr(), control.len())
        };
        this.room.msg = sys_net::WsaMsg {
            name,
            name_len,
            bufs: this.room.slices.as_mut_ptr(),
            count,
            control,
            flags: 0,
        };
        let msg = &raw const this.room.msg;
        // SAFETY: as in `recv_msg`; the memory is read.
        let started = unsafe {
            sys_net::send_msg_overlapped(socket, msg, flags, (&raw mut this.overlapped).cast())
        };
        this.started(Kind::Transfer, started)
    }

    /// Whether a [`recv_msg`](Self::recv_msg) is complete, and did not
    /// fail.
    fn received(&self) -> bool {
        self.kind == Some(Kind::Message) && matches!(self.result(), Some(Ok(_)))
    }

    /// The control messages of the datagram a
    /// [`recv_msg`](Self::recv_msg) received: `None` while it is in
    /// flight, if it failed, and for another kind of operation.
    pub fn control_messages(&self) -> Option<ControlMessages<'_>> {
        if !self.received() {
            return None;
        }
        // The system writes no more than the room holds.
        let len = self.room.msg.control.len().min(CONTROL);
        Some(ControlMessages::new(&self.room.control.0[..len]))
    }

    /// The address the datagram of a [`recv_msg`](Self::recv_msg) was
    /// sent to, and the interface it came in by.
    pub fn packet_info(&self) -> Option<PacketInfo> {
        self.control_messages()?
            .find_map(|message| message.packet_info())
    }

    /// What the system says of the datagram a
    /// [`recv_msg`](Self::recv_msg) received: `None` as for
    /// [`control_messages`](Self::control_messages).
    pub fn message_flags(&self) -> Option<MessageFlags> {
        self.received()
            .then(|| super::message_flags(self.room.msg.flags))
    }
}

/// The room of a [`PinnedOperation`] that watches a directory: `N` bytes
/// for the records of the changes, aligned as the records want them.
pub struct WatchRoom<const N: usize> {
    records: Aligned<N>,
}

impl<const N: usize> WatchRoom<N> {
    /// Room for `N` bytes of records (of which a multiple of eight is
    /// used).
    pub const fn new() -> Self {
        Self {
            records: Aligned([0; N]),
        }
    }
}

impl<const N: usize> Default for WatchRoom<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> fmt::Debug for WatchRoom<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WatchRoom")
            .field("bytes", &N)
            .finish_non_exhaustive()
    }
}

impl<const N: usize> PinnedOperation<WatchRoom<N>> {
    fn start_watch(
        self: Pin<&mut Self>,
        directory: impl AsHandle,
        filter: Watch,
        subtree: bool,
        kind: Records,
    ) -> Result<()> {
        let directory = directory.as_handle().as_raw();
        let len = u32::try_from(N & !7).map_err(|_| ErrorKind::InvalidInput)?;
        let this = self.prepare(directory)?;
        let records = this.room.records.0.as_mut_ptr().cast::<u64>();
        // SAFETY: the structure and the records are pinned and live until
        // the operation is complete; the records are aligned as `u64`s.
        let status = unsafe {
            super::start_watch(
                directory,
                &raw mut this.overlapped,
                records,
                len,
                filter,
                subtree,
                kind,
            )
        };
        match status {
            Ok((status, kind)) => this.started_status(Kind::Watch(kind), status),
            Err(error) => this.started(Kind::Watch(kind), Err(error)),
        }
    }

    /// Starts watching `directory` for changes matching `filter`.
    /// Set `subtree` to include subdirectories. Read the records with
    /// [`changes`](Self::changes) after completion.
    ///
    /// `ReadDirectoryChangesW` (`NtNotifyChangeDirectoryFile`).
    pub fn watch(
        self: Pin<&mut Self>,
        directory: impl AsHandle,
        filter: Watch,
        subtree: bool,
    ) -> Result<()> {
        self.start_watch(directory, filter, subtree, Records::Plain)
    }

    /// [`watch`](Self::watch) with extended records, read with
    /// [`extended_changes`](Self::extended_changes).
    ///
    /// `NtNotifyChangeDirectoryFileEx`.
    pub fn watch_extended(
        self: Pin<&mut Self>,
        directory: impl AsHandle,
        filter: Watch,
        subtree: bool,
    ) -> Result<()> {
        self.start_watch(directory, filter, subtree, Records::Extended)
    }

    /// [`watch`](Self::watch), with full records where the system has
    /// them, extended ones where it does not. Use
    /// [`has_full_records`](Self::has_full_records) to tell which.
    ///
    /// `NtNotifyChangeDirectoryFileEx`.
    pub fn watch_full(
        self: Pin<&mut Self>,
        directory: impl AsHandle,
        filter: Watch,
        subtree: bool,
    ) -> Result<()> {
        self.start_watch(directory, filter, subtree, Records::Full)
    }

    /// The records a complete watch wrote, and their kind.
    fn records(&self) -> Option<(&[u64], Records)> {
        let Some(Kind::Watch(kind)) = self.kind else {
            return None;
        };
        let bytes = self.result()?.ok()?;
        let words = bytes.div_ceil(8).min(N / 8);
        // SAFETY: the room is aligned as `u64`s and holds `N` bytes; the
        // operation is complete, and nothing writes them while `self` is
        // borrowed.
        let records = unsafe {
            core::slice::from_raw_parts(self.room.records.0.as_ptr().cast::<u64>(), words)
        };
        Some((records, kind))
    }

    /// The changes reported by a completed [`watch`](Self::watch).
    pub fn changes(&self) -> Option<Changes<'_>> {
        match self.records()? {
            (records, Records::Plain) => Some(Changes::of(records)),
            _ => None,
        }
    }

    /// The changes a [`watch_extended`](Self::watch_extended) or a
    /// [`watch_full`](Self::watch_full) was told of.
    pub fn extended_changes(&self) -> Option<ExtendedChanges<'_>> {
        match self.records()? {
            (_, Records::Plain) => None,
            (records, kind) => Some(ExtendedChanges::of(records, kind == Records::Full)),
        }
    }

    /// Whether the last watch uses full records.
    pub fn has_full_records(&self) -> bool {
        self.kind == Some(Kind::Watch(Records::Full))
    }
}

/// The room of a [`PinnedOperation`] that reads into pages scattered and
/// writes pages gathered: the addresses of up to `N` pages, as the system
/// takes them (`FILE_SEGMENT_ELEMENT`s), and the zero that ends them. The
/// system reads them while the operation runs, not only in the call that
/// starts it.
#[repr(C, align(8))]
pub struct ScatterRoom<const N: usize> {
    segments: [u64; N],
    /// The end of the array when it is full: right after it, as both are
    /// `u64`s.
    end: u64,
}

impl<const N: usize> ScatterRoom<N> {
    /// Room for `N` pages.
    pub const fn new() -> Self {
        Self {
            segments: [0; N],
            end: 0,
        }
    }
}

impl<const N: usize> Default for ScatterRoom<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> fmt::Debug for ScatterRoom<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScatterRoom")
            .field("pages", &N)
            .finish_non_exhaustive()
    }
}

impl<const N: usize> PinnedOperation<ScatterRoom<N>> {
    /// Starts a scattered read or a gathered write of the pages at
    /// `pages`, whose addresses are copied into the room.
    ///
    /// # Safety
    ///
    /// As [`read_scatter`](Self::read_scatter), or
    /// [`write_gather`](Self::write_gather) for a write.
    unsafe fn segments(
        self: Pin<&mut Self>,
        handle: impl AsHandle,
        pages: impl ExactSizeIterator<Item = usize>,
        offset: u64,
        write: bool,
    ) -> Result<()> {
        let handle = handle.as_handle().as_raw();
        let offset = i64::try_from(offset).map_err(|_| ErrorKind::InvalidInput)?;
        let count = pages.len();
        if count > N {
            return Err(ErrorKind::InvalidInput.into());
        }
        let len = count
            .checked_mul(crate::mem::page_size())
            .and_then(|len| u32::try_from(len).ok())
            .filter(|&len| len != 0)
            .ok_or(ErrorKind::InvalidInput)?;
        let this = self.prepare(handle)?;
        // An address is a number to the system, which is given it as one,
        // zero-extended; a zero ends them, in the array or after it.
        for (segment, page) in this.room.segments.iter_mut().zip(pages) {
            *segment = page as u64;
        }
        if let Some(end) = this.room.segments.get_mut(count) {
            *end = 0;
        }
        this.room.end = 0;
        // From the room as a whole, which the end is part of.
        let segments = (&raw const this.room).cast::<u64>();
        // SAFETY: the structure and the array of pages are pinned and live
        // until the operation is complete; the pages are the caller's to
        // keep until then.
        let status = unsafe {
            if write {
                sys::write_gather(handle, &raw mut this.overlapped, segments, len, offset)
            } else {
                sys::read_scatter(handle, &raw mut this.overlapped, segments, len, offset)
            }
        };
        this.started_status(Kind::Transfer, status)
    }

    /// Starts reading from the file of `handle`, at `offset`, into the
    /// pages at `pages` (at most `N`), one after the other. This requires
    /// whole pages and a file opened without the system's cache
    /// ([`open_unbuffered`](super::open_unbuffered)). The
    /// addresses are copied into the room, where the system reads them
    /// while the operation runs.
    ///
    /// Fails with [`InvalidInput`](ErrorKind::InvalidInput) for no page,
    /// more than `N` of them or more than `u32::MAX` bytes, and with
    /// [`ResourceBusy`](ErrorKind::ResourceBusy) while an operation is in
    /// flight.
    ///
    /// `ReadFileScatter` (`NtReadFileScatter`).
    ///
    /// # Safety
    ///
    /// Every address of `pages` is the start of a page that is writable,
    /// and that nothing else reads or writes, until the operation is
    /// complete. Dropping this waits for that; `pages` itself is copied.
    pub unsafe fn read_scatter(
        self: Pin<&mut Self>,
        handle: impl AsHandle,
        pages: &[*mut u8],
        offset: u64,
    ) -> Result<()> {
        let pages = pages.iter().map(|page| page.expose_provenance());
        // SAFETY: the caller's contract.
        unsafe { self.segments(handle, pages, offset, false) }
    }

    /// Starts writing the pages at `pages` (at most `N`), one after the
    /// other, to the file of `handle` at `offset`: the counterpart of
    /// [`read_scatter`](Self::read_scatter), with the same demands.
    ///
    /// `WriteFileGather` (`NtWriteFileGather`).
    ///
    /// # Safety
    ///
    /// Every address of `pages` is the start of a page that is readable,
    /// and that nothing writes, until the operation is complete. Dropping
    /// this waits for that; `pages` itself is copied.
    pub unsafe fn write_gather(
        self: Pin<&mut Self>,
        handle: impl AsHandle,
        pages: &[*const u8],
        offset: u64,
    ) -> Result<()> {
        let pages = pages.iter().map(|page| page.expose_provenance());
        // SAFETY: the caller's contract.
        unsafe { self.segments(handle, pages, offset, true) }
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
