//! What Windows alone has: overlapped I/O, and the completion port that
//! collects it.
//!
//! On a handle opened for *overlapped* operation, a read or a write is
//! started and returns at once; it runs in the system, and its outcome is
//! told later. Three things make an interface of that:
//!
//! - **Handles for it.** A handle is overlapped or not from its creation.
//!   Those oscall makes elsewhere are not ([`fs::open`](crate::fs::open),
//!   [`io::pipe`](crate::io::pipe)): [`open`] and [`pipe`] make ones that
//!   are. Every socket of [`net`](crate::net) is.
//! - **A [`CompletionPort`]**: a queue of the system's, which a handle is
//!   [associated](CompletionPort::associate) with once, for good. Each
//!   operation that completes on the handle queues a [`Completion`] there,
//!   and any number of threads [wait](CompletionPort::wait) for them.
//! - **An [`Operation`]** (with the `alloc` feature): the memory the system
//!   writes to while an operation runs — the `OVERLAPPED` structure and
//!   the buffer — owned by one object, which starts operations, tells
//!   their outcome and hands the buffer back.
//!
//! ```no_run
//! # #[cfg(feature = "alloc")]
//! # fn main() -> oscall::Result<()> {
//! use oscall::fs::OpenOptions;
//! use oscall::io::windows::{self, Completion, CompletionPort, Operation};
//!
//! let file = windows::open("data", &OpenOptions::new().read(true))?;
//! let port = CompletionPort::new()?;
//! port.associate(&file, 1)?;
//!
//! let mut read = Operation::new()?;
//! read.read(&file, Vec::with_capacity(4096), Some(0))?;
//! let mut completions = [Completion::EMPTY; 8];
//! let count = port.wait(&mut completions, None)?;
//! for completion in &completions[..count] {
//!     if completion.id() == read.id() {
//!         let data = read.take_buffer().expect("the read is complete");
//!         assert_eq!(data.len(), completion.result()?);
//!     }
//! }
//! # Ok(())
//! # }
//! # #[cfg(not(feature = "alloc"))]
//! # fn main() {}
//! ```
//!
//! # Whose memory it is
//!
//! The system writes the status of an operation, and what it reads, when
//! the operation completes, wherever the program has gone by then. An
//! [`Operation`] makes that sound without `unsafe`:
//!
//! - it owns the `OVERLAPPED` and the buffer, on the heap: moving the
//!   `Operation`, or forgetting it, moves or frees neither;
//! - while its operation is in flight it lends nothing out
//!   ([`take_buffer`](Operation::take_buffer) returns `None`) and starts
//!   nothing else ([`ResourceBusy`](ErrorKind::ResourceBusy));
//! - **dropped in flight, it cancels the operation (`CancelIoEx`) and
//!   waits for the system to say it is over** before the memory is freed.
//!   Cancelling is quick but not instant, and a driver may take its time:
//!   if the operation is still not over after a few seconds, the memory is
//!   leaked instead, never freed under the system.
//!
//! That wait is why each `Operation` has an event of its own, and it
//! matters more than it seems. Given an event, the system writes the
//! status of an operation when the operation completes, then sets the
//! event, then queues the packet to the port, and never touches the
//! structure again. Given none, on a handle that has a port, it writes the
//! status *when the packet is taken from the port*, by whoever takes it,
//! however much later: into memory that must still be there. (Both
//! measured.) An `OVERLAPPED` with no event can therefore not be freed
//! before its packet has been seen; one with an event can, as soon as the
//! status says so.
//!
//! A [`Completion`] is two numbers and a status, copied out of the port:
//! taking one touches no memory of an operation, so it does not matter to
//! soundness what a port is handed, by whom. The price is that a
//! completion names its operation by [number](Operation::id) (the address
//! of its `OVERLAPPED`), and that **a completion can outlive its
//! operation**: one dropped in flight still has its packet queued, and the
//! number can since belong to a new `Operation`. What tells is the
//! operation itself: [`Operation::result`] is `None` until *its* operation
//! is complete, whatever a completion said.
//!
//! # What a port tells, and what it does not
//!
//! - A completion is queued for every operation that was started, also one
//!   that was complete by the time the call that started it returned. None
//!   is queued when the start itself fails: [`Operation::read`] and the
//!   others then return the error.
//! - A handle has one port, for as long as it lives; associating it again
//!   fails with [`InvalidInput`](ErrorKind::InvalidInput), as does a
//!   handle that is not overlapped.
//! - The port does not own the handles: closing one cancels its operations
//!   (when it is the last handle of the file), which complete with
//!   [`Canceled`](ErrorKind::Canceled).
//! - **An operation belongs to the thread that started it**: when that
//!   thread ends, the system cancels what it still has in flight, which
//!   completes with [`Canceled`](ErrorKind::Canceled). (The system spares
//!   the operations of a handle that has a port, but only those that have
//!   no event, which an [`Operation`]'s always has: see above.) Start
//!   operations from threads that live as long as the operations may.
//! - A port is not something a
//!   [`Poller`](crate::event::Poller) can wait for:
//!   [`event::windows::register`](crate::event::windows::register) refuses
//!   its handle. A program waits on one or on the other, or wakes one from
//!   a thread that waits on the other.
//!
//! # The synchronous functions on these handles
//!
//! [`io::read_at`](crate::io::read_at), [`io::write_at`](crate::io::write_at)
//! and the rest of [`io`](crate::io) and [`fs`](crate::fs) work on an
//! overlapped handle, also one associated with a port: they wait for their
//! own operation, however long it takes, and queue nothing. So do the
//! functions of [`net`](crate::net) on a socket that has a port. A file
//! opened by [`open`] has no
//! position: [`io::read()`](crate::io::read()) and
//! [`io::write()`](crate::io::write()) fail on it with
//! [`InvalidInput`](ErrorKind::InvalidInput), and an [`Operation`] must
//! say where it reads or writes. A pipe has none to say.

use core::fmt;
use core::time::Duration;

use crate::fs::OpenOptions;
use crate::net::AsSocket;
use crate::sys::io::OverlappedEntry;
use crate::sys::overlapped as sys;
use crate::{AsHandle, AsPath, BorrowedHandle, ErrorKind, OwnedHandle, Result};

/// Opens a file as [`fs::open`](crate::fs::open) does, for overlapped
/// operation (`FILE_FLAG_OVERLAPPED`): what an [`Operation`] and a
/// [`CompletionPort`] need.
///
/// The handle has no position, and every read or write says its offset:
/// see the [module documentation](self#the-synchronous-functions-on-these-handles).
///
/// The file goes through the system's cache, as every file oscall opens
/// does, and on such a file **the system does a read or a write inside
/// the call that starts it**: a write of 256 MB took its 0.7 to 1 s in
/// [`Operation::write`] and was complete when it returned, and no
/// operation on a file was seen pending (measured on x86_64 and aarch64).
/// The completion is queued all the same. What is gained on a file is one
/// way of waiting for files, pipes and sockets, not time.
pub fn open<P: AsPath + ?Sized>(path: &P, options: &OpenOptions) -> Result<OwnedHandle> {
    options.check()?;
    crate::sys::fs::open_with(
        path.as_path_bytes(),
        options,
        crate::sys::fs::FILE_FLAG_OVERLAPPED,
    )
}

/// Creates a pipe as [`io::pipe`](crate::io::pipe) does, both ends of
/// which are open for overlapped operation: the read end, then the write
/// end. They are private to the process.
///
/// The pipes of `CreatePipe` cannot be: this one is a named pipe of a
/// single instance, under a name of the process and of random bits, to
/// which the write end is connected (as `std` does for the pipes of a
/// child process). What [`io`](crate::io) does with a pipe works on it,
/// with one exception: the read end cannot be made
/// [non-blocking](crate::io::set_nonblocking), a change of mode the system
/// gives it no right to
/// ([`PermissionDenied`](ErrorKind::PermissionDenied)). The write end can.
pub fn pipe() -> Result<(OwnedHandle, OwnedHandle)> {
    sys::pipe()
}

/// An I/O completion port: the queue to which the operations of the
/// handles [associated](Self::associate) with it report.
///
/// It is `Send` and `Sync`: any thread may associate, post and wait, and
/// several may wait at once, each completion going to one of them (the
/// system wakes the thread that waited last, and as many at a time as
/// there are processors). Dropping it closes the port; the handles are
/// untouched, and their operations then complete without being told to
/// anybody.
pub struct CompletionPort(OwnedHandle);

/// What a [`CompletionPort`] reports: an operation that completed, or what
/// [`CompletionPort::post`] queued.
///
/// It is the system's own structure (`OVERLAPPED_ENTRY`), which a slice of
/// is filled by the system directly. It holds numbers only.
#[derive(Clone, Copy)]
#[repr(transparent)]
pub struct Completion(OverlappedEntry);

// SAFETY: the pointer of the entry is a number here: it is never
// dereferenced.
unsafe impl Send for Completion {}
// SAFETY: as above.
unsafe impl Sync for Completion {}

impl Completion {
    /// A completion that says nothing, to make the buffer
    /// [`CompletionPort::wait`] fills.
    pub const EMPTY: Self = Self(OverlappedEntry::EMPTY);

    /// The key the handle of the operation was
    /// [associated](CompletionPort::associate) with, or the one given to
    /// [`post`](CompletionPort::post).
    #[inline]
    pub fn key(&self) -> usize {
        self.0.key
    }

    /// The number of the operation ([`Operation::id`]: the address of its
    /// `OVERLAPPED`), or the one given to [`post`](CompletionPort::post).
    ///
    /// The operation may be gone, and its number reused: see the
    /// [module documentation](self#whose-memory-it-is).
    #[inline]
    pub fn id(&self) -> usize {
        self.0.overlapped.addr()
    }

    /// How many bytes the operation transferred, or the count given to
    /// [`post`](CompletionPort::post).
    #[inline]
    pub fn bytes(&self) -> u32 {
        self.0.bytes
    }

    /// The status of the operation as the system reports it, an
    /// `NTSTATUS`: negative for a failure, 0 for what was posted.
    #[inline]
    pub fn status(&self) -> i32 {
        self.0.internal as i32
    }

    /// The outcome of the operation: the count of bytes, or its error (the
    /// Win32 code of its status, as everywhere in oscall).
    ///
    /// A message of a pipe that was longer than the buffer is not a
    /// failure: its start was read, and the rest is for the next read.
    pub fn result(&self) -> Result<usize> {
        outcome(self.status(), self.0.bytes as usize)
    }
}

impl Default for Completion {
    fn default() -> Self {
        Self::EMPTY
    }
}

impl fmt::Debug for Completion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Completion")
            .field("key", &self.key())
            .field("id", &self.id())
            .field("result", &self.result())
            .finish()
    }
}

/// The buffer was too small for a whole message: it holds the start of it.
const STATUS_BUFFER_OVERFLOW: i32 = 0x8000_0005u32 as i32;

fn outcome(status: i32, bytes: usize) -> Result<usize> {
    if status >= 0 || status == STATUS_BUFFER_OVERFLOW {
        Ok(bytes)
    } else {
        Err(sys::status_error(status))
    }
}

impl CompletionPort {
    /// Creates a port with nothing associated.
    ///
    /// `CreateIoCompletionPort`. The handle is not inheritable.
    pub fn new() -> Result<Self> {
        sys::port_new().map(Self)
    }

    /// Associates `handle` with the port: from now on every overlapped
    /// operation that completes on it queues a [`Completion`] with `key`,
    /// which is any number the caller likes.
    ///
    /// The association is the handle's for as long as it lives (its
    /// [duplicates](crate::io::duplicate) share it), and it has one:
    /// fails with [`InvalidInput`](ErrorKind::InvalidInput) for a handle
    /// that is associated already, or that is not open for overlapped
    /// operation (see [`open`] and [`pipe`]).
    pub fn associate(&self, handle: impl AsHandle, key: usize) -> Result<()> {
        sys::port_associate(self.0.as_handle(), handle.as_handle().as_raw(), key)
    }

    /// [`associate`](Self::associate) for a socket. Every socket of
    /// [`net`](crate::net) is open for overlapped operation.
    ///
    /// This does not get in the way of an
    /// [`event::Poller`](crate::event::Poller) the socket is registered
    /// with, which works through handles of its own.
    pub fn associate_socket(&self, socket: impl AsSocket, key: usize) -> Result<()> {
        let socket = socket.as_socket().as_raw();
        sys::port_associate(self.0.as_handle(), socket as *mut _, key)
    }

    /// Queues a [`Completion`] made of the three numbers given, which no
    /// operation stands behind: the way to wake a thread that waits, or to
    /// hand it work. Its status is 0.
    ///
    /// `PostQueuedCompletionStatus`.
    pub fn post(&self, key: usize, id: usize, bytes: u32) -> Result<()> {
        sys::port_post(self.0.as_handle(), key, id, bytes)
    }

    /// Waits until the port has completions or `timeout` passes. They are
    /// written at the start of `completions` and their count is returned:
    /// zero means the timeout passed.
    ///
    /// At most `completions.len()` are taken; the others stay queued. An
    /// empty buffer fails with [`InvalidInput`](ErrorKind::InvalidInput).
    /// Completions come in the order operations completed, which is not
    /// the order they were started in.
    ///
    /// `timeout` is measured on the clock
    /// [`Clock::Monotonic`](crate::time::Clock::Monotonic) reads, and never
    /// ends early; `None` waits for as long as it takes, zero only takes
    /// what is there.
    ///
    /// `GetQueuedCompletionStatusEx`, called again for the time that is
    /// left when it gives up before the timeout (it counts in timer
    /// ticks).
    pub fn wait(&self, completions: &mut [Completion], timeout: Option<Duration>) -> Result<usize> {
        if completions.is_empty() {
            return Err(ErrorKind::InvalidInput.into());
        }
        // SAFETY: `Completion` is a transparent wrapper of the entry.
        let entries = unsafe {
            core::slice::from_raw_parts_mut(
                completions.as_mut_ptr().cast::<OverlappedEntry>(),
                completions.len(),
            )
        };
        sys::port_wait(self.0.as_handle(), entries, timeout)
    }
}

impl AsHandle for CompletionPort {
    #[inline]
    fn as_handle(&self) -> BorrowedHandle<'_> {
        self.0.as_handle()
    }
}

impl fmt::Debug for CompletionPort {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("CompletionPort").field(&self.0).finish()
    }
}

#[cfg(feature = "alloc")]
pub use operation::Operation;

#[cfg(feature = "alloc")]
mod operation {
    use alloc::boxed::Box;
    use alloc::vec::Vec;
    use core::ffi::c_void;
    use core::fmt;
    use core::ptr::{self, NonNull};
    use core::time::Duration;

    use super::{outcome, sys};
    use crate::net::{Address, AsSocket, OwnedSocket, RawAddr, RecvFlags, SendFlags, UnixAddr};
    use crate::sys::io::{Overlapped, STATUS_PENDING};
    use crate::sys::net::{self as sys_net, ACCEPT_ADDR};
    use crate::{AsHandle, Error, ErrorKind, OwnedHandle, Result};

    /// How long a dropped operation is waited for, once cancelled, before
    /// its memory is given up for lost.
    const DROP_PATIENCE: Duration = Duration::from_secs(5);

    /// What an operation was started as, which says what its completion
    /// leaves to do.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Kind {
        /// Nothing was started.
        Idle,
        /// The buffer is written by the system: its length is the count.
        Read,
        Write,
        Accept,
        Connect,
    }

    /// What the system refers to while an operation runs. It lives on the
    /// heap, at an address that does not change, until no operation is in
    /// flight.
    #[repr(C)]
    struct Inner {
        /// First: its address is the operation's, to the system.
        overlapped: Overlapped,
        /// Signaled by the system when the operation is complete, after it
        /// has written the status.
        event: OwnedHandle,
        kind: Kind,
        /// Whether `finish` has run for the operation that completed.
        finished: bool,
        /// Whether `finish_connect` has told the outcome.
        connect_taken: bool,
        /// The handle or the socket the operation was started on, as the
        /// handle `CancelIoEx` takes.
        target: *mut c_void,
        buf: Vec<u8>,
        /// Whether `buf` is a buffer the caller gave and has not taken
        /// back.
        has_buf: bool,
        /// The socket a connection is accepted on.
        socket: Option<OwnedSocket>,
        /// What finishing an accept or a connect failed with.
        finish_error: Option<Error>,
        /// Where `AcceptEx` writes the two addresses.
        addresses: [u8; 2 * ACCEPT_ADDR],
    }

    /// The memory of one overlapped operation at a time, and the means to
    /// start it, to know its outcome and to cancel it. See the
    /// [module documentation](super#whose-memory-it-is).
    ///
    /// An `Operation` is made once and used again and again: starting an
    /// operation takes `&mut self` and fails with
    /// [`ResourceBusy`](ErrorKind::ResourceBusy) while the previous one is
    /// in flight. It holds one event and one allocation for its lifetime.
    ///
    /// The handle an operation is started on is not borrowed: it should
    /// stay open until the operation is complete, or the `Operation` may
    /// not be able to cancel it when dropped, and then waits for it.
    /// (Closing the last handle of a pipe or of a socket ends its
    /// operations by itself.)
    ///
    /// An operation is cancelled by the system if the thread that started
    /// it ends first: see the
    /// [module documentation](super#what-a-port-tells-and-what-it-does-not).
    pub struct Operation(NonNull<Inner>);

    // SAFETY: the memory is owned, and the system does not care which
    // thread started an operation or looks at it.
    unsafe impl Send for Operation {}
    // SAFETY: what `&self` gives is reads of a status the system writes
    // once, and a request to cancel.
    unsafe impl Sync for Operation {}

    impl Operation {
        /// Makes an operation that has not started anything.
        ///
        /// `CreateEventW`, for the event that tells when an operation is
        /// over.
        pub fn new() -> Result<Self> {
            let event = sys::event_new()?;
            let inner = Box::new(Inner {
                overlapped: Overlapped {
                    internal: 0,
                    internal_high: 0,
                    offset: 0,
                    offset_high: 0,
                    event: event.as_raw(),
                },
                event,
                kind: Kind::Idle,
                finished: false,
                connect_taken: false,
                target: ptr::null_mut(),
                buf: Vec::new(),
                has_buf: false,
                socket: None,
                finish_error: None,
                addresses: [0; 2 * ACCEPT_ADDR],
            });
            Ok(Self(NonNull::from(Box::leak(inner))))
        }

        /// The number that names this operation in a
        /// [`Completion`](super::Completion): the address of its
        /// `OVERLAPPED`, which is the same for as long as the `Operation`
        /// lives.
        #[inline]
        pub fn id(&self) -> usize {
            self.0.as_ptr().addr()
        }

        fn overlapped(&self) -> *mut Overlapped {
            // The structure is the first member.
            self.0.as_ptr().cast()
        }

        /// The status of the operation, which the system writes when it
        /// completes.
        fn status(&self) -> i32 {
            // SAFETY: the allocation lives; the system writes the status
            // from outside of what the compiler sees.
            (unsafe { ptr::read_volatile(&raw const (*self.overlapped()).internal) }) as i32
        }

        fn kind(&self) -> Kind {
            // SAFETY: the allocation lives, and the system knows nothing
            // of this member.
            unsafe { (*self.0.as_ptr()).kind }
        }

        /// Whether an operation was started and is not complete yet: the
        /// system may still write to the buffer.
        #[inline]
        pub fn is_pending(&self) -> bool {
            self.kind() != Kind::Idle && self.status() == STATUS_PENDING
        }

        /// What the system does not touch, for an operation that is not
        /// in flight.
        fn idle(&mut self) -> Result<&mut Inner> {
            if self.is_pending() {
                return Err(ErrorKind::ResourceBusy.into());
            }
            // SAFETY: nothing is in flight: the system has no use of the
            // allocation, and `self` is borrowed mutably.
            Ok(unsafe { self.0.as_mut() })
        }

        /// Gets ready to start an operation on `target`, with the buffer
        /// `buf` if it has one.
        fn prepare(&mut self, target: *mut c_void, buf: Option<Vec<u8>>) -> Result<&mut Inner> {
            let inner = self.idle()?;
            inner.kind = Kind::Idle;
            inner.finished = false;
            inner.connect_taken = false;
            inner.finish_error = None;
            inner.socket = None;
            inner.has_buf = buf.is_some();
            inner.buf = buf.unwrap_or_default();
            inner.target = target;
            inner.overlapped.internal = STATUS_PENDING as usize;
            inner.overlapped.internal_high = 0;
            inner.overlapped.offset = 0;
            inner.overlapped.offset_high = 0;
            Ok(inner)
        }

        /// Records that the operation of `kind` was started, or was not.
        fn started(&mut self, kind: Kind, started: Result<()>) -> Result<()> {
            // SAFETY: only this member is touched, which the system knows
            // nothing of.
            unsafe { (*self.0.as_ptr()).kind = if started.is_ok() { kind } else { Kind::Idle } };
            started
        }

        fn started_status(&mut self, kind: Kind, status: i32) -> Result<()> {
            let started = if sys::failed_to_start(status) {
                Err(sys::status_error(status))
            } else {
                Ok(())
            };
            self.started(kind, started)
        }

        /// Starts reading from `handle` into `buf`: up to its capacity,
        /// replacing what it holds. `offset` is where in the file, and
        /// `None` for a handle that has no positions (a pipe).
        ///
        /// Once the operation is complete, [`result`](Self::result) has
        /// the count and [`take_buffer`](Self::take_buffer) the buffer,
        /// whose length is that count.
        ///
        /// The end is an error here, as it is to the system: reading at or
        /// past the end of a file fails with the code of
        /// `ERROR_HANDLE_EOF` (38), and reading a pipe whose write end is
        /// closed with [`BrokenPipe`](ErrorKind::BrokenPipe), either at
        /// once or as the outcome of the operation.
        ///
        /// On an error nothing was started, no completion will come, and
        /// the buffer can be taken back. Fails with
        /// [`ResourceBusy`](ErrorKind::ResourceBusy) if the previous
        /// operation is still in flight, and then leaves `buf` to be
        /// dropped.
        ///
        /// On a handle that is not open for overlapped operation this is a
        /// plain read: it is complete when the call returns.
        ///
        /// `NtReadFile`, which `ReadFile` is made of.
        pub fn read(
            &mut self,
            handle: impl AsHandle,
            mut buf: Vec<u8>,
            offset: Option<u64>,
        ) -> Result<()> {
            let handle = handle.as_handle().as_raw();
            let offset = file_offset(offset)?;
            buf.clear();
            let inner = self.prepare(handle, Some(buf))?;
            let (ptr, len) = (inner.buf.as_mut_ptr(), len32(inner.buf.capacity()));
            // SAFETY: the structure and the buffer are owned by the
            // allocation, which lives until the operation is complete.
            let status = unsafe { sys::read(handle, self.overlapped(), ptr, len, offset) };
            self.started_status(Kind::Read, status)
        }

        /// Starts writing `buf` to `handle`, at `offset` in a file (the
        /// end of it, whatever the offset, for one opened for appending),
        /// with `None` for a handle that has no positions.
        ///
        /// The outcome is the count of bytes written. Errors are as for
        /// [`read`](Self::read).
        ///
        /// `NtWriteFile`, which `WriteFile` is made of.
        pub fn write(
            &mut self,
            handle: impl AsHandle,
            buf: Vec<u8>,
            offset: Option<u64>,
        ) -> Result<()> {
            let handle = handle.as_handle().as_raw();
            let offset = file_offset(offset)?;
            let inner = self.prepare(handle, Some(buf))?;
            let (ptr, len) = (inner.buf.as_ptr(), len32(inner.buf.len()));
            // SAFETY: as in `read`.
            let status = unsafe { sys::write(handle, self.overlapped(), ptr, len, offset) };
            self.started_status(Kind::Write, status)
        }

        /// Starts receiving from `socket` into `buf`, as
        /// [`net::recv`](crate::net::recv) does: up to its capacity,
        /// replacing what it holds. The outcome is the count, 0 when the
        /// peer has closed a stream.
        ///
        /// `WSARecv`.
        pub fn recv(
            &mut self,
            socket: impl AsSocket,
            mut buf: Vec<u8>,
            flags: RecvFlags,
        ) -> Result<()> {
            let socket = socket.as_socket().as_raw();
            buf.clear();
            let inner = self.prepare(socket as *mut c_void, Some(buf))?;
            let (ptr, len) = (inner.buf.as_mut_ptr(), len32(inner.buf.capacity()));
            // SAFETY: as in `read`.
            let started = unsafe {
                sys_net::recv_overlapped(socket, ptr, len, flags, self.overlapped().cast())
            };
            self.started(Kind::Read, started)
        }

        /// Starts sending `buf` on `socket`, as
        /// [`net::send`](crate::net::send) does. The outcome is the count
        /// of bytes sent: all of them on a stream, where the operation
        /// completes when the system has taken everything.
        ///
        /// `WSASend`.
        pub fn send(
            &mut self,
            socket: impl AsSocket,
            buf: Vec<u8>,
            flags: SendFlags,
        ) -> Result<()> {
            let socket = socket.as_socket().as_raw();
            let inner = self.prepare(socket as *mut c_void, Some(buf))?;
            let (ptr, len) = (inner.buf.as_ptr(), len32(inner.buf.len()));
            // SAFETY: as in `read`.
            let started = unsafe {
                sys_net::send_overlapped(socket, ptr, len, flags, self.overlapped().cast())
            };
            self.started(Kind::Write, started)
        }

        /// Starts accepting a connection on `listener`. The connection is
        /// accepted *on* `socket`, which the caller makes for the purpose:
        /// a new socket of the listener's family and type, neither bound
        /// nor connected. The operation owns it until
        /// [`take_accepted`](Self::take_accepted) hands it back,
        /// connected.
        ///
        /// On an error nothing was started and `socket` is closed.
        ///
        /// `AcceptEx`.
        pub fn accept(&mut self, listener: impl AsSocket, socket: OwnedSocket) -> Result<()> {
            let listener = listener.as_socket().as_raw();
            let inner = self.prepare(listener as *mut c_void, None)?;
            let accepting = socket.as_raw();
            inner.socket = Some(socket);
            let output = inner.addresses.as_mut_ptr();
            // SAFETY: the structure and the room for the addresses are
            // owned by the allocation, which lives until the operation is
            // complete, as does the socket.
            let started = unsafe {
                sys_net::accept_overlapped(listener, accepting, output, self.overlapped().cast())
            };
            if started.is_err() {
                // SAFETY: nothing was started: only the system-free
                // members are touched.
                unsafe { (*self.0.as_ptr()).socket = None };
            }
            self.started(Kind::Accept, started)
        }

        /// Starts connecting `socket` to `addr`. The outcome is 0, or the
        /// error.
        ///
        /// **The socket must be bound**, which a connecting socket usually
        /// is not: bind it to the unspecified address of its family and
        /// port 0 first. Otherwise this fails with
        /// [`InvalidInput`](ErrorKind::InvalidInput).
        ///
        /// `ConnectEx`.
        pub fn connect(&mut self, socket: impl AsSocket, addr: &Address) -> Result<()> {
            let socket = socket.as_socket().as_raw();
            let addr = RawAddr::encode(addr)?;
            self.prepare(socket as *mut c_void, None)?;
            // SAFETY: the structure is owned by the allocation, which
            // lives until the operation is complete; the address is read
            // by the call.
            let started =
                unsafe { sys_net::connect_overlapped(socket, &addr, self.overlapped().cast()) };
            self.started(Kind::Connect, started)
        }

        /// What is left to do once an accept or a connect has completed,
        /// for the socket to be one like any other.
        fn finish(&mut self) {
            let status = self.status();
            let Ok(inner) = self.idle() else { return };
            if inner.finished || inner.kind == Kind::Idle {
                return;
            }
            inner.finished = true;
            if status < 0 {
                return;
            }
            let finished = match inner.kind {
                Kind::Accept => match &inner.socket {
                    Some(socket) => sys_net::accept_finish(inner.target as usize, socket.as_raw()),
                    None => Ok(()),
                },
                Kind::Connect => sys_net::connect_finish(inner.target as usize),
                _ => Ok(()),
            };
            inner.finish_error = finished.err();
        }

        /// The outcome of the operation: `None` while it is in flight, or
        /// if none was started; then the count of bytes transferred, or
        /// the error.
        ///
        /// A connect is only finished by [`finish_connect`]: this tells
        /// whether the connection was made.
        ///
        /// [`finish_connect`]: Self::finish_connect
        pub fn result(&self) -> Option<Result<usize>> {
            if self.kind() == Kind::Idle {
                return None;
            }
            let status = self.status();
            if status == STATUS_PENDING {
                return None;
            }
            // SAFETY: the operation is complete: the system writes
            // nothing any more.
            let bytes =
                unsafe { ptr::read_volatile(&raw const (*self.overlapped()).internal_high) };
            Some(outcome(status, bytes))
        }

        /// Waits until the operation is complete and returns its outcome,
        /// or `None` if `timeout` passes first, or if no operation was
        /// started. `None` for a timeout waits for as long as it takes.
        ///
        /// This is for an operation on a handle that has no port, or for a
        /// thread that needs this one operation over: with a port, the
        /// completion is queued all the same.
        pub fn wait(&self, timeout: Option<Duration>) -> Option<Result<usize>> {
            if self.kind() == Kind::Idle {
                return None;
            }
            // SAFETY: the allocation lives; the status was pending before
            // the operation was started, and the event is the operation's.
            unsafe {
                let inner = self.0.as_ptr();
                sys::wait_status(
                    (*inner).overlapped.event,
                    &raw const (*inner).overlapped.internal,
                    timeout,
                )
            }?;
            self.result()
        }

        /// Asks the system to cancel the operation in flight. `Ok(true)`
        /// if it took the request, `Ok(false)` if there is nothing to
        /// cancel: no operation, or one that is complete or about to be.
        ///
        /// Either way **the operation completes**, and its completion is
        /// queued: with [`Canceled`](ErrorKind::Canceled) if it was
        /// stopped, with its result if it was not. The buffer is the
        /// system's until then.
        ///
        /// `CancelIoEx`.
        pub fn cancel(&self) -> Result<bool> {
            if !self.is_pending() {
                return Ok(false);
            }
            // SAFETY: the target was a handle when the operation was
            // started; if it has been closed since, the call fails or
            // finds nothing of this operation on whatever has the number.
            unsafe { sys::cancel((*self.0.as_ptr()).target, self.overlapped()) }
        }

        /// The buffer of the operation, once it is not in flight: `None`
        /// until then, and once taken.
        ///
        /// After a read or a receive its length is the count of bytes
        /// transferred (0 if the operation failed); after a write or a
        /// send it is as it was given.
        pub fn take_buffer(&mut self) -> Option<Vec<u8>> {
            let read = self.kind() == Kind::Read;
            let bytes = self.result().and_then(Result::ok).unwrap_or(0);
            let inner = self.idle().ok()?;
            if !inner.has_buf {
                return None;
            }
            inner.has_buf = false;
            let mut buf = core::mem::take(&mut inner.buf);
            if read {
                // SAFETY: the system wrote that many bytes at the start of
                // the buffer, and never more than its capacity.
                unsafe { buf.set_len(bytes.min(buf.capacity())) };
            }
            Some(buf)
        }

        /// The socket of an [accept](Self::accept) that has completed, and
        /// the address of its peer: `None` while it is in flight, if the
        /// operation was not an accept, and once taken.
        ///
        /// The socket is connected, blocking and private to the process.
        /// If the accept failed, or was cancelled, this is its error and
        /// the socket is closed.
        ///
        /// The listener must still be open: the system is told which one
        /// the socket came from (`SO_UPDATE_ACCEPT_CONTEXT`), without
        /// which it has no addresses.
        pub fn take_accepted(&mut self) -> Option<Result<(OwnedSocket, Address)>> {
            if self.kind() != Kind::Accept {
                return None;
            }
            let outcome = self.result()?;
            self.finish();
            let inner = self.idle().ok()?;
            let socket = inner.socket.take()?;
            if let Err(error) = outcome {
                return Some(Err(error));
            }
            if let Some(error) = inner.finish_error.take() {
                return Some(Err(error));
            }
            let mut peer = RawAddr::new();
            if let Err(error) = sys_net::peer_addr(socket.as_raw(), &mut peer) {
                return Some(Err(error));
            }
            let peer = peer.decode().unwrap_or(Address::Unix(UnixAddr::unnamed()));
            Some(Ok((socket, peer)))
        }

        /// Completes a [connect](Self::connect) that has completed: `None`
        /// while it is in flight, if the operation was not a connect, and
        /// once this has returned its outcome.
        ///
        /// `Ok` means the socket is connected, and from now on one like
        /// any other (`SO_UPDATE_CONNECT_CONTEXT`: until then it cannot be
        /// shut down and has no peer address). The socket must still be
        /// open.
        pub fn finish_connect(&mut self) -> Option<Result<()>> {
            if self.kind() != Kind::Connect {
                return None;
            }
            let outcome = self.result()?;
            self.finish();
            let inner = self.idle().ok()?;
            if core::mem::replace(&mut inner.connect_taken, true) {
                return None;
            }
            if let Err(error) = outcome {
                return Some(Err(error));
            }
            Some(inner.finish_error.take().map_or(Ok(()), Err))
        }
    }

    impl Drop for Operation {
        fn drop(&mut self) {
            if self.is_pending() {
                // Whatever this says, the operation has to be over before
                // the memory goes.
                let _ = self.cancel();
                // SAFETY: the allocation lives; the status was pending
                // before the operation was started.
                let over = unsafe {
                    let inner = self.0.as_ptr();
                    sys::wait_status(
                        (*inner).overlapped.event,
                        &raw const (*inner).overlapped.internal,
                        Some(DROP_PATIENCE),
                    )
                };
                if over.is_none() {
                    // The system still refers to the structure and to the
                    // buffer: they are its own from now on.
                    return;
                }
            }
            // SAFETY: the allocation was made by `Box` in `new`, nothing
            // is in flight, and nothing else refers to it.
            drop(unsafe { Box::from_raw(self.0.as_ptr()) });
        }
    }

    impl fmt::Debug for Operation {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("Operation")
                .field("id", &self.id())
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

    /// The system counts the bytes of one operation on 32 bits: a longer
    /// buffer is used in part, which is a short read or write.
    fn len32(len: usize) -> u32 {
        len.min(u32::MAX as usize) as u32
    }
}
