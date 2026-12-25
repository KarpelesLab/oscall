//! What Windows alone has: overlapped I/O, and the completion port that
//! collects it.
#![cfg_attr(
    feature = "alloc",
    doc = "See [`Operation`] for owned buffers and [`rio`] for registered I/O."
)]
//!
//! On a handle opened for *overlapped* operation, a read or a write is
//! started and returns at once; it runs in the system, and its outcome is
//! told later. Three things make an interface of that:
//!
//! - **Handles for it.** A handle is overlapped or not from its creation.
//!   Those oscall makes elsewhere are not ([`fs::open`](crate::fs::open),
//!   [`io::pipe`](crate::io::pipe)): [`open`] and [`pipe`] make ones that
//!   are, as do [`open_unbuffered`], for
//!   [files without the cache](self#files-without-the-cache), and
//!   [`pipe_server`] and [`pipe_client`], for
//!   [pipes that have a name](self#named-pipes). Every socket of
//!   [`net`](crate::net) is.
//! - **A [`CompletionPort`]**: a queue of the system's, which a handle is
//!   [associated](CompletionPort::associate) with once, for good. Each
//!   operation that completes on the handle queues a [`Completion`] there,
//!   and any number of threads [wait](CompletionPort::wait) for them.
//! - **An `Operation`** (with the `alloc` feature): the memory the system
//!   writes to while an operation runs — the `OVERLAPPED` structure and
//!   the buffer — owned by one object, which starts operations, tells
//!   their outcome and hands the buffer back. What it starts: reads and
//!   writes of files and pipes, into one buffer or into pages; receives
//!   and sends on sockets, with one buffer or several, with or without
//!   an address, and datagrams with their control data
//!   ([`PacketInfo`], [`ControlBuilder`]); accepting and making
//!   connections; sending a file on a socket, with what comes before and
//!   after it, and sequences of buffers and parts of files (`Packet`),
//!   with their [flags](TransmitFlags) and a socket handed back for reuse
//!   ([`ReusableSocket`]); waiting for the client of a named pipe; and
//!   waiting for changes in a directory, in plain, or in
//!   [extended](ExtendedChange) or full records.
//!
//! Besides those, a [`PinnedOperation`] is an operation on memory the
//! caller places and pins, with room of its own for what the system
//! needs besides the buffers, which needs no allocator; `rio` is
//! registered I/O, sockets whose receives and sends go through queues
//! into memory registered once; and named pipes are given an access list
//! ([`SecurityDescriptor`], from its text or from typed entries) and let
//! their server act as their client ([`impersonate_pipe_client`]).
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
//! `Operation` makes that sound without `unsafe`:
//!
//! - it owns the `OVERLAPPED` and the buffer, on the heap: moving the
//!   `Operation`, or forgetting it, moves or frees neither;
//! - while its operation is in flight it lends nothing out
//!   (`take_buffer` returns `None`) and starts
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
//! An operation can also be given memory the caller keeps, in the place
//! of a buffer to own (`Operation::read_kept` and the like): a part of
//! something larger, whole pages, memory that is not a `Vec`. Those are
//! `unsafe`: the caller answers for the memory until the operation is
//! complete, which dropping the `Operation` does not promise once its
//! patience is out. The `OVERLAPPED`, and what else the system writes
//! (the address a datagram came from), stay the `Operation`'s own.
//!
//! A [`Completion`] is two numbers and a status, copied out of the port:
//! taking one touches no memory of an operation, so it does not matter to
//! soundness what a port is handed, by whom. The price is that a
//! completion names its operation by number (the address
//! of its `OVERLAPPED`), and that **a completion can outlive its
//! operation**: one dropped in flight still has its packet queued, and the
//! number can since belong to a new `Operation`. What tells is the
//! operation itself: `Operation::result` is `None` until *its* operation
//! is complete, whatever a completion said.
//!
//! # What a port tells, and what it does not
//!
//! - A completion is queued for every operation that was started, also one
//!   that was complete by the time the call that started it returned,
//!   unless the handle was told otherwise: see
//!   [below](self#operations-that-are-over-at-once). None is queued when
//!   the start itself fails: `Operation::read` and the others then
//!   return the error.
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
//!   no event, which an `Operation`'s always has: see above.) Start
//!   operations from threads that live as long as the operations may.
//! - A port is not something a
//!   `Poller` can wait for:
//!   `event::windows::register` refuses
//!   its handle. A program waits on one or on the other, or wakes one from
//!   a thread that waits on the other.
//!
//! # Operations that are over at once
//!
//! Much of what is started is complete when the call that starts it
//! returns: a read of a pipe that has data, a receive of a datagram that
//! waits, a send the system had room for. The system queues a completion
//! for those too, which a program that already has the outcome then takes
//! from the port for nothing. [`set_completion_modes`] with
//! [`SKIP_PORT_ON_SUCCESS`](CompletionModes::SKIP_PORT_ON_SUCCESS) tells
//! the system not to, for one handle, for good; and then
//! `Operation::completed_at_start` is what tells the two kinds of
//! operation apart:
//!
//! - `true`: the call that started the operation returned with it
//!   complete. Its outcome is there, and **no completion is queued** for
//!   it on a handle that skips its port (one is on any other).
//! - `false`: the call returned with the operation pending. Its
//!   completion is queued, on every handle, also if the operation was
//!   over an instant later.
//!
//! It is what the call returned that decides, not what the operation is
//! by the time anybody looks, which is why an `Operation` remembers it.
//! Four things were measured that are not what one would guess (on
//! x86_64, aarch64 and 32-bit x86):
//!
//! - **A read of a file is reported as pending**, through the cache or
//!   without it, 4096 bytes or 32 MiB, also when the work was done before
//!   the call returned; so is a write without the cache. A write of 4096
//!   bytes through the cache was reported complete on x86_64 and pending
//!   on aarch64. A file queues a completion for nearly every operation,
//!   whatever its modes: what the mode saves, it saves on pipes and
//!   sockets.
//! - **What completes at once with a warning is reported as pending**,
//!   and has its completion queued, also on a handle that skips its port:
//!   the start of a message of a pipe that is longer than the buffer, and
//!   the start of a datagram that is. Both complete with the status
//!   `0x80000005`, which is not a failure: the outcome is the count.
//! - A write that extends a file opened without the cache is done in
//!   the call that starts it, and reported as pending like the others:
//!   see [below](self#files-without-the-cache).
//! - A watch of a directory that has changes waiting is reported as
//!   pending too, and completes at once.
//!
//! An operation whose start fails has started nothing, here as
//! everywhere. The other mode,
//! [`SKIP_EVENT_ON_HANDLE`](CompletionModes::SKIP_EVENT_ON_HANDLE),
//! changes nothing to an `Operation`, which waits on an event of its own.
//!
//! # Files without the cache
//!
//! On a file opened by [`open`], which goes through the system's cache,
//! the system does what it can in the call that starts an operation: a
//! write is copied to the cache there and then (256 MB took 0.7 to 1 s
//! *to start*, and were written when the start returned), and so is a
//! read of what the cache holds. A read of what it does not hold is
//! pending while the storage is read (32 MiB: 2 to 4 ms to start, 15 to
//! 340 ms to complete).
//!
//! On a file opened by [`open_unbuffered`] an operation goes to the
//! storage, and the call that starts it returns before it is done. As
//! measured with 32 MiB on the runners of GitHub, whose disks are
//! virtual and differ from one run to the next (two runs each of x86_64,
//! aarch64 and 32-bit x86):
//!
//! | | the start took | complete after |
//! |---|---|---|
//! | a write over what the file has | 0.3 to 0.8 ms | 5 to 120 ms |
//! | a read | 2.6 to 5.9 ms | 8 to 528 ms |
//! | **a write that extends the file** | 7.6 to 119 ms | the same |
//!
//! The last line is the one exception: the file system does a write past
//! the end of a file before it returns, whatever the handle, each of the
//! six times. Every one of these calls returned with the operation
//! pending, that one included, and queued its completion.
//!
//! The rules of such a file are those of the storage, and what breaks
//! one is refused when the operation is started
//! ([`InvalidInput`](ErrorKind::InvalidInput), as measured for each):
//! the offset, the length and the address of the memory are multiples of
//! the size of a sector ([`sector_size`]: 512 bytes on those runners). A
//! `Vec<u8>` promises no such address, so that these operations are the
//! ones on memory the caller keeps: `Operation::read_kept` and
//! `Operation::write_kept` with whole pages, or
//! `Operation::read_scatter` and `Operation::write_gather`, which take
//! the pages one by one, in any order, and which the system has for
//! these files alone. A file is read short at its end.
//!
//! # Named pipes
//!
//! [`pipe`] is a pipe both ends of which one process holds. A pipe with a
//! name is how two processes that share nothing find each other: a
//! server creates an *instance* of it ([`pipe_server`]), a client opens
//! the name ([`pipe_client`]) and has the other end of that instance.
//! Each instance serves one client at a time, and goes through these
//! states, as measured:
//!
//! - **New**, it takes a client at once, also before the server waits
//!   for one: `Operation::connect_pipe` then answers `Ok(false)`, a
//!   client is there, and starts nothing.
//! - **Waiting** (`Operation::connect_pipe` answered `Ok(true)`): the
//!   operation completes when a client opens the pipe.
//! - **Connected**: read and written like any pipe, by operations or by
//!   the functions of [`io`](crate::io). Another client finds the pipe
//!   busy ([`ResourceBusy`](ErrorKind::ResourceBusy); [`wait_pipe`]
//!   waits for an instance), and waiting for a client again answers
//!   `Ok(false)`.
//! - **Left by its client**: reads tell the end of the stream, and
//!   waiting for another client fails
//!   ([`BrokenPipe`](ErrorKind::BrokenPipe)) until the server has ended
//!   the connection on its side: [`disconnect_pipe`].
//! - **Disconnected**: it takes no client (the pipe is busy to them)
//!   until the server waits for one again. A client that still has the
//!   other end finds it not connected.
//!
//! A server that talks to several clients at once keeps one instance
//! waiting, and creates another when that one gets its client.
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
//! [`InvalidInput`](ErrorKind::InvalidInput), and an `Operation` must
//! say where it reads or writes. A pipe has none to say.

use core::fmt;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use core::time::Duration;

use crate::fs::OpenOptions;
use crate::macros::flags;
use crate::net::AsSocket;
use crate::sys::io::OverlappedEntry;
use crate::sys::net as sys_net;
use crate::sys::overlapped as sys;
use crate::time::Timestamp;
use crate::{AsHandle, AsPath, BorrowedHandle, ErrorKind, OwnedHandle, Result};

/// Opens a file as [`fs::open`](crate::fs::open) does, for overlapped
/// operation (`FILE_FLAG_OVERLAPPED`): what an `Operation` and a
/// [`CompletionPort`] need.
///
/// The handle has no position, and every read or write says its offset:
/// see the [module documentation](self#the-synchronous-functions-on-these-handles).
///
/// The file goes through the system's cache, as every file oscall opens
/// does, and on such a file **the system does a read or a write inside
/// the call that starts it**: a write of 256 MB took its 0.7 to 1 s in
/// `Operation::write` and was complete when it returned, and no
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

    /// The number of the operation (`Operation::id`: the address of its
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
    /// `event::Poller` the socket is registered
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

/// Opens a file as [`open`] does, for overlapped operation **without the
/// system's cache** (`FILE_FLAG_NO_BUFFERING`): the one kind of file whose
/// reads and writes the system really does later. See the
/// [module documentation](self#files-without-the-cache) for what was
/// measured of that.
///
/// The price is in what an operation may ask:
///
/// - its offset and its length are multiples of the size of a sector of
///   the volume ([`sector_size`]: 512 or 4096 bytes on the disks of
///   today). A read may come back short at the end of the file; a file
///   whose length is not such a multiple is written whole sectors and
///   then cut ([`fs::set_len`](crate::fs::set_len));
/// - its memory starts at an address that is a multiple of that size too,
///   which a `Vec<u8>` does not promise: whole pages do
///   ([`mem::map_anonymous`](crate::mem::map_anonymous)), given to
///   `Operation::read_kept`, `Operation::write_kept`,
///   `Operation::read_scatter` or `Operation::write_gather`.
///
/// What breaks a rule is refused when the operation is started
/// ([`InvalidInput`](ErrorKind::InvalidInput)). The synchronous functions
/// of [`io`](crate::io) work on the handle under the same rules.
pub fn open_unbuffered<P: AsPath + ?Sized>(path: &P, options: &OpenOptions) -> Result<OwnedHandle> {
    options.check()?;
    crate::sys::fs::open_with(
        path.as_path_bytes(),
        options,
        crate::sys::fs::FILE_FLAG_OVERLAPPED | crate::sys::fs::FILE_FLAG_NO_BUFFERING,
    )
}

/// The size in bytes of a sector of the volume the file of `handle` is
/// on: what the offsets, the lengths and the addresses of the operations
/// on a file opened by [`open_unbuffered`] are multiples of.
///
/// `NtQueryVolumeInformationFile`, as `GetDiskFreeSpaceW` does.
pub fn sector_size(handle: impl AsHandle) -> Result<usize> {
    crate::sys::fs::sector_size(handle.as_handle()).map(|size| size as usize)
}

flags! {
    /// What the system leaves out when an operation completes on a
    /// handle: see [`set_completion_modes`].
    pub struct CompletionModes: u32 {
        /// An operation that is complete when the call that starts it
        /// returns queues no completion to the port of the handle
        /// (`FILE_SKIP_COMPLETION_PORT_ON_SUCCESS`): its outcome is
        /// there at once, and `Operation::completed_at_start` says so.
        const SKIP_PORT_ON_SUCCESS = 1;
        /// The handle itself is not signalled when an operation
        /// completes on it (`FILE_SKIP_SET_EVENT_ON_HANDLE`), which
        /// saves the system a little for every operation. An
        /// `Operation` has an event of its own and loses nothing.
        const SKIP_EVENT_ON_HANDLE = 2;
    }
}

/// Sets what the system leaves out when an operation completes on
/// `handle`, **for as long as the handle lives**: a mode that was set
/// cannot be cleared, and setting others adds to it.
///
/// With [`SKIP_PORT_ON_SUCCESS`](CompletionModes::SKIP_PORT_ON_SUCCESS) a
/// program that waits on a port must look at every operation it starts:
/// one that completed at once is told by nothing but
/// `Operation::completed_at_start`, and its outcome is there to take. See
/// the [module documentation](self#operations-that-are-over-at-once).
///
/// With [`SKIP_EVENT_ON_HANDLE`](CompletionModes::SKIP_EVENT_ON_HANDLE)
/// the synchronous functions of [`io`](crate::io) still work on the
/// handle, and learn that an operation of theirs that had to wait is over
/// by looking at intervals, of a millisecond to twenty, rather than by
/// being told: a read that waited 100 ms for its data returned 0.2 to
/// 27 ms after it (measured).
///
/// Fails with [`InvalidInput`](ErrorKind::InvalidInput) for a handle that
/// is not open for overlapped operation.
///
/// `SetFileCompletionNotificationModes`.
pub fn set_completion_modes(handle: impl AsHandle, modes: CompletionModes) -> Result<()> {
    sys::set_completion_modes(handle.as_handle().as_raw(), modes.bits() as u8)
}

/// [`set_completion_modes`] for a socket.
pub fn set_socket_completion_modes(socket: impl AsSocket, modes: CompletionModes) -> Result<()> {
    let socket = socket.as_socket().as_raw();
    sys::set_completion_modes(socket as *mut _, modes.bits() as u8)
}

/// How a named pipe is created or opened: see [`pipe_server`] and
/// [`pipe_client`].
///
/// ```
/// use oscall::io::windows::PipeOptions;
///
/// // Both ways, in whole messages, and the first of its name.
/// const OPTIONS: PipeOptions = PipeOptions::new()
///     .read(true)
///     .write(true)
///     .message(true)
///     .first_instance(true);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PipeOptions {
    read: bool,
    write: bool,
    message: bool,
    first: bool,
    remote: bool,
    instances: u8,
    buffer: u32,
    impersonation: bool,
}

impl PipeOptions {
    /// Options that open nothing yet: at least one of
    /// [`read`](Self::read) and [`write`](Self::write) must be set.
    #[inline]
    pub const fn new() -> Self {
        Self {
            read: false,
            write: false,
            message: false,
            first: false,
            remote: false,
            instances: 0,
            buffer: 64 * 1024,
            impersonation: false,
        }
    }

    /// Whether this end reads from the pipe. For a server that is the
    /// direction of every instance of the pipe (`PIPE_ACCESS_INBOUND`):
    /// a client opens the other one, or both for a pipe that goes both
    /// ways.
    #[inline]
    pub const fn read(mut self, read: bool) -> Self {
        self.read = read;
        self
    }

    /// Whether this end writes to the pipe (`PIPE_ACCESS_OUTBOUND` for a
    /// server).
    #[inline]
    pub const fn write(mut self, write: bool) -> Self {
        self.write = write;
        self
    }

    /// Whether the pipe carries messages rather than a stream of bytes:
    /// each write is one message, and a read takes one message, or the
    /// start of it if the buffer is shorter, the rest being for the next
    /// read. Without it a pipe is a stream, like any other.
    ///
    /// For a server, `PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE`, which
    /// every instance of the pipe must agree on. A client that reads
    /// sets its own end to read whole messages
    /// (`SetNamedPipeHandleState`), which the pipe must have been created
    /// to carry ([`InvalidInput`](ErrorKind::InvalidInput) otherwise).
    #[inline]
    pub const fn message(mut self, message: bool) -> Self {
        self.message = message;
        self
    }

    /// For a server: fail with
    /// [`PermissionDenied`](ErrorKind::PermissionDenied) if the pipe
    /// exists already (`FILE_FLAG_FIRST_PIPE_INSTANCE`). A server that
    /// creates its pipe asks for this, so as not to become one more
    /// instance of a pipe somebody else made under its name.
    #[inline]
    pub const fn first_instance(mut self, first: bool) -> Self {
        self.first = first;
        self
    }

    /// For a server: how many instances the pipe may have at a time, from
    /// 1 to 254, or 0 for as many as the system has room for, which is
    /// the default. Every instance must say the same. Creating one more
    /// fails with [`ResourceBusy`](ErrorKind::ResourceBusy)
    /// (`ERROR_PIPE_BUSY`).
    #[inline]
    pub const fn instances(mut self, instances: u8) -> Self {
        self.instances = instances;
        self
    }

    /// For a server: whether clients on other machines may connect.
    /// Unless this is set they are refused
    /// (`PIPE_REJECT_REMOTE_CLIENTS`).
    #[inline]
    pub const fn accept_remote(mut self, remote: bool) -> Self {
        self.remote = remote;
        self
    }

    /// For a server: the size in bytes the system is asked to give the
    /// buffers of the instance, in each direction; 64 KiB by default. A
    /// write of more than fits waits for the reader.
    #[inline]
    pub const fn buffer_size(mut self, bytes: u32) -> Self {
        self.buffer = bytes;
        self
    }

    /// For a client: whether the server may act as it
    /// ([`impersonate_pipe_client`]) and use what it may use, its files
    /// and the rest (`SECURITY_IMPERSONATION`). Without it, the server
    /// may learn who the client is, and act as it in nothing
    /// (`SECURITY_IDENTIFICATION`).
    #[inline]
    pub const fn impersonation(mut self, allow: bool) -> Self {
        self.impersonation = allow;
        self
    }

    fn settings(&self) -> Result<sys::PipeSettings> {
        if !(self.read || self.write) {
            return Err(ErrorKind::InvalidInput.into());
        }
        Ok(sys::PipeSettings {
            read: self.read,
            write: self.write,
            message: self.message,
            first: self.first,
            remote: self.remote,
            instances: self.instances,
            buffer: self.buffer,
            impersonation: self.impersonation,
        })
    }
}

impl Default for PipeOptions {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

/// Creates an instance of the named pipe `name`, the first or one more,
/// and returns the server's end of it, open for overlapped operation and
/// private to the process.
///
/// `name` is the whole name, `\\.\pipe\` and what the program chose: up
/// to 256 characters in all, without a backslash after the prefix. Pipes
/// live in a namespace of their own, not in a directory, and a pipe is
/// gone when the last handle of its last instance is closed.
///
/// An instance serves one client at a time: it waits for one
/// (`Operation::connect_pipe`), is read and written like any pipe, and is
/// made ready for the next ([`disconnect_pipe`]) or closed. A server that
/// talks to several clients at once creates an instance for each.
///
/// The pipe has the access list the system gives by default: by
/// Microsoft's documentation, its creator, the administrators and the
/// system may do everything, and everyone may read from it.
/// [`pipe_server_with_security`] gives it another.
///
/// Fails with [`InvalidInput`](ErrorKind::InvalidInput) for options that
/// neither read nor write. `CreateNamedPipeW`.
pub fn pipe_server<P: AsPath + ?Sized>(name: &P, options: &PipeOptions) -> Result<OwnedHandle> {
    let settings = options.settings()?;
    crate::path::with_wide(name.as_path_bytes(), |name| {
        // SAFETY: no security descriptor is the default one.
        unsafe { sys::pipe_server(name, settings, core::ptr::null_mut()) }
    })
}

/// [`pipe_server`], with the owner and the access list of `security`
/// rather than the default ones: who may open the pipe, and for what.
///
/// What the first instance of a pipe was given is the pipe's: the
/// instances made after it must be allowed by it (to create an instance
/// is a right, `FILE_CREATE_PIPE_INSTANCE`, which the creator of the
/// first holds unless the list denies it), and what they are given
/// themselves is not looked at. A client that the list does not allow is
/// refused ([`PermissionDenied`](ErrorKind::PermissionDenied)).
///
/// ```no_run
/// # fn main() -> oscall::Result<()> {
/// use oscall::io::windows::{self, PipeOptions, SecurityDescriptor};
///
/// // Everything for the system and the administrators, reading and
/// // writing for the users who are logged on interactively.
/// let security = SecurityDescriptor::from_sddl("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)")?;
/// let options = PipeOptions::new().read(true).write(true).first_instance(true);
/// let server = windows::pipe_server_with_security(r"\\.\pipe\example", &options, &security)?;
/// # Ok(())
/// # }
/// ```
///
/// `CreateNamedPipeW`, with `SECURITY_ATTRIBUTES`.
pub fn pipe_server_with_security<P: AsPath + ?Sized>(
    name: &P,
    options: &PipeOptions,
    security: &SecurityDescriptor,
) -> Result<OwnedHandle> {
    let settings = options.settings()?;
    crate::path::with_wide(name.as_path_bytes(), |name| {
        // SAFETY: the descriptor is one the system made, and lives until
        // `security` is dropped.
        unsafe { sys::pipe_server(name, settings, security.0.as_ptr()) }
    })
}

/// A security descriptor: an owner, a group and access lists, as the
/// system keeps them, to give what is created ([`pipe_server_with_security`]).
///
/// It is made from its form in text, the Security Descriptor Definition
/// Language of Windows (SDDL): `D:` and the entries of the access list,
/// each `(A;;rights;;;who)` to allow or `(D;;rights;;;who)` to deny, the
/// rights as `GA` (all), `GR`, `GW`, `GX`, and who as an abbreviation
/// (`WD` everyone, `SY` the system, `BA` the administrators, `AU` the
/// users who have logged on, `OW` the owner) or a SID (`S-1-5-...`).
/// `P` after `D:` keeps the list from inheriting entries. Microsoft's
/// documentation has the whole of it. Or it is built from typed entries
/// ([`from_entries`](Self::from_entries), and with an owner and a group
/// [`from_parts`](Self::from_parts): [`AccessEntry`], [`Sid`],
/// [`AccessRights`], [`Inheritance`]), with no text in between. What is
/// built so has no system list (`S:`, auditing and labels of integrity)
/// and no entries with conditions (`XA`, `XD`...): SDDL has them.
///
/// Its address is there for a call oscall does not make
/// ([`as_raw`](Self::as_raw)): creating a directory or a key of the
/// registry with it, whose entries are then inherited as their
/// [`Inheritance`] says.
///
/// It is the system's memory, freed when this is dropped (`LocalFree`).
pub struct SecurityDescriptor(core::ptr::NonNull<core::ffi::c_void>);

// SAFETY: the descriptor is memory of the process that nothing changes:
// the system reads it.
unsafe impl Send for SecurityDescriptor {}
// SAFETY: as above.
unsafe impl Sync for SecurityDescriptor {}

impl SecurityDescriptor {
    /// The descriptor `sddl` describes.
    ///
    /// Fails with [`InvalidInput`](ErrorKind::InvalidInput) for a text
    /// with a NUL, and with what the system says of one it cannot read
    /// (`ERROR_INVALID_PARAMETER`, or a code of its own such as
    /// `ERROR_INVALID_ACL`, 1336, or `ERROR_NONE_MAPPED`, 1332, for a
    /// name of no account).
    ///
    /// `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
    pub fn from_sddl(sddl: &str) -> Result<Self> {
        let descriptor = crate::path::with_wide(sddl.as_bytes(), sys::security_from_sddl)?;
        core::ptr::NonNull::new(descriptor)
            .map(Self)
            .ok_or_else(|| ErrorKind::InvalidInput.into())
    }

    /// The descriptor of an access list made of `entries`, built by
    /// oscall rather than read from text: each entry allows or denies
    /// rights to an account or a group ([`Sid`]). The list is protected
    /// from the entries of a parent (as `P` in SDDL), and the descriptor
    /// has no owner and no group, which the system then takes from the
    /// creator.
    ///
    /// ```no_run
    /// # fn main() -> oscall::Result<()> {
    /// use oscall::io::windows::{AccessEntry, AccessRights, SecurityDescriptor, Sid};
    ///
    /// // Everything for the system, the administrators and this user,
    /// // reading for everyone else.
    /// let security = SecurityDescriptor::from_entries(&[
    ///     AccessEntry::allow(Sid::local_system(), AccessRights::GENERIC_ALL),
    ///     AccessEntry::allow(Sid::administrators(), AccessRights::GENERIC_ALL),
    ///     AccessEntry::allow(Sid::current_user()?, AccessRights::GENERIC_ALL),
    ///     AccessEntry::allow(Sid::everyone(), AccessRights::GENERIC_READ),
    /// ])?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// The system checks the entries in their order, and the first that
    /// allows or denies a right decides it: the denials are put first
    /// (the order Windows calls canonical), each kind in the order given.
    /// An empty list allows nothing to anyone, which is not the same as
    /// no list at all.
    ///
    /// Fails with [`InvalidInput`](ErrorKind::InvalidInput) for a list
    /// of more than 64 KiB (a thousand entries, or so).
    ///
    /// The descriptor is self-relative (`SECURITY_DESCRIPTOR_RELATIVE`,
    /// the list after it) and is checked by the system
    /// (`IsValidSecurityDescriptor`).
    pub fn from_entries(entries: &[AccessEntry]) -> Result<Self> {
        Self::from_parts(None, None, entries)
    }

    /// The descriptor of an access list made of `entries`, as
    /// [`from_entries`](Self::from_entries) makes it, with `owner` for
    /// its owner and `group` for its primary group; `None` leaves either
    /// to the system, which takes it from the creator.
    ///
    /// ```no_run
    /// # fn main() -> oscall::Result<()> {
    /// use oscall::io::windows::{AccessEntry, AccessRights, Inheritance, SecurityDescriptor, Sid};
    ///
    /// // Owned by this user; everything for the user and the system, and
    /// // for what is created inside (a directory created with it, say),
    /// // reading for everyone, but only inside.
    /// let me = Sid::current_user()?;
    /// let inherited = Inheritance::OBJECT | Inheritance::CONTAINER;
    /// let security = SecurityDescriptor::from_parts(
    ///     Some(&me),
    ///     None,
    ///     &[
    ///         AccessEntry::allow(me, AccessRights::GENERIC_ALL).inheritance(inherited),
    ///         AccessEntry::allow(Sid::local_system(), AccessRights::GENERIC_ALL)
    ///             .inheritance(inherited),
    ///         AccessEntry::allow(Sid::everyone(), AccessRights::GENERIC_READ)
    ///             .inheritance(inherited | Inheritance::INHERIT_ONLY),
    ///     ],
    /// )?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// The system decides what owner it lets an object be given: by
    /// Microsoft's documentation, the user of the creator, or a group of
    /// its token that may own (the administrators, for an administrator
    /// whose token is elevated), unless it holds `SeRestorePrivilege`;
    /// another fails the creation, not this (`ERROR_INVALID_OWNER`, 1307).
    ///
    /// Fails as `from_entries` does.
    pub fn from_parts(
        owner: Option<&Sid>,
        group: Option<&Sid>,
        entries: &[AccessEntry],
    ) -> Result<Self> {
        let list_len = entries.iter().try_fold(ACL_HEADER, |len: usize, entry| {
            len.checked_add(ACE_HEADER + entry.sid.len as usize)
        });
        let list_len = list_len
            .filter(|&len| len <= u16::MAX as usize && entries.len() <= u16::MAX as usize)
            .ok_or(ErrorKind::InvalidInput)?;
        // The owner and the group after the header, then the list: a SID
        // is a multiple of four bytes, which keeps the list aligned.
        let owner = owner.map_or(&[][..], Sid::as_bytes);
        let group = group.map_or(&[][..], Sid::as_bytes);
        let owner_at = DESCRIPTOR_LEN;
        let group_at = owner_at + owner.len();
        let list_at = group_at + group.len();
        let len = list_at + list_len;
        let memory = sys::local_alloc(len)?;
        // SAFETY: the memory is `len` bytes, zeroed, and this function's.
        let bytes = unsafe { core::slice::from_raw_parts_mut(memory.cast::<u8>(), len) };
        bytes[0] = SECURITY_DESCRIPTOR_REVISION;
        let control = SE_DACL_PRESENT | SE_DACL_PROTECTED | SE_SELF_RELATIVE;
        bytes[2..4].copy_from_slice(&control.to_le_bytes());
        for (offset, at, sid) in [
            (OWNER_OFFSET, owner_at, owner),
            (GROUP_OFFSET, group_at, group),
        ] {
            if !sid.is_empty() {
                bytes[offset..offset + 4].copy_from_slice(&(at as u32).to_le_bytes());
                bytes[at..at + sid.len()].copy_from_slice(sid);
            }
        }
        bytes[DACL_OFFSET..DACL_OFFSET + 4].copy_from_slice(&(list_at as u32).to_le_bytes());
        let list = &mut bytes[list_at..];
        list[0] = ACL_REVISION;
        list[2..4].copy_from_slice(&(list_len as u16).to_le_bytes());
        list[4..6].copy_from_slice(&(entries.len() as u16).to_le_bytes());
        let mut at = ACL_HEADER;
        let denials = entries.iter().filter(|entry| !entry.allow);
        let allowances = entries.iter().filter(|entry| entry.allow);
        for entry in denials.chain(allowances) {
            let sid = entry.sid.as_bytes();
            let ace_len = ACE_HEADER + sid.len();
            let ace = &mut list[at..at + ace_len];
            ace[0] = if entry.allow {
                ACCESS_ALLOWED_ACE_TYPE
            } else {
                ACCESS_DENIED_ACE_TYPE
            };
            ace[1] = entry.inheritance.bits();
            ace[2..4].copy_from_slice(&(ace_len as u16).to_le_bytes());
            ace[4..8].copy_from_slice(&entry.rights.0.to_le_bytes());
            ace[ACE_HEADER..].copy_from_slice(sid);
            at += ace_len;
        }
        let descriptor = Self(core::ptr::NonNull::new(memory).ok_or(ErrorKind::OutOfMemory)?);
        // SAFETY: the descriptor has as many bytes as it says.
        if !unsafe { sys::is_valid_security_descriptor(memory) } {
            return Err(ErrorKind::InvalidInput.into());
        }
        Ok(descriptor)
    }

    /// The descriptor as the system has it, self-relative, for a call
    /// oscall does not make (`SECURITY_ATTRIBUTES` of `CreateDirectoryW`,
    /// `RegCreateKeyExW`...). It is valid for as long as `self` is, and
    /// the system only reads it.
    #[inline]
    pub fn as_raw(&self) -> *mut core::ffi::c_void {
        self.0.as_ptr()
    }
}

/// `SECURITY_DESCRIPTOR_RELATIVE`: the revision, a byte of nothing, the
/// control, and the offsets of the owner, the group, the system list and
/// the access list; the same 20 bytes in 32- and 64-bit code.
#[repr(C)]
struct DescriptorRelative {
    revision: u8,
    sbz1: u8,
    control: u16,
    owner: u32,
    group: u32,
    sacl: u32,
    dacl: u32,
}

/// `ACL`, the header of a list: the revision, a byte of nothing, the
/// size of the list, the count of its entries and two bytes of nothing.
#[repr(C)]
struct AclHeader {
    revision: u8,
    sbz1: u8,
    size: u16,
    count: u16,
    sbz2: u16,
}

/// `ACCESS_ALLOWED_ACE` and `ACCESS_DENIED_ACE`, but for the SID that
/// follows: `ACE_HEADER` (the type, the flags, the size) and the mask.
#[repr(C)]
struct AceHeader {
    kind: u8,
    flags: u8,
    size: u16,
    mask: u32,
}

const DESCRIPTOR_LEN: usize = size_of::<DescriptorRelative>();
const DACL_OFFSET: usize = core::mem::offset_of!(DescriptorRelative, dacl);
const OWNER_OFFSET: usize = core::mem::offset_of!(DescriptorRelative, owner);
const GROUP_OFFSET: usize = core::mem::offset_of!(DescriptorRelative, group);
const ACL_HEADER: usize = size_of::<AclHeader>();
const ACE_HEADER: usize = size_of::<AceHeader>();

const _: () = {
    assert!(DESCRIPTOR_LEN == 20 && DACL_OFFSET == 16);
    assert!(OWNER_OFFSET == 4 && GROUP_OFFSET == 8);
    assert!(core::mem::offset_of!(DescriptorRelative, control) == 2);
    assert!(ACL_HEADER == 8 && core::mem::offset_of!(AclHeader, count) == 4);
    assert!(ACE_HEADER == 8 && core::mem::offset_of!(AceHeader, mask) == 4);
};

const SECURITY_DESCRIPTOR_REVISION: u8 = 1;
const ACL_REVISION: u8 = 2;
const SE_DACL_PRESENT: u16 = 0x0004;
const SE_DACL_PROTECTED: u16 = 0x1000;
const SE_SELF_RELATIVE: u16 = 0x8000;
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const ACCESS_DENIED_ACE_TYPE: u8 = 1;

/// The identifier of an account or a group (a SID), as an
/// [`AccessEntry`] names it: one of the well-known ones, the user of the
/// process, or any other from its text (`S-1-5-21-...`).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Sid {
    bytes: [u8; sys::MAX_SID],
    len: u8,
}

impl Sid {
    /// The SID of `authority` and `sub_authorities` (at most 15 of them).
    const fn of(authority: u64, sub_authorities: &[u32]) -> Self {
        let mut bytes = [0; sys::MAX_SID];
        bytes[0] = 1;
        bytes[1] = sub_authorities.len() as u8;
        let authority = authority.to_be_bytes();
        let mut i = 0;
        while i < 6 {
            bytes[2 + i] = authority[2 + i];
            i += 1;
        }
        let mut i = 0;
        while i < sub_authorities.len() {
            let sub = sub_authorities[i].to_le_bytes();
            let mut j = 0;
            while j < 4 {
                bytes[8 + 4 * i + j] = sub[j];
                j += 1;
            }
            i += 1;
        }
        Self {
            bytes,
            len: (8 + 4 * sub_authorities.len()) as u8,
        }
    }

    /// Everyone (`S-1-1-0`, `WD` in SDDL).
    pub const fn everyone() -> Self {
        Self::of(1, &[0])
    }

    /// The system's own account (`S-1-5-18`, `SY`).
    pub const fn local_system() -> Self {
        Self::of(5, &[18])
    }

    /// The administrators of the machine (`S-1-5-32-544`, `BA`).
    pub const fn administrators() -> Self {
        Self::of(5, &[32, 544])
    }

    /// The users of the machine (`S-1-5-32-545`, `BU`).
    pub const fn users() -> Self {
        Self::of(5, &[32, 545])
    }

    /// Every user who has logged on (`S-1-5-11`, `AU`).
    pub const fn authenticated_users() -> Self {
        Self::of(5, &[11])
    }

    /// The users logged on at the machine itself (`S-1-5-4`, `IU`).
    pub const fn interactive() -> Self {
        Self::of(5, &[4])
    }

    /// The user the process runs as, from its access token
    /// (`GetTokenInformation`, `TokenUser`).
    pub fn current_user() -> Result<Self> {
        let mut bytes = [0; sys::MAX_SID];
        let len = sys::current_user_sid(&mut bytes)?;
        Ok(Self {
            bytes,
            len: len as u8,
        })
    }

    /// The SID of its text, `S-1-` and the authority and the
    /// sub-authorities in decimal, separated by `-` (the authority may be
    /// hexadecimal, `0x` and twelve digits, as the system writes one of
    /// 2<sup>32</sup> or more). The abbreviations of SDDL (`BA`...) are
    /// not taken.
    ///
    /// Fails with [`InvalidInput`](ErrorKind::InvalidInput) for anything
    /// else, and for more than 15 sub-authorities.
    pub fn parse(text: &str) -> Result<Self> {
        let invalid = || crate::Error::from(ErrorKind::InvalidInput);
        let rest = text
            .strip_prefix("S-1-")
            .or_else(|| text.strip_prefix("s-1-"))
            .ok_or_else(invalid)?;
        let mut parts = rest.split('-');
        let authority = parts.next().ok_or_else(invalid)?;
        let authority = match authority
            .strip_prefix("0x")
            .or_else(|| authority.strip_prefix("0X"))
        {
            Some(hex) if hex.len() == 12 => u64::from_str_radix(hex, 16),
            Some(_) => return Err(invalid()),
            None => authority.parse::<u32>().map(u64::from),
        }
        .map_err(|_| invalid())?;
        let mut subs = [0u32; 15];
        let mut count = 0;
        for part in parts {
            let slot = subs.get_mut(count).ok_or_else(invalid)?;
            if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(invalid());
            }
            *slot = part.parse().map_err(|_| invalid())?;
            count += 1;
        }
        Ok(Self::of(authority, &subs[..count]))
    }

    /// The SID as the system has it: a revision, the count of the
    /// sub-authorities, the authority (six bytes, big-endian) and the
    /// sub-authorities (little-endian).
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len as usize]
    }
}

impl fmt::Display for Sid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut authority = [0; 8];
        authority[2..].copy_from_slice(&self.bytes[2..8]);
        let authority = u64::from_be_bytes(authority);
        if authority >> 32 == 0 {
            write!(f, "S-1-{authority}")?;
        } else {
            write!(f, "S-1-0x{authority:012X}")?;
        }
        for sub in self.bytes[8..self.len as usize].as_chunks::<4>().0 {
            write!(f, "-{}", u32::from_le_bytes(*sub))?;
        }
        Ok(())
    }
}

impl fmt::Debug for Sid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Sid({self})")
    }
}

impl core::str::FromStr for Sid {
    type Err = crate::Error;

    #[inline]
    fn from_str(text: &str) -> Result<Self> {
        Self::parse(text)
    }
}

flags! {
    /// What an [`AccessEntry`] allows or denies: the generic rights, which
    /// each kind of object maps to its own, and the standard ones, which
    /// every object has. [`from_mask`](Self::from_mask) takes the rights
    /// of a kind of object (`FILE_READ_DATA`...).
    pub struct AccessRights: u32 {
        /// Reading (`GENERIC_READ`, `GR` in SDDL).
        const GENERIC_READ = 0x8000_0000;
        /// Writing (`GENERIC_WRITE`, `GW`).
        const GENERIC_WRITE = 0x4000_0000;
        /// Executing (`GENERIC_EXECUTE`, `GX`).
        const GENERIC_EXECUTE = 0x2000_0000;
        /// Everything (`GENERIC_ALL`, `GA`).
        const GENERIC_ALL = 0x1000_0000;
        /// Deleting the object (`DELETE`, `SD`).
        const DELETE = 0x0001_0000;
        /// Reading its security descriptor, but for the system list
        /// (`READ_CONTROL`, `RC`).
        const READ_CONTROL = 0x0002_0000;
        /// Changing its access list (`WRITE_DAC`, `WD`).
        const WRITE_DAC = 0x0004_0000;
        /// Changing its owner (`WRITE_OWNER`, `WO`).
        const WRITE_OWNER = 0x0008_0000;
        /// Waiting on it (`SYNCHRONIZE`).
        const SYNCHRONIZE = 0x0010_0000;
    }
}

impl AccessRights {
    /// The rights of the mask `mask`, as the system has them: the flags
    /// above and the specific rights of a kind of object, in the low 16
    /// bits.
    #[inline]
    pub const fn from_mask(mask: u32) -> Self {
        Self(mask)
    }

    /// The rights as a mask.
    #[inline]
    pub const fn mask(self) -> u32 {
        self.0
    }
}

flags! {
    /// How an [`AccessEntry`] passes to what is created inside the object
    /// it protects (the files and directories of a directory, the keys of
    /// a key of the registry): the flags of its header (`AceFlags`).
    /// Without any, it protects the object alone. An object that is no
    /// container, as a pipe, has no use for them.
    pub struct Inheritance: u8 {
        /// The entry passes to the objects created inside that are not
        /// containers, files (`OBJECT_INHERIT_ACE`, `OI` in SDDL).
        const OBJECT = 0x01;
        /// The entry passes to the containers created inside,
        /// directories (`CONTAINER_INHERIT_ACE`, `CI`).
        const CONTAINER = 0x02;
        /// The entry passes to the objects created directly inside, and
        /// no further: what they have of it does not pass on
        /// (`NO_PROPAGATE_INHERIT_ACE`, `NP`).
        const NO_PROPAGATE = 0x04;
        /// The entry does not protect the object itself, only what
        /// inherits it (`INHERIT_ONLY_ACE`, `IO`).
        const INHERIT_ONLY = 0x08;
    }
}

/// An entry of an access list: rights that one account or group is
/// allowed, or denied, and how it is inherited. See
/// [`SecurityDescriptor::from_entries`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AccessEntry {
    allow: bool,
    sid: Sid,
    rights: AccessRights,
    inheritance: Inheritance,
}

impl AccessEntry {
    /// `rights` allowed to `sid` (`ACCESS_ALLOWED_ACE`, `A` in SDDL).
    #[inline]
    pub const fn allow(sid: Sid, rights: AccessRights) -> Self {
        Self {
            allow: true,
            sid,
            rights,
            inheritance: Inheritance::empty(),
        }
    }

    /// `rights` denied to `sid` (`ACCESS_DENIED_ACE`, `D` in SDDL).
    #[inline]
    pub const fn deny(sid: Sid, rights: AccessRights) -> Self {
        Self {
            allow: false,
            sid,
            rights,
            inheritance: Inheritance::empty(),
        }
    }

    /// The entry, inherited as `inheritance` says (in place of what it
    /// had).
    #[inline]
    pub const fn inheritance(mut self, inheritance: Inheritance) -> Self {
        self.inheritance = inheritance;
        self
    }
}

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        // SAFETY: the memory was allocated by the system, to be freed so,
        // and nothing refers to it any more.
        unsafe { sys::local_free(self.0.as_ptr()) }
    }
}

impl fmt::Debug for SecurityDescriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SecurityDescriptor").field(&self.0).finish()
    }
}

/// The calling thread acting as the client of a named pipe: see
/// [`impersonate_pipe_client`]. Dropped, it makes the thread act as its
/// process again (`RevertToSelf`). **If the system fails to, the process
/// is aborted** ([`process::abort`](crate::process::abort)): the thread
/// would go on with the client's identity and rights, and Microsoft's
/// documentation has the process end rather than go on. To be told of
/// the failure instead, end it with [`revert`](Self::revert).
///
/// It belongs to the thread, and can be neither sent to another nor
/// shared with one. One is enough: the system keeps no stack of them, and
/// the first that is dropped ends what every other started.
#[must_use = "the thread acts as the client until this is dropped"]
pub struct Impersonation {
    /// Not `Send`, not `Sync`.
    _thread: core::marker::PhantomData<*const ()>,
}

impl Impersonation {
    /// Makes the thread act as its process again, and says if the system
    /// failed to: then **the thread still acts as the client**, and
    /// Microsoft's documentation has the process end rather than go on,
    /// which is the caller's to do. Dropping does the same, and aborts
    /// the process when it fails.
    ///
    /// `RevertToSelf`.
    pub fn revert(self) -> Result<()> {
        // What dropping would do, but saying how it went.
        core::mem::forget(self);
        sys::revert_to_self()
    }
}

impl Drop for Impersonation {
    fn drop(&mut self) {
        if sys::revert_to_self().is_err() {
            // The thread still has the client's identity, and nothing to
            // tell: going on would run the rest of the program as the
            // client.
            crate::process::abort();
        }
    }
}

impl fmt::Debug for Impersonation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Impersonation").finish_non_exhaustive()
    }
}

/// Makes the calling thread act as the client of the named pipe of
/// `server`, a server's end: what the thread does from now on, until
/// the [`Impersonation`] is dropped, it does with the identity and the
/// rights of the client (its access token).
///
/// How far is the client's to say. A client of [`pipe_client`] lets the
/// server identify it and nothing more, unless it was opened with
/// [`PipeOptions::impersonation`]: this succeeds all the same, and what
/// the thread then asks of the system that checks access (opening a file)
/// fails with `ERROR_BAD_IMPERSONATION_LEVEL` (1346). And the system
/// only lets a process act fully as a client that is the same user, or
/// if it holds `SeImpersonatePrivilege` (which services do).
///
/// The identity is that of the last message read from the pipe: the
/// server must have read something first, or this fails with
/// `ERROR_CANNOT_IMPERSONATE` (1368).
///
/// `ImpersonateNamedPipeClient`.
pub fn impersonate_pipe_client(server: impl AsHandle) -> Result<Impersonation> {
    sys::impersonate_pipe_client(server.as_handle().as_raw())?;
    Ok(Impersonation {
        _thread: core::marker::PhantomData,
    })
}

/// The process of the client of the named pipe of `server`, a server's
/// end: the one that opened the pipe, which the system recorded.
///
/// `GetNamedPipeClientProcessId`.
pub fn pipe_client_process_id(server: impl AsHandle) -> Result<u32> {
    sys::pipe_peer(server.as_handle().as_raw(), sys::PipePeer::ClientProcess)
}

/// The session (of Terminal Services) of the client of the named pipe of
/// `server`. `GetNamedPipeClientSessionId`.
pub fn pipe_client_session_id(server: impl AsHandle) -> Result<u32> {
    sys::pipe_peer(server.as_handle().as_raw(), sys::PipePeer::ClientSession)
}

/// The process of the server of the named pipe of `client`, a client's
/// end: the one that created the instance it is connected to.
///
/// `GetNamedPipeServerProcessId`.
pub fn pipe_server_process_id(client: impl AsHandle) -> Result<u32> {
    sys::pipe_peer(client.as_handle().as_raw(), sys::PipePeer::ServerProcess)
}

/// The session of the server of the named pipe of `client`.
/// `GetNamedPipeServerSessionId`.
pub fn pipe_server_session_id(client: impl AsHandle) -> Result<u32> {
    sys::pipe_peer(client.as_handle().as_raw(), sys::PipePeer::ServerSession)
}

/// Opens the client's end of the named pipe `name`, for overlapped
/// operation and private to the process: it is connected when this
/// returns.
///
/// Fails with [`NotFound`](ErrorKind::NotFound) if there is no such pipe,
/// and with [`ResourceBusy`](ErrorKind::ResourceBusy) (`ERROR_PIPE_BUSY`)
/// if every instance of it has a client, or is not waiting for one:
/// [`wait_pipe`] waits until one is.
///
/// The server may learn who the client is and may not act in its name
/// (`SECURITY_IDENTIFICATION`), which is not what `CreateFileW` gives a
/// client by default, unless the options allow it
/// ([`PipeOptions::impersonation`]).
///
/// `CreateFileW`.
pub fn pipe_client<P: AsPath + ?Sized>(name: &P, options: &PipeOptions) -> Result<OwnedHandle> {
    let settings = options.settings()?;
    crate::path::with_wide(name.as_path_bytes(), |name| {
        sys::pipe_client(name, settings)
    })
}

/// Waits until an instance of the named pipe `name` waits for a client,
/// or `timeout` passes: whether one does. `None` waits for as long as it
/// takes.
///
/// It is a hint: another client may take the instance before
/// [`pipe_client`] is called, which then fails as before. Fails with
/// [`NotFound`](ErrorKind::NotFound) if there is no such pipe.
///
/// This blocks the calling thread, and counts in milliseconds: a timeout
/// of less than one is one. `timeout` is measured on the clock
/// [`Clock::Monotonic`](crate::time::Clock::Monotonic) reads, and never
/// ends early.
///
/// `WaitNamedPipeW`, called again for the time that is left when it gives
/// up before the timeout, which it does.
pub fn wait_pipe<P: AsPath + ?Sized>(name: &P, timeout: Option<Duration>) -> Result<bool> {
    crate::path::with_wide(name.as_path_bytes(), |name| sys::wait_pipe(name, timeout))
}

/// Ends the connection of the server's end `server` of a named pipe: its
/// client, if it still has the pipe open, finds it not connected
/// ([`NotConnected`](ErrorKind::NotConnected)), and what was written and
/// not read is lost.
///
/// The instance then takes no client, to whom the pipe is busy, until the
/// server waits for one again (`Operation::connect_pipe`): see the
/// [module documentation](self#named-pipes).
///
/// `DisconnectNamedPipe`.
pub fn disconnect_pipe(server: impl AsHandle) -> Result<()> {
    sys::disconnect_pipe(server.as_handle().as_raw())
}

flags! {
    /// Which changes a watch of a directory is told of: see
    /// `Operation::watch`.
    pub struct Watch: u32 {
        /// Files that are created, removed or renamed
        /// (`FILE_NOTIFY_CHANGE_FILE_NAME`).
        const FILE_NAMES = 0x1;
        /// Directories that are created, removed or renamed
        /// (`FILE_NOTIFY_CHANGE_DIR_NAME`).
        const DIR_NAMES = 0x2;
        /// Attributes that change (`FILE_NOTIFY_CHANGE_ATTRIBUTES`).
        const ATTRIBUTES = 0x4;
        /// Sizes that change, as the system comes to write them
        /// (`FILE_NOTIFY_CHANGE_SIZE`).
        const SIZE = 0x8;
        /// Times of last write that change
        /// (`FILE_NOTIFY_CHANGE_LAST_WRITE`).
        const LAST_WRITE = 0x10;
        /// Times of last access that change
        /// (`FILE_NOTIFY_CHANGE_LAST_ACCESS`).
        const LAST_ACCESS = 0x20;
        /// Times of creation that change
        /// (`FILE_NOTIFY_CHANGE_CREATION`).
        const CREATION = 0x40;
        /// Owners and access lists that change
        /// (`FILE_NOTIFY_CHANGE_SECURITY`).
        const SECURITY = 0x100;
    }
}

/// What happened to a file or a directory in a watched directory: see
/// [`Change`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ChangeKind {
    /// It was created, or moved into the directory.
    Added,
    /// It was removed, or moved out of the directory.
    Removed,
    /// Its data, its attributes or its times changed.
    Modified,
    /// It was renamed: this is the name it had. The name it has now
    /// follows.
    RenamedFrom,
    /// It was renamed: this is the name it has now.
    RenamedTo,
}

/// One change in a watched directory: see `Operation::changes`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Change<'a> {
    kind: ChangeKind,
    name: &'a [u16],
}

impl<'a> Change<'a> {
    /// What happened.
    #[inline]
    pub fn kind(&self) -> ChangeKind {
        self.kind
    }

    /// The name of what changed, relative to the watched directory, in
    /// the UTF-16 of the system and without a NUL: a path with
    /// backslashes for what is in a directory below.
    ///
    /// It may be the short name of a file (`LONGFI~1.TXT`) when the
    /// program that changed it used that.
    #[inline]
    pub fn name_wide(&self) -> &'a [u16] {
        self.name
    }

    /// [`name_wide`](Self::name_wide) as a path oscall takes: UTF-8, or
    /// WTF-8 for a name that is not valid UTF-16.
    #[cfg(feature = "alloc")]
    pub fn name(&self) -> alloc::vec::Vec<u8> {
        wide_name(self.name)
    }
}

/// A name of UTF-16, shown as a string.
struct WideName<'a>(&'a [u16]);

impl fmt::Debug for WideName<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("\"")?;
        for unit in char::decode_utf16(self.0.iter().copied()) {
            let unit = unit.unwrap_or(char::REPLACEMENT_CHARACTER);
            fmt::Display::fmt(&unit.escape_debug(), f)?;
        }
        f.write_str("\"")
    }
}

impl fmt::Debug for Change<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Change")
            .field("kind", &self.kind)
            .field("name", &WideName(self.name))
            .finish()
    }
}

/// The changes a watch of a directory was told of: an iterator of
/// [`Change`]s, in the order they happened. See `Operation::changes`.
#[derive(Clone, Debug)]
pub struct Changes<'a> {
    /// The records the system wrote, which are aligned as `u32`s.
    records: &'a [u32],
    /// Where the next record starts, in bytes; past the end when there is
    /// none.
    next: usize,
}

/// The fixed part of `FILE_NOTIFY_INFORMATION`: the offset of the next
/// record, the action and the length of the name in bytes.
const NOTIFY_HEADER: usize = 12;

impl<'a> Iterator for Changes<'a> {
    type Item = Change<'a>;

    fn next(&mut self) -> Option<Change<'a>> {
        loop {
            let bytes = self.records.len() * 4;
            let start = self.next;
            if !start.is_multiple_of(4) || start.checked_add(NOTIFY_HEADER)? > bytes {
                return None;
            }
            let [next, action, name_len] = self.records[start / 4..start / 4 + 3] else {
                return None;
            };
            let name_len = name_len as usize;
            let name_start = start + NOTIFY_HEADER;
            if !name_len.is_multiple_of(2) || name_start.checked_add(name_len)? > bytes {
                return None;
            }
            // The last record says so with an offset of zero.
            self.next = match next as usize {
                0 => usize::MAX,
                next => start.saturating_add(next),
            };
            // SAFETY: the range is within the records, as just checked,
            // and starts at a multiple of four bytes of memory that is
            // aligned as `u32`s: it is aligned for `u16`s, which have no
            // invalid value.
            let name = unsafe {
                let name = self.records.as_ptr().cast::<u8>().add(name_start);
                core::slice::from_raw_parts(name.cast::<u16>(), name_len / 2)
            };
            // What this version does not know of is passed over.
            let Some(kind) = change_kind(action) else {
                continue;
            };
            return Some(Change { kind, name });
        }
    }
}

/// The kind of change of an action of the system, or `None` for one this
/// version does not know of.
fn change_kind(action: u32) -> Option<ChangeKind> {
    Some(match action {
        1 => ChangeKind::Added,
        2 => ChangeKind::Removed,
        3 => ChangeKind::Modified,
        4 => ChangeKind::RenamedFrom,
        5 => ChangeKind::RenamedTo,
        _ => return None,
    })
}

/// A name of UTF-16 as a path oscall takes: UTF-8, or WTF-8.
#[cfg(feature = "alloc")]
fn wide_name(name: &[u16]) -> alloc::vec::Vec<u8> {
    let mut bytes = alloc::vec![0; name.len() * 3];
    let len = crate::path::wide_to_wtf8(name, &mut bytes).unwrap_or(0);
    bytes.truncate(len);
    bytes
}

/// The offsets of `FILE_NOTIFY_EXTENDED_INFORMATION`, the same in 32- and
/// 64-bit code: two `DWORD`s, six `LARGE_INTEGER`s, two `DWORD`s, two
/// `LARGE_INTEGER`s, the length of the name (a `DWORD`) and the name.
/// `FILE_NOTIFY_FULL_INFORMATION` is the same, but for the length of the
/// name, a `WORD`, followed by `FileNameFlags` and a reserved byte.
mod extended {
    pub(super) const ACTION: usize = 4;
    pub(super) const CREATION_TIME: usize = 8;
    pub(super) const LAST_WRITE_TIME: usize = 16;
    pub(super) const CHANGE_TIME: usize = 24;
    pub(super) const LAST_ACCESS_TIME: usize = 32;
    pub(super) const ALLOCATED: usize = 40;
    pub(super) const SIZE: usize = 48;
    pub(super) const ATTRIBUTES: usize = 56;
    pub(super) const REPARSE_TAG: usize = 60;
    pub(super) const FILE_ID: usize = 64;
    pub(super) const PARENT_ID: usize = 72;
    pub(super) const NAME_LEN: usize = 80;
    /// `FileNameFlags`, of a full record.
    pub(super) const NAME_FLAGS: usize = 82;
    pub(super) const NAME: usize = 84;

    /// `FILE_NOTIFY_FULL_INFORMATION` as `<winnt.h>` declares it, to check
    /// the offsets against (`LARGE_INTEGER` is aligned on eight bytes in
    /// 32-bit code too).
    #[repr(C)]
    struct Full {
        next: u32,
        action: u32,
        times: [i64; 4],
        allocated: i64,
        size: i64,
        attributes: u32,
        reparse_tag: u32,
        file_id: i64,
        parent_id: i64,
        name_len: u16,
        name_flags: u8,
        reserved: u8,
        name: [u16; 1],
    }

    const _: () = {
        use core::mem::offset_of;
        assert!(offset_of!(Full, action) == ACTION);
        assert!(offset_of!(Full, times) == CREATION_TIME);
        assert!(offset_of!(Full, times) + 8 == LAST_WRITE_TIME);
        assert!(offset_of!(Full, times) + 16 == CHANGE_TIME);
        assert!(offset_of!(Full, times) + 24 == LAST_ACCESS_TIME);
        assert!(offset_of!(Full, allocated) == ALLOCATED);
        assert!(offset_of!(Full, size) == SIZE);
        assert!(offset_of!(Full, attributes) == ATTRIBUTES);
        assert!(offset_of!(Full, reparse_tag) == REPARSE_TAG);
        assert!(offset_of!(Full, file_id) == FILE_ID);
        assert!(offset_of!(Full, parent_id) == PARENT_ID);
        assert!(offset_of!(Full, name_len) == NAME_LEN);
        assert!(offset_of!(Full, name_flags) == NAME_FLAGS);
        assert!(offset_of!(Full, name) == NAME);
        assert!(size_of::<Full>() == 88);
    };
}

/// The kind of the records of a watch.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Records {
    /// `FILE_NOTIFY_INFORMATION`.
    Plain,
    /// `FILE_NOTIFY_EXTENDED_INFORMATION`.
    Extended,
    /// `FILE_NOTIFY_FULL_INFORMATION`.
    Full,
}

/// Starts a watch of `directory` that writes records of the kind `kind`
/// into the `len` bytes at `records`: the status of the start, and the
/// kind of the records the system writes, which is the extended one for
/// full records where the system has none.
///
/// # Safety
///
/// As `sys::watch`: the structure and the records live, and nothing
/// else uses them, until the operation is complete.
unsafe fn start_watch(
    directory: crate::sys::RawHandle,
    overlapped: *mut crate::sys::io::Overlapped,
    records: *mut u64,
    len: u32,
    filter: Watch,
    subtree: bool,
    kind: Records,
) -> Result<(i32, Records)> {
    // SAFETY: the caller's contract.
    unsafe {
        match kind {
            Records::Plain => {
                let status = sys::watch(
                    directory,
                    overlapped,
                    records.cast(),
                    len,
                    filter.bits(),
                    subtree,
                );
                Ok((status, Records::Plain))
            }
            Records::Extended | Records::Full => {
                let full = kind == Records::Full;
                let (status, full) = sys::watch_extended(
                    directory,
                    overlapped,
                    records,
                    len,
                    filter.bits(),
                    subtree,
                    full,
                )?;
                Ok((
                    status,
                    if full {
                        Records::Full
                    } else {
                        Records::Extended
                    },
                ))
            }
        }
    }
}

impl<'a> Changes<'a> {
    /// The plain records in `records`.
    fn of(records: &'a [u64]) -> Self {
        // SAFETY: `u64`s are pairs of `u32`s, aligned for them.
        let records = unsafe {
            core::slice::from_raw_parts(records.as_ptr().cast::<u32>(), records.len() * 2)
        };
        Self { records, next: 0 }
    }
}

impl<'a> ExtendedChanges<'a> {
    /// The extended records, or the `full` ones, in `records`.
    fn of(records: &'a [u64], full: bool) -> Self {
        // SAFETY: `u64`s are bytes, which any value is.
        let records = unsafe {
            core::slice::from_raw_parts(records.as_ptr().cast::<u8>(), records.len() * 8)
        };
        Self {
            records,
            next: 0,
            full,
        }
    }
}

/// `FILE_ATTRIBUTE_REPARSE_POINT`.
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

/// One change in a directory watched with `Operation::watch_extended`,
/// with what the file system knew of the file when it happened: see
/// `Operation::extended_changes`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ExtendedChange<'a> {
    kind: ChangeKind,
    /// The fixed part of the record.
    record: &'a [u8],
    name: &'a [u16],
    /// Whether the record is a full one.
    full: bool,
}

impl<'a> ExtendedChange<'a> {
    fn u64_at(&self, at: usize) -> u64 {
        let mut bytes = [0; 8];
        bytes.copy_from_slice(&self.record[at..at + 8]);
        u64::from_ne_bytes(bytes)
    }

    /// A time of the record, `None` for zero.
    fn time_at(&self, at: usize) -> Option<Timestamp> {
        filetime(self.u64_at(at))
    }

    /// What happened.
    #[inline]
    pub fn kind(&self) -> ChangeKind {
        self.kind
    }

    /// The name of what changed, relative to the watched directory: see
    /// [`Change::name_wide`].
    #[inline]
    pub fn name_wide(&self) -> &'a [u16] {
        self.name
    }

    /// [`name_wide`](Self::name_wide) as a path oscall takes: UTF-8, or
    /// WTF-8 for a name that is not valid UTF-16.
    #[cfg(feature = "alloc")]
    pub fn name(&self) -> alloc::vec::Vec<u8> {
        wide_name(self.name)
    }

    /// The identifier of the file on its volume (`FileId`), which stays
    /// the same across renames.
    pub fn file_id(&self) -> u64 {
        self.u64_at(extended::FILE_ID)
    }

    /// The identifier of the directory the file is in (`ParentFileId`).
    pub fn parent_id(&self) -> u64 {
        self.u64_at(extended::PARENT_ID)
    }

    /// The size of the file in bytes (`FileSize`).
    pub fn size(&self) -> u64 {
        self.u64_at(extended::SIZE)
    }

    /// The space the file takes on its volume (`AllocatedLength`).
    pub fn allocated_size(&self) -> u64 {
        self.u64_at(extended::ALLOCATED)
    }

    /// The attributes of the file (`FileAttributes`): the system's
    /// `FILE_ATTRIBUTE_*` values.
    pub fn attributes(&self) -> u32 {
        read_u32(self.record, extended::ATTRIBUTES)
    }

    /// The tag of the reparse point the file is (`ReparsePointTag`), or
    /// `None` if it is none.
    pub fn reparse_tag(&self) -> Option<u32> {
        (self.attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
            .then(|| read_u32(self.record, extended::REPARSE_TAG))
    }

    /// When the file was created, or `None` if the system said nothing.
    pub fn created(&self) -> Option<Timestamp> {
        self.time_at(extended::CREATION_TIME)
    }

    /// When its data was last written (`LastModificationTime`).
    pub fn modified(&self) -> Option<Timestamp> {
        self.time_at(extended::LAST_WRITE_TIME)
    }

    /// When its data or its attributes last changed (`LastChangeTime`).
    pub fn changed(&self) -> Option<Timestamp> {
        self.time_at(extended::CHANGE_TIME)
    }

    /// When it was last read (`LastAccessTime`), as precisely as the
    /// volume records that.
    pub fn accessed(&self) -> Option<Timestamp> {
        self.time_at(extended::LAST_ACCESS_TIME)
    }

    /// Which name of the file the name is, in a full record
    /// (`FileNameFlags`): `FILE_NAME_FLAG_NTFS` (1) for the long name,
    /// `FILE_NAME_FLAG_DOS` (2) for the short one, `FILE_NAME_FLAG_BOTH`
    /// (3) for a name that is both, `FILE_NAME_FLAG_HARDLINK` (0) for a
    /// link of another name and `FILE_NAME_FLAGS_UNSPECIFIED` (0x80) when
    /// the file system does not say. `None` for a record that is not a
    /// full one: see `Operation::watch_full`.
    pub fn name_flags(&self) -> Option<u8> {
        self.full.then(|| self.record[extended::NAME_FLAGS])
    }
}

impl fmt::Debug for ExtendedChange<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExtendedChange")
            .field("kind", &self.kind)
            .field("name", &WideName(self.name))
            .field("file_id", &self.file_id())
            .field("parent_id", &self.parent_id())
            .field("size", &self.size())
            .field("attributes", &self.attributes())
            .field("name_flags", &self.name_flags())
            .finish_non_exhaustive()
    }
}

/// The changes a watch with extended records was told of: an iterator of
/// [`ExtendedChange`]s, in the order they happened. See
/// `Operation::extended_changes`.
#[derive(Clone, Debug)]
pub struct ExtendedChanges<'a> {
    /// The records the system wrote, which start aligned as `u64`s.
    records: &'a [u8],
    /// Where the next record starts; past the end when there is none.
    next: usize,
    /// Whether the records are full ones.
    full: bool,
}

impl<'a> Iterator for ExtendedChanges<'a> {
    type Item = ExtendedChange<'a>;

    fn next(&mut self) -> Option<ExtendedChange<'a>> {
        loop {
            let start = self.next;
            // The name is read in place: it has to be aligned as `u16`s,
            // which a record that starts at a multiple of four is.
            if !start.is_multiple_of(4) || start.checked_add(extended::NAME)? > self.records.len() {
                return None;
            }
            let record = &self.records[start..];
            let next = read_u32(record, 0) as usize;
            let action = read_u32(record, extended::ACTION);
            let name_len = read_u32(record, extended::NAME_LEN);
            // `FileNameLength` is a `WORD` in a full record.
            let name_len = if self.full {
                name_len as u16 as usize
            } else {
                name_len as usize
            };
            if !name_len.is_multiple_of(2) || extended::NAME.checked_add(name_len)? > record.len() {
                return None;
            }
            self.next = match next {
                0 => usize::MAX,
                next => start.saturating_add(next),
            };
            // SAFETY: the range is within the records, as just checked,
            // and starts at a multiple of two bytes of memory that is
            // aligned as `u64`s: it is aligned for `u16`s, which have no
            // invalid value.
            let name = unsafe {
                let name = record.as_ptr().add(extended::NAME);
                core::slice::from_raw_parts(name.cast::<u16>(), name_len / 2)
            };
            // What this version does not know of is passed over.
            let Some(kind) = change_kind(action) else {
                continue;
            };
            return Some(ExtendedChange {
                kind,
                record: &record[..extended::NAME],
                name,
                full: self.full,
            });
        }
    }
}

/// A `FILETIME` as a timestamp, `None` for zero.
fn filetime(units: u64) -> Option<Timestamp> {
    /// Seconds from 1601-01-01 to 1970-01-01, and units of 100 ns in a
    /// second.
    const EPOCH_DIFFERENCE: i64 = 11_644_473_600;
    const UNITS_PER_SEC: u64 = 10_000_000;
    if units == 0 {
        return None;
    }
    Some(Timestamp {
        secs: (units / UNITS_PER_SEC) as i64 - EPOCH_DIFFERENCE,
        nanos: (units % UNITS_PER_SEC) as u32 * 100,
    })
}

flags! {
    /// What the system says of a datagram that
    /// `Operation::recv_msg` received: see `Operation::message_flags`.
    pub struct MessageFlags: u32 {
        /// The datagram was longer than the buffers, and its end was
        /// lost (`MSG_TRUNC`).
        const TRUNCATED = 1;
        /// The control data was longer than its buffer, and its end was
        /// lost (`MSG_CTRUNC`).
        const CONTROL_TRUNCATED = 2;
        /// The datagram was sent to a broadcast address (`MSG_BCAST`).
        const BROADCAST = 4;
        /// The datagram was sent to a multicast group (`MSG_MCAST`).
        const MULTICAST = 8;
    }
}

/// The flags of a message the system received, as oscall has them.
fn message_flags(raw: u32) -> MessageFlags {
    let mut flags = MessageFlags::empty();
    for (bit, flag) in [
        (sys_net::MSG_TRUNC, MessageFlags::TRUNCATED),
        (sys_net::MSG_CTRUNC, MessageFlags::CONTROL_TRUNCATED),
        (sys_net::MSG_BCAST, MessageFlags::BROADCAST),
        (sys_net::MSG_MCAST, MessageFlags::MULTICAST),
    ] {
        if raw & bit != 0 {
            flags |= flag;
        }
    }
    flags
}

/// Where a datagram arrived, or where one is to leave from: an address of
/// the machine and the index of an interface (`IN_PKTINFO`,
/// `IN6_PKTINFO`).
///
/// Received, it is the address the datagram was sent to, which tells
/// which of the machine's addresses a socket bound to the unspecified
/// address was reached on, and the interface it came in by. A socket tells
/// it once [`net::windows::set_packet_info`](crate::net::windows::set_packet_info)
/// is set, to a receive that takes control data (`Operation::recv_msg`).
///
/// Given to `Operation::send_msg`, it is the source address of the
/// datagram, and the interface it leaves by; the unspecified address and
/// the interface 0 leave each to the system.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct PacketInfo {
    /// The address of the machine.
    pub addr: IpAddr,
    /// The index of the interface ([`net::interfaces`](crate::net::interfaces)).
    pub interface: u32,
}

impl PacketInfo {
    /// The address `addr` on the interface `interface`.
    #[inline]
    pub const fn new(addr: IpAddr, interface: u32) -> Self {
        Self { addr, interface }
    }
}

/// What a socket tells of a datagram once
/// [`net::windows::set_packet_info_ex`](crate::net::windows::set_packet_info_ex)
/// is set: its [`PacketInfo`], and the scope of the interface
/// (`IN_PKTINFO_EX`, `IN6_PKTINFO_EX`: the packet information and a
/// `SCOPE_ID`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct PacketInfoEx {
    /// The address the datagram was sent to, and the interface it came
    /// in by.
    pub info: PacketInfo,
    /// The zone of the scope: for a link-local scope, the index of the
    /// interface (the low 28 bits of `SCOPE_ID`).
    pub zone: u32,
    /// The level of the scope (the high 4 bits of `SCOPE_ID`:
    /// `ScopeLevelInterface`, 1, `ScopeLevelLink`, 2, ...
    /// `ScopeLevelGlobal`, 14).
    pub level: u8,
}

/// An ICMP error that came back for what a socket sent, as the socket
/// tells it once
/// [`net::windows::set_recv_errors`](crate::net::windows::set_recv_errors)
/// is set (`ICMP_ERROR_INFO`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct IcmpError {
    /// Who sent the error; `None` if the system wrote an address of
    /// neither family.
    pub source: Option<IpAddr>,
    /// The protocol of the error: `IPPROTO_ICMP` (1) or `IPPROTO_ICMPV6`
    /// (58).
    pub protocol: i32,
    /// The type of the error: for ICMP, 3 for a destination that cannot
    /// be reached, 11 for a time to live run out; for ICMPv6, 1 and 3.
    pub kind: u8,
    /// Its code: for ICMP's type 3, 3 for a port nobody listens on; for
    /// ICMPv6's type 1, 4.
    pub code: u8,
}

/// The alignment of control messages and of their data (`WSACMSGHDR`,
/// `MAX_NATURAL_ALIGNMENT`): that of a pointer.
const CMSG_ALIGN: usize = size_of::<usize>();
/// The size of `WSACMSGHDR`: the length, the level and the type. The data
/// follows it, as it is a multiple of the alignment.
const CMSG_HEADER: usize = CMSG_ALIGN + 8;
/// The length of `IN_PKTINFO` and of `IN6_PKTINFO`.
const PKTINFO_V4_LEN: usize = 8;
const PKTINFO_V6_LEN: usize = 20;
/// The length of `SOCKADDR_INET`, the address of `ICMP_ERROR_INFO`, after
/// which come the protocol (an `INT`), the type and the code; and the
/// families it may hold.
const SOCKADDR_INET_LEN: usize = 28;
const ICMP_ERROR_LEN: usize = SOCKADDR_INET_LEN + 6;
const AF_INET: u16 = 2;
const AF_INET6: u16 = 23;

const fn cmsg_align(len: usize) -> usize {
    (len + CMSG_ALIGN - 1) & !(CMSG_ALIGN - 1)
}

fn read_u32(bytes: &[u8], at: usize) -> u32 {
    let mut word = [0; 4];
    word.copy_from_slice(&bytes[at..at + 4]);
    u32::from_ne_bytes(word)
}

/// The codepoint of Explicit Congestion Notification of a datagram (RFC
/// 3168): the two low bits of the type of service of IPv4, or of the
/// traffic class of IPv6.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Ecn {
    /// The sender does not do ECN (`Not-ECT`, 0).
    NotEct,
    /// The sender does ECN (`ECT(1)`, 1).
    Ect1,
    /// The sender does ECN (`ECT(0)`, 2).
    Ect0,
    /// A router on the way met congestion (`CE`, 3).
    Ce,
}

impl Ecn {
    /// The codepoint of the two low bits of `bits`.
    #[inline]
    pub const fn from_bits(bits: u8) -> Self {
        match bits & 3 {
            0 => Self::NotEct,
            1 => Self::Ect1,
            2 => Self::Ect0,
            _ => Self::Ce,
        }
    }

    /// The codepoint as two bits.
    #[inline]
    pub const fn bits(self) -> u8 {
        self as u8
    }
}

/// Control messages to send with a datagram, written one after the other
/// into memory the caller provides, as the system takes them: what
/// `Operation::send_msg_with` and [`PinnedOperation::send_msg`] are given.
///
/// ```
/// # fn main() -> oscall::Result<()> {
/// use std::net::Ipv4Addr;
///
/// use oscall::io::windows::{ControlBuilder, Ecn, PacketInfo};
///
/// let mut room = [0u8; 64];
/// let mut control = ControlBuilder::new(&mut room);
/// control.packet_info(&PacketInfo::new(Ipv4Addr::LOCALHOST.into(), 0))?;
/// control.ecn_v4(Ecn::Ect0)?;
/// let len = ControlBuilder::space(8) + ControlBuilder::space(4);
/// assert_eq!(control.as_bytes().len(), len);
/// # Ok(())
/// # }
/// ```
///
/// A message is a header (`WSACMSGHDR`: the length, the level and the
/// type) and its data, each aligned as a pointer: [`space`](Self::space)
/// says how much room one takes. Which messages the system takes on a
/// send is its own to say: Microsoft's documentation has the packet
/// information, and the codepoint of ECN on recent versions.
pub struct ControlBuilder<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl<'a> ControlBuilder<'a> {
    /// Writes messages into `buf`, from its start. What it held is
    /// overwritten as messages are added.
    #[inline]
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, len: 0 }
    }

    /// The room a message of `data_len` bytes of data takes, the
    /// alignment of the next included (`WSA_CMSG_SPACE`).
    #[inline]
    pub const fn space(data_len: usize) -> usize {
        cmsg_align(CMSG_HEADER + data_len)
    }

    /// Adds a message of `level` and `kind` (`cmsg_level`, `cmsg_type`)
    /// whose data is `data`.
    ///
    /// Fails with [`BufferTooSmall`](ErrorKind::BufferTooSmall) when the
    /// memory has no room for it, and then adds nothing.
    pub fn push(&mut self, level: i32, kind: i32, data: &[u8]) -> Result<()> {
        let space = CMSG_HEADER
            .checked_add(data.len())
            .filter(|&len| len <= usize::MAX - CMSG_ALIGN)
            .map(cmsg_align)
            .ok_or(ErrorKind::InvalidInput)?;
        let end = self
            .len
            .checked_add(space)
            .filter(|&end| end <= self.buf.len())
            .ok_or(ErrorKind::BufferTooSmall)?;
        let message = &mut self.buf[self.len..end];
        message.fill(0);
        let len = CMSG_HEADER + data.len();
        message[..CMSG_ALIGN].copy_from_slice(&len.to_ne_bytes());
        message[CMSG_ALIGN..CMSG_ALIGN + 4].copy_from_slice(&level.to_ne_bytes());
        message[CMSG_ALIGN + 4..CMSG_HEADER].copy_from_slice(&kind.to_ne_bytes());
        message[CMSG_HEADER..len].copy_from_slice(data);
        self.len = end;
        Ok(())
    }

    /// Adds the address a datagram leaves from and the interface it
    /// leaves by (`IP_PKTINFO` for an IPv4 address, `IPV6_PKTINFO` for an
    /// IPv6 one): see [`PacketInfo`].
    pub fn packet_info(&mut self, info: &PacketInfo) -> Result<()> {
        let mut data = [0; PKTINFO_V6_LEN];
        let ((level, kind), len) = match info.addr {
            IpAddr::V4(addr) => {
                data[..4].copy_from_slice(&addr.octets());
                (sys_net::PKTINFO_V4, PKTINFO_V4_LEN)
            }
            IpAddr::V6(addr) => {
                data[..16].copy_from_slice(&addr.octets());
                (sys_net::PKTINFO_V6, PKTINFO_V6_LEN)
            }
        };
        data[len - 4..len].copy_from_slice(&info.interface.to_ne_bytes());
        self.push(level, kind, &data[..len])
    }

    /// Adds the type of service of an IPv4 datagram (`IP_TOS`, an `INT`).
    pub fn tos(&mut self, tos: u8) -> Result<()> {
        let (level, kind) = sys_net::TOS_V4;
        self.push(level, kind, &i32::from(tos).to_ne_bytes())
    }

    /// Adds the traffic class of an IPv6 datagram (`IPV6_TCLASS`, an
    /// `INT`).
    pub fn traffic_class(&mut self, class: u8) -> Result<()> {
        let (level, kind) = sys_net::TCLASS_V6;
        self.push(level, kind, &i32::from(class).to_ne_bytes())
    }

    /// Adds the codepoint of ECN of an IPv4 datagram (`IP_ECN`, an
    /// `INT`): also for a datagram to an IPv4 peer of a dual-stack IPv6
    /// socket. A version of Windows that does not have it fails the send.
    pub fn ecn_v4(&mut self, ecn: Ecn) -> Result<()> {
        let (level, kind) = sys_net::ECN_V4;
        self.push(level, kind, &i32::from(ecn.bits()).to_ne_bytes())
    }

    /// Adds the codepoint of ECN of an IPv6 datagram (`IPV6_ECN`, an
    /// `INT`).
    pub fn ecn_v6(&mut self, ecn: Ecn) -> Result<()> {
        let (level, kind) = sys_net::ECN_V6;
        self.push(level, kind, &i32::from(ecn.bits()).to_ne_bytes())
    }

    /// The messages written so far, as the system takes them.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    /// How many bytes the messages take.
    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether no message was added.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Forgets the messages, to write others.
    #[inline]
    pub fn clear(&mut self) {
        self.len = 0;
    }
}

impl fmt::Debug for ControlBuilder<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let messages = ControlMessages {
            data: self.as_bytes(),
            next: 0,
        };
        f.debug_list().entries(messages).finish()
    }
}

/// The most a message of packet information takes.
#[cfg(feature = "alloc")]
const PACKET_INFO_SPACE: usize = ControlBuilder::space(PKTINFO_V6_LEN);

/// One control message of a received datagram: see
/// `Operation::control_messages`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ControlMessage<'a> {
    level: i32,
    kind: i32,
    data: &'a [u8],
}

impl<'a> ControlMessage<'a> {
    /// The protocol it is of (`cmsg_level`): `IPPROTO_IP` (0),
    /// `IPPROTO_IPV6` (41)...
    #[inline]
    pub fn level(&self) -> i32 {
        self.level
    }

    /// What it is, within its protocol (`cmsg_type`): `IP_PKTINFO`
    /// (19)...
    #[inline]
    pub fn kind(&self) -> i32 {
        self.kind
    }

    /// Its data, as the system wrote it; shorter than the system said if
    /// the control data was cut.
    #[inline]
    pub fn data(&self) -> &'a [u8] {
        self.data
    }

    /// The message as packet information (`IP_PKTINFO`, `IPV6_PKTINFO`),
    /// if it is one.
    pub fn packet_info(&self) -> Option<PacketInfo> {
        let (level, kind) = (self.level, self.kind);
        if (level, kind) == sys_net::PKTINFO_V4 && self.data.len() >= PKTINFO_V4_LEN {
            let mut addr = [0; 4];
            addr.copy_from_slice(&self.data[..4]);
            let interface = read_u32(self.data, 4);
            Some(PacketInfo::new(Ipv4Addr::from(addr).into(), interface))
        } else if (level, kind) == sys_net::PKTINFO_V6 && self.data.len() >= PKTINFO_V6_LEN {
            let mut addr = [0; 16];
            addr.copy_from_slice(&self.data[..16]);
            let interface = read_u32(self.data, 16);
            Some(PacketInfo::new(Ipv6Addr::from(addr).into(), interface))
        } else {
            None
        }
    }

    /// The message as packet information with the scope of the interface
    /// (`IP_PKTINFO_EX`, `IPV6_PKTINFO_EX`), if it is one: see
    /// [`net::windows::set_packet_info_ex`](crate::net::windows::set_packet_info_ex).
    pub fn packet_info_ex(&self) -> Option<PacketInfoEx> {
        let what = (self.level, self.kind);
        let (len, plain) = if what == sys_net::PKTINFO_EX_V4 {
            (PKTINFO_V4_LEN, sys_net::PKTINFO_V4)
        } else if what == sys_net::PKTINFO_EX_V6 {
            (PKTINFO_V6_LEN, sys_net::PKTINFO_V6)
        } else {
            return None;
        };
        if self.data.len() < len + 4 {
            return None;
        }
        let info = ControlMessage {
            level: plain.0,
            kind: plain.1,
            data: &self.data[..len],
        }
        .packet_info()?;
        let scope = read_u32(self.data, len);
        Some(PacketInfoEx {
            info,
            zone: scope & 0x0fff_ffff,
            level: (scope >> 28) as u8,
        })
    }

    /// The message as the time to live of an IPv4 datagram (`IP_TTL`, or
    /// `IP_HOPLIMIT`) or the hop limit of an IPv6 one (`IPV6_HOPLIMIT`),
    /// if it is one: see
    /// [`net::windows::set_recv_hop_limit`](crate::net::windows::set_recv_hop_limit).
    pub fn hop_limit(&self) -> Option<u8> {
        let what = (self.level, self.kind);
        (what == sys_net::TTL_V4 || what == sys_net::HOPLIMIT_V4 || what == sys_net::HOPLIMIT_V6)
            .then(|| self.byte())
            .flatten()
    }

    /// The message as an ICMP error (`IP_RECVERR`, `IPV6_RECVERR`), if it
    /// is one: see
    /// [`net::windows::set_recv_errors`](crate::net::windows::set_recv_errors).
    pub fn icmp_error(&self) -> Option<IcmpError> {
        let what = (self.level, self.kind);
        if (what != sys_net::RECVERR_V4 && what != sys_net::RECVERR_V6)
            || self.data.len() < ICMP_ERROR_LEN
        {
            return None;
        }
        let data = self.data;
        let source = match u16::from_ne_bytes([data[0], data[1]]) {
            AF_INET => {
                let mut addr = [0; 4];
                addr.copy_from_slice(&data[4..8]);
                Some(Ipv4Addr::from(addr).into())
            }
            AF_INET6 => {
                let mut addr = [0; 16];
                addr.copy_from_slice(&data[8..24]);
                Some(Ipv6Addr::from(addr).into())
            }
            _ => None,
        };
        Some(IcmpError {
            source,
            protocol: read_u32(data, SOCKADDR_INET_LEN) as i32,
            kind: data[SOCKADDR_INET_LEN + 4],
            code: data[SOCKADDR_INET_LEN + 5],
        })
    }

    /// The data as a byte the system wrote as an `INT`, or as one byte.
    fn byte(&self) -> Option<u8> {
        match self.data.len() {
            1 => Some(self.data[0]),
            4.. => Some(read_u32(self.data, 0) as u8),
            _ => None,
        }
    }

    /// The message as the type of service of an IPv4 datagram (`IP_TOS`),
    /// if it is one: see
    /// [`net::windows::set_recv_tos`](crate::net::windows::set_recv_tos).
    pub fn tos(&self) -> Option<u8> {
        ((self.level, self.kind) == sys_net::TOS_V4)
            .then(|| self.byte())
            .flatten()
    }

    /// The message as the traffic class of an IPv6 datagram
    /// (`IPV6_TCLASS`), if it is one.
    pub fn traffic_class(&self) -> Option<u8> {
        ((self.level, self.kind) == sys_net::TCLASS_V6)
            .then(|| self.byte())
            .flatten()
    }

    /// The message as the codepoint of ECN of a datagram (`IP_ECN`,
    /// `IPV6_ECN`), if it is one: see
    /// [`net::windows::set_recv_ecn`](crate::net::windows::set_recv_ecn).
    /// The type of service and the traffic class have it too, in their
    /// two low bits.
    pub fn ecn(&self) -> Option<Ecn> {
        let what = (self.level, self.kind);
        (what == sys_net::ECN_V4 || what == sys_net::ECN_V6)
            .then(|| self.byte().map(Ecn::from_bits))
            .flatten()
    }
}

impl fmt::Debug for ControlMessage<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ControlMessage")
            .field("level", &self.level)
            .field("kind", &self.kind)
            .field("data", &self.data)
            .finish()
    }
}

/// The control messages of a received datagram, in the order the system
/// wrote them: see `Operation::control_messages`.
#[derive(Clone, Debug)]
pub struct ControlMessages<'a> {
    data: &'a [u8],
    /// Where the next message starts; past the end when there is none.
    next: usize,
}

impl<'a> ControlMessages<'a> {
    /// The messages of control data in `data`, as the system writes them
    /// or as a [`ControlBuilder`] does: up to the end of `data`, or to a
    /// length that cannot be one (zeroed memory).
    #[inline]
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, next: 0 }
    }
}

impl<'a> Iterator for ControlMessages<'a> {
    type Item = ControlMessage<'a>;

    fn next(&mut self) -> Option<ControlMessage<'a>> {
        let start = self.next;
        if start.checked_add(CMSG_HEADER)? > self.data.len() {
            return None;
        }
        let message = &self.data[start..];
        let mut len = [0; CMSG_ALIGN];
        len.copy_from_slice(&message[..CMSG_ALIGN]);
        let len = usize::from_ne_bytes(len);
        if len < CMSG_HEADER {
            self.next = usize::MAX;
            return None;
        }
        // A message cut by the system says its full length.
        let end = len.min(message.len());
        self.next = start.saturating_add(cmsg_align(len.min(usize::MAX - CMSG_ALIGN)));
        Some(ControlMessage {
            level: read_u32(message, CMSG_ALIGN) as i32,
            kind: read_u32(message, CMSG_ALIGN + 4) as i32,
            data: &message[CMSG_HEADER..end],
        })
    }
}

flags! {
    /// How the system sends a file or packets (`TransmitFile`,
    /// `TransmitPackets`): see `Operation::send_file_flags`.
    pub struct TransmitFlags: u32 {
        /// Shuts the connection down once everything is sent, as
        /// [`net::shutdown`](crate::net::shutdown) does for both ways
        /// (`TF_DISCONNECT`): the operation completes when it is.
        const DISCONNECT = sys_net::TF_DISCONNECT;
        /// Completes the operation once the system has taken the data,
        /// without waiting for the peer to acknowledge it
        /// (`TF_WRITE_BEHIND`). For a file alone: `TransmitPackets` has
        /// no such flag, and it goes with neither
        /// [`DISCONNECT`](Self::DISCONNECT) nor a reuse of the socket.
        const WRITE_BEHIND = sys_net::TF_WRITE_BEHIND;
        /// Has the work done by a thread of the system
        /// (`TF_USE_SYSTEM_THREAD`), which Microsoft's documentation
        /// advises for long transfers.
        const SYSTEM_THREAD = sys_net::TF_USE_SYSTEM_THREAD;
        /// Has the work done by asynchronous procedure calls of the
        /// kernel (`TF_USE_KERNEL_APC`), which Microsoft's documentation
        /// advises when the file is in the cache. Without either flag the
        /// system chooses.
        const KERNEL_APC = sys_net::TF_USE_KERNEL_APC;
    }
}

/// The flags of a send of a file (`packets` false) or of packets, with or
/// without `TF_REUSE_SOCKET` (`reuse`).
fn transmit_flags(flags: TransmitFlags, packets: bool, reuse: bool) -> Result<u32> {
    if flags.contains(TransmitFlags::WRITE_BEHIND)
        && (packets || reuse || flags.contains(TransmitFlags::DISCONNECT))
    {
        return Err(ErrorKind::InvalidInput.into());
    }
    Ok(if reuse {
        flags.bits() | sys_net::TF_DISCONNECT | sys_net::TF_REUSE_SOCKET
    } else {
        flags.bits()
    })
}

/// A part of a file to send on a socket: `len` bytes from `offset`, or
/// with `None` everything from `offset` to the end. The handle is open
/// for reading; the operation sends from a duplicate of it, which it
/// keeps until it is over: see `Operation::send_file`.
///
/// The offset is the system's only on a handle open for overlapped
/// operation ([`open`]): on another, `TransmitFile` sends from the
/// position of the file, wherever the last read or send left it (measured
/// on the CI runners), and `TransmitPackets` sends what it sends.
#[derive(Clone, Copy, Debug)]
pub struct FilePart<'a> {
    file: BorrowedHandle<'a>,
    offset: u64,
    len: Option<core::num::NonZeroU32>,
}

impl<'a> FilePart<'a> {
    /// `len` bytes of `file` from `offset`, or everything from `offset`.
    #[inline]
    pub fn new(file: BorrowedHandle<'a>, offset: u64, len: Option<core::num::NonZeroU32>) -> Self {
        Self { file, offset, len }
    }

    /// The whole of `file`.
    #[inline]
    pub fn whole(file: BorrowedHandle<'a>) -> Self {
        Self::new(file, 0, None)
    }
}

/// One element of what a send of packets on memory the caller keeps sends
/// (`Operation::send_packets_kept`, [`PinnedOperation::send_packets`]): a
/// part of memory, or a part of a file, as `Packet` is for
/// `Operation::send_packets`.
#[derive(Clone, Copy, Debug)]
pub struct KeptPacket<'a> {
    data: KeptData<'a>,
    end: bool,
}

#[derive(Clone, Copy, Debug)]
enum KeptData<'a> {
    Memory(&'a [u8]),
    File(FilePart<'a>),
}

impl<'a> KeptPacket<'a> {
    /// The bytes of `buf` (`TP_ELEMENT_MEMORY`). The borrow ends with the
    /// call that starts the operation, and the system's does not: what
    /// the start that takes this demands is that the memory stay as it
    /// is until the operation is complete.
    #[inline]
    pub fn memory(buf: &'a [u8]) -> Self {
        Self {
            data: KeptData::Memory(buf),
            end: false,
        }
    }

    /// A part of a file (`TP_ELEMENT_FILE`).
    ///
    /// The handle should be open for overlapped operation
    /// ([`open`]). With one that is not, whose position earlier sends
    /// had moved, what came on the runners of CI was not the part asked
    /// for, where `TransmitFile` sends that part wherever the position
    /// is; .NET refuses such a handle for its packets. Microsoft's
    /// documentation says nothing of it.
    #[inline]
    pub fn file(part: FilePart<'a>) -> Self {
        Self {
            data: KeptData::File(part),
            end: false,
        }
    }

    /// Makes this the last element of a packet (`TP_ELEMENT_EOP`): on a
    /// socket of datagrams, what came since the previous end is one
    /// datagram.
    #[inline]
    pub fn end_of_packet(mut self) -> Self {
        self.end = true;
        self
    }

    /// The element as the system takes it.
    fn element(&self) -> Result<sys_net::PacketElement> {
        let end = if self.end { sys_net::TP_ELEMENT_EOP } else { 0 };
        Ok(match self.data {
            KeptData::Memory(buf) => sys_net::PacketElement {
                flags: sys_net::TP_ELEMENT_MEMORY | end,
                len: u32::try_from(buf.len()).map_err(|_| ErrorKind::InvalidInput)?,
                place: sys_net::PacketPlace {
                    buffer: buf.as_ptr(),
                },
                file: core::ptr::null_mut(),
            },
            KeptData::File(part) => sys_net::PacketElement {
                flags: sys_net::TP_ELEMENT_FILE | end,
                len: part.len.map_or(0, core::num::NonZeroU32::get),
                place: sys_net::PacketPlace {
                    offset: i64::try_from(part.offset).map_err(|_| ErrorKind::InvalidInput)?,
                },
                file: part.file.as_raw(),
            },
        })
    }
}

/// Puts in `slot`, which is empty, a duplicate of the handle of `file`,
/// for a send that reads the file, and returns it. The system uses the
/// handle it is given until the operation is complete, and the
/// caller's borrow ends when the start returns: closed, its number could
/// be given to another file, which the system would then send. The
/// duplicate is the same open file (its position, its mode), and is
/// closed by [`release_files`] once the operation is over.
///
/// `DuplicateHandle`.
fn hold_file(
    file: BorrowedHandle<'_>,
    slot: &core::sync::atomic::AtomicPtr<core::ffi::c_void>,
) -> Result<*mut core::ffi::c_void> {
    let held = crate::sys::io::duplicate(file)?.into_raw();
    slot.store(held, core::sync::atomic::Ordering::Release);
    Ok(held)
}

/// Makes each element of a file of `elements` name a duplicate of the
/// handle of its file ([`hold_file`]), kept in `slots`: one for each run
/// of elements of the same file, so `slots` has at least as many as
/// there are elements of files ([`file_elements`]).
fn hold_packet_files(
    elements: &mut [sys_net::PacketElement],
    slots: &[core::sync::atomic::AtomicPtr<core::ffi::c_void>],
) -> Result<()> {
    let mut slots = slots.iter();
    let mut last: Option<(*mut core::ffi::c_void, *mut core::ffi::c_void)> = None;
    for element in elements
        .iter_mut()
        .filter(|element| element.flags & sys_net::TP_ELEMENT_FILE != 0)
    {
        if let Some((file, held)) = last
            && file == element.file
        {
            element.file = held;
            continue;
        }
        let slot = slots.next().ok_or(ErrorKind::InvalidInput)?;
        // SAFETY: the number is that of the handle of a `FilePart`,
        // borrowed for the call that starts the operation, which is the
        // one going on.
        let file = unsafe { BorrowedHandle::borrow_raw(element.file) };
        let held = hold_file(file, slot)?;
        last = Some((element.file, held));
        element.file = held;
    }
    Ok(())
}

/// How many elements of `elements` are parts of files.
#[cfg(feature = "alloc")]
fn file_elements(elements: &[sys_net::PacketElement]) -> usize {
    elements
        .iter()
        .filter(|element| element.flags & sys_net::TP_ELEMENT_FILE != 0)
        .count()
}

/// Closes the duplicates `slots` hold ([`hold_file`]), and empties them:
/// for an operation that is over, or that was not started. Each is taken
/// from its slot by one caller alone, so that this may be called through
/// `&self`, from several threads at once.
fn release_files(slots: &[core::sync::atomic::AtomicPtr<core::ffi::c_void>]) {
    for slot in slots {
        let held = slot.swap(core::ptr::null_mut(), core::sync::atomic::Ordering::AcqRel);
        if !held.is_null() {
            // SAFETY: a duplicate `hold_file` made, which the slot owned,
            // and which no operation in flight uses.
            drop(unsafe { OwnedHandle::from_raw(held) });
        }
    }
}

/// A socket that a send of a file or of packets disconnected for reuse
/// (`TF_REUSE_SOCKET`): see `Operation::send_file_and_reuse`.
///
/// The connection is over, and the socket is as one that was never
/// connected but keeps what the system set up for it: what it is for is
/// to be given again to `Operation::accept` (as an
/// [`OwnedSocket`](crate::net::OwnedSocket), [`into_socket`](Self::into_socket)),
/// or to connect again with `Operation::connect`, which saves making a
/// socket. Microsoft's documentation has nothing else done with it.
pub struct ReusableSocket(crate::net::OwnedSocket);

impl ReusableSocket {
    /// The socket, to give to `Operation::accept`.
    #[inline]
    pub fn into_socket(self) -> crate::net::OwnedSocket {
        self.0
    }
}

impl From<ReusableSocket> for crate::net::OwnedSocket {
    #[inline]
    fn from(socket: ReusableSocket) -> Self {
        socket.0
    }
}

impl AsSocket for ReusableSocket {
    #[inline]
    fn as_socket(&self) -> crate::net::BorrowedSocket<'_> {
        self.0.as_socket()
    }
}

impl fmt::Debug for ReusableSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("ReusableSocket").field(&self.0).finish()
    }
}

#[cfg(feature = "alloc")]
pub use operation::{Operation, Packet};

mod pinned;
pub use pinned::{AcceptRoom, MessageRoom, PinnedOperation, ScatterRoom, TransmitRoom, WatchRoom};

#[cfg(feature = "alloc")]
pub mod rio;

#[cfg(feature = "alloc")]
mod operation {
    use alloc::boxed::Box;
    use alloc::vec::Vec;
    use core::ffi::c_void;
    use core::fmt;
    use core::num::NonZeroU32;
    use core::ptr::{self, NonNull};
    use core::sync::atomic::AtomicPtr;
    use core::time::Duration;

    use super::{
        Changes, ControlBuilder, ControlMessages, ExtendedChanges, FilePart, KeptPacket,
        MessageFlags, PacketInfo, Records, TransmitFlags, Watch, outcome, sys,
    };
    use crate::io::{IoSlice, IoSliceMut};
    use crate::net::{Address, AsSocket, OwnedSocket, RawAddr, RecvFlags, SendFlags, UnixAddr};
    use crate::sys::io::{Overlapped, RawIoSlice, STATUS_PENDING};
    use crate::sys::net::{self as sys_net, ACCEPT_ADDR};
    use crate::{AsHandle, BorrowedHandle, Error, ErrorKind, OwnedHandle, Result};

    /// How long a dropped operation is waited for, once cancelled, before
    /// its memory is given up for lost.
    const DROP_PATIENCE: Duration = Duration::from_secs(5);

    /// What an operation was started as, which says what its completion
    /// leaves to do.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Kind {
        /// Nothing was started.
        Idle,
        /// Bytes that went one way or the other, or nothing at all:
        /// nothing is left to do.
        Transfer,
        Accept,
        Connect,
        /// A send whose socket is to be handed back for reuse.
        Reuse,
        /// The records of the changes in a directory are to be read.
        Watch,
        /// A datagram was received with its control data.
        Message,
    }

    /// The memory an operation is given to keep.
    enum Memory {
        /// None: the operation has none, or the caller keeps it.
        None,
        One(Vec<u8>),
        Many(Vec<Vec<u8>>),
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
        /// Whether the call that started the operation returned with the
        /// operation complete.
        at_start: bool,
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
        /// The buffers of a vectored operation.
        bufs: Vec<Vec<u8>>,
        /// Whether `bufs` are buffers the caller gave and has not taken
        /// back.
        has_bufs: bool,
        /// Whether the system writes the buffers: their length is then
        /// the count.
        fills: bool,
        /// The socket a connection is accepted on.
        socket: Option<OwnedSocket>,
        /// What finishing an accept or a connect failed with.
        finish_error: Option<Error>,
        /// Where `AcceptEx` writes the two addresses.
        addresses: [u8; 2 * ACCEPT_ADDR],
        /// The address a datagram goes to, or where the system writes the
        /// one it came from, and its length, when the operation
        /// completes.
        addr: RawAddr,
        /// Whether `addr` is for the system to write.
        has_source: bool,
        /// The pages of a scattered read or a gathered write, and a zero.
        segments: Vec<u64>,
        /// Where the system writes the changes in a directory: records
        /// that are aligned as `u64`s.
        records: Vec<u64>,
        /// The kind of the records.
        records_kind: Records,
        /// What `TransmitFile` sends before and after the file.
        file_buffers: sys_net::TransmitBuffers,
        /// The elements `TransmitPackets` sends.
        packets: Vec<sys_net::PacketElement>,
        /// The duplicates of the handles of the files `TransmitFile` or
        /// `TransmitPackets` reads, which the system is given: null once
        /// closed, which is done as soon as the operation is known to be
        /// over.
        files: Vec<AtomicPtr<c_void>>,
        /// The message of `WSARecvMsg` or `WSASendMsg`, where the system
        /// writes the length of the address, of the control data and the
        /// flags when a receive completes.
        msg: sys_net::WsaMsg,
        /// The array of buffers the message names.
        slices: Vec<RawIoSlice>,
        /// The control data of a message, aligned as the system wants it.
        control: Vec<usize>,
    }

    impl Inner {
        /// The handle, the offset and the length `TransmitFile` is given
        /// for `file`: a duplicate of its handle, which the operation
        /// keeps ([`hold_file`](super::hold_file)), or nothing.
        fn hold(&mut self, file: Option<FilePart<'_>>) -> Result<(*mut c_void, u64, u32)> {
            let Some(part) = file else {
                return Ok((ptr::null_mut(), 0, 0));
            };
            self.files
                .try_reserve(1)
                .map_err(|_| ErrorKind::OutOfMemory)?;
            self.files.push(AtomicPtr::new(ptr::null_mut()));
            let held = super::hold_file(part.file, &self.files[0])?;
            Ok((held, part.offset, part.len.map_or(0, NonZeroU32::get)))
        }

        /// Makes `elements` those `TransmitPackets` is given, each file
        /// named by a duplicate of its handle, which the operation keeps
        /// ([`hold_packet_files`](super::hold_packet_files)).
        fn hold_packets(&mut self, mut elements: Vec<sys_net::PacketElement>) -> Result<()> {
            let files = super::file_elements(&elements);
            self.files
                .try_reserve_exact(files)
                .map_err(|_| ErrorKind::OutOfMemory)?;
            self.files
                .extend((0..files).map(|_| AtomicPtr::new(ptr::null_mut())));
            super::hold_packet_files(&mut elements, &self.files)?;
            self.packets = elements;
            Ok(())
        }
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
    // once and of what it wrote before that, and a request to cancel.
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
                at_start: false,
                finished: false,
                connect_taken: false,
                target: ptr::null_mut(),
                buf: Vec::new(),
                has_buf: false,
                bufs: Vec::new(),
                has_bufs: false,
                fills: false,
                socket: None,
                finish_error: None,
                addresses: [0; 2 * ACCEPT_ADDR],
                addr: RawAddr::new(),
                has_source: false,
                segments: Vec::new(),
                records: Vec::new(),
                records_kind: Records::Plain,
                file_buffers: sys_net::TransmitBuffers::NONE,
                packets: Vec::new(),
                files: Vec::new(),
                msg: sys_net::WsaMsg::EMPTY,
                slices: Vec::new(),
                control: Vec::new(),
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

        /// Whether the operation was complete when the call that started
        /// it returned: `false` for one that had to wait, and when
        /// nothing was started.
        ///
        /// It matters for a handle that was told to skip its port for
        /// such operations
        /// ([`SKIP_PORT_ON_SUCCESS`](super::CompletionModes::SKIP_PORT_ON_SUCCESS)):
        /// no completion is queued for them, and whoever started the
        /// operation deals with its outcome there and then. On any other
        /// handle the completion comes whatever this says. Unlike
        /// [`is_pending`](Self::is_pending) it does not change while the
        /// operation runs: an operation that was pending when the call
        /// returned, and is over an instant later, has its completion
        /// queued.
        #[inline]
        pub fn completed_at_start(&self) -> bool {
            // SAFETY: the allocation lives, and the system knows nothing
            // of these members.
            self.kind() != Kind::Idle && unsafe { (*self.0.as_ptr()).at_start }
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

        /// Gets ready to start an operation on `target`, with the memory
        /// it is given to keep.
        fn prepare(&mut self, target: *mut c_void, memory: Memory) -> Result<&mut Inner> {
            let inner = self.idle()?;
            inner.kind = Kind::Idle;
            inner.at_start = false;
            inner.finished = false;
            inner.connect_taken = false;
            inner.finish_error = None;
            inner.socket = None;
            inner.fills = false;
            inner.has_source = false;
            (inner.has_buf, inner.has_bufs) = match memory {
                Memory::None => {
                    inner.buf = Vec::new();
                    inner.bufs = Vec::new();
                    (false, false)
                }
                Memory::One(buf) => {
                    inner.buf = buf;
                    inner.bufs = Vec::new();
                    (true, false)
                }
                Memory::Many(bufs) => {
                    inner.buf = Vec::new();
                    inner.bufs = bufs;
                    (false, true)
                }
            };
            super::release_files(&inner.files);
            inner.files.clear();
            inner.target = target;
            inner.overlapped.internal = STATUS_PENDING as usize;
            inner.overlapped.internal_high = 0;
            inner.overlapped.offset = 0;
            inner.overlapped.offset_high = 0;
            Ok(inner)
        }

        /// Records that the operation of `kind` was started, complete
        /// already or not, or that it was not started.
        fn started(&mut self, kind: Kind, started: Result<bool>) -> Result<()> {
            let inner = self.0.as_ptr();
            // SAFETY: only these members are touched, which the system
            // knows nothing of.
            unsafe {
                match started {
                    Ok(at_start) => {
                        (*inner).at_start = at_start;
                        (*inner).kind = kind;
                        Ok(())
                    }
                    Err(error) => {
                        (*inner).kind = Kind::Idle;
                        (*inner).fills = false;
                        super::release_files(&(*inner).files);
                        Err(error)
                    }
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
            let inner = self.prepare(handle, Memory::One(buf))?;
            inner.fills = true;
            let (ptr, len) = (inner.buf.as_mut_ptr(), len32(inner.buf.capacity()));
            // SAFETY: the structure and the buffer are owned by the
            // allocation, which lives until the operation is complete.
            let status = unsafe { sys::read(handle, self.overlapped(), ptr, len, offset) };
            self.started_status(Kind::Transfer, status)
        }

        /// [`read`](Self::read) into memory the caller keeps: up to `len`
        /// bytes at `ptr` (at most `u32::MAX` of them at once). There is
        /// no buffer to take back; the outcome is the count of bytes the
        /// system wrote there.
        ///
        /// # Safety
        ///
        /// The `len` bytes at `ptr` must be writable, and nothing else may
        /// read or write them, from this call until the operation is
        /// complete: until [`is_pending`](Self::is_pending) is false, or
        /// this returned an error. Dropping the `Operation` does not end
        /// that: dropped in flight it cancels its operation and waits for
        /// it, but for a few seconds only (see the
        /// [module documentation](super#whose-memory-it-is)), after which
        /// the system may still write. Memory that can go away is waited
        /// for with [`wait`](Self::wait) first.
        pub unsafe fn read_kept(
            &mut self,
            handle: impl AsHandle,
            ptr: *mut u8,
            len: usize,
            offset: Option<u64>,
        ) -> Result<()> {
            let handle = handle.as_handle().as_raw();
            let offset = file_offset(offset)?;
            self.prepare(handle, Memory::None)?;
            // SAFETY: the structure is owned by the allocation, which
            // lives until the operation is complete; the memory is the
            // caller's to keep until then.
            let status = unsafe { sys::read(handle, self.overlapped(), ptr, len32(len), offset) };
            self.started_status(Kind::Transfer, status)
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
            let inner = self.prepare(handle, Memory::One(buf))?;
            let (ptr, len) = (inner.buf.as_ptr(), len32(inner.buf.len()));
            // SAFETY: as in `read`.
            let status = unsafe { sys::write(handle, self.overlapped(), ptr, len, offset) };
            self.started_status(Kind::Transfer, status)
        }

        /// [`write`](Self::write) from memory the caller keeps: the `len`
        /// bytes at `ptr`.
        ///
        /// # Safety
        ///
        /// The `len` bytes at `ptr` must be readable, and nothing may
        /// write them, from this call until the operation is complete, as
        /// for [`read_kept`](Self::read_kept).
        pub unsafe fn write_kept(
            &mut self,
            handle: impl AsHandle,
            ptr: *const u8,
            len: usize,
            offset: Option<u64>,
        ) -> Result<()> {
            let handle = handle.as_handle().as_raw();
            let offset = file_offset(offset)?;
            self.prepare(handle, Memory::None)?;
            // SAFETY: as in `read_kept`.
            let status = unsafe { sys::write(handle, self.overlapped(), ptr, len32(len), offset) };
            self.started_status(Kind::Transfer, status)
        }

        /// The addresses of `pages` as the system takes them, ended by a
        /// zero, in memory that lives as long as the operation; and how
        /// many bytes they are.
        fn segments(
            &mut self,
            handle: *mut c_void,
            pages: impl ExactSizeIterator<Item = usize>,
        ) -> Result<(*const u64, u32)> {
            let count = pages.len();
            let len = count
                .checked_mul(crate::mem::page_size())
                .and_then(|len| u32::try_from(len).ok())
                .filter(|&len| len != 0)
                .ok_or(ErrorKind::InvalidInput)?;
            let inner = self.prepare(handle, Memory::None)?;
            inner.segments.clear();
            inner
                .segments
                .try_reserve(count + 1)
                .map_err(|_| ErrorKind::OutOfMemory)?;
            // An address is a number to the system, which is given it as
            // one, zero-extended.
            inner.segments.extend(pages.map(|page| page as u64));
            inner.segments.push(0);
            Ok((inner.segments.as_ptr(), len))
        }

        /// Starts reading from the file of `handle`, at `offset`, into
        /// the pages at `pages`, one after the other: as many whole pages
        /// ([`mem::page_size`](crate::mem::page_size)) as there are
        /// addresses, each of which is the start of a page. The outcome
        /// is the count of bytes read.
        ///
        /// **The file must have been opened without the system's cache**
        /// ([`open_unbuffered`](super::open_unbuffered)), whose rules
        /// apply: an offset that is a multiple of the size of a sector.
        /// On any other handle, and for no page or more than `u32::MAX`
        /// bytes of them, this fails with
        /// [`InvalidInput`](ErrorKind::InvalidInput).
        ///
        /// `ReadFileScatter` (`NtReadFileScatter`).
        ///
        /// # Safety
        ///
        /// Every address of `pages` must be the start of a page that is
        /// writable, and that nothing else reads or writes, from this
        /// call until the operation is complete, as for
        /// [`read_kept`](Self::read_kept).
        pub unsafe fn read_scatter(
            &mut self,
            handle: impl AsHandle,
            pages: &[*mut u8],
            offset: u64,
        ) -> Result<()> {
            let handle = handle.as_handle().as_raw();
            let offset = i64::try_from(offset).map_err(|_| ErrorKind::InvalidInput)?;
            let pages = pages.iter().map(|page| page.expose_provenance());
            let (segments, len) = self.segments(handle, pages)?;
            // SAFETY: the structure and the array of pages are owned by
            // the allocation, which lives until the operation is
            // complete; the pages are the caller's to keep until then.
            let status =
                unsafe { sys::read_scatter(handle, self.overlapped(), segments, len, offset) };
            self.started_status(Kind::Transfer, status)
        }

        /// Starts writing the pages at `pages`, one after the other, to
        /// the file of `handle` at `offset`: the counterpart of
        /// [`read_scatter`](Self::read_scatter), with the same demands.
        ///
        /// `WriteFileGather` (`NtWriteFileGather`).
        ///
        /// # Safety
        ///
        /// Every address of `pages` must be the start of a page that is
        /// readable, and that nothing writes, from this call until the
        /// operation is complete, as for
        /// [`read_kept`](Self::read_kept).
        pub unsafe fn write_gather(
            &mut self,
            handle: impl AsHandle,
            pages: &[*const u8],
            offset: u64,
        ) -> Result<()> {
            let handle = handle.as_handle().as_raw();
            let offset = i64::try_from(offset).map_err(|_| ErrorKind::InvalidInput)?;
            let pages = pages.iter().map(|page| page.expose_provenance());
            let (segments, len) = self.segments(handle, pages)?;
            // SAFETY: as in `read_scatter`.
            let status =
                unsafe { sys::write_gather(handle, self.overlapped(), segments, len, offset) };
            self.started_status(Kind::Transfer, status)
        }

        /// Starts receiving from `socket` into `buf`, as
        /// [`net::recv`](crate::net::recv) does: up to its capacity,
        /// replacing what it holds. The outcome is the count, 0 when the
        /// peer has closed a stream. Of a datagram longer than the
        /// buffer, the start is received and the rest is lost.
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
            let inner = self.prepare(socket as *mut c_void, Memory::One(buf))?;
            inner.fills = true;
            let (ptr, len) = (inner.buf.as_mut_ptr(), len32(inner.buf.capacity()));
            // SAFETY: as in `read`.
            let started = unsafe {
                sys_net::recv_overlapped(socket, ptr, len, flags, self.overlapped().cast())
            };
            self.started(Kind::Transfer, started)
        }

        /// [`recv`](Self::recv) into memory the caller keeps: up to `len`
        /// bytes at `ptr`.
        ///
        /// # Safety
        ///
        /// As [`read_kept`](Self::read_kept).
        pub unsafe fn recv_kept(
            &mut self,
            socket: impl AsSocket,
            ptr: *mut u8,
            len: usize,
            flags: RecvFlags,
        ) -> Result<()> {
            let socket = socket.as_socket().as_raw();
            self.prepare(socket as *mut c_void, Memory::None)?;
            // SAFETY: as in `read_kept`.
            let started = unsafe {
                sys_net::recv_overlapped(socket, ptr, len32(len), flags, self.overlapped().cast())
            };
            self.started(Kind::Transfer, started)
        }

        /// The buffers of a vectored operation, as the system takes them:
        /// an array that only the call that starts the operation reads.
        fn slices(bufs: &mut [Vec<u8>], fill: bool) -> Result<Vec<RawIoSlice>> {
            let mut slices = Vec::new();
            slices
                .try_reserve_exact(bufs.len().max(1))
                .map_err(|_| ErrorKind::OutOfMemory)?;
            for buf in bufs {
                let len = if fill { buf.capacity() } else { buf.len() };
                slices.push(RawIoSlice::new(buf.as_mut_ptr(), len));
            }
            if slices.is_empty() {
                // No buffer at all is an empty one, as in `net`.
                slices.push(RawIoSlice::new(ptr::null_mut(), 0));
            }
            Ok(slices)
        }

        /// Starts receiving from `socket` into `bufs`, each filled up to
        /// its capacity before the next is used, as
        /// [`net::recv_vectored`](crate::net::recv_vectored) does. The
        /// outcome is the count of bytes;
        /// [`take_buffers`](Self::take_buffers) hands the buffers back,
        /// with the lengths that count gives them.
        ///
        /// `WSARecv`, with several buffers.
        pub fn recv_vectored(
            &mut self,
            socket: impl AsSocket,
            bufs: Vec<Vec<u8>>,
            flags: RecvFlags,
        ) -> Result<()> {
            self.receive_vectored(socket, bufs, flags, false)
        }

        fn receive_vectored(
            &mut self,
            socket: impl AsSocket,
            mut bufs: Vec<Vec<u8>>,
            flags: RecvFlags,
            source: bool,
        ) -> Result<()> {
            let socket = socket.as_socket().as_raw();
            bufs.iter_mut().for_each(Vec::clear);
            let inner = self.prepare(socket as *mut c_void, Memory::Many(bufs))?;
            inner.fills = true;
            inner.has_source = source;
            inner.addr = RawAddr::new();
            let mut slices = Self::slices(&mut inner.bufs, true)?;
            let from = source.then_some(&raw mut inner.addr);
            // SAFETY: the structure, the buffers and the address are owned
            // by the allocation, which lives until the operation is
            // complete; the array of buffers is read by the call.
            let started = unsafe {
                sys_net::recv_vectored_overlapped(
                    socket,
                    slices.as_mut_ptr(),
                    len32(slices.len()),
                    flags,
                    from,
                    self.overlapped().cast(),
                )
            };
            self.started(Kind::Transfer, started)
        }

        /// The array of buffers the system is given for `count` buffers at
        /// `bufs`: theirs, or one empty buffer for none at all, as in
        /// `net`.
        fn kept_slices(
            bufs: *mut RawIoSlice,
            count: usize,
            empty: &mut RawIoSlice,
        ) -> Result<(*mut RawIoSlice, u32)> {
            if count == 0 {
                return Ok((empty, 1));
            }
            let count = u32::try_from(count).map_err(|_| ErrorKind::InvalidInput)?;
            Ok((bufs, count))
        }

        fn receive_kept(
            &mut self,
            socket: impl AsSocket,
            bufs: &mut [IoSliceMut<'_>],
            flags: RecvFlags,
            source: bool,
        ) -> Result<()> {
            let socket = socket.as_socket().as_raw();
            let mut empty = RawIoSlice::new(ptr::null_mut(), 0);
            // `IoSliceMut` is a `WSABUF`.
            let (slices, count) =
                Self::kept_slices(bufs.as_mut_ptr().cast(), bufs.len(), &mut empty)?;
            let inner = self.prepare(socket as *mut c_void, Memory::None)?;
            inner.has_source = source;
            inner.addr = RawAddr::new();
            let from = source.then_some(&raw mut inner.addr);
            // SAFETY: the structure and the address are owned by the
            // allocation, which lives until the operation is complete;
            // the memory the buffers describe is the caller's to keep
            // until then, and the array of them is read by the call.
            let started = unsafe {
                sys_net::recv_vectored_overlapped(
                    socket,
                    slices,
                    count,
                    flags,
                    from,
                    self.overlapped().cast(),
                )
            };
            self.started(Kind::Transfer, started)
        }

        /// [`recv_vectored`](Self::recv_vectored) into memory the caller
        /// keeps: the buffers `bufs` describe, each filled before the next
        /// is used. The outcome is the count of bytes the system wrote
        /// there; there are no buffers to take back. `bufs` itself is read
        /// by this call, and may go as soon as it returns.
        ///
        /// Fails with [`InvalidInput`](ErrorKind::InvalidInput) for more
        /// than `u32::MAX` buffers.
        ///
        /// `WSARecv`, with several buffers.
        ///
        /// # Safety
        ///
        /// The memory every buffer of `bufs` describes must stay writable,
        /// and nothing else may read or write it, from this call until the
        /// operation is complete, as for [`read_kept`](Self::read_kept):
        /// the borrow `bufs` holds ends when this returns, and the
        /// system's does not.
        pub unsafe fn recv_vectored_kept(
            &mut self,
            socket: impl AsSocket,
            bufs: &mut [IoSliceMut<'_>],
            flags: RecvFlags,
        ) -> Result<()> {
            self.receive_kept(socket, bufs, flags, false)
        }

        /// [`recv_from_vectored`](Self::recv_from_vectored) into memory
        /// the caller keeps, as
        /// [`recv_vectored_kept`](Self::recv_vectored_kept):
        /// [`source`](Self::source) is the address the datagram came from.
        ///
        /// `WSARecvFrom`, with several buffers.
        ///
        /// # Safety
        ///
        /// As [`recv_vectored_kept`](Self::recv_vectored_kept).
        pub unsafe fn recv_from_vectored_kept(
            &mut self,
            socket: impl AsSocket,
            bufs: &mut [IoSliceMut<'_>],
            flags: RecvFlags,
        ) -> Result<()> {
            self.receive_kept(socket, bufs, flags, true)
        }

        /// Starts receiving a datagram from `socket` into `buf`, as
        /// [`net::recv_from`](crate::net::recv_from) does: the outcome is
        /// the count, and [`source`](Self::source) the address it came
        /// from.
        ///
        /// `WSARecvFrom`.
        pub fn recv_from(
            &mut self,
            socket: impl AsSocket,
            mut buf: Vec<u8>,
            flags: RecvFlags,
        ) -> Result<()> {
            let socket = socket.as_socket().as_raw();
            buf.clear();
            let inner = self.prepare(socket as *mut c_void, Memory::One(buf))?;
            inner.fills = true;
            inner.has_source = true;
            inner.addr = RawAddr::new();
            let mut slice = RawIoSlice::new(inner.buf.as_mut_ptr(), inner.buf.capacity());
            let from = Some(&raw mut inner.addr);
            // SAFETY: as in `receive_vectored`.
            let started = unsafe {
                sys_net::recv_vectored_overlapped(
                    socket,
                    &raw mut slice,
                    1,
                    flags,
                    from,
                    self.overlapped().cast(),
                )
            };
            self.started(Kind::Transfer, started)
        }

        /// [`recv_vectored`](Self::recv_vectored) for a datagram, with
        /// the address it came from as for
        /// [`recv_from`](Self::recv_from).
        ///
        /// `WSARecvFrom`, with several buffers.
        pub fn recv_from_vectored(
            &mut self,
            socket: impl AsSocket,
            bufs: Vec<Vec<u8>>,
            flags: RecvFlags,
        ) -> Result<()> {
            self.receive_vectored(socket, bufs, flags, true)
        }

        /// The address the datagram of a [`recv_from`](Self::recv_from),
        /// a [`recv_from_vectored`](Self::recv_from_vectored) or a
        /// [`recv_msg`](Self::recv_msg) came from: `None` while the operation is in flight, if it failed or
        /// was another kind of operation, and for a socket that is
        /// connected, whose datagrams the system gives no address.
        pub fn source(&self) -> Option<Address> {
            self.result()?.ok()?;
            let inner = self.0.as_ptr();
            // SAFETY: the allocation lives, and the operation is
            // complete: the system has written the address and its
            // length, and writes nothing any more.
            unsafe {
                if !(*inner).has_source {
                    return None;
                }
                let addr: &RawAddr = &(*inner).addr;
                if (*inner).kind != Kind::Message {
                    return addr.decode();
                }
                // The length is in the message.
                let mut copy = RawAddr::new();
                ptr::copy_nonoverlapping(addr.as_ptr(), copy.as_mut_ptr(), RawAddr::CAPACITY);
                copy.set_len((*inner).msg.name_len.max(0) as usize);
                copy.decode()
            }
        }

        /// Starts receiving a datagram from `socket` into `bufs`, as
        /// [`recv_from_vectored`](Self::recv_from_vectored) does, with
        /// its *control data*: what the system tells of the datagram
        /// besides its content, in a buffer of `control` bytes that the
        /// operation makes and keeps.
        ///
        /// Once the operation is complete,
        /// [`control_messages`](Self::control_messages) has the control
        /// data, [`message_flags`](Self::message_flags) what the system
        /// says of the datagram, [`source`](Self::source) the address it
        /// came from and [`take_buffers`](Self::take_buffers) the
        /// buffers. What a socket tells is what it was asked to: the
        /// address a datagram was sent to and its interface
        /// ([`net::windows::set_packet_info`](crate::net::windows::set_packet_info)),
        /// or what [`raw`](crate::raw) options ask for. `PacketInfo`'s
        /// two take 32 bytes (28 in 32-bit code) for IPv4, 40 (32) for
        /// IPv6.
        ///
        /// The socket is one of datagrams, or a raw one: a stream is
        /// refused (by Microsoft's documentation). Fails with
        /// [`InvalidInput`](ErrorKind::InvalidInput) for `control` beyond
        /// `u32::MAX`.
        ///
        /// `WSARecvMsg`, which the socket's provider is asked for
        /// (`SIO_GET_EXTENSION_FUNCTION_POINTER`).
        pub fn recv_msg(
            &mut self,
            socket: impl AsSocket,
            mut bufs: Vec<Vec<u8>>,
            control: usize,
            flags: RecvFlags,
        ) -> Result<()> {
            let socket = socket.as_socket().as_raw();
            let words = control.div_ceil(size_of::<usize>());
            let control_len = words
                .checked_mul(size_of::<usize>())
                .and_then(|len| u32::try_from(len).ok())
                .ok_or(ErrorKind::InvalidInput)?;
            bufs.iter_mut().for_each(Vec::clear);
            let inner = self.prepare(socket as *mut c_void, Memory::Many(bufs))?;
            inner.fills = true;
            inner.has_source = true;
            inner.addr = RawAddr::new();
            inner.control.clear();
            inner
                .control
                .try_reserve_exact(words)
                .map_err(|_| ErrorKind::OutOfMemory)?;
            inner.control.resize(words, 0);
            inner.slices = Self::slices(&mut inner.bufs, true)?;
            inner.msg = sys_net::WsaMsg {
                name: inner.addr.as_mut_ptr(),
                name_len: RawAddr::CAPACITY as i32,
                bufs: inner.slices.as_mut_ptr(),
                count: len32(inner.slices.len()),
                control: RawIoSlice::new(inner.control.as_mut_ptr().cast(), control_len as usize),
                flags: 0,
            };
            let msg = &raw mut inner.msg;
            // SAFETY: the structure, the message, the array of buffers,
            // the buffers, the address and the control data are owned by
            // the allocation, which lives until the operation is
            // complete.
            let started = unsafe {
                sys_net::recv_msg_overlapped(socket, msg, flags, self.overlapped().cast())
            };
            self.started(Kind::Message, started)
        }

        /// The control messages of the datagram a
        /// [`recv_msg`](Self::recv_msg) received: `None` while it is in
        /// flight, if it failed, and for another kind of operation.
        pub fn control_messages(&self) -> Option<ControlMessages<'_>> {
            if self.kind() != Kind::Message {
                return None;
            }
            self.result()?.ok()?;
            // SAFETY: the allocation lives, and the operation is complete:
            // the system writes nothing any more, and nothing else does
            // while `self` is borrowed. `usize`s are bytes, and the system
            // wrote no more than the buffer holds.
            let data = unsafe {
                let inner = self.0.as_ptr();
                let control: &Vec<usize> = &(*inner).control;
                let len = (*inner).msg.control.len();
                let bytes = control.len() * size_of::<usize>();
                core::slice::from_raw_parts(control.as_ptr().cast::<u8>(), len.min(bytes))
            };
            Some(ControlMessages { data, next: 0 })
        }

        /// The address the datagram of a [`recv_msg`](Self::recv_msg)
        /// was sent to and the interface it came in by, from its control
        /// messages: `None` as for
        /// [`control_messages`](Self::control_messages), and when the
        /// socket did not tell them.
        pub fn packet_info(&self) -> Option<PacketInfo> {
            self.control_messages()?
                .find_map(|message| message.packet_info())
        }

        /// What the system says of the datagram a
        /// [`recv_msg`](Self::recv_msg) received: `None` as for
        /// [`control_messages`](Self::control_messages).
        pub fn message_flags(&self) -> Option<MessageFlags> {
            if self.kind() != Kind::Message {
                return None;
            }
            self.result()?.ok()?;
            // SAFETY: as in `control_messages`.
            let raw = unsafe { (*self.0.as_ptr()).msg.flags };
            Some(super::message_flags(raw))
        }

        /// Starts sending the content of `bufs` as one datagram, to
        /// `addr` or, with `None`, to the peer of a connected socket, as
        /// [`send_to_vectored`](Self::send_to_vectored) does; with
        /// `source`, from that address of the machine and by that
        /// interface ([`PacketInfo`]): the way to answer a datagram from
        /// the address it was sent to, on a socket bound to the
        /// unspecified address. A `source` of IPv4 on an IPv6 socket is
        /// sent as `IP_PKTINFO`, for a peer that is an IPv4 address of
        /// a dual-stack socket.
        ///
        /// [`take_buffers`](Self::take_buffers) hands the buffers back.
        ///
        /// `WSASendMsg`.
        pub fn send_msg(
            &mut self,
            socket: impl AsSocket,
            bufs: Vec<Vec<u8>>,
            addr: Option<&Address>,
            source: Option<&PacketInfo>,
            flags: SendFlags,
        ) -> Result<()> {
            let mut room = [0u8; super::PACKET_INFO_SPACE];
            let mut control = ControlBuilder::new(&mut room);
            if let Some(source) = source {
                control.packet_info(source)?;
            }
            self.send_msg_with(socket, bufs, addr, control.as_bytes(), flags)
        }

        /// [`send_msg`](Self::send_msg) with the control messages
        /// `control` holds, which the operation copies: those a
        /// [`ControlBuilder`] writes, the source of the datagram, its
        /// codepoint of ECN and others. What the system does not take
        /// fails the send, at the start or as the outcome.
        ///
        /// Fails with [`InvalidInput`](ErrorKind::InvalidInput) for
        /// control data beyond `u32::MAX` bytes.
        ///
        /// `WSASendMsg`.
        pub fn send_msg_with(
            &mut self,
            socket: impl AsSocket,
            bufs: Vec<Vec<u8>>,
            addr: Option<&Address>,
            control: &[u8],
            flags: SendFlags,
        ) -> Result<()> {
            let socket = socket.as_socket().as_raw();
            let addr = addr.map(RawAddr::encode).transpose()?;
            u32::try_from(control.len()).map_err(|_| ErrorKind::InvalidInput)?;
            let inner = self.prepare(socket as *mut c_void, Memory::Many(bufs))?;
            inner.slices = Self::slices(&mut inner.bufs, false)?;
            let (name, name_len) = match addr {
                Some(addr) => {
                    inner.addr = addr;
                    (inner.addr.as_mut_ptr(), inner.addr.len() as i32)
                }
                None => (ptr::null_mut(), 0),
            };
            inner.control.clear();
            let control = if control.is_empty() {
                RawIoSlice::EMPTY
            } else {
                let words = control.len().div_ceil(size_of::<usize>());
                inner
                    .control
                    .try_reserve_exact(words)
                    .map_err(|_| ErrorKind::OutOfMemory)?;
                inner.control.resize(words, 0);
                let data = inner.control.as_mut_ptr().cast::<u8>();
                // SAFETY: the words hold at least that many bytes, and
                // the two do not overlap.
                unsafe { ptr::copy_nonoverlapping(control.as_ptr(), data, control.len()) };
                RawIoSlice::new(data, control.len())
            };
            inner.msg = sys_net::WsaMsg {
                name,
                name_len,
                bufs: inner.slices.as_mut_ptr(),
                count: len32(inner.slices.len()),
                control,
                flags: 0,
            };
            let msg = &raw const inner.msg;
            // SAFETY: as in `recv_msg`; the memory is read.
            let started = unsafe {
                sys_net::send_msg_overlapped(socket, msg, flags, self.overlapped().cast())
            };
            self.started(Kind::Transfer, started)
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
            let inner = self.prepare(socket as *mut c_void, Memory::One(buf))?;
            let (ptr, len) = (inner.buf.as_ptr(), len32(inner.buf.len()));
            // SAFETY: as in `read`.
            let started = unsafe {
                sys_net::send_overlapped(socket, ptr, len, flags, self.overlapped().cast())
            };
            self.started(Kind::Transfer, started)
        }

        /// [`send`](Self::send) from memory the caller keeps: the `len`
        /// bytes at `ptr`.
        ///
        /// # Safety
        ///
        /// As [`write_kept`](Self::write_kept).
        pub unsafe fn send_kept(
            &mut self,
            socket: impl AsSocket,
            ptr: *const u8,
            len: usize,
            flags: SendFlags,
        ) -> Result<()> {
            let socket = socket.as_socket().as_raw();
            self.prepare(socket as *mut c_void, Memory::None)?;
            // SAFETY: as in `read_kept`.
            let started = unsafe {
                sys_net::send_overlapped(socket, ptr, len32(len), flags, self.overlapped().cast())
            };
            self.started(Kind::Transfer, started)
        }

        fn transmit_vectored(
            &mut self,
            socket: impl AsSocket,
            bufs: Vec<Vec<u8>>,
            addr: Option<&Address>,
            flags: SendFlags,
        ) -> Result<()> {
            let socket = socket.as_socket().as_raw();
            let addr = addr.map(RawAddr::encode).transpose()?;
            let inner = self.prepare(socket as *mut c_void, Memory::Many(bufs))?;
            let slices = Self::slices(&mut inner.bufs, false)?;
            let to = addr.map(|addr| {
                inner.addr = addr;
                &raw const inner.addr
            });
            // SAFETY: as in `receive_vectored`.
            let started = unsafe {
                sys_net::send_vectored_overlapped(
                    socket,
                    slices.as_ptr(),
                    len32(slices.len()),
                    flags,
                    to,
                    self.overlapped().cast(),
                )
            };
            self.started(Kind::Transfer, started)
        }

        /// Starts sending the content of `bufs`, one after the other, on
        /// `socket`, as [`net::send_vectored`](crate::net::send_vectored)
        /// does: as one datagram, on a socket of datagrams.
        /// [`take_buffers`](Self::take_buffers) hands the buffers back.
        ///
        /// `WSASend`, with several buffers.
        pub fn send_vectored(
            &mut self,
            socket: impl AsSocket,
            bufs: Vec<Vec<u8>>,
            flags: SendFlags,
        ) -> Result<()> {
            self.transmit_vectored(socket, bufs, None, flags)
        }

        fn transmit_kept(
            &mut self,
            socket: impl AsSocket,
            bufs: &[IoSlice<'_>],
            addr: Option<&Address>,
            flags: SendFlags,
        ) -> Result<()> {
            let socket = socket.as_socket().as_raw();
            let addr = addr.map(RawAddr::encode).transpose()?;
            let mut empty = RawIoSlice::new(ptr::null_mut(), 0);
            // `IoSlice` is a `WSABUF`, which the call only reads.
            let (slices, count) =
                Self::kept_slices(bufs.as_ptr().cast_mut().cast(), bufs.len(), &mut empty)?;
            let inner = self.prepare(socket as *mut c_void, Memory::None)?;
            let to = addr.map(|addr| {
                inner.addr = addr;
                &raw const inner.addr
            });
            // SAFETY: as in `receive_kept`; the memory is read.
            let started = unsafe {
                sys_net::send_vectored_overlapped(
                    socket,
                    slices,
                    count,
                    flags,
                    to,
                    self.overlapped().cast(),
                )
            };
            self.started(Kind::Transfer, started)
        }

        /// [`send_vectored`](Self::send_vectored) from memory the caller
        /// keeps: what the buffers of `bufs` describe, one after the
        /// other. `bufs` itself is read by this call, and may go as soon
        /// as it returns.
        ///
        /// Fails with [`InvalidInput`](ErrorKind::InvalidInput) for more
        /// than `u32::MAX` buffers.
        ///
        /// `WSASend`, with several buffers.
        ///
        /// # Safety
        ///
        /// The memory every buffer of `bufs` describes must stay readable,
        /// and nothing may write it, from this call until the operation is
        /// complete, as for [`write_kept`](Self::write_kept).
        pub unsafe fn send_vectored_kept(
            &mut self,
            socket: impl AsSocket,
            bufs: &[IoSlice<'_>],
            flags: SendFlags,
        ) -> Result<()> {
            self.transmit_kept(socket, bufs, None, flags)
        }

        /// [`send_to_vectored`](Self::send_to_vectored) from memory the
        /// caller keeps, as
        /// [`send_vectored_kept`](Self::send_vectored_kept).
        ///
        /// `WSASendTo`, with several buffers.
        ///
        /// # Safety
        ///
        /// As [`send_vectored_kept`](Self::send_vectored_kept).
        pub unsafe fn send_to_vectored_kept(
            &mut self,
            socket: impl AsSocket,
            bufs: &[IoSlice<'_>],
            addr: &Address,
            flags: SendFlags,
        ) -> Result<()> {
            self.transmit_kept(socket, bufs, Some(addr), flags)
        }

        /// Starts sending `buf` as one datagram to `addr`, as
        /// [`net::send_to`](crate::net::send_to) does.
        ///
        /// `WSASendTo`.
        pub fn send_to(
            &mut self,
            socket: impl AsSocket,
            buf: Vec<u8>,
            addr: &Address,
            flags: SendFlags,
        ) -> Result<()> {
            let socket = socket.as_socket().as_raw();
            let addr = RawAddr::encode(addr)?;
            let inner = self.prepare(socket as *mut c_void, Memory::One(buf))?;
            inner.addr = addr;
            let slice = RawIoSlice::new(inner.buf.as_mut_ptr(), inner.buf.len());
            let to = Some(&raw const inner.addr);
            // SAFETY: as in `receive_vectored`.
            let started = unsafe {
                sys_net::send_vectored_overlapped(
                    socket,
                    &raw const slice,
                    1,
                    flags,
                    to,
                    self.overlapped().cast(),
                )
            };
            self.started(Kind::Transfer, started)
        }

        /// Starts sending the content of `bufs` as one datagram to
        /// `addr`, as
        /// [`net::send_to_vectored`](crate::net::send_to_vectored) does.
        ///
        /// `WSASendTo`, with several buffers.
        pub fn send_to_vectored(
            &mut self,
            socket: impl AsSocket,
            bufs: Vec<Vec<u8>>,
            addr: &Address,
            flags: SendFlags,
        ) -> Result<()> {
            self.transmit_vectored(socket, bufs, Some(addr), flags)
        }

        /// Starts sending what the file of `file` holds on `socket`, a
        /// connected stream: `len` bytes from `offset`, or with `None`
        /// everything from `offset` to the end of the file. The outcome
        /// is the count of bytes sent. The system reads the file itself,
        /// through its cache: nothing passes through the program.
        ///
        /// `file` is open for reading, overlapped or not. The system is
        /// given a **duplicate of its handle** (`DuplicateHandle`), which
        /// the operation keeps until it is over: it closes it once it
        /// knows the operation is complete ([`result`](Self::result),
        /// and what calls it), when the next operation starts, or when it
        /// is dropped. `file` may thus be closed as soon as this has
        /// returned, and the send goes on: given the caller's handle,
        /// the operation had failed
        /// ([`BadHandle`](ErrorKind::BadHandle)) with it closed, and the
        /// number of a handle closed is given to the next one opened,
        /// which the system would have sent. The duplicate is the same
        /// open file: until it is closed, the file is open as `file` had
        /// it (its sharing, a deletion that waits for the last handle).
        /// The position of a handle that has one is not where the file is
        /// read from, and the system moves it all the same, to the end
        /// of what was sent, on most machines and not on all (measured):
        /// it is not to be relied on once the handle was given to this.
        /// From the end of
        /// the file nothing is sent, and the outcome is 0.
        /// By Microsoft's documentation, one call sends at most
        /// 2<sup>31</sup> - 2 bytes, a longer file being sent in parts,
        /// and a system that is not a server runs two of these at a time
        /// and queues the others.
        ///
        /// `TransmitFile`.
        pub fn send_file(
            &mut self,
            socket: impl AsSocket,
            file: impl AsHandle,
            offset: u64,
            len: Option<NonZeroU32>,
        ) -> Result<()> {
            let part = FilePart::new(file.as_handle(), offset, len);
            self.send_file_flags(
                socket,
                Some(part),
                Vec::new(),
                Vec::new(),
                TransmitFlags::empty(),
            )
        }

        /// [`send_file`](Self::send_file) with `head` sent before the
        /// file and `tail` after it, in the same operation: a header and
        /// a trailer around the content, with no copy of the content and
        /// one completion for the whole. With no `file`, the two buffers
        /// alone are sent (`offset` and `len` then mean nothing).
        ///
        /// The outcome is the count of every byte sent, the buffers'
        /// included. [`take_buffers`](Self::take_buffers) hands back the
        /// two buffers, `head` first, as they were given.
        ///
        /// Fails with [`InvalidInput`](ErrorKind::InvalidInput) for a
        /// buffer of more than `u32::MAX` bytes. What `send_file` says of
        /// the file holds here.
        ///
        /// `TransmitFile`, with `TRANSMIT_FILE_BUFFERS`.
        pub fn send_file_with(
            &mut self,
            socket: impl AsSocket,
            file: Option<BorrowedHandle<'_>>,
            offset: u64,
            len: Option<NonZeroU32>,
            head: Vec<u8>,
            tail: Vec<u8>,
        ) -> Result<()> {
            let part = file.map(|file| FilePart::new(file, offset, len));
            self.send_file_flags(socket, part, head, tail, TransmitFlags::empty())
        }

        /// [`send_file_with`](Self::send_file_with), the part of the file
        /// given whole, and with `flags`: shutting the connection down
        /// once everything is sent
        /// ([`DISCONNECT`](TransmitFlags::DISCONNECT)), completing before
        /// the peer has acknowledged the data, or saying which threads of
        /// the system do the work. A head and a tail that are empty are
        /// not sent.
        ///
        /// Fails with [`InvalidInput`](ErrorKind::InvalidInput) for
        /// [`WRITE_BEHIND`](TransmitFlags::WRITE_BEHIND) with `DISCONNECT`,
        /// which Microsoft's documentation does not have together.
        ///
        /// `TransmitFile`.
        pub fn send_file_flags(
            &mut self,
            socket: impl AsSocket,
            file: Option<FilePart<'_>>,
            head: Vec<u8>,
            tail: Vec<u8>,
            flags: TransmitFlags,
        ) -> Result<()> {
            let flags = super::transmit_flags(flags, false, false)?;
            let socket = socket.as_socket().as_raw();
            self.transmit_file(socket, None, file, head, tail, flags)
        }

        /// [`send_file_flags`](Self::send_file_flags), and then the
        /// socket is disconnected for reuse (`TF_REUSE_SOCKET`, with
        /// `TF_DISCONNECT`): the operation owns `socket`, a connected
        /// stream, until [`take_reusable`](Self::take_reusable) hands it
        /// back as a [`ReusableSocket`](super::ReusableSocket), for
        /// another accept or connect. What a server that serves a file
        /// and makes the next connection on the same socket does, in two
        /// operations.
        ///
        /// On an error nothing was started and `socket` is closed; so is
        /// [`WRITE_BEHIND`](TransmitFlags::WRITE_BEHIND), which
        /// Microsoft's documentation does not have with a reuse, an
        /// error ([`InvalidInput`](ErrorKind::InvalidInput)).
        ///
        /// `TransmitFile`.
        pub fn send_file_and_reuse(
            &mut self,
            socket: impl Into<OwnedSocket>,
            file: Option<FilePart<'_>>,
            head: Vec<u8>,
            tail: Vec<u8>,
            flags: TransmitFlags,
        ) -> Result<()> {
            let socket = socket.into();
            let flags = super::transmit_flags(flags, false, true)?;
            let raw = socket.as_raw();
            self.transmit_file(raw, Some(socket), file, head, tail, flags)
        }

        /// Disconnects `socket`, a connected stream, for reuse: a
        /// [`send_file_and_reuse`](Self::send_file_and_reuse) that sends
        /// nothing, which is how Microsoft's documentation has a socket
        /// readied for another `AcceptEx` or `ConnectEx`.
        ///
        /// `TransmitFile`, with no file and no buffers.
        pub fn disconnect_for_reuse(&mut self, socket: impl Into<OwnedSocket>) -> Result<()> {
            self.send_file_and_reuse(socket, None, Vec::new(), Vec::new(), TransmitFlags::empty())
        }

        fn transmit_file(
            &mut self,
            socket: sys_net::RawSocket,
            reused: Option<OwnedSocket>,
            file: Option<FilePart<'_>>,
            head: Vec<u8>,
            tail: Vec<u8>,
            flags: u32,
        ) -> Result<()> {
            let head_len = u32::try_from(head.len()).map_err(|_| ErrorKind::InvalidInput)?;
            let tail_len = u32::try_from(tail.len()).map_err(|_| ErrorKind::InvalidInput)?;
            let buffers = head_len != 0 || tail_len != 0;
            let memory = if buffers {
                let mut bufs = Vec::new();
                bufs.try_reserve_exact(2)
                    .map_err(|_| ErrorKind::OutOfMemory)?;
                bufs.push(head);
                bufs.push(tail);
                Memory::Many(bufs)
            } else {
                Memory::None
            };
            let reuse = reused.is_some();
            let inner = self.prepare(socket as *mut c_void, memory)?;
            inner.socket = reused;
            let (handle, offset, len) = match inner.hold(file) {
                Ok(file) => file,
                Err(error) => return self.transmitted(reuse, Err(error)),
            };
            inner.overlapped.offset = offset as u32;
            inner.overlapped.offset_high = (offset >> 32) as u32;
            let buffers = buffers.then(|| {
                inner.file_buffers = sys_net::TransmitBuffers {
                    head: inner.bufs[0].as_ptr(),
                    head_len,
                    tail: inner.bufs[1].as_ptr(),
                    tail_len,
                };
                &raw const inner.file_buffers
            });
            // SAFETY: the structure, the description of the buffers and
            // the buffers are owned by the allocation, which lives until
            // the operation is complete, as do a socket to reuse and the
            // duplicate of the file.
            let started = unsafe {
                sys_net::transmit_file(
                    socket,
                    handle,
                    len,
                    buffers,
                    self.overlapped().cast(),
                    flags,
                )
            };
            self.transmitted(reuse, started)
        }

        /// Records the start of a send of a file or of packets, which
        /// owns the socket if it is to reuse it.
        fn transmitted(&mut self, reuse: bool, started: Result<bool>) -> Result<()> {
            if started.is_err() {
                // SAFETY: nothing was started: only the system-free
                // members are touched.
                unsafe { (*self.0.as_ptr()).socket = None };
            }
            let kind = if reuse { Kind::Reuse } else { Kind::Transfer };
            self.started(kind, started)
        }

        /// [`send_file_flags`](Self::send_file_flags) from memory the
        /// caller keeps: `head` and `tail` are what the system sends
        /// before and after the file. The outcome is the count of every
        /// byte sent; there is nothing to take back. The file is the
        /// operation's to keep, as for `send_file_flags`: a duplicate of
        /// its handle.
        ///
        /// `TransmitFile`.
        ///
        /// # Safety
        ///
        /// The memory `head` and `tail` describe must stay readable, and
        /// nothing may write it, from this call until the operation is
        /// complete, as for [`write_kept`](Self::write_kept): the borrows
        /// end when this returns, and the system's do not.
        pub unsafe fn send_file_kept(
            &mut self,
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
            let inner = self.prepare(socket as *mut c_void, Memory::None)?;
            let (handle, offset, len) = match inner.hold(file) {
                Ok(file) => file,
                Err(error) => return self.started(Kind::Transfer, Err(error)),
            };
            inner.overlapped.offset = offset as u32;
            inner.overlapped.offset_high = (offset >> 32) as u32;
            inner.file_buffers = sys_net::TransmitBuffers {
                head: head.as_ptr(),
                head_len,
                tail: tail.as_ptr(),
                tail_len,
            };
            let buffers = (head_len != 0 || tail_len != 0).then_some(&raw const inner.file_buffers);
            // SAFETY: the structure, the description of the buffers and
            // the duplicate of the file are owned by the allocation, which
            // lives until the operation is complete; the memory is the
            // caller's to keep until then.
            let started = unsafe {
                sys_net::transmit_file(
                    socket,
                    handle,
                    len,
                    buffers,
                    self.overlapped().cast(),
                    flags,
                )
            };
            self.started(Kind::Transfer, started)
        }

        /// Starts sending `packets` on `socket`, one after the other:
        /// buffers the operation owns, and parts of files the system
        /// reads itself, as [`send_file`](Self::send_file) does. On a
        /// stream that is one sequence of bytes; on a socket of datagrams
        /// (connected) the elements up to one that
        /// [ends a packet](Packet::end_of_packet) are one datagram.
        ///
        /// The outcome is the count of bytes sent.
        /// [`take_buffers`](Self::take_buffers) hands back the buffers of
        /// the elements of memory, in their order.
        ///
        /// What `send_file` says of a file holds for each of them: the
        /// system is given a duplicate of its handle, which the operation
        /// keeps until it is over (one for elements that follow each
        /// other on the same handle).
        ///
        /// Fails with [`InvalidInput`](ErrorKind::InvalidInput) for more
        /// than `u32::MAX` elements, a buffer of more than `u32::MAX`
        /// bytes, or an offset beyond `i64::MAX`.
        ///
        /// `TransmitPackets`, which the socket's provider is asked for
        /// (`SIO_GET_EXTENSION_FUNCTION_POINTER`).
        pub fn send_packets(
            &mut self,
            socket: impl AsSocket,
            packets: Vec<Packet<'_>>,
        ) -> Result<()> {
            self.send_packets_flags(socket, packets, TransmitFlags::empty())
        }

        /// [`send_packets`](Self::send_packets) with `flags`, as
        /// [`send_file_flags`](Self::send_file_flags) has them, but for
        /// [`WRITE_BEHIND`](TransmitFlags::WRITE_BEHIND), which
        /// `TransmitPackets` has not
        /// ([`InvalidInput`](ErrorKind::InvalidInput)).
        ///
        /// `TransmitPackets`.
        pub fn send_packets_flags(
            &mut self,
            socket: impl AsSocket,
            packets: Vec<Packet<'_>>,
            flags: TransmitFlags,
        ) -> Result<()> {
            let flags = super::transmit_flags(flags, true, false)?;
            let socket = socket.as_socket().as_raw();
            self.transmit_packets(socket, None, packets, flags)
        }

        /// [`send_packets_flags`](Self::send_packets_flags), and then the
        /// socket is disconnected for reuse, as
        /// [`send_file_and_reuse`](Self::send_file_and_reuse) does:
        /// [`take_reusable`](Self::take_reusable) hands it back.
        ///
        /// `TransmitPackets`, with `TF_REUSE_SOCKET`.
        pub fn send_packets_and_reuse(
            &mut self,
            socket: impl Into<OwnedSocket>,
            packets: Vec<Packet<'_>>,
            flags: TransmitFlags,
        ) -> Result<()> {
            let socket = socket.into();
            let flags = super::transmit_flags(flags, true, true)?;
            let raw = socket.as_raw();
            self.transmit_packets(raw, Some(socket), packets, flags)
        }

        fn transmit_packets(
            &mut self,
            socket: sys_net::RawSocket,
            reused: Option<OwnedSocket>,
            packets: Vec<Packet<'_>>,
            flags: u32,
        ) -> Result<()> {
            let count = u32::try_from(packets.len()).map_err(|_| ErrorKind::InvalidInput)?;
            let mut elements = Vec::new();
            elements
                .try_reserve_exact(packets.len())
                .map_err(|_| ErrorKind::OutOfMemory)?;
            let mut bufs = Vec::new();
            for packet in packets {
                let kept = match &packet.data {
                    // The memory of a `Vec` stays where it is when the
                    // `Vec` is moved.
                    PacketData::Memory(buf) => KeptPacket::memory(buf),
                    PacketData::File(part) => KeptPacket::file(*part),
                };
                let kept = if packet.end {
                    kept.end_of_packet()
                } else {
                    kept
                };
                elements.push(kept.element()?);
                if let PacketData::Memory(buf) = packet.data {
                    bufs.try_reserve(1).map_err(|_| ErrorKind::OutOfMemory)?;
                    bufs.push(buf);
                }
            }
            let reuse = reused.is_some();
            let inner = self.prepare(socket as *mut c_void, Memory::Many(bufs))?;
            inner.socket = reused;
            if let Err(error) = inner.hold_packets(elements) {
                return self.transmitted(reuse, Err(error));
            }
            let packets = inner.packets.as_ptr();
            // SAFETY: the structure, the elements and the buffers are
            // owned by the allocation, which lives until the operation is
            // complete, as do a socket to reuse and the duplicates of the
            // files.
            let started = unsafe {
                sys_net::transmit_packets(socket, packets, count, self.overlapped().cast(), flags)
            };
            self.transmitted(reuse, started)
        }

        /// [`send_packets_flags`](Self::send_packets_flags) from memory
        /// the caller keeps: the elements of memory of `packets` are sent
        /// from where they are. `packets` itself is copied, and may go as
        /// soon as this returns; there are no buffers to take back. The
        /// files are the operation's to keep, as for
        /// `send_packets_flags`: duplicates of their handles.
        ///
        /// `TransmitPackets`.
        ///
        /// # Safety
        ///
        /// The memory of every element of `packets` must stay readable,
        /// and nothing may write it, from this call until the operation is
        /// complete, as for [`write_kept`](Self::write_kept).
        pub unsafe fn send_packets_kept(
            &mut self,
            socket: impl AsSocket,
            packets: &[KeptPacket<'_>],
            flags: TransmitFlags,
        ) -> Result<()> {
            let flags = super::transmit_flags(flags, true, false)?;
            let socket = socket.as_socket().as_raw();
            let count = u32::try_from(packets.len()).map_err(|_| ErrorKind::InvalidInput)?;
            let mut elements = Vec::new();
            elements
                .try_reserve_exact(packets.len())
                .map_err(|_| ErrorKind::OutOfMemory)?;
            for packet in packets {
                elements.push(packet.element()?);
            }
            let inner = self.prepare(socket as *mut c_void, Memory::None)?;
            if let Err(error) = inner.hold_packets(elements) {
                return self.started(Kind::Transfer, Err(error));
            }
            let packets = inner.packets.as_ptr();
            // SAFETY: the structure, the elements and the duplicates of
            // the files are owned by the allocation, which lives until
            // the operation is complete; the memory they name is the
            // caller's to keep until then.
            let started = unsafe {
                sys_net::transmit_packets(socket, packets, count, self.overlapped().cast(), flags)
            };
            self.started(Kind::Transfer, started)
        }

        /// The socket of a send that disconnects it for reuse
        /// ([`send_file_and_reuse`](Self::send_file_and_reuse),
        /// [`send_packets_and_reuse`](Self::send_packets_and_reuse),
        /// [`disconnect_for_reuse`](Self::disconnect_for_reuse)) that has
        /// completed: `None` while it is in flight, for another kind of
        /// operation, and once taken. If the operation failed, or was
        /// cancelled, this is its error and the socket is closed: it is
        /// in no state Microsoft's documentation tells.
        pub fn take_reusable(&mut self) -> Option<Result<super::ReusableSocket>> {
            if self.kind() != Kind::Reuse {
                return None;
            }
            let outcome = self.result()?;
            let inner = self.idle().ok()?;
            let socket = inner.socket.take()?;
            match outcome {
                Ok(_) => Some(Ok(super::ReusableSocket(socket))),
                Err(error) => Some(Err(error)),
            }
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
        /// `listener` stays open until the accepted socket is taken: see
        /// [`take_accepted`](Self::take_accepted).
        ///
        /// `AcceptEx`.
        pub fn accept(
            &mut self,
            listener: impl AsSocket,
            socket: impl Into<OwnedSocket>,
        ) -> Result<()> {
            let socket = socket.into();
            let listener = listener.as_socket().as_raw();
            let inner = self.prepare(listener as *mut c_void, Memory::None)?;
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
        /// `socket` stays open until the connect is finished: see
        /// [`finish_connect`](Self::finish_connect).
        ///
        /// `ConnectEx`.
        pub fn connect(&mut self, socket: impl AsSocket, addr: &Address) -> Result<()> {
            let socket = socket.as_socket().as_raw();
            let addr = RawAddr::encode(addr)?;
            self.prepare(socket as *mut c_void, Memory::None)?;
            // SAFETY: the structure is owned by the allocation, which
            // lives until the operation is complete; the address is read
            // by the call.
            let started =
                unsafe { sys_net::connect_overlapped(socket, &addr, self.overlapped().cast()) };
            self.started(Kind::Connect, started)
        }

        /// Starts waiting for a client to connect to `server`, an
        /// instance of a named pipe
        /// ([`pipe_server`](super::pipe_server)). The outcome is 0, or
        /// the error.
        ///
        /// `Ok(false)` means that **a client is connected already**:
        /// one that opened the pipe between the creation of the instance
        /// and this call, or the one the instance has had all along.
        /// Nothing was started, no completion will come, and the pipe is
        /// ready to be read and written. `Ok(true)` means the operation
        /// was started, as everywhere else.
        ///
        /// Fails with [`BrokenPipe`](ErrorKind::BrokenPipe)
        /// (`ERROR_NO_DATA`) when a client has connected and gone since:
        /// the instance wants [`disconnect_pipe`](super::disconnect_pipe)
        /// before it waits for another.
        ///
        /// `ConnectNamedPipe`.
        pub fn connect_pipe(&mut self, server: impl AsHandle) -> Result<bool> {
            let server = server.as_handle().as_raw();
            self.prepare(server, Memory::None)?;
            // SAFETY: the structure is owned by the allocation, which
            // lives until the operation is complete.
            let (started, waits) = match unsafe { sys::connect_pipe(server, self.overlapped()) } {
                Ok(sys::PipeConnect::Complete) => (Ok(true), true),
                Ok(sys::PipeConnect::Pending) => (Ok(false), true),
                Ok(sys::PipeConnect::Connected) => (Ok(false), false),
                Err(error) => (Err(error), false),
            };
            let kind = if waits { Kind::Transfer } else { Kind::Idle };
            self.started(kind, started).map(|()| waits)
        }

        /// Starts watching the directory of `directory` for changes: the
        /// operation completes when something that `filter` names has
        /// happened to an entry of the directory, or with `subtree` of
        /// any directory below it. [`changes`](Self::changes) then tells
        /// what, from records the system wrote in a buffer of `capacity`
        /// bytes that the operation makes and keeps.
        ///
        /// `directory` is a directory open for overlapped operation:
        /// [`open`](super::open) with
        /// [`OpenOptions::directory`](crate::fs::OpenOptions::directory).
        /// The system notes what happens to it from the first watch on,
        /// in a buffer of the size of that first watch, for as long as
        /// the handle is open: **what changes between one watch and the
        /// next is told by the next**, which is then complete as soon as
        /// it is started (and was started as pending all the same: its
        /// completion is queued). `filter` and `subtree` are the first
        /// watch's too.
        ///
        /// Changes come in the order they happened, several to a watch
        /// when they came together, and one thing a program does is
        /// often several of them: a file written in a directory below
        /// was told as added, then modified, and on x86_64, not on
        /// aarch64, the directory itself as modified before that.
        ///
        /// **The outcome is the count of bytes of the records, and 0
        /// means that changes were lost**: more happened than the buffer
        /// holds, and the program has to list the directory to know its
        /// state. A record is twelve bytes and the name; a few kilobytes
        /// hold a burst. On a directory of another machine the system
        /// takes at most 64 KiB (by Microsoft's documentation).
        ///
        /// `ReadDirectoryChangesW` (`NtNotifyChangeDirectoryFile`).
        pub fn watch(
            &mut self,
            directory: impl AsHandle,
            capacity: usize,
            filter: Watch,
            subtree: bool,
        ) -> Result<()> {
            self.start_watch(directory, capacity, filter, subtree, Records::Plain)
        }

        fn start_watch(
            &mut self,
            directory: impl AsHandle,
            capacity: usize,
            filter: Watch,
            subtree: bool,
            kind: Records,
        ) -> Result<()> {
            let directory = directory.as_handle().as_raw();
            // Extended records hold 64-bit numbers.
            let words = capacity.div_ceil(8);
            let len = words
                .checked_mul(8)
                .and_then(|len| u32::try_from(len).ok())
                .ok_or(ErrorKind::InvalidInput)?;
            let inner = self.prepare(directory, Memory::None)?;
            inner.records.clear();
            inner
                .records
                .try_reserve_exact(words)
                .map_err(|_| ErrorKind::OutOfMemory)?;
            inner.records.resize(words, 0);
            let records = inner.records.as_mut_ptr();
            // SAFETY: the structure and the buffer are owned by the
            // allocation, which lives until the operation is complete.
            let status = unsafe {
                super::start_watch(
                    directory,
                    self.overlapped(),
                    records,
                    len,
                    filter,
                    subtree,
                    kind,
                )
            };
            match status {
                Ok((status, kind)) => {
                    // SAFETY: a member the system knows nothing of.
                    unsafe { (*self.0.as_ptr()).records_kind = kind };
                    self.started_status(Kind::Watch, status)
                }
                Err(error) => self.started(Kind::Watch, Err(error)),
            }
        }

        /// The records a watch wrote, if it is complete, and their kind.
        fn records(&self) -> Option<(&[u64], Records)> {
            if self.kind() != Kind::Watch {
                return None;
            }
            let bytes = self.result()?.ok()?;
            // SAFETY: the allocation lives, and the operation is
            // complete: the system writes nothing any more, and nothing
            // else does while `self` is borrowed. The system wrote no
            // more than the buffer holds.
            unsafe {
                let inner = self.0.as_ptr();
                let records: &Vec<u64> = &(*inner).records;
                let records = &records[..bytes.div_ceil(8).min(records.len())];
                Some((records, (*inner).records_kind))
            }
        }

        /// The changes a [`watch`](Self::watch) was told of: `None` while
        /// it is in flight, if it failed, and for another kind of
        /// operation. An iterator of nothing when changes were lost (the
        /// outcome is then 0).
        pub fn changes(&self) -> Option<Changes<'_>> {
            match self.records()? {
                (records, Records::Plain) => Some(Changes::of(records)),
                _ => None,
            }
        }

        /// [`watch`](Self::watch), told of each change with what the
        /// file system knows of the file at that moment: its identifier
        /// and its parent's, its size, attributes and times
        /// ([`ExtendedChange`](super::ExtendedChange)). Read them with
        /// [`extended_changes`](Self::extended_changes).
        ///
        /// A record is 88 bytes and the name. What `watch` says holds,
        /// with one more thing: **the system notes changes in the form
        /// of the first watch of the handle**, which this and `watch`
        /// must not be mixed on.
        ///
        /// By Microsoft's documentation only NTFS has these records:
        /// another file system, or a directory of another machine, fails
        /// with the code of `ERROR_INVALID_FUNCTION` (1), at the start or
        /// as the outcome. Windows 10 before version 1709 has no such
        /// call: [`Unsupported`](ErrorKind::Unsupported) there.
        ///
        /// `ReadDirectoryChangesExW` with
        /// `ReadDirectoryNotifyExtendedInformation`
        /// (`NtNotifyChangeDirectoryFileEx`, which is looked up when first
        /// needed, so that a program still starts where it is missing).
        pub fn watch_extended(
            &mut self,
            directory: impl AsHandle,
            capacity: usize,
            filter: Watch,
            subtree: bool,
        ) -> Result<()> {
            self.start_watch(directory, capacity, filter, subtree, Records::Extended)
        }

        /// [`watch_extended`](Self::watch_extended), in the full records
        /// that came with Windows 11 version 22H2
        /// (`FILE_NOTIFY_FULL_INFORMATION`), which also say which of the
        /// names of the file the name is
        /// ([`ExtendedChange::name_flags`](super::ExtendedChange::name_flags)).
        /// A system that does not have them refuses them when the watch
        /// is started, and this then asks for extended records, whose
        /// changes have no such flags: what was started tells
        /// [`has_full_records`](Self::has_full_records). What
        /// `watch_extended` says holds, the form of the first watch of
        /// the handle included.
        ///
        /// `ReadDirectoryChangesExW` with
        /// `ReadDirectoryNotifyFullInformation`
        /// (`NtNotifyChangeDirectoryFileEx`).
        pub fn watch_full(
            &mut self,
            directory: impl AsHandle,
            capacity: usize,
            filter: Watch,
            subtree: bool,
        ) -> Result<()> {
            self.start_watch(directory, capacity, filter, subtree, Records::Full)
        }

        /// Whether the watch started last is one of full records: `false`
        /// for one that [`watch_full`](Self::watch_full) started with
        /// extended records, where the system has no full ones, and for
        /// any other operation.
        pub fn has_full_records(&self) -> bool {
            // SAFETY: the allocation lives, and the system knows nothing
            // of the member.
            self.kind() == Kind::Watch
                && unsafe { (*self.0.as_ptr()).records_kind } == Records::Full
        }

        /// The changes a [`watch_extended`](Self::watch_extended) or a
        /// [`watch_full`](Self::watch_full) was told of: `None` as for
        /// [`changes`](Self::changes), and for a plain watch.
        pub fn extended_changes(&self) -> Option<ExtendedChanges<'_>> {
            match self.records()? {
                (_, Records::Plain) => None,
                (records, kind) => Some(ExtendedChanges::of(records, kind == Records::Full)),
            }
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
            // nothing any more, and uses the files no more.
            let bytes = unsafe {
                super::release_files(&(*self.0.as_ptr()).files);
                ptr::read_volatile(&raw const (*self.overlapped()).internal_high)
            };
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
        /// until then, once taken, and for an operation that was given
        /// none, or several ([`take_buffers`](Self::take_buffers)).
        ///
        /// After a read or a receive its length is the count of bytes
        /// transferred (0 if the operation failed); after a write or a
        /// send it is as it was given.
        pub fn take_buffer(&mut self) -> Option<Vec<u8>> {
            let bytes = self.result().and_then(Result::ok).unwrap_or(0);
            let inner = self.idle().ok()?;
            if !inner.has_buf {
                return None;
            }
            inner.has_buf = false;
            let mut buf = core::mem::take(&mut inner.buf);
            if inner.fills {
                // SAFETY: the system wrote that many bytes at the start of
                // the buffer, and never more than its capacity.
                unsafe { buf.set_len(bytes.min(buf.capacity())) };
            }
            Some(buf)
        }

        /// The buffers of a vectored operation, once it is not in flight:
        /// `None` until then, once taken, and for another kind of
        /// operation.
        ///
        /// After a receive the count of bytes is shared out among them in
        /// order, each full before the next has anything; after a send
        /// they are as they were given.
        pub fn take_buffers(&mut self) -> Option<Vec<Vec<u8>>> {
            let mut bytes = self.result().and_then(Result::ok).unwrap_or(0);
            let inner = self.idle().ok()?;
            if !inner.has_bufs {
                return None;
            }
            inner.has_bufs = false;
            let mut bufs = core::mem::take(&mut inner.bufs);
            if inner.fills {
                for buf in &mut bufs {
                    let len = bytes.min(buf.capacity());
                    // SAFETY: the system filled the buffers in order, and
                    // wrote that many bytes at the start of this one.
                    unsafe { buf.set_len(len) };
                    bytes -= len;
                }
            }
            Some(bufs)
        }

        /// The socket of an [accept](Self::accept) that has completed, and
        /// the address of its peer: `None` while it is in flight, if the
        /// operation was not an accept, and once taken.
        ///
        /// The socket is connected, blocking and private to the process.
        /// If the accept failed, or was cancelled, this is its error and
        /// the socket is closed.
        ///
        /// **The listener must still be open, and be the same socket**:
        /// the system is told which one the socket came from
        /// (`SO_UPDATE_ACCEPT_CONTEXT`), without which it has no
        /// addresses, and it is told by the number the listener had when
        /// the accept was started, which the operation does not own.
        /// Closed before this is called, that number may have been given
        /// to another socket since, whose context the accepted one would
        /// then be given (its addresses, its options), or to something
        /// that is no socket, which fails.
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
        /// shut down and has no peer address).
        ///
        /// **The socket must still be open, and be the same socket**: the
        /// option is set on the number it had when the connect was
        /// started, which the operation does not own. Closed before this
        /// is called, that number may have been given to another socket
        /// since, which the option would then be set on.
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
            let inner = unsafe { Box::from_raw(self.0.as_ptr()) };
            super::release_files(&inner.files);
            drop(inner);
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

    /// One element of what [`Operation::send_packets`] sends: a buffer, or
    /// a part of a file.
    ///
    /// ```no_run
    /// # fn main() -> oscall::Result<()> {
    /// use std::num::NonZeroU32;
    ///
    /// use oscall::AsHandle;
    /// use oscall::fs::OpenOptions;
    /// use oscall::io::windows::{Operation, Packet};
    /// # let socket = oscall::net::socket(
    /// #     oscall::net::Family::Ipv4,
    /// #     oscall::net::Type::Stream,
    /// #     oscall::net::Protocol::Default,
    /// # )?;
    ///
    /// let file = oscall::fs::open("body", &OpenOptions::new().read(true))?;
    /// let mut send = Operation::new()?;
    /// send.send_packets(
    ///     &socket,
    ///     vec![
    ///         Packet::memory(b"HTTP/1.1 200 OK\r\n\r\n".to_vec()),
    ///         Packet::file(file.as_handle(), 0, None),
    ///     ],
    /// )?;
    /// # Ok(())
    /// # }
    /// ```
    #[derive(Debug)]
    pub struct Packet<'a> {
        data: PacketData<'a>,
        end: bool,
    }

    #[derive(Debug)]
    enum PacketData<'a> {
        Memory(Vec<u8>),
        File(FilePart<'a>),
    }

    impl<'a> Packet<'a> {
        /// The bytes of `buf`, which the operation owns until it is over
        /// (`TP_ELEMENT_MEMORY`).
        pub fn memory(buf: Vec<u8>) -> Self {
            Self {
                data: PacketData::Memory(buf),
                end: false,
            }
        }

        /// `len` bytes of the file of `file` from `offset`, or with
        /// `None` everything from `offset` to the end of the file
        /// (`TP_ELEMENT_FILE`). The handle is open for reading; the
        /// operation sends from a duplicate of it, which it keeps until
        /// it is over: see [`Operation::send_file`]. Open it for
        /// overlapped operation ([`open`](super::open)), as for
        /// [`KeptPacket::file`].
        pub fn file(file: crate::BorrowedHandle<'a>, offset: u64, len: Option<NonZeroU32>) -> Self {
            Self {
                data: PacketData::File(FilePart::new(file, offset, len)),
                end: false,
            }
        }

        /// Makes this the last element of a packet (`TP_ELEMENT_EOP`): on
        /// a socket of datagrams, what came since the previous end is one
        /// datagram.
        pub fn end_of_packet(mut self) -> Self {
            self.end = true;
            self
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
