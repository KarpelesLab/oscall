//! What Linux alone has: io_uring, the kernel's interface for I/O that
//! completes later.
//!
//! A [`Ring`] is two queues the program shares with the kernel. The program
//! writes *submission entries* ([`Sqe`]: one operation each, with a number
//! of the caller's choosing, the *user data*) to the first, tells the
//! kernel ([`Ring::submit`]), and later reads *completion entries*
//! ([`Cqe`]: the user data and the result) from the second
//! ([`Ring::pop`]), waiting for them if it wants to ([`Ring::wait`]). The
//! operation runs in the kernel meanwhile, whatever the handle is: unlike
//! [`event`](crate::event), which says when a socket *could* be read, this
//! reads it, and it works on files too.
//!
//! ```no_run
//! use oscall::io::linux::{Ring, Sqe};
//!
//! # fn main() -> oscall::Result<()> {
//! let file = oscall::fs::open("data", &oscall::fs::OpenOptions::new().read(true))?;
//! let mut ring = Ring::new(8)?;
//! let mut buf = [0u8; 4096];
//! // SAFETY: `buf` lives, and is not used, until the completion is taken.
//! let read = unsafe { Sqe::read(&file, buf.as_mut_ptr(), buf.len() as u32, 0) };
//! ring.push(read.user_data(7))?;
//! ring.wait(1, None)?;
//! let completion = ring.pop().expect("one completion was waited for");
//! assert_eq!(completion.user_data(), 7);
//! let count = completion.result()? as usize;
//! let _data = &buf[..count];
//! # Ok(())
//! # }
//! ```
//!
//! This module is thin: an entry is the kernel's `struct io_uring_sqe`, the
//! queues are the kernel's, and nothing is allocated or remembered about an
//! operation. What it adds is the setup (the three mappings, with
//! [`mem`](crate::mem)'s own `mmap`), the queue protocol with its memory
//! ordering, typed constructors for the common operations, and errors as
//! [`Error`]s.
//!
//! # Memory: where `unsafe` is
//!
//! The kernel reads and writes the memory an entry names *after* the call
//! that submitted it has returned, until the operation completes: nothing
//! in the types can hold a buffer for that long. So the constructors that
//! take a pointer are `unsafe`, and the contract is theirs:
//!
//! > Memory named by an entry that is pushed must stay valid, and for
//! > memory the kernel writes must not be used otherwise, **until the
//! > completion of that entry has been taken from the ring**.
//!
//! Three consequences that are easy to miss:
//!
//! - **Dropping the ring is not the end of its operations.** Closing the
//!   descriptor makes the kernel cancel them, in its own time: one that is
//!   running goes on writing to its buffer for a moment. Before freeing
//!   buffers, cancel what is in flight ([`Sqe::cancel`]) and take every
//!   completion ([`Ring::in_flight`] counts what is left); a buffer whose
//!   completion was never taken must not be freed at all.
//! - **Leaving a function is not either**, be it by `?` or by a panic:
//!   a buffer on the stack needs the completion to be taken on every path.
//! - **A cancelled operation still completes**, with
//!   [`Canceled`](crate::ErrorKind::Canceled) or with its result if the
//!   request came too late; its buffer is in use until that completion.
//!
//! The constructors that name no memory ([`Sqe::nop`], [`Sqe::fsync`],
//! [`Sqe::poll_add`], [`Sqe::cancel`], [`Sqe::close`]...) are safe, and so
//! are pushing, submitting and reaping.
//!
//! Handles are named by number and looked up by the kernel when the entry
//! is *submitted*; from then on the operation holds the file itself, and
//! closing the handle does not stop it. Close a handle after the entries
//! that name it are submitted, not between [`Ring::push`] and
//! [`Ring::submit`]: such an entry fails with
//! [`BadHandle`](crate::ErrorKind::BadHandle), or acts on whatever was
//! given the number since.
//!
//! # The two queues can be full
//!
//! - The submission queue holds what was pushed and not yet submitted:
//!   [`Ring::push`] fails with [`WouldBlock`](crate::ErrorKind::WouldBlock)
//!   when it is full, and [`Ring::submit`] empties it.
//! - The completion queue is twice that size unless
//!   [`Setup::cq_entries`] says otherwise, and the kernel does not stop
//!   taking submissions when it is full. Completions that find no room are
//!   kept by the kernel in a list of its own ([`Features::NODROP`], which
//!   every kernel oscall supports has) and [`Ring::overflowed`] says so;
//!   they are moved to the queue, as room is made, by the next
//!   [`Ring::wait`]. While some are held back, the kernel may refuse new
//!   submissions with [`ResourceBusy`](crate::ErrorKind::ResourceBusy).
//!   Nothing is lost unless the kernel cannot even allocate the list entry,
//!   which [`Ring::dropped`] counts.
//!
//! # Threads
//!
//! Every method that touches a queue takes `&mut self`: a ring is used by
//! one thread at a time, and can be sent to another. What a ring shares
//! with other threads is the kernel side, which is the kernel's concern.
//! To submit from several threads, give each its own ring, or guard one
//! with a lock.
//!
//! # Where there is no io_uring
//!
//! [`Ring::new`] reports what the kernel says, and there are three ways for
//! it to say no:
//!
//! - [`Unsupported`](crate::ErrorKind::Unsupported) (`ENOSYS`): the kernel
//!   was built without it, or the program runs under an emulator that does
//!   not pass it on (qemu-user);
//! - [`PermissionDenied`](crate::ErrorKind::PermissionDenied) (`EPERM`):
//!   the system call filter of a container refuses it, as Docker's default
//!   one does, or the administrator turned it off
//!   (`kernel.io_uring_disabled`);
//! - [`OutOfMemory`](crate::ErrorKind::OutOfMemory) (`ENOMEM`): the locked
//!   memory limit of the user leaves no room for the queues, on kernels
//!   that charge them to it.
//!
//! A program must be ready for all three and have another way: this is why
//! oscall has no portable interface made of it (see `docs/plan.md`). The
//! operations themselves came with different kernels, and the oldest one
//! oscall supports (5.10) has every operation this module has a constructor
//! for but [`Sqe::shutdown`] (5.11); [`Ring::probe`] tells what the running
//! kernel has.

use core::ffi::{CStr, c_void};
use core::fmt;
use core::ptr::{self, NonNull};
use core::sync::atomic::{AtomicU32, Ordering};
use core::time::Duration;

use crate::event::{Interest, Readiness};
use crate::fs::OpenOptions;
use crate::io::{IoSlice, IoSliceMut};
use crate::macros::flags;
use crate::net::{Address, AsSocket, RawAddr, RecvFlags, SendFlags, Shutdown};
use crate::sys::uring as sys;
use crate::{AsHandle, BorrowedHandle, Error, ErrorKind, OwnedHandle, Result};

// ---------------------------------------------------------------------------
// Entries
// ---------------------------------------------------------------------------

/// A submission entry as the kernel lays it out: `struct io_uring_sqe`, 64
/// bytes, with the first member of each of its unions.
///
/// It is public for [`Sqe::from_raw`], which makes an entry of any
/// operation the kernel has, whether or not this module knows it. The
/// meaning of each field depends on the operation: see `io_uring_enter(2)`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct RawSqe {
    /// The operation: an `IORING_OP_*` value (see [`Opcode`]).
    pub opcode: u8,
    /// `IOSQE_*` flags.
    pub flags: u8,
    /// The I/O priority of the request, or flags of the operation.
    pub ioprio: u16,
    /// The descriptor to work on, or an index among the registered files.
    pub fd: i32,
    /// An offset in the file; `addr2` for some operations.
    pub off: u64,
    /// A pointer to a buffer or to an array of buffers.
    pub addr: u64,
    /// The length of the buffer, or the number of buffers.
    pub len: u32,
    /// The flags of the operation (`rw_flags`, `msg_flags`,
    /// `timeout_flags`, `poll32_events`...).
    pub op_flags: u32,
    /// What the completion carries back.
    pub user_data: u64,
    /// An index among the registered buffers, or a group of buffers.
    pub buf_index: u16,
    /// The personality to run the request with.
    pub personality: u16,
    /// `splice_fd_in`, `file_index`, `addr_len`... by operation.
    pub file_index: u32,
    /// A third address, by operation.
    pub addr3: u64,
    /// Must be zero.
    pub pad: u64,
}

/// A completion entry: `struct io_uring_cqe`, the user data of the
/// submission and its result.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct Cqe {
    user_data: u64,
    res: i32,
    flags: u32,
}

/// `struct __kernel_timespec`: a time for [`Sqe::timeout`], in seconds and
/// nanoseconds, both 64 bits wide on every architecture.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct Timespec {
    /// Seconds.
    pub sec: i64,
    /// Nanoseconds, below a thousand million.
    pub nsec: i64,
}

const _: () = {
    assert!(size_of::<RawSqe>() == 64);
    assert!(core::mem::offset_of!(RawSqe, user_data) == 32);
    assert!(core::mem::offset_of!(RawSqe, addr3) == 48);
    assert!(size_of::<Cqe>() == 16);
    assert!(size_of::<Timespec>() == 16);
    assert!(size_of::<SockAddr>() >= RawAddr::CAPACITY + 4);
};

impl From<Duration> for Timespec {
    /// Seconds beyond what the kernel counts saturate.
    fn from(duration: Duration) -> Self {
        Self {
            sec: i64::try_from(duration.as_secs()).unwrap_or(i64::MAX),
            nsec: duration.subsec_nanos().into(),
        }
    }
}

/// A socket address in the system's layout, with its length: what
/// [`Sqe::connect`] reads and [`Sqe::accept`] fills.
#[repr(transparent)]
pub struct SockAddr(RawAddr);

impl SockAddr {
    /// Room for an address the kernel will write ([`Sqe::accept`]).
    pub fn new() -> Self {
        let mut raw = RawAddr::new();
        // The kernel is told how much room there is, and writes back how
        // much it used.
        raw.set_len(RawAddr::CAPACITY);
        Self(raw)
    }

    /// The address `addr`, for [`Sqe::connect`].
    ///
    /// Fails with [`InvalidInput`](ErrorKind::InvalidInput) for the unnamed
    /// Unix address, which names nothing to connect to.
    pub fn from_address(addr: &Address) -> Result<Self> {
        RawAddr::encode(addr).map(Self)
    }

    /// The address held: the one given, or the one the kernel wrote once an
    /// [accept](Sqe::accept) has completed. `None` if there is none yet, or
    /// if it is of a family oscall has no type for.
    pub fn address(&self) -> Option<Address> {
        self.0.decode()
    }
}

impl Default for SockAddr {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for SockAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SockAddr").field(&self.address()).finish()
    }
}

/// The operations this module names: the kernel's `IORING_OP_*` values,
/// for [`Probe::supports`] and [`RawSqe::opcode`].
///
/// The kernel has more, and gains some with every release:
/// [`Probe::supports_raw`] and [`Sqe::from_raw`] take any number.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
#[repr(u8)]
pub enum Opcode {
    /// Nothing: [`Sqe::nop`].
    Nop = 0,
    /// [`Sqe::readv`].
    Readv = 1,
    /// [`Sqe::writev`].
    Writev = 2,
    /// [`Sqe::fsync`].
    Fsync = 3,
    /// [`Sqe::read_fixed`].
    ReadFixed = 4,
    /// [`Sqe::write_fixed`].
    WriteFixed = 5,
    /// [`Sqe::poll_add`].
    PollAdd = 6,
    /// [`Sqe::poll_remove`].
    PollRemove = 7,
    /// `sendmsg`.
    Sendmsg = 9,
    /// `recvmsg`.
    Recvmsg = 10,
    /// [`Sqe::timeout`].
    Timeout = 11,
    /// [`Sqe::timeout_remove`].
    TimeoutRemove = 12,
    /// [`Sqe::accept`].
    Accept = 13,
    /// [`Sqe::cancel`].
    AsyncCancel = 14,
    /// [`Sqe::link_timeout`].
    LinkTimeout = 15,
    /// [`Sqe::connect`].
    Connect = 16,
    /// `fallocate`.
    Fallocate = 17,
    /// [`Sqe::openat`].
    Openat = 18,
    /// [`Sqe::close`].
    Close = 19,
    /// `statx`.
    Statx = 21,
    /// [`Sqe::read`].
    Read = 22,
    /// [`Sqe::write`].
    Write = 23,
    /// [`Sqe::send`].
    Send = 26,
    /// [`Sqe::recv`].
    Recv = 27,
    /// `openat2`.
    Openat2 = 28,
    /// `splice`.
    Splice = 30,
    /// [`Sqe::shutdown`] (Linux 5.11).
    Shutdown = 34,
    /// `renameat2` (Linux 5.11).
    Renameat = 35,
    /// `unlinkat` (Linux 5.11).
    Unlinkat = 36,
    /// `mkdirat` (Linux 5.15).
    Mkdirat = 37,
    /// `socket` (Linux 5.19).
    Socket = 45,
}

flags! {
    /// How the kernel treats an entry among the others: [`Sqe::flags`].
    /// The values are the kernel's (`IOSQE_*`).
    pub struct SqeFlags: u8 {
        /// The entries pushed before this one complete before it starts.
        const DRAIN = 1 << 1;
        /// The next entry starts when this one has succeeded, and is
        /// cancelled if it fails (a short read or write is a failure
        /// here): a *link*, which goes on for as long as entries have the
        /// flag.
        const LINK = 1 << 2;
        /// As [`LINK`](Self::LINK), but the next entry starts whatever
        /// happened to this one.
        const HARD_LINK = 1 << 3;
        /// Do not try the operation at once: hand it to a worker thread
        /// of the kernel straight away.
        const ASYNC = 1 << 4;
    }
}

flags! {
    /// What the running kernel's io_uring can do: [`Ring::features`]. The
    /// values are the kernel's (`IORING_FEAT_*`); a kernel may set bits
    /// that have no name here.
    pub struct Features: u32 {
        /// The two queues are one mapping (Linux 5.4).
        const SINGLE_MMAP = 1 << 0;
        /// Completions that find the queue full are kept, not dropped
        /// (Linux 5.5).
        const NODROP = 1 << 1;
        /// What an entry points to, other than buffers to transfer, need
        /// not outlive [`Ring::submit`] (Linux 5.5).
        const SUBMIT_STABLE = 1 << 2;
        /// An offset of `u64::MAX` means the position of the handle
        /// (Linux 5.6).
        const RW_CUR_POS = 1 << 3;
        /// Operations on sockets and pipes wait for readiness in the
        /// kernel, with no worker thread (Linux 5.7).
        const FAST_POLL = 1 << 5;
        /// [`Ring::wait`] takes a timeout (Linux 5.11).
        const EXT_ARG = 1 << 8;
        /// The workers are threads of the process (Linux 5.12).
        const NATIVE_WORKERS = 1 << 9;
    }
}

/// An offset that means "at the position of the handle, and move it", as
/// [`read`](crate::io::read()) does. See [`Sqe::read`].
pub const CURRENT_POSITION: u64 = u64::MAX;

/// A submission entry: one operation for the kernel to do, and the number
/// that will name its completion.
///
/// A constructor makes the entry of an operation; [`user_data`] and
/// [`flags`] then say how it is named and how it runs. An entry does
/// nothing until it is [pushed](Ring::push) and
/// [submitted](Ring::submit). It is plain data, and copying one makes
/// another request for the same operation, bound by the same
/// [contract](self#memory-where-unsafe-is).
///
/// [`user_data`]: Self::user_data
/// [`flags`]: Self::flags
#[derive(Clone, Copy, Debug)]
#[repr(transparent)]
pub struct Sqe(RawSqe);

/// The number of a handle, as an entry names it.
fn fd(handle: impl AsHandle) -> i32 {
    handle.as_handle().as_raw()
}

/// The number of a socket, which is a handle here.
fn socket_fd(socket: impl AsSocket) -> i32 {
    socket.as_socket().as_raw()
}

impl Sqe {
    const fn op(opcode: Opcode, fd: i32) -> RawSqe {
        RawSqe {
            opcode: opcode as u8,
            flags: 0,
            ioprio: 0,
            fd,
            off: 0,
            addr: 0,
            len: 0,
            op_flags: 0,
            user_data: 0,
            buf_index: 0,
            personality: 0,
            file_index: 0,
            addr3: 0,
            pad: 0,
        }
    }

    /// An entry made field by field: the way to any operation the kernel
    /// has.
    ///
    /// # Safety
    ///
    /// As the operation requires: whatever memory the entry names must be
    /// valid as the kernel uses it, until the completion of the entry has
    /// been taken from the ring it was pushed to. See the
    /// [module documentation](self#memory-where-unsafe-is).
    #[inline]
    pub const unsafe fn from_raw(raw: RawSqe) -> Self {
        Self(raw)
    }

    /// The entry, as the kernel will read it.
    #[inline]
    pub const fn as_raw(&self) -> &RawSqe {
        &self.0
    }

    /// Sets the number the completion of this entry will carry: any value,
    /// which the kernel only copies. It is 0 otherwise.
    #[inline]
    pub const fn user_data(mut self, user_data: u64) -> Self {
        self.0.user_data = user_data;
        self
    }

    /// Adds `flags` to the entry.
    #[inline]
    pub const fn flags(mut self, flags: SqeFlags) -> Self {
        self.0.flags |= flags.bits();
        self
    }

    /// Makes the entry work on a [registered file](Ring::register_files)
    /// instead of the handle it was made with: `index` is its place in the
    /// slice that was registered.
    #[inline]
    pub const fn fixed_file(mut self, index: u32) -> Self {
        self.0.fd = index as i32;
        self.0.flags |= sys::IOSQE_FIXED_FILE;
        self
    }

    /// Does nothing, and completes with 0.
    #[inline]
    pub const fn nop() -> Self {
        Self(Self::op(Opcode::Nop, -1))
    }

    /// Reads up to `len` bytes from `handle` into `buf`, at `offset` bytes
    /// from the start of the file: the completion has the count, 0 at the
    /// end. `offset` is [`CURRENT_POSITION`] to read at the position of
    /// the handle and move it, which is the only way for a handle that has
    /// none (a pipe, a socket, a terminal).
    ///
    /// # Safety
    ///
    /// `buf` must be valid for writes of `len` bytes, and not used
    /// otherwise, until the completion of the entry has been taken: see
    /// the [module documentation](self#memory-where-unsafe-is).
    #[inline]
    pub unsafe fn read(handle: impl AsHandle, buf: *mut u8, len: u32, offset: u64) -> Self {
        let mut raw = Self::op(Opcode::Read, fd(handle));
        raw.addr = buf.addr() as u64;
        raw.len = len;
        raw.off = offset;
        Self(raw)
    }

    /// Writes `len` bytes from `buf` to `handle`, at `offset` (see
    /// [`read`](Self::read)): the completion has the count, which may be
    /// less.
    ///
    /// # Safety
    ///
    /// `buf` must be valid for reads of `len` bytes, and not written to,
    /// until the completion of the entry has been taken.
    #[inline]
    pub unsafe fn write(handle: impl AsHandle, buf: *const u8, len: u32, offset: u64) -> Self {
        let mut raw = Self::op(Opcode::Write, fd(handle));
        raw.addr = buf.addr() as u64;
        raw.len = len;
        raw.off = offset;
        Self(raw)
    }

    /// [`read`](Self::read) into `count` buffers, filling each before the
    /// next (`preadv2`).
    ///
    /// # Safety
    ///
    /// `bufs` must point to `count` buffers. The array and the buffers
    /// must be valid, and the buffers not used otherwise, until the
    /// completion of the entry has been taken. (The kernel has copied the
    /// array itself once the entry is submitted, where it says
    /// [`Features::SUBMIT_STABLE`].)
    #[inline]
    pub unsafe fn readv(
        handle: impl AsHandle,
        bufs: *const IoSliceMut<'_>,
        count: u32,
        offset: u64,
    ) -> Self {
        let mut raw = Self::op(Opcode::Readv, fd(handle));
        raw.addr = bufs.addr() as u64;
        raw.len = count;
        raw.off = offset;
        Self(raw)
    }

    /// [`write`](Self::write) from `count` buffers, in order (`pwritev2`).
    ///
    /// # Safety
    ///
    /// As [`readv`](Self::readv); the buffers are read.
    #[inline]
    pub unsafe fn writev(
        handle: impl AsHandle,
        bufs: *const IoSlice<'_>,
        count: u32,
        offset: u64,
    ) -> Self {
        let mut raw = Self::op(Opcode::Writev, fd(handle));
        raw.addr = bufs.addr() as u64;
        raw.len = count;
        raw.off = offset;
        Self(raw)
    }

    /// [`read`](Self::read) into memory that is part of a
    /// [registered buffer](Ring::register_buffers), the one at `index` in
    /// the slice that was registered: the kernel has the memory mapped
    /// already.
    ///
    /// # Safety
    ///
    /// As [`read`](Self::read). The range must lie within the registered
    /// buffer, or the operation fails.
    #[inline]
    pub unsafe fn read_fixed(
        handle: impl AsHandle,
        buf: *mut u8,
        len: u32,
        offset: u64,
        index: u16,
    ) -> Self {
        let mut raw = Self::op(Opcode::ReadFixed, fd(handle));
        raw.addr = buf.addr() as u64;
        raw.len = len;
        raw.off = offset;
        raw.buf_index = index;
        Self(raw)
    }

    /// [`write`](Self::write) from memory that is part of a
    /// [registered buffer](Ring::register_buffers).
    ///
    /// # Safety
    ///
    /// As [`write`](Self::write). The range must lie within the registered
    /// buffer, or the operation fails.
    #[inline]
    pub unsafe fn write_fixed(
        handle: impl AsHandle,
        buf: *const u8,
        len: u32,
        offset: u64,
        index: u16,
    ) -> Self {
        let mut raw = Self::op(Opcode::WriteFixed, fd(handle));
        raw.addr = buf.addr() as u64;
        raw.len = len;
        raw.off = offset;
        raw.buf_index = index;
        Self(raw)
    }

    /// Writes what the system holds of the file to its storage: all of it,
    /// or with `data_only` what is needed to read the data back
    /// (`fdatasync`).
    #[inline]
    pub fn fsync(handle: impl AsHandle, data_only: bool) -> Self {
        let mut raw = Self::op(Opcode::Fsync, fd(handle));
        if data_only {
            raw.op_flags = sys::IORING_FSYNC_DATASYNC;
        }
        Self(raw)
    }

    /// Accepts a connection on the listening `socket`. The completion has
    /// the number of the new socket, which is close-on-exec and blocking,
    /// and which nothing owns until it is given an owner:
    /// `OwnedSocket::from_raw(completion.result()? as i32)`.
    ///
    /// `addr` is where the kernel writes the address of the peer, or null.
    /// Give each accept a [`SockAddr::new`] of its own: the kernel reads
    /// from it how much room there is, and leaves there how much it used.
    ///
    /// # Safety
    ///
    /// `addr` must be null or point to a [`SockAddr::new`] that is valid,
    /// and not used otherwise, until the completion of the entry has been
    /// taken.
    #[inline]
    pub unsafe fn accept(socket: impl AsSocket, addr: *mut SockAddr) -> Self {
        let mut raw = Self::op(Opcode::Accept, socket_fd(socket));
        if !addr.is_null() {
            raw.addr = addr.addr() as u64;
            // `addr2`: where the length is.
            raw.off = (addr.addr() + RawAddr::LEN_OFFSET) as u64;
        }
        raw.op_flags = crate::sys::net::SOCK_CLOEXEC as u32;
        Self(raw)
    }

    /// Connects `socket` to `addr`. The completion has 0, or the error.
    ///
    /// # Safety
    ///
    /// `addr` must point to a [`SockAddr`] that is valid until the entry
    /// has been submitted (until its completion has been taken, on a
    /// kernel without [`Features::SUBMIT_STABLE`]).
    #[inline]
    pub unsafe fn connect(socket: impl AsSocket, addr: *const SockAddr) -> Self {
        let mut raw = Self::op(Opcode::Connect, socket_fd(socket));
        raw.addr = addr.addr() as u64;
        // SAFETY: the caller's contract: `addr` points to a `SockAddr`.
        raw.off = u64::from(unsafe { (*addr).0.len() });
        Self(raw)
    }

    /// Sends `len` bytes from `buf` on `socket`, as
    /// [`net::send`](crate::net::send) does: the completion has the count.
    /// No `SIGPIPE` is raised.
    ///
    /// # Safety
    ///
    /// As [`write`](Self::write).
    #[inline]
    pub unsafe fn send(socket: impl AsSocket, buf: *const u8, len: u32, flags: SendFlags) -> Self {
        let mut raw = Self::op(Opcode::Send, socket_fd(socket));
        raw.addr = buf.addr() as u64;
        raw.len = len;
        raw.op_flags = crate::sys::net::send_flags(flags) as u32;
        Self(raw)
    }

    /// Receives up to `len` bytes from `socket` into `buf`, as
    /// [`net::recv`](crate::net::recv) does: the completion has the count,
    /// 0 when the peer has closed a stream.
    ///
    /// # Safety
    ///
    /// As [`read`](Self::read).
    #[inline]
    pub unsafe fn recv(socket: impl AsSocket, buf: *mut u8, len: u32, flags: RecvFlags) -> Self {
        let mut raw = Self::op(Opcode::Recv, socket_fd(socket));
        raw.addr = buf.addr() as u64;
        raw.len = len;
        raw.op_flags = crate::sys::net::recv_flags(flags) as u32;
        Self(raw)
    }

    /// Shuts down one or both directions of `socket`, as
    /// [`net::shutdown`](crate::net::shutdown) does (Linux 5.11).
    #[inline]
    pub fn shutdown(socket: impl AsSocket, how: Shutdown) -> Self {
        let mut raw = Self::op(Opcode::Shutdown, socket_fd(socket));
        raw.len = match how {
            Shutdown::Read => 0,
            Shutdown::Write => 1,
            Shutdown::Both => 2,
        };
        Self(raw)
    }

    /// Completes when the time `*time` has passed, counted from the
    /// submission on the monotonic clock, with an error whose
    /// [`raw_os_error`](crate::Error::raw_os_error) is `ETIME` (its kind
    /// is [`TimedOut`](ErrorKind::TimedOut)): that is the timeout doing
    /// its job. With `count` other than 0 it completes earlier, with 0,
    /// once that many other completions have been posted.
    ///
    /// # Safety
    ///
    /// `time` must point to a [`Timespec`] that is valid until the entry
    /// has been submitted.
    #[inline]
    pub unsafe fn timeout(time: *const Timespec, count: u32) -> Self {
        let mut raw = Self::op(Opcode::Timeout, -1);
        raw.addr = time.addr() as u64;
        raw.len = 1;
        raw.off = u64::from(count);
        Self(raw)
    }

    /// As [`timeout`](Self::timeout), for a time of the monotonic clock
    /// ([`Clock::Monotonic`](crate::time::Clock::Monotonic)) instead of a
    /// delay.
    ///
    /// # Safety
    ///
    /// As [`timeout`](Self::timeout).
    #[inline]
    pub unsafe fn timeout_at(time: *const Timespec, count: u32) -> Self {
        // SAFETY: the caller's contract.
        let mut sqe = unsafe { Self::timeout(time, count) };
        sqe.0.op_flags = sys::IORING_TIMEOUT_ABS;
        sqe
    }

    /// Removes the [timeout](Self::timeout) whose user data is
    /// `user_data`: that one completes with
    /// [`Canceled`](ErrorKind::Canceled), this one with 0, or with
    /// [`NotFound`](ErrorKind::NotFound) if there is no such timeout (any
    /// more).
    #[inline]
    pub const fn timeout_remove(user_data: u64) -> Self {
        let mut raw = Self::op(Opcode::TimeoutRemove, -1);
        raw.addr = user_data;
        Self(raw)
    }

    /// Bounds the entry pushed just before this one, which must have
    /// [`SqeFlags::LINK`]: if that operation has not completed after
    /// `*time`, it is cancelled. This entry then completes with `ETIME`,
    /// and with [`Canceled`](ErrorKind::Canceled) if the operation
    /// completed in time.
    ///
    /// # Safety
    ///
    /// As [`timeout`](Self::timeout).
    #[inline]
    pub unsafe fn link_timeout(time: *const Timespec) -> Self {
        let mut raw = Self::op(Opcode::LinkTimeout, -1);
        raw.addr = time.addr() as u64;
        raw.len = 1;
        Self(raw)
    }

    /// Asks for the operation whose user data is `user_data` to be
    /// cancelled. This entry completes with 0 if it was, with
    /// [`NotFound`](ErrorKind::NotFound) if there is no such operation (it
    /// completed already), and with an error whose kind is
    /// [`InProgress`](ErrorKind::InProgress) (`EALREADY`) if it is running
    /// and may or may not stop.
    ///
    /// The operation itself always completes, with
    /// [`Canceled`](ErrorKind::Canceled) if it was stopped: its memory is
    /// in use until then.
    #[inline]
    pub const fn cancel(user_data: u64) -> Self {
        let mut raw = Self::op(Opcode::AsyncCancel, -1);
        raw.addr = user_data;
        Self(raw)
    }

    /// Completes once, when `handle` is ready for `interest`: the
    /// completion says what is true of it ([`Cqe::readiness`]). It is
    /// [`event::poll`](crate::event::poll) for one handle, without the
    /// wait.
    #[inline]
    pub fn poll_add(handle: impl AsHandle, interest: Interest) -> Self {
        let handle = handle.as_handle();
        let mut raw = Self::op(Opcode::PollAdd, handle.as_raw());
        let events = crate::sys::event::PollFd::new(handle.as_raw(), interest).events();
        // `poll32_events`, which is `poll_events` on a little-endian
        // target, the only kind oscall has.
        raw.op_flags = u32::from(events as u16);
        Self(raw)
    }

    /// Removes the [poll](Self::poll_add) whose user data is `user_data`,
    /// which completes with [`Canceled`](ErrorKind::Canceled); this entry
    /// completes with 0, or with [`NotFound`](ErrorKind::NotFound).
    #[inline]
    pub const fn poll_remove(user_data: u64) -> Self {
        let mut raw = Self::op(Opcode::PollRemove, -1);
        raw.addr = user_data;
        Self(raw)
    }

    /// Closes `handle`, which the entry now owns: an entry that is never
    /// submitted leaves it open for good.
    #[inline]
    pub fn close(handle: OwnedHandle) -> Self {
        Self(Self::op(Opcode::Close, handle.into_raw()))
    }

    /// Opens `path` as [`fs::open`](crate::fs::open) does, or relative to
    /// the directory `dir` as [`fs::open_at`](crate::fs::open_at) does
    /// (though nothing keeps the path under that directory here). The
    /// completion has the number of the new handle, which is close-on-exec
    /// and which nothing owns until it is given an owner:
    /// `OwnedHandle::from_raw(completion.result()? as i32)`.
    ///
    /// # Safety
    ///
    /// `path` must point to a NUL-terminated string that is valid until
    /// the entry has been submitted.
    #[inline]
    pub unsafe fn openat(
        dir: Option<BorrowedHandle<'_>>,
        path: *const core::ffi::c_char,
        options: &OpenOptions,
    ) -> Self {
        let dir = dir.map_or(crate::sys::fs::AT_FDCWD, BorrowedHandle::as_raw);
        let mut raw = Self::op(Opcode::Openat, dir);
        raw.addr = path.addr() as u64;
        raw.len = options.mode;
        raw.op_flags = crate::sys::fs::open_flags(options) as u32;
        Self(raw)
    }

    /// [`openat`](Self::openat) for a path that is a C string.
    ///
    /// # Safety
    ///
    /// As [`openat`](Self::openat): the string must live until the entry
    /// has been submitted, which is longer than this call.
    #[inline]
    pub unsafe fn open(path: &CStr, options: &OpenOptions) -> Self {
        // SAFETY: the caller's contract.
        unsafe { Self::openat(None, path.as_ptr(), options) }
    }
}

impl Cqe {
    /// The user data of the entry this is the completion of.
    #[inline]
    pub const fn user_data(&self) -> u64 {
        self.user_data
    }

    /// The result of the operation: what its system call would have
    /// returned (a count of bytes, a new descriptor, 0), or its error.
    #[inline]
    pub fn result(&self) -> Result<u32> {
        if self.res < 0 {
            Err(Error::from_raw_os_error(self.res.wrapping_neg()))
        } else {
            Ok(self.res as u32)
        }
    }

    /// The result as the kernel wrote it: negative for an error, whose
    /// number it then is the opposite of.
    #[inline]
    pub const fn raw_result(&self) -> i32 {
        self.res
    }

    /// The kernel's flags of the completion (`IORING_CQE_F_*`).
    #[inline]
    pub const fn flags(&self) -> u32 {
        self.flags
    }

    /// Whether the entry will have more completions after this one: it is
    /// then still in flight. No operation this module has a constructor
    /// for does that.
    #[inline]
    pub const fn has_more(&self) -> bool {
        self.flags & IORING_CQE_F_MORE != 0
    }

    /// For the completion of a [poll](Sqe::poll_add): what is true of the
    /// handle. Empty if the operation failed.
    #[inline]
    pub fn readiness(&self) -> Readiness {
        if self.res < 0 {
            return Readiness::empty();
        }
        crate::sys::event::PollFd::answered(self.res as i16).readiness()
    }
}

impl fmt::Debug for Cqe {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Cqe")
            .field("user_data", &self.user_data)
            .field("result", &self.result())
            .field("flags", &self.flags)
            .finish()
    }
}

const IORING_CQE_F_MORE: u32 = 1 << 1;

// ---------------------------------------------------------------------------
// The ring
// ---------------------------------------------------------------------------

/// How a [`Ring`] is to be made: [`Ring::with_setup`].
#[derive(Clone, Copy, Debug, Default)]
#[non_exhaustive]
pub struct Setup {
    cq_entries: u32,
    flags: u32,
}

impl Setup {
    /// What [`Ring::new`] does.
    #[inline]
    pub const fn new() -> Self {
        Self {
            cq_entries: 0,
            flags: 0,
        }
    }

    /// Asks for a completion queue of `entries`, rounded up to a power of
    /// two, instead of twice the submission queue. It cannot be smaller
    /// than the submission queue.
    #[inline]
    pub const fn cq_entries(mut self, entries: u32) -> Self {
        self.cq_entries = entries;
        self.flags |= sys::IORING_SETUP_CQSIZE;
        self
    }

    /// Makes the kernel reduce sizes that are over its limits (32768
    /// submissions, 65536 completions) instead of failing.
    #[inline]
    pub const fn clamp(mut self, clamp: bool) -> Self {
        self.flags = set(self.flags, sys::IORING_SETUP_CLAMP, clamp);
        self
    }

    /// Tells the kernel not to interrupt the thread to post completions,
    /// which are then posted when the thread next enters the kernel
    /// (Linux 5.19: `IORING_SETUP_COOP_TASKRUN`). Fewer interruptions, for
    /// a program that waits with [`Ring::wait`] anyway.
    #[inline]
    pub const fn coop_taskrun(mut self, enabled: bool) -> Self {
        self.flags = set(self.flags, sys::IORING_SETUP_COOP_TASKRUN, enabled);
        self
    }

    /// Promises that one thread only will submit to the ring, the one
    /// that creates it, which the kernel enforces and takes advantage of
    /// (Linux 6.0: `IORING_SETUP_SINGLE_ISSUER`). A submission from
    /// another thread then fails with
    /// [`AlreadyExists`](ErrorKind::AlreadyExists).
    #[inline]
    pub const fn single_issuer(mut self, enabled: bool) -> Self {
        self.flags = set(self.flags, sys::IORING_SETUP_SINGLE_ISSUER, enabled);
        self
    }
}

const fn set(flags: u32, flag: u32, on: bool) -> u32 {
    if on { flags | flag } else { flags & !flag }
}

/// A mapping of memory the ring shares with the kernel.
struct Map {
    ptr: NonNull<u8>,
    len: usize,
}

impl Map {
    fn new(fd: BorrowedHandle<'_>, offset: u64, len: usize) -> Result<Self> {
        let ptr = crate::sys::mem::map_shared(fd, offset, len)?;
        match NonNull::new(ptr) {
            Some(ptr) => Ok(Self { ptr, len }),
            None => Err(ErrorKind::Other.into()),
        }
    }

    /// A pointer to the `T` at `offset`, if there is room for `count` of
    /// them there and it is aligned.
    fn at<T>(&self, offset: u32, count: u32) -> Result<NonNull<T>> {
        let offset = offset as usize;
        let size = size_of::<T>().checked_mul(count as usize);
        let end = size.and_then(|size| offset.checked_add(size));
        match end {
            Some(end) if end <= self.len && offset.is_multiple_of(align_of::<T>()) => {
                // SAFETY: the offset is within the mapping.
                Ok(unsafe { self.ptr.add(offset) }.cast())
            }
            // The kernel described a ring that does not fit its mapping.
            _ => Err(ErrorKind::Other.into()),
        }
    }
}

impl Drop for Map {
    fn drop(&mut self) {
        // SAFETY: the mapping was made by `new`, and whoever had pointers
        // into it is being dropped with it.
        let _ = unsafe { crate::sys::mem::unmap(self.ptr.as_ptr(), self.len) };
    }
}

/// An io_uring: a submission queue and a completion queue shared with the
/// kernel. See the [module documentation](self).
///
/// Dropping it closes the descriptor and unmaps the queues. The kernel
/// then cancels what is in flight in its own time: see
/// [the contract](self#memory-where-unsafe-is) about the memory of those
/// operations.
pub struct Ring {
    // The submission queue. `sq_head` is the kernel's to write, `sq_tail`
    // the program's.
    sq_head: NonNull<AtomicU32>,
    sq_tail: NonNull<AtomicU32>,
    sq_flags: NonNull<AtomicU32>,
    sq_mask: u32,
    sq_entries: u32,
    sqes: NonNull<RawSqe>,
    // The completion queue. `cq_head` is the program's to write, `cq_tail`
    // the kernel's.
    cq_head: NonNull<AtomicU32>,
    cq_tail: NonNull<AtomicU32>,
    cq_overflow: NonNull<AtomicU32>,
    cq_mask: u32,
    cq_entries: u32,
    cqes: NonNull<Cqe>,
    features: Features,
    /// Entries the kernel took, and final completions taken from it.
    submitted: u64,
    completed: u64,
    // Dropped in this order: the descriptor, then what it mapped.
    fd: OwnedHandle,
    _sq_map: Map,
    _cq_map: Option<Map>,
    _sqes_map: Map,
}

// SAFETY: the pointers are into mappings the ring owns, which are shared
// with the kernel and with nothing else in the process; a ring is used
// through `&mut self`, by whichever thread has it.
unsafe impl Send for Ring {}
// SAFETY: what `&self` gives is loads of atomics and the descriptor.
unsafe impl Sync for Ring {}

/// What the kernel supports of io_uring: [`Ring::probe`].
#[derive(Clone)]
pub struct Probe {
    last: u8,
    supported: [u32; 8],
}

impl Probe {
    /// Whether the kernel has the operation.
    #[inline]
    pub fn supports(&self, opcode: Opcode) -> bool {
        self.supports_raw(opcode as u8)
    }

    /// Whether the kernel has the operation of this number
    /// (`IORING_OP_*`).
    #[inline]
    pub fn supports_raw(&self, opcode: u8) -> bool {
        self.supported[usize::from(opcode / 32)] & (1 << (opcode % 32)) != 0
    }

    /// The highest operation number the kernel knows.
    #[inline]
    pub fn last_opcode(&self) -> u8 {
        self.last
    }
}

impl fmt::Debug for Probe {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Probe")
            .field("last_opcode", &self.last)
            .finish_non_exhaustive()
    }
}

impl Ring {
    /// Creates a ring whose submission queue holds `entries` entries,
    /// rounded up to a power of two (at most 32768), and whose completion
    /// queue holds twice as many.
    ///
    /// `io_uring_setup`, and `mmap` for the queues. The descriptor is
    /// close-on-exec. See the
    /// [module documentation](self#where-there-is-no-io_uring) for the
    /// errors that mean there is no io_uring to use:
    /// [`Unsupported`](ErrorKind::Unsupported),
    /// [`PermissionDenied`](ErrorKind::PermissionDenied) and
    /// [`OutOfMemory`](ErrorKind::OutOfMemory). No entries, or too many,
    /// fail with [`InvalidInput`](ErrorKind::InvalidInput).
    pub fn new(entries: u32) -> Result<Self> {
        Self::with_setup(entries, &Setup::new())
    }

    /// [`new`](Self::new), with options. An option the kernel does not
    /// know fails with [`InvalidInput`](ErrorKind::InvalidInput).
    pub fn with_setup(entries: u32, setup: &Setup) -> Result<Self> {
        let mut params = sys::Params {
            flags: setup.flags,
            cq_entries: setup.cq_entries,
            ..sys::Params::default()
        };
        let fd = sys::setup(entries, &mut params)?;
        let sq = &params.sq_off;
        let cq = &params.cq_off;
        let (Some(sq_len), Some(cq_len), Some(sqes_len)) = (
            (params.sq_entries as usize)
                .checked_mul(size_of::<u32>())
                .and_then(|len| len.checked_add(sq.array as usize)),
            (params.cq_entries as usize)
                .checked_mul(size_of::<Cqe>())
                .and_then(|len| len.checked_add(cq.cqes as usize)),
            (params.sq_entries as usize).checked_mul(size_of::<RawSqe>()),
        ) else {
            return Err(ErrorKind::Other.into());
        };
        if !params.sq_entries.is_power_of_two() || !params.cq_entries.is_power_of_two() {
            return Err(ErrorKind::Other.into());
        }
        let handle = fd.as_handle();
        let (sq_map, cq_map) = if params.features & sys::IORING_FEAT_SINGLE_MMAP != 0 {
            let len = sq_len.max(cq_len);
            (Map::new(handle, sys::IORING_OFF_SQ_RING, len)?, None)
        } else {
            (
                Map::new(handle, sys::IORING_OFF_SQ_RING, sq_len)?,
                Some(Map::new(handle, sys::IORING_OFF_CQ_RING, cq_len)?),
            )
        };
        let sqes_map = Map::new(handle, sys::IORING_OFF_SQES, sqes_len)?;
        let cq_ring = cq_map.as_ref().unwrap_or(&sq_map);

        // The kernel submits `sqes[array[i]]`: make the indirection the
        // identity, once and for all.
        let array = sq_map.at::<u32>(sq.array, params.sq_entries)?;
        for index in 0..params.sq_entries {
            // SAFETY: `at` checked that the array has that many entries;
            // the kernel only reads it while the program is in
            // `io_uring_enter`.
            unsafe { array.add(index as usize).write(index) };
        }
        Ok(Self {
            sq_head: sq_map.at(sq.head, 1)?,
            sq_tail: sq_map.at(sq.tail, 1)?,
            sq_flags: sq_map.at(sq.flags, 1)?,
            sq_mask: params.sq_entries - 1,
            sq_entries: params.sq_entries,
            sqes: sqes_map.at(0, params.sq_entries)?,
            cq_head: cq_ring.at(cq.head, 1)?,
            cq_tail: cq_ring.at(cq.tail, 1)?,
            cq_overflow: cq_ring.at(cq.overflow, 1)?,
            cq_mask: params.cq_entries - 1,
            cq_entries: params.cq_entries,
            cqes: cq_ring.at(cq.cqes, params.cq_entries)?,
            features: Features(params.features),
            submitted: 0,
            completed: 0,
            fd,
            _sq_map: sq_map,
            _cq_map: cq_map,
            _sqes_map: sqes_map,
        })
    }

    /// What the kernel's io_uring can do.
    #[inline]
    pub fn features(&self) -> Features {
        self.features
    }

    /// How many entries the submission queue holds.
    #[inline]
    pub fn sq_entries(&self) -> u32 {
        self.sq_entries
    }

    /// How many entries the completion queue holds.
    #[inline]
    pub fn cq_entries(&self) -> u32 {
        self.cq_entries
    }

    #[inline]
    fn atomic(&self, pointer: NonNull<AtomicU32>) -> &AtomicU32 {
        // SAFETY: the pointer is to a counter in a mapping that lives as
        // long as `self`, which the kernel and the program only access as
        // an atomic.
        unsafe { pointer.as_ref() }
    }

    /// How many entries are pushed and not yet submitted.
    #[inline]
    pub fn unsubmitted(&self) -> u32 {
        // The kernel moves the head as it takes entries, which it only
        // does during `io_uring_enter`.
        let head = self.atomic(self.sq_head).load(Ordering::Acquire);
        let tail = self.atomic(self.sq_tail).load(Ordering::Relaxed);
        tail.wrapping_sub(head)
    }

    /// Adds an entry to the submission queue. Nothing happens to it until
    /// [`submit`](Self::submit) or [`wait`](Self::wait).
    ///
    /// Fails with [`WouldBlock`](ErrorKind::WouldBlock) when the queue is
    /// full: submit, and push again.
    ///
    /// This is safe because what an entry may point to was promised when
    /// the entry was made.
    pub fn push(&mut self, sqe: Sqe) -> Result<()> {
        let head = self.atomic(self.sq_head).load(Ordering::Acquire);
        let tail = self.atomic(self.sq_tail).load(Ordering::Relaxed);
        if tail.wrapping_sub(head) >= self.sq_entries {
            return Err(ErrorKind::WouldBlock.into());
        }
        // SAFETY: the index is within the array, and the kernel does not
        // read the slot before the tail says it is there: the queue has
        // room, so the slot is beyond what was published.
        unsafe { self.sqes.add((tail & self.sq_mask) as usize).write(sqe.0) };
        // Published with `Release`: the kernel's load of the tail sees the
        // entry written above.
        self.atomic(self.sq_tail)
            .store(tail.wrapping_add(1), Ordering::Release);
        Ok(())
    }

    fn enter(&mut self, want: u32, flags: u32, arg: *const sys::GeteventsArg) -> Result<usize> {
        let to_submit = self.unsubmitted();
        // SAFETY: `arg` is null or what the flags say, from `wait`; what
        // the entries name is their makers' promise.
        let taken = unsafe { sys::enter(self.fd.as_raw(), to_submit, want, flags, arg) }?;
        self.submitted += taken as u64;
        Ok(taken)
    }

    /// Hands the entries of the submission queue to the kernel, and
    /// returns how many it took. The operations start; the call does not
    /// wait for any.
    ///
    /// The kernel may take fewer than there are: an entry it cannot even
    /// start ends the batch (and gets a completion saying why), the others
    /// stay queued for the next call. With nothing queued this is no
    /// system call.
    ///
    /// Fails with [`ResourceBusy`](ErrorKind::ResourceBusy) while
    /// completions are [held back](self#the-two-queues-can-be-full) for
    /// want of room, on the kernels that insist: take completions, and
    /// call [`wait`](Self::wait). `io_uring_enter`.
    pub fn submit(&mut self) -> Result<usize> {
        if self.unsubmitted() == 0 {
            return Ok(0);
        }
        self.enter(0, 0, ptr::null())
    }

    /// Submits as [`submit`](Self::submit) does, then waits until `want`
    /// completions are in the queue (those that were there count), or
    /// until `timeout` has passed. Returns how many entries were
    /// submitted; [`ready`](Self::ready) and [`pop`](Self::pop) tell what
    /// came.
    ///
    /// With `want` 0 it does not wait, but still moves into the queue the
    /// completions the kernel [held back](self#the-two-queues-can-be-full).
    ///
    /// The timeout is counted on the monotonic clock. It needs
    /// [`Features::EXT_ARG`] (Linux 5.11): without it, a `timeout` that is
    /// not `None` fails with [`Unsupported`](ErrorKind::Unsupported), and
    /// a [`Sqe::timeout`] entry is the way.
    ///
    /// A signal handler that runs in the thread ends the wait with
    /// [`Interrupted`](ErrorKind::Interrupted), unless entries were
    /// submitted, whose count is then returned.
    pub fn wait(&mut self, want: u32, timeout: Option<Duration>) -> Result<usize> {
        let Some(timeout) = timeout else {
            return self.enter(want, sys::IORING_ENTER_GETEVENTS, ptr::null());
        };
        if !self.features.contains(Features::EXT_ARG) {
            return Err(ErrorKind::Unsupported.into());
        }
        let time = Timespec::from(timeout);
        let arg = sys::GeteventsArg {
            sigmask: 0,
            sigmask_sz: 0,
            min_wait_usec: 0,
            ts: (&raw const time).addr() as u64,
        };
        let flags = sys::IORING_ENTER_GETEVENTS | sys::IORING_ENTER_EXT_ARG;
        match self.enter(want, flags, &raw const arg) {
            // The time passed, and nothing was submitted (the kernel
            // returns the count rather than this when something was).
            Err(error) if error.raw_os_error() == crate::sys::errno::ETIME => Ok(0),
            result => result,
        }
    }

    /// How many completions are in the queue, to [`pop`](Self::pop).
    #[inline]
    pub fn ready(&self) -> u32 {
        let tail = self.atomic(self.cq_tail).load(Ordering::Acquire);
        let head = self.atomic(self.cq_head).load(Ordering::Relaxed);
        tail.wrapping_sub(head)
    }

    /// Takes the oldest completion from the queue, if there is one. No
    /// system call.
    pub fn pop(&mut self) -> Option<Cqe> {
        let head = self.atomic(self.cq_head).load(Ordering::Relaxed);
        // `Acquire`: the entry the kernel wrote before it moved the tail
        // is seen.
        let tail = self.atomic(self.cq_tail).load(Ordering::Acquire);
        if head == tail {
            return None;
        }
        // SAFETY: the index is within the array, and the kernel wrote the
        // entry before publishing it; it does not write it again before
        // the head has moved past it.
        let cqe = unsafe { self.cqes.add((head & self.cq_mask) as usize).read() };
        // `Release`: the kernel may reuse the slot once it sees this.
        self.atomic(self.cq_head)
            .store(head.wrapping_add(1), Ordering::Release);
        if !cqe.has_more() {
            self.completed += 1;
        }
        Some(cqe)
    }

    /// How many entries the kernel has taken whose last completion has not
    /// been [popped](Self::pop): the operations that may still use the
    /// memory they were given.
    ///
    /// It counts on every entry having one final completion, which is so
    /// for everything this module makes (an entry made
    /// [raw](Sqe::from_raw) may ask for none).
    #[inline]
    pub fn in_flight(&self) -> u64 {
        self.submitted.wrapping_sub(self.completed)
    }

    /// Whether the kernel holds completions back because the queue was
    /// full: [`pop`](Self::pop) to make room, and [`wait`](Self::wait) to
    /// have them.
    #[inline]
    pub fn overflowed(&self) -> bool {
        self.atomic(self.sq_flags).load(Ordering::Relaxed) & sys::IORING_SQ_CQ_OVERFLOW != 0
    }

    /// How many completions were lost for good, the kernel having had
    /// neither room in the queue nor memory to keep them.
    #[inline]
    pub fn dropped(&self) -> u32 {
        self.atomic(self.cq_overflow).load(Ordering::Relaxed)
    }

    /// # Safety
    ///
    /// As `sys::register`.
    unsafe fn register(&self, opcode: u32, arg: *const c_void, count: usize) -> Result<()> {
        let count = u32::try_from(count).map_err(|_| Error::from(ErrorKind::InvalidInput))?;
        // SAFETY: the caller's contract.
        unsafe { sys::register(self.fd.as_raw(), opcode, arg, count) }.map(drop)
    }

    /// Asks the kernel which operations it has. `io_uring_register` with
    /// `IORING_REGISTER_PROBE`.
    pub fn probe(&self) -> Result<Probe> {
        // SAFETY: plain data, which the call wants zeroed.
        let mut probe: sys::Probe = unsafe { core::mem::zeroed() };
        // SAFETY: the structure has room for the operations announced.
        unsafe {
            self.register(
                sys::IORING_REGISTER_PROBE,
                (&raw mut probe).cast(),
                sys::PROBE_OPS,
            )
        }?;
        let mut supported = [0; 8];
        for op in &probe.ops[..usize::from(probe.ops_len)] {
            if op.flags & sys::IO_URING_OP_SUPPORTED != 0 {
                supported[usize::from(op.op / 32)] |= 1 << (op.op % 32);
            }
        }
        Ok(Probe {
            last: probe.last_op,
            supported,
        })
    }

    /// Registers buffers for [`Sqe::read_fixed`] and
    /// [`Sqe::write_fixed`], which name them by their index in `bufs`: the
    /// kernel maps and pins their memory once, instead of at each
    /// operation.
    ///
    /// The memory stays pinned until
    /// [`unregister_buffers`](Self::unregister_buffers) or the end of the
    /// ring, whatever the program does with it: registering is safe, and
    /// it is the entries that use a buffer that promise it is still
    /// theirs to use. A ring has one set of buffers:
    /// [`ResourceBusy`](ErrorKind::ResourceBusy) if it has one already.
    /// The memory counts against the locked memory limit of the user on
    /// some kernels ([`OutOfMemory`](ErrorKind::OutOfMemory)).
    pub fn register_buffers(&self, bufs: &[IoSliceMut<'_>]) -> Result<()> {
        // SAFETY: an `IoSliceMut` is a `struct iovec`, and the slice has
        // `len` of them.
        unsafe {
            self.register(
                sys::IORING_REGISTER_BUFFERS,
                bufs.as_ptr().cast(),
                bufs.len(),
            )
        }
    }

    /// Releases the registered buffers. Fails with
    /// [`InvalidInput`](ErrorKind::InvalidInput) (`ENXIO` on some kernels)
    /// if there are none.
    pub fn unregister_buffers(&self) -> Result<()> {
        // SAFETY: the operation takes no argument.
        unsafe { self.register(sys::IORING_UNREGISTER_BUFFERS, ptr::null(), 0) }
    }

    /// Registers files for entries to name by index
    /// ([`Sqe::fixed_file`]), which spares the kernel a look-up at each
    /// operation.
    ///
    /// The ring keeps the files open, not the handles: a handle can be
    /// closed afterwards, and its file lives until
    /// [`unregister_files`](Self::unregister_files) or the end of the
    /// ring. A ring has one set of files:
    /// [`ResourceBusy`](ErrorKind::ResourceBusy) if it has one already.
    pub fn register_files(&self, files: &[BorrowedHandle<'_>]) -> Result<()> {
        // SAFETY: a `BorrowedHandle` is a descriptor, an `i32`, and the
        // slice has `len` of them.
        unsafe {
            self.register(
                sys::IORING_REGISTER_FILES,
                files.as_ptr().cast(),
                files.len(),
            )
        }
    }

    /// Releases the registered files.
    pub fn unregister_files(&self) -> Result<()> {
        // SAFETY: the operation takes no argument.
        unsafe { self.register(sys::IORING_UNREGISTER_FILES, ptr::null(), 0) }
    }

    /// Makes the kernel add one to the counter of `eventfd`, an event
    /// descriptor (`eventfd(2)`), each time it posts completions: the
    /// descriptor is then readable, which is how a ring is waited for by
    /// an [`event::Poller`](crate::event::Poller) or by `poll`.
    ///
    /// The ring keeps the event file, not the handle. A ring has one:
    /// [`ResourceBusy`](ErrorKind::ResourceBusy) if it has one already.
    pub fn register_eventfd(&self, eventfd: impl AsHandle) -> Result<()> {
        let fd = eventfd.as_handle().as_raw();
        // SAFETY: the operation reads one descriptor.
        unsafe { self.register(sys::IORING_REGISTER_EVENTFD, (&raw const fd).cast(), 1) }
    }

    /// Stops telling the registered event descriptor.
    pub fn unregister_eventfd(&self) -> Result<()> {
        // SAFETY: the operation takes no argument.
        unsafe { self.register(sys::IORING_UNREGISTER_EVENTFD, ptr::null(), 0) }
    }
}

impl AsHandle for Ring {
    /// The descriptor of the ring: readable, for `poll`, when there are
    /// completions.
    #[inline]
    fn as_handle(&self) -> BorrowedHandle<'_> {
        self.fd.as_handle()
    }
}

impl fmt::Debug for Ring {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ring")
            .field("fd", &self.fd)
            .field("sq_entries", &self.sq_entries)
            .field("cq_entries", &self.cq_entries)
            .field("features", &self.features)
            .finish_non_exhaustive()
    }
}
