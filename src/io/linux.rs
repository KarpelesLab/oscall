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
//! are pushing, submitting and reaping. An entry that completes
//! [several times](self#multishot) is in flight until its last completion,
//! and a [zero-copy send](self#zero-copy-sends) until its notification.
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
//! A ring whose descriptor is [registered](Ring::register_ring_fd) with a
//! thread is that thread's until the registration ends, and a ring made
//! for [one thread](Setup::single_issuer) is that thread's for good.
//!
//! # A thread of the kernel that submits
//!
//! With [`Setup::sqpoll`] the kernel gives the ring a thread that reads
//! the submission queue by itself: [`Ring::push`] is then all it takes to
//! start an operation, with no system call, for as long as the thread is
//! awake. It sleeps when it has found nothing for the idle time it was
//! given, and says so in the queue ([`Ring::needs_wakeup`]);
//! [`Ring::submit`] looks, and makes the system call that wakes it only
//! then. (Whether the thread of a new ring starts asleep is the kernel's
//! business, and differs: always `submit` after the first `push` too.) So the pattern does not change (push, submit, wait), and what
//! changes is what the calls cost. What does change:
//!
//! - an entry may be taken as soon as it is pushed: "until it is
//!   submitted" in a contract below means "until it is pushed" here, and a
//!   handle must stay open until the completion, not until `submit`;
//! - [`Ring::submit`] cannot say how many entries the kernel took, and
//!   says how many it had not taken yet;
//! - a full queue empties by itself: [`Ring::wait_for_room`] waits for
//!   that;
//! - the thread is the kernel's, runs with the credentials of the thread
//!   that made the ring, and spins for the idle time after each burst.
//!
//! # Multishot
//!
//! Some entries complete more than once: [`Sqe::accept_multishot`],
//! [`Sqe::recv_multishot`], [`Sqe::recvmsg_multishot`],
//! [`Sqe::read_multishot`], [`Sqe::poll_multishot`],
//! [`Sqe::timeout_multishot`], a [`Sqe::send_bundle`] that finds more to
//! send, and a [zero-copy send](self#zero-copy-sends). Each of their completions has
//! the user data of the entry, and [`Cqe::has_more`] says whether another
//! will come (`IORING_CQE_F_MORE`):
//!
//! - while it is true, the entry is in flight and so is its memory;
//! - **the completion without it is the last**, whatever its result: the
//!   kernel has dropped the entry, which must be pushed again to go on.
//!   That happens on an error, and also for reasons that are none: the
//!   completion queue was full, the group of buffers was empty (`ENOBUFS`),
//!   a stream ended (a count of 0). A program must look at the flag of
//!   every completion, not at the result alone;
//! - a multishot entry is ended by cancelling it ([`Sqe::cancel`] with its
//!   user data, [`Sqe::cancel_fd`], [`Sqe::poll_remove`],
//!   [`Sqe::timeout_remove`]): its last completion is then
//!   [`Canceled`](crate::ErrorKind::Canceled). Completions that were
//!   posted before the cancelling are still in the queue, before it.
//!
//! [`Ring::in_flight`] counts an entry until its last completion.
//!
//! # Buffers the kernel picks
//!
//! A receive that is given its buffer when it is submitted holds that
//! buffer for as long as nothing comes. The other way is to give the
//! kernel a *group* of buffers, and have each operation pick one when it
//! has data to put there ([`Sqe::buffer_select`]); it is the only way for
//! [`Sqe::recv_multishot`] and [`Sqe::read_multishot`]. The completion
//! names the buffer that was picked ([`Cqe::buffer_id`]), which is from
//! then on the program's, until it gives it back. A group has a number,
//! of the program's choosing, and there are two kinds:
//!
//! - a [`BufRing`] (Linux 5.19) owns the memory and shares a ring of
//!   buffers with the kernel: giving a buffer back is a write to that
//!   ring. It keeps track of which buffers the program holds, so that
//!   reading one ([`BufRing::bytes`]) and giving it back
//!   ([`BufRing::give_back`]) are safe;
//! - [`Sqe::provide_buffers`] (every kernel oscall supports) gives the
//!   kernel memory of the caller's with an entry, and gives a buffer back
//!   with another. Nothing is tracked: all of it is the caller's promise.
//!
//! Two things are promised by `unsafe` either way. The entry that selects
//! says the memory of the group outlives it: the kernel may hold a buffer
//! it picked for as long as the operation runs. And whoever turns a
//! completion into a buffer ([`BufRing::take`]) says the completion is of
//! that group: the number in it is all there is to go by.
//!
//! A completion can also cover several buffers, or part of one:
//!
//! - a *bundle* ([`Sqe::recv_bundle`], Linux 6.10) fills as many buffers
//!   of a [`BufRing`] as what there is to receive takes, one after the
//!   other in the order the kernel picks them, and names the first.
//!   [`BufRing::take_bundle`] finds the others where it put them in the
//!   ring, and makes them a [`Bundle`];
//! - an [`IncBufRing`] (Linux 6.12) is a group whose buffers the kernel
//!   fills in pieces, keeping a buffer for the next completion until it is
//!   full ([`Cqe::buffer_more`]). Where a piece starts is not in the
//!   completion: [`IncBufRing::take`] counts it from the pieces before,
//!   which is why it must see every completion of the group, in order;
//! - a multishot [`recvmsg`](Sqe::recvmsg_multishot) puts a header of the
//!   kernel's, the address of the sender and the control messages before
//!   the data of each buffer: [`RecvMsgOut::parse`] reads them.
//!
//! The other way round, a [`SendBufRing`] (Linux 6.10 to send from) is a
//! group of buffers the *program* fills and queues, and that an entry
//! sends from in that order, one buffer or all that is queued at once
//! ([`Sqe::send_bundle`]); the completion says which buffers the kernel is
//! done with ([`SendBufRing::complete`]).
//!
//! # Zero-copy sends
//!
//! [`Sqe::send_zc`] and [`Sqe::sendmsg_zc`] send from the program's pages
//! instead of copying them into the socket's buffer. The memory is then in
//! use until the network stack is done with it, which is later than the
//! send: such an entry has **two completions**. The first has the result
//! of the send and [`Cqe::has_more`]; the second, which
//! [`Cqe::is_notification`] tells apart, comes when the memory is the
//! program's again, and that may be long after (an acknowledgement from
//! the peer, for TCP). A send that fails has the two as well, once the
//! kernel has started on it (a socket that is not connected, on Linux
//! 6.18), and one, without `has_more`, when the entry itself is refused:
//! the flag is what tells, never the result.
//!
//! The kernel copies all the same when it cannot do otherwise (a loopback
//! connection, a device without the feature), and the two completions come
//! regardless. It pays for large sends on real devices only: each one
//! pins pages and posts a second completion.
//!
//! # Direct descriptors
//!
//! An operation that makes a file (an accept, an open, a socket, a pipe)
//! can put it straight into the table of
//! [registered files](Ring::register_files_sparse) instead of giving it a
//! number: a *direct descriptor*, which only entries of the ring name
//! ([`Sqe::fixed_file`]), and which costs the process no descriptor and
//! the kernel no look-up. Each such constructor has a second form for it
//! ([`Sqe::accept_direct`], [`Sqe::accept_multishot_direct`],
//! [`Sqe::openat_direct`], [`Sqe::openat2_direct`],
//! [`Sqe::socket_direct`], [`Sqe::pipe_direct`]), which takes the place
//! to fill ([`DirectSlot`]): a given index, whose completion has 0, or
//! any free one, whose completion has the index the kernel picked
//! ([`Ring::register_file_alloc_range`] says where it looks).
//!
//! The ring owns the file from then on: [`Sqe::close_direct`] or
//! [`Ring::register_files_update`] closes it, and
//! [`Sqe::fixed_fd_install`] gives it a number after all.
//!
//! # What is not here
//!
//! - Receiving without a copy (`IORING_OP_RECV_ZC`), which needs a queue
//!   of a network card that splits headers from data, given to the ring
//!   by an administrator.
//! - Polling the device for completions (`IORING_SETUP_IOPOLL`), rings
//!   on memory the program supplies (`IORING_SETUP_NO_MMAP`) or with no
//!   descriptor (`IORING_SETUP_REGISTERED_FD_ONLY`), and submission
//!   entries of mixed sizes (`IORING_SETUP_SQE_MIXED`, after Linux 6.18).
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
//! oscall has no portable interface made of it (see `docs/design.md`).
//!
//! # What an older kernel lacks
//!
//! The operations came with different kernels; the oldest one oscall
//! supports (5.10) has those of reading, writing, sockets, timeouts,
//! polling, cancelling, opening, `statx`, `fallocate`, the advice calls,
//! `splice`, `tee` and provided buffers, and each constructor that needs a
//! newer one says which. A program finds out in one of four ways, by what
//! is missing:
//!
//! - *an operation*: the ring asks the kernel which it has when it is
//!   made ([`Ring::probe`]), and [`Ring::push`] refuses an entry of one it
//!   lacks with [`Unsupported`](crate::ErrorKind::Unsupported), before
//!   anything is queued;
//! - *a registration* ([`BufRing::new`], [`Ring::register_ring_fd`]...):
//!   the call fails with `Unsupported`. (The kernel says `EINVAL` to a
//!   registration it does not know as to one it finds wrong; the two are
//!   told apart by an operation of the same release being there or not.)
//! - *a way of using an operation it has* (the multishot forms, cancelling
//!   by handle): the entry completes with
//!   [`InvalidInput`](crate::ErrorKind::InvalidInput), which is all the
//!   kernel says;
//! - *an option of the ring* ([`Setup`]): [`Ring::with_setup`] fails with
//!   `InvalidInput`.

use core::ffi::{CStr, c_void};
use core::fmt;
use core::marker::PhantomData;
use core::ptr::{self, NonNull};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering, fence};
use core::time::Duration;

use crate::event::{Interest, Readiness};
use crate::fs::{Metadata, OpenOptions};
use crate::io::{IoSlice, IoSliceMut};
use crate::macros::flags;
use crate::net::{
    Address, AsSocket, Family, Protocol, RawAddr, RecvFlags, SendFlags, Shutdown, Type,
};
use crate::sys::uring as sys;
use crate::{AsHandle, BorrowedHandle, Error, ErrorKind, OwnedHandle, Result};

mod bufs;
mod ops;
mod register;

pub use bufs::{Buf, BufRing, Bundle, BundleBytes, IncBufRing, Piece, SendBuf, SendBufRing};
pub use register::Cancel;

pub use ops::{
    DirectSlot, EpollEvent, EpollOp, FutexWaitv, OpenHow, RecvMsgOut, ResolveFlags, SyncRangeFlags,
};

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

    /// Says how long the address is that the kernel wrote here for a
    /// [received message](Sqe::recvmsg): the
    /// [`name_len`](MsgHdr::name_len) of its header, where the kernel
    /// left it. (An [accept](Sqe::accept) writes the length here itself.)
    pub fn set_received_len(&mut self, len: u32) {
        self.0.set_len((len as usize).min(RawAddr::CAPACITY));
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

/// `struct msghdr`, as the kernel reads it from a program: what
/// [`Sqe::sendmsg`] and [`Sqe::recvmsg`] point to. The members are
/// pointers and `size_t` lengths, so the layout is the target's own.
///
/// An array of [`IoSlice`] or [`IoSliceMut`] is an array of `struct iovec`:
/// that is what `iov` points to.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct MsgHdr {
    /// The address to send to, or where to write the sender's: a
    /// [`SockAddr`], or null.
    pub name: *mut c_void,
    /// The length of the address, or the room there is for one.
    pub name_len: u32,
    /// An array of buffers (`struct iovec`).
    pub iov: *mut c_void,
    /// How many buffers there are.
    pub iov_len: usize,
    /// Control messages (`cmsg(3)`), or null.
    pub control: *mut c_void,
    /// The length of the control messages, or the room there is for them.
    pub control_len: usize,
    /// The flags of a message received (`MSG_TRUNC`...): written by the
    /// kernel, ignored when sending.
    pub flags: i32,
}

impl MsgHdr {
    /// A header that names nothing.
    #[inline]
    pub const fn new() -> Self {
        Self {
            name: ptr::null_mut(),
            name_len: 0,
            iov: ptr::null_mut(),
            iov_len: 0,
            control: ptr::null_mut(),
            control_len: 0,
            flags: 0,
        }
    }

    /// Names `addr` as the address to send to. The header keeps a pointer
    /// to it.
    #[inline]
    pub fn to(mut self, addr: &SockAddr) -> Self {
        self.name = ptr::from_ref(addr).cast_mut().cast();
        self.name_len = addr.0.len();
        self
    }

    /// Names `addr`, a [`SockAddr::new`], as the room for the address of
    /// the sender. Once the message is received,
    /// [`SockAddr::set_received_len`] with [`name_len`](Self::name_len)
    /// makes it readable.
    #[inline]
    pub const fn from(mut self, addr: *mut SockAddr) -> Self {
        self.name = addr.cast();
        self.name_len = RawAddr::CAPACITY as u32;
        self
    }

    /// Names `count` buffers at `bufs`: an array of [`IoSlice`] or of
    /// [`IoSliceMut`].
    #[inline]
    pub const fn buffers<T>(mut self, bufs: *const T, count: usize) -> Self {
        self.iov = bufs.cast_mut().cast();
        self.iov_len = count;
        self
    }
}

impl Default for MsgHdr {
    fn default() -> Self {
        Self::new()
    }
}

/// `struct statx`: where [`Sqe::statx`] has the kernel write what it knows
/// of a file.
#[repr(transparent)]
pub struct Statx(crate::sys::fs::Statx);

impl Statx {
    /// Room for the kernel's answer.
    #[inline]
    pub fn new() -> Self {
        Self(crate::sys::fs::Statx::default())
    }

    /// What the kernel wrote, as [`fs::metadata`](crate::fs::metadata)
    /// returns it. Meaningless before the completion of the entry has been
    /// taken, and if it failed.
    pub fn metadata(&self) -> Metadata {
        crate::sys::fs::statx_metadata(&self.0)
    }
}

impl Default for Statx {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for Statx {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Statx").finish_non_exhaustive()
    }
}

/// `siginfo_t`: where [`Sqe::waitid_pid`] and [`Sqe::waitid_pidfd`] have
/// the kernel write how a child ended. 128 bytes.
#[derive(Clone, Copy)]
#[repr(C, align(8))]
pub struct WaitInfo([i32; 32]);

/// `CLD_EXITED`, `CLD_KILLED` and `CLD_DUMPED`: the `si_code` of a child
/// that ended.
const CLD_EXITED: i32 = 1;
const CLD_KILLED: i32 = 2;
const CLD_DUMPED: i32 = 3;

impl WaitInfo {
    /// Three `int`s (`si_signo`, `si_errno`, `si_code`), then a union that
    /// is aligned like a pointer: this is the index of its first `int`,
    /// `si_pid`; `si_uid` and `si_status` follow.
    const FIELDS: usize = if cfg!(target_pointer_width = "64") {
        4
    } else {
        3
    };

    /// Room for the kernel's answer.
    #[inline]
    pub const fn new() -> Self {
        Self([0; 32])
    }

    /// The identifier of the child that ended, or `None` if nothing was
    /// written: the completion has not come, or it failed.
    #[inline]
    pub fn pid(&self) -> Option<u32> {
        match self.0[Self::FIELDS] {
            0 => None,
            pid => Some(pid as u32),
        }
    }

    /// The exit code of a child that exited.
    #[inline]
    pub fn exit_code(&self) -> Option<i32> {
        (self.pid().is_some() && self.0[2] == CLD_EXITED).then(|| self.0[Self::FIELDS + 2])
    }

    /// The signal that ended a child that did not exit by itself.
    #[inline]
    pub fn signal(&self) -> Option<i32> {
        (self.pid().is_some() && matches!(self.0[2], CLD_KILLED | CLD_DUMPED))
            .then(|| self.0[Self::FIELDS + 2])
    }
}

impl Default for WaitInfo {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for WaitInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WaitInfo")
            .field("pid", &self.pid())
            .field("exit_code", &self.exit_code())
            .field("signal", &self.signal())
            .finish()
    }
}

const _: () = {
    assert!(size_of::<MsgHdr>() == 7 * size_of::<usize>());
    assert!(size_of::<Statx>() == 256);
    assert!(size_of::<WaitInfo>() == 128);
    assert!(size_of::<Restriction>() == 16);
    assert!(size_of::<FileSlot<'_>>() == 4);
};

/// What a program says of how it will use a range of a file
/// ([`Sqe::fadvise`]) or of memory ([`Sqe::madvise`]): the values the two
/// calls share (`POSIX_FADV_*`, `MADV_*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
#[repr(u8)]
pub enum Advice {
    /// Nothing in particular: the default.
    Normal = 0,
    /// In no order: reading ahead is of no use.
    Random = 1,
    /// From start to end: read ahead more.
    Sequential = 2,
    /// Soon: start reading it in.
    WillNeed = 3,
    /// Not any more. For a file, what the system holds of the range may be
    /// let go. For memory this is `MADV_DONTNEED`, which *discards* the
    /// contents of private anonymous pages: they read as zeros afterwards.
    DontNeed = 4,
}

flags! {
    /// How [`Sqe::fallocate`] changes a file. The values are the kernel's
    /// (`FALLOC_FL_*`); none is the plain reservation
    /// [`fs::allocate`](crate::fs::allocate) makes.
    pub struct FallocateMode: u32 {
        /// Do not change the length of the file.
        const KEEP_SIZE = 0x01;
        /// Free the range, which then reads as zeros: with
        /// [`KEEP_SIZE`](Self::KEEP_SIZE), always.
        const PUNCH_HOLE = 0x02;
        /// Remove the range, the rest of the file moving down.
        const COLLAPSE_RANGE = 0x08;
        /// Make the range read as zeros.
        const ZERO_RANGE = 0x10;
        /// Insert a hole, the rest of the file moving up.
        const INSERT_RANGE = 0x20;
    }
}

flags! {
    /// How [`Sqe::renameat`] renames. The values are the kernel's
    /// (`RENAME_*`).
    pub struct RenameFlags: u32 {
        /// Fail with [`AlreadyExists`](ErrorKind::AlreadyExists) rather
        /// than replace.
        const NO_REPLACE = 1 << 0;
        /// Exchange the two names, both of which must exist.
        const EXCHANGE = 1 << 1;
    }
}

flags! {
    /// How [`Sqe::splice`] and [`Sqe::tee`] move data. The values are the
    /// kernel's (`SPLICE_F_*`).
    pub struct SpliceFlags: u32 {
        /// Move pages instead of copying them, where that can be done.
        const MOVE = 1 << 0;
        /// Do not wait for a pipe.
        const NONBLOCK = 1 << 1;
        /// More is coming: a hint for a socket.
        const MORE = 1 << 2;
    }
}

/// A place in the table of [registered files](Ring::register_files), as
/// [`Ring::register_files_update`] is told to fill it.
#[derive(Clone, Copy)]
#[repr(transparent)]
pub struct FileSlot<'a>(i32, PhantomData<BorrowedHandle<'a>>);

impl<'a> FileSlot<'a> {
    /// Nothing: what was there is released.
    pub const EMPTY: Self = Self(-1, PhantomData);
    /// What is there stays (`IORING_REGISTER_FILES_SKIP`).
    pub const KEEP: Self = Self(-2, PhantomData);

    /// The file of `handle`.
    #[inline]
    pub const fn file(handle: BorrowedHandle<'a>) -> Self {
        Self(handle.as_raw(), PhantomData)
    }
}

impl fmt::Debug for FileSlot<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            -1 => f.write_str("FileSlot::EMPTY"),
            -2 => f.write_str("FileSlot::KEEP"),
            fd => f.debug_tuple("FileSlot").field(&fd).finish(),
        }
    }
}

/// The registrations a [restricted](Ring::register_restrictions) ring may
/// be left: the kernel's `IORING_REGISTER_*` values.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
#[repr(u8)]
pub enum RegisterOp {
    /// [`Ring::register_buffers`].
    Buffers = 0,
    /// [`Ring::unregister_buffers`].
    UnregisterBuffers = 1,
    /// [`Ring::register_files`].
    Files = 2,
    /// [`Ring::unregister_files`].
    UnregisterFiles = 3,
    /// [`Ring::register_eventfd`].
    Eventfd = 4,
    /// [`Ring::unregister_eventfd`].
    UnregisterEventfd = 5,
    /// [`Ring::register_files_update`].
    FilesUpdate = 6,
    /// Asking which operations there are, which a [`Ring`] does once, when
    /// it is made.
    Probe = 8,
    /// [`Ring::register_restrictions`].
    Restrictions = 11,
    /// [`Ring::enable`].
    EnableRings = 12,
    /// [`Ring::register_files_sparse`].
    Files2 = 13,
    /// [`Ring::set_iowq_affinity`].
    IowqAff = 17,
    /// [`Ring::clear_iowq_affinity`].
    UnregisterIowqAff = 18,
    /// [`Ring::set_iowq_max_workers`].
    IowqMaxWorkers = 19,
    /// [`Ring::register_ring_fd`].
    RingFds = 20,
    /// [`Ring::unregister_ring_fd`].
    UnregisterRingFds = 21,
    /// [`BufRing::new`].
    PbufRing = 22,
    /// Dropping a [`BufRing`].
    UnregisterPbufRing = 23,
    /// [`Ring::register_personality`].
    Personality = 9,
    /// [`Ring::unregister_personality`].
    UnregisterPersonality = 10,
    /// [`Ring::register_file_alloc_range`].
    FileAllocRange = 25,
    /// [`Ring::register_napi`].
    Napi = 27,
    /// [`Ring::unregister_napi`].
    UnregisterNapi = 28,
    /// [`Ring::register_clock`].
    Clock = 29,
    /// [`Ring::clone_buffers`].
    CloneBuffers = 30,
    /// [`Ring::resize`].
    ResizeRings = 33,
    /// [`Ring::cancel_sync`].
    SyncCancel = 24,
    /// Asking where the kernel is in a ring of buffers, which a
    /// [`SendBufRing`] does.
    PbufStatus = 26,
    /// [`Ring::register_wait_region`].
    MemRegion = 34,
}

/// One thing a ring is allowed once it is
/// [restricted](Ring::register_restrictions): `struct
/// io_uring_restriction`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct Restriction {
    opcode: u16,
    value: u8,
    resv: u8,
    resv2: [u32; 3],
}

impl Restriction {
    const fn new(opcode: u16, value: u8) -> Self {
        Self {
            opcode,
            value,
            resv: 0,
            resv2: [0; 3],
        }
    }

    /// Allows the operation `opcode` in entries.
    #[inline]
    pub const fn op(opcode: Opcode) -> Self {
        Self::op_raw(opcode as u8)
    }

    /// Allows the operation of this number (`IORING_OP_*`) in entries.
    #[inline]
    pub const fn op_raw(opcode: u8) -> Self {
        Self::new(sys::IORING_RESTRICTION_SQE_OP, opcode)
    }

    /// Allows the registration `op`.
    #[inline]
    pub const fn register(op: RegisterOp) -> Self {
        Self::register_raw(op as u8)
    }

    /// Allows the registration of this number (`IORING_REGISTER_*`).
    #[inline]
    pub const fn register_raw(op: u8) -> Self {
        Self::new(sys::IORING_RESTRICTION_REGISTER_OP, op)
    }

    /// Allows entries to have these flags, and no other.
    #[inline]
    pub const fn flags_allowed(flags: SqeFlags) -> Self {
        Self::new(sys::IORING_RESTRICTION_SQE_FLAGS_ALLOWED, flags.bits())
    }

    /// Makes every entry have these flags.
    #[inline]
    pub const fn flags_required(flags: SqeFlags) -> Self {
        Self::new(sys::IORING_RESTRICTION_SQE_FLAGS_REQUIRED, flags.bits())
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
    /// [`Sqe::poll_add`], [`Sqe::poll_multishot`].
    PollAdd = 6,
    /// [`Sqe::poll_remove`], [`Sqe::poll_update`].
    PollRemove = 7,
    /// [`Sqe::sync_file_range`].
    SyncFileRange = 8,
    /// [`Sqe::sendmsg`].
    Sendmsg = 9,
    /// [`Sqe::recvmsg`], [`Sqe::recvmsg_multishot`].
    Recvmsg = 10,
    /// [`Sqe::timeout`], [`Sqe::timeout_multishot`].
    Timeout = 11,
    /// [`Sqe::timeout_remove`], [`Sqe::timeout_update`],
    /// [`Sqe::link_timeout_update`].
    TimeoutRemove = 12,
    /// [`Sqe::accept`], [`Sqe::accept_multishot`] and their direct forms.
    Accept = 13,
    /// [`Sqe::cancel`] and its kin.
    AsyncCancel = 14,
    /// [`Sqe::link_timeout`].
    LinkTimeout = 15,
    /// [`Sqe::connect`].
    Connect = 16,
    /// [`Sqe::fallocate`].
    Fallocate = 17,
    /// [`Sqe::openat`], [`Sqe::openat_direct`].
    Openat = 18,
    /// [`Sqe::close`], [`Sqe::close_direct`].
    Close = 19,
    /// [`Sqe::statx`].
    Statx = 21,
    /// [`Sqe::read`].
    Read = 22,
    /// [`Sqe::write`].
    Write = 23,
    /// [`Sqe::fadvise`].
    Fadvise = 24,
    /// [`Sqe::madvise`].
    Madvise = 25,
    /// [`Sqe::send`], [`Sqe::send_bundle`].
    Send = 26,
    /// [`Sqe::recv`], [`Sqe::recv_multishot`].
    Recv = 27,
    /// [`Sqe::openat2`], [`Sqe::openat2_direct`].
    Openat2 = 28,
    /// [`Sqe::epoll_ctl`].
    EpollCtl = 29,
    /// [`Sqe::splice`].
    Splice = 30,
    /// [`Sqe::provide_buffers`].
    ProvideBuffers = 31,
    /// [`Sqe::remove_buffers`].
    RemoveBuffers = 32,
    /// [`Sqe::tee`].
    Tee = 33,
    /// [`Sqe::shutdown`] (Linux 5.11).
    Shutdown = 34,
    /// [`Sqe::renameat`] (Linux 5.11).
    Renameat = 35,
    /// [`Sqe::unlinkat`] (Linux 5.11).
    Unlinkat = 36,
    /// [`Sqe::mkdirat`] (Linux 5.15).
    Mkdirat = 37,
    /// [`Sqe::symlinkat`] (Linux 5.15).
    Symlinkat = 38,
    /// [`Sqe::linkat`] (Linux 5.15).
    Linkat = 39,
    /// [`Sqe::msg_ring`] (Linux 5.18).
    MsgRing = 40,
    /// [`Sqe::fsetxattr`] (Linux 5.19).
    Fsetxattr = 41,
    /// [`Sqe::setxattr`] (Linux 5.19).
    Setxattr = 42,
    /// [`Sqe::fgetxattr`] (Linux 5.19).
    Fgetxattr = 43,
    /// [`Sqe::getxattr`] (Linux 5.19).
    Getxattr = 44,
    /// [`Sqe::socket`], [`Sqe::socket_direct`] (Linux 5.19).
    Socket = 45,
    /// [`Sqe::uring_cmd`] (Linux 5.19).
    UringCmd = 46,
    /// [`Sqe::send_zc`] (Linux 6.0).
    SendZc = 47,
    /// [`Sqe::sendmsg_zc`] (Linux 6.1).
    SendmsgZc = 48,
    /// [`Sqe::read_multishot`] (Linux 6.7).
    ReadMultishot = 49,
    /// [`Sqe::waitid_pid`], [`Sqe::waitid_pidfd`] (Linux 6.7).
    Waitid = 50,
    /// [`Sqe::futex_wait`] (Linux 6.7).
    FutexWait = 51,
    /// [`Sqe::futex_wake`] (Linux 6.7).
    FutexWake = 52,
    /// [`Sqe::futex_waitv`] (Linux 6.7).
    FutexWaitv = 53,
    /// [`Sqe::fixed_fd_install`] (Linux 6.8).
    FixedFdInstall = 54,
    /// [`Sqe::ftruncate`] (Linux 6.9).
    Ftruncate = 55,
    /// [`Sqe::bind`] (Linux 6.11).
    Bind = 56,
    /// [`Sqe::listen`] (Linux 6.11).
    Listen = 57,
    /// [`Sqe::epoll_wait`] (Linux 6.15).
    EpollWait = 59,
    /// [`Sqe::readv_fixed`] (Linux 6.15).
    ReadvFixed = 60,
    /// [`Sqe::writev_fixed`] (Linux 6.15).
    WritevFixed = 61,
    /// [`Sqe::pipe`], [`Sqe::pipe_direct`] (Linux 6.16).
    Pipe = 62,
}

flags! {
    /// How the kernel treats an entry among the others: [`Sqe::flags`].
    /// The values are the kernel's (`IOSQE_*`).
    pub struct SqeFlags: u8 {
        /// The entry names a registered file. [`Sqe::fixed_file`] sets
        /// it, and [`Sqe::flags`] does not: it is here for
        /// [`Restriction::flags_allowed`] and
        /// [`Restriction::flags_required`].
        const FIXED_FILE = 1 << 0;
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
        /// The kernel picks the buffer from a group.
        /// [`Sqe::buffer_select`] sets it, and [`Sqe::flags`] does not: it
        /// is here for the restrictions, as
        /// [`FIXED_FILE`](Self::FIXED_FILE) is.
        const BUFFER_SELECT = 1 << 5;
        /// No completion if the operation succeeds (Linux 5.17:
        /// [`Features::CQE_SKIP`]; `InvalidInput` in the completion
        /// before). [`Ring::in_flight`] then counts the entry for ever.
        const CQE_SKIP_SUCCESS = 1 << 6;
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
        /// A ring whose queue a kernel thread polls ([`Setup::sqpoll`])
        /// takes handles that are not registered (Linux 5.11).
        const SQPOLL_NONFIXED = 1 << 7;
        /// The workers are threads of the process (Linux 5.12).
        const NATIVE_WORKERS = 1 << 9;
        /// Registered files and buffers can be tagged and updated (Linux
        /// 5.13).
        const RSRC_TAGS = 1 << 10;
        /// [`SqeFlags::CQE_SKIP_SUCCESS`] (Linux 5.17).
        const CQE_SKIP = 1 << 11;
        /// A [personality](Ring::register_personality) is taken when the
        /// entry is submitted, not when a worker runs it (Linux 5.6).
        const CUR_PERSONALITY = 1 << 4;
        /// Receiving into several buffers at once,
        /// [`Sqe::recv_bundle`] (Linux 6.10).
        const RECVSEND_BUNDLE = 1 << 14;
        /// [`Ring::wait`] can be given a shortest wait (Linux 6.12); here
        /// it says that the registrations of that release are there.
        const MIN_TIMEOUT = 1 << 15;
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

    /// Adds `flags` to the entry, apart from
    /// [`FIXED_FILE`](SqeFlags::FIXED_FILE) and
    /// [`BUFFER_SELECT`](SqeFlags::BUFFER_SELECT), which
    /// [`fixed_file`](Self::fixed_file) and
    /// [`buffer_select`](Self::buffer_select) set with what they need.
    #[inline]
    pub const fn flags(mut self, flags: SqeFlags) -> Self {
        self.0.flags |= flags.bits() & !(sys::IOSQE_FIXED_FILE | sys::IOSQE_BUFFER_SELECT);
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

    // -- More of files ----------------------------------------------------

    /// Asks what `path` is, as [`fs::metadata`](crate::fs::metadata) does
    /// (or, when `follow` is false, as
    /// [`fs::symlink_metadata`](crate::fs::symlink_metadata)), relative to
    /// `dir` if there is one. The kernel writes to `out`, which
    /// [`Statx::metadata`] reads once the entry has completed with 0.
    ///
    /// # Safety
    ///
    /// `path` must point to a NUL-terminated string, and `out` to a
    /// [`Statx`] that is not used otherwise, both valid until the
    /// completion of the entry has been taken.
    #[inline]
    pub unsafe fn statx(
        dir: Option<BorrowedHandle<'_>>,
        path: *const core::ffi::c_char,
        follow: bool,
        out: *mut Statx,
    ) -> Self {
        let dir = dir.map_or(crate::sys::fs::AT_FDCWD, BorrowedHandle::as_raw);
        let mut raw = Self::op(Opcode::Statx, dir);
        raw.addr = path.addr() as u64;
        raw.off = out.addr() as u64;
        raw.len = crate::sys::fs::STATX_MASK;
        if !follow {
            raw.op_flags = crate::sys::fs::AT_SYMLINK_NOFOLLOW as u32;
        }
        Self(raw)
    }

    /// Reserves, frees or shifts `len` bytes of the file at `offset`, as
    /// `mode` says (`fallocate`); with no mode, reserves storage and
    /// extends the file to hold the range.
    #[inline]
    pub fn fallocate(handle: impl AsHandle, mode: FallocateMode, offset: u64, len: u64) -> Self {
        let mut raw = Self::op(Opcode::Fallocate, fd(handle));
        raw.off = offset;
        raw.addr = len;
        raw.len = mode.bits();
        Self(raw)
    }

    /// Tells the kernel how `len` bytes of the file at `offset` will be
    /// used (`posix_fadvise`); a length of 0 means up to the end.
    #[inline]
    pub fn fadvise(handle: impl AsHandle, offset: u64, len: u32, advice: Advice) -> Self {
        let mut raw = Self::op(Opcode::Fadvise, fd(handle));
        raw.off = offset;
        raw.len = len;
        raw.op_flags = advice as u32;
        Self(raw)
    }

    /// Tells the kernel how `len` bytes of memory at `addr` will be used
    /// (`madvise`).
    ///
    /// # Safety
    ///
    /// The range must be memory of the caller's that the advice may be
    /// applied to: [`Advice::DontNeed`] discards what private anonymous
    /// pages hold.
    #[inline]
    pub unsafe fn madvise(addr: *mut u8, len: u32, advice: Advice) -> Self {
        let mut raw = Self::op(Opcode::Madvise, -1);
        raw.addr = addr.addr() as u64;
        raw.len = len;
        raw.op_flags = advice as u32;
        Self(raw)
    }

    /// Renames `old_path` to `new_path`, each relative to its directory if
    /// it is given one, as [`fs::rename`](crate::fs::rename) does
    /// (`renameat2`; Linux 5.11).
    ///
    /// # Safety
    ///
    /// Both paths must point to NUL-terminated strings that are valid
    /// until the entry has been submitted.
    #[inline]
    pub unsafe fn renameat(
        old_dir: Option<BorrowedHandle<'_>>,
        old_path: *const core::ffi::c_char,
        new_dir: Option<BorrowedHandle<'_>>,
        new_path: *const core::ffi::c_char,
        flags: RenameFlags,
    ) -> Self {
        let at = |dir: Option<BorrowedHandle<'_>>| {
            dir.map_or(crate::sys::fs::AT_FDCWD, BorrowedHandle::as_raw)
        };
        let mut raw = Self::op(Opcode::Renameat, at(old_dir));
        raw.addr = old_path.addr() as u64;
        raw.len = at(new_dir) as u32;
        raw.off = new_path.addr() as u64;
        raw.op_flags = flags.bits();
        Self(raw)
    }

    /// Removes the file `path`, or with `directory` the empty directory
    /// `path`, relative to `dir` if there is one (`unlinkat`; Linux 5.11).
    ///
    /// # Safety
    ///
    /// `path` must point to a NUL-terminated string that is valid until
    /// the entry has been submitted.
    #[inline]
    pub unsafe fn unlinkat(
        dir: Option<BorrowedHandle<'_>>,
        path: *const core::ffi::c_char,
        directory: bool,
    ) -> Self {
        let dir = dir.map_or(crate::sys::fs::AT_FDCWD, BorrowedHandle::as_raw);
        let mut raw = Self::op(Opcode::Unlinkat, dir);
        raw.addr = path.addr() as u64;
        if directory {
            raw.op_flags = crate::sys::fs::AT_REMOVEDIR as u32;
        }
        Self(raw)
    }

    /// Creates the directory `path` with the permissions `mode` (less the
    /// file creation mask), relative to `dir` if there is one (`mkdirat`;
    /// Linux 5.15).
    ///
    /// # Safety
    ///
    /// As [`unlinkat`](Self::unlinkat).
    #[inline]
    pub unsafe fn mkdirat(
        dir: Option<BorrowedHandle<'_>>,
        path: *const core::ffi::c_char,
        mode: u32,
    ) -> Self {
        let dir = dir.map_or(crate::sys::fs::AT_FDCWD, BorrowedHandle::as_raw);
        let mut raw = Self::op(Opcode::Mkdirat, dir);
        raw.addr = path.addr() as u64;
        raw.len = mode;
        Self(raw)
    }

    /// Creates the symbolic link `link_path`, relative to `dir` if there
    /// is one, that points to `target` (`symlinkat`; Linux 5.15).
    ///
    /// # Safety
    ///
    /// Both must point to NUL-terminated strings that are valid until the
    /// entry has been submitted.
    #[inline]
    pub unsafe fn symlinkat(
        target: *const core::ffi::c_char,
        dir: Option<BorrowedHandle<'_>>,
        link_path: *const core::ffi::c_char,
    ) -> Self {
        let dir = dir.map_or(crate::sys::fs::AT_FDCWD, BorrowedHandle::as_raw);
        let mut raw = Self::op(Opcode::Symlinkat, dir);
        raw.addr = target.addr() as u64;
        raw.off = link_path.addr() as u64;
        Self(raw)
    }

    /// Gives the file `old_path` the second name `new_path`, each relative
    /// to its directory if it is given one (`linkat`; Linux 5.15). With
    /// `follow`, a symbolic link at `old_path` is followed, instead of
    /// being given the name itself.
    ///
    /// # Safety
    ///
    /// As [`renameat`](Self::renameat).
    #[inline]
    pub unsafe fn linkat(
        old_dir: Option<BorrowedHandle<'_>>,
        old_path: *const core::ffi::c_char,
        new_dir: Option<BorrowedHandle<'_>>,
        new_path: *const core::ffi::c_char,
        follow: bool,
    ) -> Self {
        /// `AT_SYMLINK_FOLLOW`.
        const FOLLOW: u32 = 0x400;
        let at = |dir: Option<BorrowedHandle<'_>>| {
            dir.map_or(crate::sys::fs::AT_FDCWD, BorrowedHandle::as_raw)
        };
        let mut raw = Self::op(Opcode::Linkat, at(old_dir));
        raw.addr = old_path.addr() as u64;
        raw.len = at(new_dir) as u32;
        raw.off = new_path.addr() as u64;
        if follow {
            raw.op_flags = FOLLOW;
        }
        Self(raw)
    }

    /// Moves up to `len` bytes from `from` to `to`, one of which must be a
    /// pipe, without their passing through the program (`splice`). An
    /// offset is `None` for a pipe, and for a file to use and move the
    /// position of its handle. The completion has the count.
    ///
    /// [`fixed_file`](Self::fixed_file) on this entry is about `to`.
    #[inline]
    pub fn splice(
        from: impl AsHandle,
        from_offset: Option<u64>,
        to: impl AsHandle,
        to_offset: Option<u64>,
        len: u32,
        flags: SpliceFlags,
    ) -> Self {
        let mut raw = Self::op(Opcode::Splice, fd(to));
        // `splice_fd_in` and `splice_off_in`.
        raw.file_index = fd(from) as u32;
        raw.addr = from_offset.unwrap_or(u64::MAX);
        raw.off = to_offset.unwrap_or(u64::MAX);
        raw.len = len;
        raw.op_flags = flags.bits();
        Self(raw)
    }

    /// Copies up to `len` bytes from the pipe `from` to the pipe `to`,
    /// leaving them in `from` (`tee`). The completion has the count.
    #[inline]
    pub fn tee(from: impl AsHandle, to: impl AsHandle, len: u32, flags: SpliceFlags) -> Self {
        let mut raw = Self::op(Opcode::Tee, fd(to));
        raw.file_index = fd(from) as u32;
        raw.len = len;
        raw.op_flags = flags.bits();
        Self(raw)
    }

    // -- More of sockets --------------------------------------------------

    /// Creates a socket, as [`net::socket`](crate::net::socket) does
    /// (Linux 5.19). The completion has its number, which is close-on-exec
    /// and which nothing owns until it is given an owner:
    /// `OwnedSocket::from_raw(completion.result()? as i32)`.
    #[inline]
    pub fn socket(family: Family, ty: Type, protocol: Protocol) -> Self {
        let mut raw = Self::op(Opcode::Socket, crate::sys::net::family(family));
        raw.off = (crate::sys::net::socket_kind(ty) | crate::sys::net::SOCK_CLOEXEC) as u64;
        raw.len = protocol.number() as u32;
        Self(raw)
    }

    /// Sends the message `*msg` describes on `socket` (`sendmsg`): the
    /// completion has the count. No `SIGPIPE` is raised.
    ///
    /// # Safety
    ///
    /// `msg` must point to a [`MsgHdr`]. It and everything it names must
    /// be valid, and the buffers not written to, until the completion of
    /// the entry has been taken.
    #[inline]
    pub unsafe fn sendmsg(socket: impl AsSocket, msg: *const MsgHdr, flags: SendFlags) -> Self {
        let mut raw = Self::op(Opcode::Sendmsg, socket_fd(socket));
        raw.addr = msg.addr() as u64;
        raw.len = 1;
        raw.op_flags = crate::sys::net::send_flags(flags) as u32;
        Self(raw)
    }

    /// Receives a message on `socket` into what `*msg` describes
    /// (`recvmsg`): the completion has the count, and the kernel writes
    /// to the header the lengths it used and the flags of the message.
    ///
    /// # Safety
    ///
    /// `msg` must point to a [`MsgHdr`]. It and everything it names must
    /// be valid, and not used otherwise, until the completion of the entry
    /// has been taken.
    #[inline]
    pub unsafe fn recvmsg(socket: impl AsSocket, msg: *mut MsgHdr, flags: RecvFlags) -> Self {
        let mut raw = Self::op(Opcode::Recvmsg, socket_fd(socket));
        raw.addr = msg.addr() as u64;
        raw.len = 1;
        raw.op_flags = crate::sys::net::recv_flags(flags) as u32;
        Self(raw)
    }

    /// [`send`](Self::send) without a copy: the kernel sends from the
    /// program's pages (Linux 6.0). See
    /// [the module documentation](self#zero-copy-sends) for the two
    /// completions this has.
    ///
    /// # Safety
    ///
    /// `buf` must be valid for reads of `len` bytes, and not written to,
    /// until the *notification* of the entry has been taken: the
    /// completion that has not [`Cqe::has_more`].
    #[inline]
    pub unsafe fn send_zc(
        socket: impl AsSocket,
        buf: *const u8,
        len: u32,
        flags: SendFlags,
    ) -> Self {
        let mut raw = Self::op(Opcode::SendZc, socket_fd(socket));
        raw.addr = buf.addr() as u64;
        raw.len = len;
        raw.op_flags = crate::sys::net::send_flags(flags) as u32;
        Self(raw)
    }

    /// [`sendmsg`](Self::sendmsg) without a copy (Linux 6.1): see
    /// [`send_zc`](Self::send_zc).
    ///
    /// # Safety
    ///
    /// As [`sendmsg`](Self::sendmsg), until the *notification* of the
    /// entry has been taken.
    #[inline]
    pub unsafe fn sendmsg_zc(socket: impl AsSocket, msg: *const MsgHdr, flags: SendFlags) -> Self {
        let mut raw = Self::op(Opcode::SendmsgZc, socket_fd(socket));
        raw.addr = msg.addr() as u64;
        raw.len = 1;
        raw.op_flags = crate::sys::net::send_flags(flags) as u32;
        Self(raw)
    }

    // -- Multishot --------------------------------------------------------

    /// Accepts every connection that comes on the listening `socket`, one
    /// completion each, until it fails or is cancelled (Linux 5.19;
    /// `InvalidInput` in the completion before): a
    /// [multishot](self#multishot) entry. Each completion has the number
    /// of a new socket, as [`accept`](Self::accept) describes; the address
    /// of the peer is asked of the socket
    /// ([`net::peer_addr`](crate::net::peer_addr)).
    #[inline]
    pub fn accept_multishot(socket: impl AsSocket) -> Self {
        let mut raw = Self::op(Opcode::Accept, socket_fd(socket));
        raw.op_flags = crate::sys::net::SOCK_CLOEXEC as u32;
        raw.ioprio = sys::IORING_ACCEPT_MULTISHOT;
        Self(raw)
    }

    /// Receives from `socket` again and again, each time into a buffer
    /// the kernel picks from the group `group`, until it fails, the stream
    /// ends, the group is empty (an error whose
    /// [`raw_os_error`](Error::raw_os_error) is `ENOBUFS`) or it is
    /// cancelled (Linux 6.0; `InvalidInput` in the completion before): a
    /// [multishot](self#multishot) entry. Each completion has a count and
    /// names its buffer ([`Cqe::buffer_id`], [`BufRing::take`]).
    /// [`RecvFlags::WAIT_ALL`] is refused.
    ///
    /// # Safety
    ///
    /// As [`buffer_select`](Self::buffer_select).
    #[inline]
    pub unsafe fn recv_multishot(socket: impl AsSocket, group: u16, flags: RecvFlags) -> Self {
        let mut raw = Self::op(Opcode::Recv, socket_fd(socket));
        raw.op_flags = crate::sys::net::recv_flags(flags) as u32;
        raw.ioprio = sys::IORING_RECV_MULTISHOT;
        // SAFETY: the caller's contract.
        unsafe { Self(raw).buffer_select(group) }
    }

    /// [`recv`](Self::recv) into as many buffers of the group `group` as
    /// what the socket has fills, in the order the kernel picks them
    /// (`IORING_RECVSEND_BUNDLE`, Linux 6.10: [`Features::RECVSEND_BUNDLE`];
    /// `InvalidInput` in the completion before): a *bundle*. The
    /// completion has the count of bytes and names the first buffer;
    /// [`BufRing::take_bundle`] makes them all the program's.
    ///
    /// # Safety
    ///
    /// As [`buffer_select`](Self::buffer_select).
    #[inline]
    pub unsafe fn recv_bundle(socket: impl AsSocket, group: u16, flags: RecvFlags) -> Self {
        let mut raw = Self::op(Opcode::Recv, socket_fd(socket));
        raw.op_flags = crate::sys::net::recv_flags(flags) as u32;
        raw.ioprio = sys::IORING_RECVSEND_BUNDLE;
        // SAFETY: the caller's contract.
        unsafe { Self(raw).buffer_select(group) }
    }

    /// Sends from `socket` what is queued in the [`SendBufRing`] of the
    /// group `group`, in the order it was queued: all of it, buffer after
    /// buffer, as one send (`IORING_OP_SEND` with
    /// `IORING_RECVSEND_BUNDLE`, Linux 6.10: [`Features::RECVSEND_BUNDLE`];
    /// `InvalidInput` in the completion before). The completion has the
    /// count of bytes sent and names the first buffer;
    /// [`SendBufRing::complete`] makes the buffers the program's again.
    ///
    /// While there is more queued when a send is done, the kernel goes on
    /// with it: the entry then has several completions, as a
    /// [multishot](self#multishot) one does, each with [`Cqe::has_more`]
    /// but the last. A send that is short ends the entry: on a stream it
    /// takes an error for that, and what the kernel picked and did not send
    /// is lost.
    ///
    /// (To send one buffer at a time, [`send`](Self::send) with a null
    /// pointer and a length of 0, and [`buffer_select`](Self::buffer_select).)
    ///
    /// # Safety
    ///
    /// As [`buffer_select`](Self::buffer_select).
    #[inline]
    pub unsafe fn send_bundle(socket: impl AsSocket, group: u16, flags: SendFlags) -> Self {
        let mut raw = Self::op(Opcode::Send, socket_fd(socket));
        raw.op_flags = crate::sys::net::send_flags(flags) as u32;
        raw.ioprio = sys::IORING_RECVSEND_BUNDLE;
        // SAFETY: the caller's contract.
        unsafe { Self(raw).buffer_select(group) }
    }

    /// [`recv_multishot`](Self::recv_multishot), each completion of which
    /// is a [bundle](Self::recv_bundle) (Linux 6.10).
    ///
    /// # Safety
    ///
    /// As [`buffer_select`](Self::buffer_select).
    #[inline]
    pub unsafe fn recv_multishot_bundle(
        socket: impl AsSocket,
        group: u16,
        flags: RecvFlags,
    ) -> Self {
        // SAFETY: the caller's contract.
        let mut sqe = unsafe { Self::recv_multishot(socket, group, flags) };
        sqe.0.ioprio |= sys::IORING_RECVSEND_BUNDLE;
        sqe
    }

    /// Reads from `handle` again and again, as
    /// [`recv_multishot`](Self::recv_multishot) receives (Linux 6.7). The
    /// handle must be one that can be polled (a pipe, a socket, a
    /// terminal): a file is refused.
    ///
    /// # Safety
    ///
    /// As [`buffer_select`](Self::buffer_select).
    #[inline]
    pub unsafe fn read_multishot(handle: impl AsHandle, group: u16) -> Self {
        let mut raw = Self::op(Opcode::ReadMultishot, fd(handle));
        raw.off = CURRENT_POSITION;
        // SAFETY: the caller's contract.
        unsafe { Self(raw).buffer_select(group) }
    }

    /// As [`poll_add`](Self::poll_add), again and again: a completion each
    /// time `handle` becomes ready for `interest`, until it fails or is
    /// removed ([`poll_remove`](Self::poll_remove), or any cancelling):
    /// a [multishot](self#multishot) entry (Linux 5.13). It reports
    /// changes, like an edge-triggered poller: a handle that stays
    /// readable is not reported twice.
    #[inline]
    pub fn poll_multishot(handle: impl AsHandle, interest: Interest) -> Self {
        let mut sqe = Self::poll_add(handle, interest);
        sqe.0.len = sys::IORING_POLL_ADD_MULTI;
        sqe
    }

    /// A [timeout](Self::timeout) that fires every `*time`, `repeats`
    /// times, or with 0 until it is removed
    /// ([`timeout_remove`](Self::timeout_remove)): a
    /// [multishot](self#multishot) entry (Linux 6.4; `InvalidInput` in
    /// the completion before). Each completion has the error `ETIME`.
    ///
    /// # Safety
    ///
    /// As [`timeout`](Self::timeout).
    #[inline]
    pub unsafe fn timeout_multishot(time: *const Timespec, repeats: u32) -> Self {
        // SAFETY: the caller's contract.
        let mut sqe = unsafe { Self::timeout(time, repeats) };
        sqe.0.op_flags = sys::IORING_TIMEOUT_MULTISHOT;
        sqe
    }

    // -- Buffers the kernel picks -----------------------------------------

    /// Makes the kernel pick the buffer of this entry from the group
    /// `group` when it has something to put there, instead of the one the
    /// entry was made with (make it with a null pointer; its length is
    /// then the most to transfer). For
    /// [`read`](Self::read), [`recv`](Self::recv) and
    /// [`recvmsg`](Self::recvmsg), and for [`send`](Self::send) from a
    /// [`SendBufRing`] (Linux 6.10; with a length of 0, which sends the
    /// whole of the first buffer queued). See
    /// [the module documentation](self#buffers-the-kernel-picks).
    ///
    /// The completion names the buffer ([`Cqe::buffer_id`]); with none
    /// left in the group it is an error whose
    /// [`raw_os_error`](Error::raw_os_error) is `ENOBUFS`.
    ///
    /// # Safety
    ///
    /// The memory of the group, whoever gave it (a [`BufRing`], which
    /// must then not be dropped, or [`provide_buffers`]), must stay valid
    /// until the last completion of this entry has been taken.
    ///
    /// [`provide_buffers`]: Self::provide_buffers
    #[inline]
    pub const unsafe fn buffer_select(mut self, group: u16) -> Self {
        self.0.flags |= sys::IOSQE_BUFFER_SELECT;
        self.0.buf_index = group;
        self
    }

    /// Gives the kernel `count` buffers of `len` bytes each, one after the
    /// other from `addr`, for the group `group`: they are numbered from
    /// `first_id`, and entries with
    /// [`buffer_select`](Self::buffer_select) pick from them. A buffer
    /// that was picked is the program's again, and is provided again to be
    /// used again. The completion has 0. This is the older of the two ways
    /// to do it: see [`BufRing`].
    ///
    /// # Safety
    ///
    /// The memory must be valid for writes, and each buffer not used
    /// otherwise from the moment the entry is submitted until the
    /// completion that names it has been taken, or until it has been
    /// [removed](Self::remove_buffers) and nothing that selects from the
    /// group is in flight.
    #[inline]
    pub unsafe fn provide_buffers(
        addr: *mut u8,
        len: u32,
        count: u16,
        group: u16,
        first_id: u16,
    ) -> Self {
        let mut raw = Self::op(Opcode::ProvideBuffers, i32::from(count));
        raw.addr = addr.addr() as u64;
        raw.len = len;
        raw.off = u64::from(first_id);
        raw.buf_index = group;
        Self(raw)
    }

    /// Takes back up to `count` of the buffers
    /// [provided](Self::provide_buffers) to the group `group` that were
    /// not picked: the completion says how many, or
    /// [`NotFound`](ErrorKind::NotFound) if there is no such group.
    #[inline]
    pub const fn remove_buffers(count: u16, group: u16) -> Self {
        let mut raw = Self::op(Opcode::RemoveBuffers, count as i32);
        raw.buf_index = group;
        Self(raw)
    }

    // -- Cancelling, rings, futexes, children -------------------------------

    /// As [`cancel`](Self::cancel), for every operation whose user data is
    /// `user_data` and not the first found (Linux 5.19): the completion
    /// has how many were cancelled.
    #[inline]
    pub const fn cancel_all(user_data: u64) -> Self {
        let mut sqe = Self::cancel(user_data);
        sqe.0.op_flags = sys::IORING_ASYNC_CANCEL_ALL;
        sqe
    }

    /// Asks for every operation in flight on `handle` to be cancelled
    /// (Linux 5.19; `InvalidInput` in the completion before): the
    /// completion has how many were, 0 included. It is the file that is
    /// matched, not the number: an operation started through a duplicate
    /// of the handle is cancelled too.
    #[inline]
    pub fn cancel_fd(handle: impl AsHandle) -> Self {
        let mut raw = Self::op(Opcode::AsyncCancel, fd(handle));
        raw.op_flags = sys::IORING_ASYNC_CANCEL_FD | sys::IORING_ASYNC_CANCEL_ALL;
        Self(raw)
    }

    /// Asks for every operation in flight on the ring to be cancelled
    /// (Linux 5.19): the completion has how many were.
    #[inline]
    pub const fn cancel_any() -> Self {
        let mut raw = Self::op(Opcode::AsyncCancel, -1);
        raw.op_flags = sys::IORING_ASYNC_CANCEL_ANY | sys::IORING_ASYNC_CANCEL_ALL;
        Self(raw)
    }

    /// Posts a completion to another ring, `target` (the [`Ring`] itself,
    /// or its handle): it has `user_data` and the result `result`, as if
    /// an entry of that ring had completed (Linux 5.18). This is how one
    /// thread wakes another that waits on its ring. This entry completes
    /// with 0, in its own ring.
    ///
    /// The completion counts as one in the target's
    /// [`in_flight`](Ring::in_flight), which no entry there balances: a
    /// ring that is sent messages cannot use that count.
    #[inline]
    pub fn msg_ring(target: impl AsHandle, result: u32, user_data: u64) -> Self {
        let mut raw = Self::op(Opcode::MsgRing, fd(target));
        // `addr` is the command: 0, `IORING_MSG_DATA`.
        raw.len = result;
        raw.off = user_data;
        Self(raw)
    }

    /// Waits on the 32-bit futex at `addr`, as
    /// [`sync::wait`](crate::sync::wait) does, without a thread blocked in
    /// it (Linux 6.7). If the value there is not `expected` the completion
    /// is [`WouldBlock`](ErrorKind::WouldBlock); otherwise it comes, with
    /// 0, when the address is woken: by [`futex_wake`](Self::futex_wake),
    /// or by [`sync::wake_one`](crate::sync::wake_one) and
    /// [`sync::wake_all`](crate::sync::wake_all).
    ///
    /// # Safety
    ///
    /// `addr` must be valid for reads until the completion of the entry
    /// has been taken: the kernel reads the value when it starts the
    /// operation, which for an entry that is linked or handed to a worker
    /// is later than its submission.
    #[inline]
    pub unsafe fn futex_wait(addr: *const AtomicU32, expected: u32) -> Self {
        let mut raw = Self::op(Opcode::FutexWait, sys::FUTEX2_U32_PRIVATE);
        raw.addr = addr.addr() as u64;
        raw.off = u64::from(expected);
        raw.addr3 = sys::FUTEX_BITSET_MATCH_ANY;
        Self(raw)
    }

    /// Wakes up to `count` waiters of the futex at `addr` (Linux 6.7): the
    /// completion has how many were woken. The address is a name here, and
    /// is not read.
    #[inline]
    pub fn futex_wake(addr: *const AtomicU32, count: u32) -> Self {
        let mut raw = Self::op(Opcode::FutexWake, sys::FUTEX2_U32_PRIVATE);
        raw.addr = addr.addr() as u64;
        raw.off = u64::from(count);
        raw.addr3 = sys::FUTEX_BITSET_MATCH_ANY;
        Self(raw)
    }

    /// Waits for the child process `pid` to end, and collects it
    /// (`waitid` with `P_PID` and `WEXITED`; Linux 6.7): the completion
    /// has 0, and `*info` says how it ended. The child is then gone:
    /// nothing else can wait for it.
    ///
    /// # Safety
    ///
    /// `info` must point to a [`WaitInfo`] that is valid, and not used
    /// otherwise, until the completion of the entry has been taken.
    #[inline]
    pub unsafe fn waitid_pid(pid: u32, info: *mut WaitInfo) -> Self {
        const P_PID: u32 = 1;
        // SAFETY: the caller's contract.
        unsafe { Self::waitid(P_PID, pid as i32, info) }
    }

    /// [`waitid_pid`](Self::waitid_pid) for the child a process descriptor
    /// names (`P_PIDFD`).
    ///
    /// # Safety
    ///
    /// As [`waitid_pid`](Self::waitid_pid).
    #[inline]
    pub unsafe fn waitid_pidfd(pidfd: impl AsHandle, info: *mut WaitInfo) -> Self {
        const P_PIDFD: u32 = 3;
        // SAFETY: the caller's contract.
        unsafe { Self::waitid(P_PIDFD, fd(pidfd), info) }
    }

    /// # Safety
    ///
    /// As `waitid_pid`.
    unsafe fn waitid(which: u32, id: i32, info: *mut WaitInfo) -> Self {
        const WEXITED: u32 = 4;
        let mut raw = Self::op(Opcode::Waitid, id);
        raw.len = which;
        raw.off = info.addr() as u64;
        // The options.
        raw.file_index = WEXITED;
        Self(raw)
    }

    /// A command for the driver of `handle`, as `ioctl` is but without the
    /// wait (`IORING_OP_URING_CMD`, Linux 5.19): `cmd_op` says which, and
    /// `cmd` is the 16 bytes an entry has room for. A driver that wants
    /// more (80 bytes) needs a ring made with [`Setup::sqe128`] and
    /// [`Ring::push_wide`], which carries the other 64. What the
    /// completion has is the driver's business.
    ///
    /// Sockets have had commands since Linux 6.5: 0 for the bytes there
    /// are to read (`SOCKET_URING_OP_SIOCINQ`) and 1 for those not yet
    /// sent (`SOCKET_URING_OP_SIOCOUTQ`), both with `cmd` zeroed.
    ///
    /// # Safety
    ///
    /// As the command requires: memory it names must be valid as the
    /// driver uses it, until the completion of the entry has been taken.
    #[inline]
    pub unsafe fn uring_cmd(handle: impl AsHandle, cmd_op: u32, cmd: [u8; 16]) -> Self {
        let mut raw = Self::op(Opcode::UringCmd, fd(handle));
        raw.off = u64::from(cmd_op);
        let (low, high) = cmd.split_at(8);
        // The command starts where `addr3` is, as bytes: neither half can
        // fail to be eight bytes long.
        raw.addr3 = u64::from_ne_bytes(low.try_into().unwrap_or([0; 8]));
        raw.pad = u64::from_ne_bytes(high.try_into().unwrap_or([0; 8]));
        Self(raw)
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

    /// Whether the entry will have more completions after this one
    /// (`IORING_CQE_F_MORE`): it is then still in flight, and its memory
    /// in use. See [the module documentation](self#multishot).
    #[inline]
    pub const fn has_more(&self) -> bool {
        self.flags & sys::IORING_CQE_F_MORE != 0
    }

    /// The number of the buffer the kernel picked for the operation, if
    /// it picked one ([`Sqe::buffer_select`]): the data is there, and the
    /// buffer is the program's again.
    #[inline]
    pub const fn buffer_id(&self) -> Option<u16> {
        if self.flags & sys::IORING_CQE_F_BUFFER != 0 {
            Some((self.flags >> sys::IORING_CQE_BUFFER_SHIFT) as u16)
        } else {
            None
        }
    }

    /// For a buffer of an [`IncBufRing`]: whether the kernel keeps the
    /// buffer this completion filled a piece of, to fill the rest
    /// (`IORING_CQE_F_BUF_MORE`, Linux 6.12).
    #[inline]
    pub const fn buffer_more(&self) -> bool {
        self.flags & sys::IORING_CQE_F_BUF_MORE != 0
    }

    /// Whether this is the notification of a
    /// [zero-copy send](self#zero-copy-sends): the kernel is done with the
    /// memory that was sent. Its result means nothing.
    #[inline]
    pub const fn is_notification(&self) -> bool {
        self.flags & sys::IORING_CQE_F_NOTIF != 0
    }

    /// For the completion of a receive: whether the socket had more to
    /// read when it completed (Linux 5.19; never set before).
    #[inline]
    pub const fn socket_nonempty(&self) -> bool {
        self.flags & sys::IORING_CQE_F_SOCK_NONEMPTY != 0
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

// ---------------------------------------------------------------------------
// The ring
// ---------------------------------------------------------------------------

/// How a [`Ring`] is to be made: [`Ring::with_setup`].
///
/// An option the running kernel does not know makes
/// [`Ring::with_setup`] fail with
/// [`InvalidInput`](ErrorKind::InvalidInput): there is no ring yet to ask
/// what the kernel has.
#[derive(Clone, Copy, Debug, Default)]
#[non_exhaustive]
pub struct Setup {
    cq_entries: u32,
    flags: u32,
    sq_thread_idle: u32,
    sq_thread_cpu: u32,
    wq_fd: u32,
}

impl Setup {
    /// What [`Ring::new`] does.
    #[inline]
    pub const fn new() -> Self {
        Self {
            cq_entries: 0,
            flags: 0,
            sq_thread_idle: 0,
            sq_thread_cpu: 0,
            wq_fd: 0,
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
    /// [`AlreadyExists`](ErrorKind::AlreadyExists). For a ring that
    /// starts [disabled](Self::disabled), the thread is the one that
    /// [enables](Ring::enable) it.
    #[inline]
    pub const fn single_issuer(mut self, enabled: bool) -> Self {
        self.flags = set(self.flags, sys::IORING_SETUP_SINGLE_ISSUER, enabled);
        self
    }

    /// Makes the kernel do the work that ends in a completion only when
    /// the thread asks for completions ([`Ring::wait`], with a count of 0
    /// too), never by interrupting it or at another system call (Linux
    /// 6.1: `IORING_SETUP_DEFER_TASKRUN`). This sets
    /// [`single_issuer`](Self::single_issuer) as well, which the kernel
    /// wants with it.
    ///
    /// On such a ring [`Ring::ready`] sees nothing new until the thread
    /// has waited, and only the thread that submits may wait
    /// ([`AlreadyExists`](ErrorKind::AlreadyExists) for another).
    #[inline]
    pub const fn defer_taskrun(mut self, enabled: bool) -> Self {
        self.flags = set(self.flags, sys::IORING_SETUP_DEFER_TASKRUN, enabled);
        if enabled {
            self.flags |= sys::IORING_SETUP_SINGLE_ISSUER;
        }
        self
    }

    /// Makes [`Ring::submit`] go on with the entries that follow one the
    /// kernel could not start, instead of ending the batch there (Linux
    /// 5.18: `IORING_SETUP_SUBMIT_ALL`).
    #[inline]
    pub const fn submit_all(mut self, enabled: bool) -> Self {
        self.flags = set(self.flags, sys::IORING_SETUP_SUBMIT_ALL, enabled);
        self
    }

    /// Gives the ring a thread of the kernel that takes the entries from
    /// the submission queue by itself, without a system call
    /// (`IORING_SETUP_SQPOLL`). The thread goes to sleep when it has seen
    /// nothing for `idle` (rounded to milliseconds, and at least one), and
    /// [`Ring::submit`] wakes it. See
    /// [the module documentation](self#a-thread-of-the-kernel-that-submits).
    ///
    /// An older kernel keeps it for the privileged
    /// ([`PermissionDenied`](ErrorKind::PermissionDenied); by the
    /// kernel's manual, `CAP_SYS_ADMIN` up to Linux 5.10, `CAP_SYS_NICE`
    /// in 5.11 and 5.12, and nothing since), and up to 5.10 entries must
    /// name registered files ([`Features::SQPOLL_NONFIXED`]).
    #[inline]
    pub const fn sqpoll(mut self, idle: Duration) -> Self {
        self.flags |= sys::IORING_SETUP_SQPOLL;
        let millis = idle.as_millis();
        self.sq_thread_idle = if millis == 0 {
            1
        } else if millis > u32::MAX as u128 {
            u32::MAX
        } else {
            millis as u32
        };
        self
    }

    /// Keeps the thread of [`sqpoll`](Self::sqpoll) on the processor
    /// `cpu` (`IORING_SETUP_SQ_AFF`). Without `sqpoll` the ring is
    /// refused.
    #[inline]
    pub const fn sqpoll_cpu(mut self, cpu: u32) -> Self {
        self.flags |= sys::IORING_SETUP_SQ_AFF;
        self.sq_thread_cpu = cpu;
        self
    }

    /// Makes the new ring share the kernel threads of `ring`, another
    /// ring of the process: its workers, and with
    /// [`sqpoll`](Self::sqpoll) on both, the thread that polls
    /// (`IORING_SETUP_ATTACH_WQ`). What is kept is the number of the
    /// handle, which must still be that ring's when the new one is made.
    #[inline]
    pub const fn attach_wq(mut self, ring: BorrowedHandle<'_>) -> Self {
        self.flags |= sys::IORING_SETUP_ATTACH_WQ;
        self.wq_fd = ring.as_raw() as u32;
        self
    }

    /// Makes the ring start disabled (`IORING_SETUP_R_DISABLED`): nothing
    /// can be submitted ([`Ring::submit`] fails with an error whose
    /// [`raw_os_error`](Error::raw_os_error) is `EBADFD`) until
    /// [`Ring::enable`]. That is when a ring can be
    /// [restricted](Ring::register_restrictions).
    #[inline]
    pub const fn disabled(mut self, disabled: bool) -> Self {
        self.flags = set(self.flags, sys::IORING_SETUP_R_DISABLED, disabled);
        self
    }

    /// Leaves out the array of indexes the kernel reads entries through
    /// (Linux 6.6: `IORING_SETUP_NO_SQARRAY`): the ring indexes the
    /// entries in the order they are pushed, which is what it does anyway,
    /// with one indirection and one array less.
    #[inline]
    pub const fn no_sqarray(mut self, enabled: bool) -> Self {
        self.flags = set(self.flags, sys::IORING_SETUP_NO_SQARRAY, enabled);
        self
    }

    /// Asks for submission entries of 128 bytes instead of 64 (Linux
    /// 5.19: `IORING_SETUP_SQE128`), which some
    /// [commands](Sqe::uring_cmd) need: [`Ring::push_wide`] fills the
    /// other half, and [`Ring::push`] zeroes it.
    #[inline]
    pub const fn sqe128(mut self, enabled: bool) -> Self {
        self.flags = set(self.flags, sys::IORING_SETUP_SQE128, enabled);
        self
    }

    /// Asks for completion entries of 32 bytes instead of 16 (Linux 5.19:
    /// `IORING_SETUP_CQE32`): [`Ring::pop_wide`] returns the other half,
    /// in which some [commands](Sqe::uring_cmd) answer.
    #[inline]
    pub const fn cqe32(mut self, enabled: bool) -> Self {
        self.flags = set(self.flags, sys::IORING_SETUP_CQE32, enabled);
        self
    }

    /// Asks for completions of 16 bytes and of 32 bytes in the same queue
    /// (Linux 6.18: `IORING_SETUP_CQE_MIXED`): only those of operations
    /// that answer in a second half take two places, and
    /// [`Ring::pop_wide`] returns it. Not with [`cqe32`](Self::cqe32).
    ///
    /// The kernel counts the queue in places of 16 bytes:
    /// [`Ring::cq_entries`], [`Ring::ready`] and the count
    /// [`Ring::wait`] waits for are places, which a wide completion takes
    /// two of. (When a wide one would not fit before the end of the queue,
    /// the kernel fills the last place with an entry to skip, which
    /// [`Ring::pop`] skips.)
    #[inline]
    pub const fn cqe_mixed(mut self, enabled: bool) -> Self {
        self.flags = set(self.flags, sys::IORING_SETUP_CQE_MIXED, enabled);
        self
    }
}

const fn set(flags: u32, flag: u32, on: bool) -> u32 {
    if on { flags | flag } else { flags & !flag }
}

/// A mapping of memory the ring shares with the kernel, or of a group of
/// buffers.
struct Map {
    ptr: NonNull<u8>,
    len: usize,
}

impl Map {
    fn new(fd: BorrowedHandle<'_>, offset: u64, len: usize) -> Result<Self> {
        Self::of(crate::sys::mem::map_shared(fd, offset, len)?, len)
    }

    /// Memory of the program's own, zeroed.
    fn anonymous(len: usize) -> Result<Self> {
        let options = crate::mem::MapOptions::new();
        Self::of(crate::sys::mem::map_anonymous(len, &options)?, len)
    }

    fn of(ptr: *mut u8, len: usize) -> Result<Self> {
        match NonNull::new(ptr) {
            Some(ptr) => Ok(Self { ptr, len }),
            None => Err(ErrorKind::Other.into()),
        }
    }

    /// A pointer to the `T` at `offset`, if there is room for `count` of
    /// them there and it is aligned.
    fn at<T>(&self, offset: usize, count: usize) -> Result<NonNull<T>> {
        let size = size_of::<T>().checked_mul(count);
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
/// operations. (A [`BufRing`] made for the ring, and a
/// [registration](Self::register_ring_fd) of its descriptor with a thread,
/// each keep the kernel's side of it alive until they end.)
pub struct Ring {
    // The submission queue. `sq_head` is the kernel's to write, `sq_tail`
    // the program's.
    sq_head: NonNull<AtomicU32>,
    sq_tail: NonNull<AtomicU32>,
    sq_flags: NonNull<AtomicU32>,
    sq_mask: u32,
    sq_entries: u32,
    /// 1 if the entries are 128 bytes, each then taking two places.
    sqe_shift: u32,
    sqes: NonNull<RawSqe>,
    // The completion queue. `cq_head` is the program's to write, `cq_tail`
    // the kernel's.
    cq_head: NonNull<AtomicU32>,
    cq_tail: NonNull<AtomicU32>,
    cq_overflow: NonNull<AtomicU32>,
    cq_mask: u32,
    cq_entries: u32,
    /// 1 if the entries are 32 bytes.
    cqe_shift: u32,
    /// Whether entries are of 16 bytes or of 32, each saying which.
    cqe_mixed: bool,
    cqes: NonNull<Cqe>,
    features: Features,
    probe: Probe,
    /// Whether a thread of the kernel reads the submission queue.
    sqpoll: bool,
    /// Whether the kernel reads the entries through an array of indexes.
    sq_array: bool,
    /// The index the descriptor is registered at, for the thread that
    /// registered it.
    ring_index: Option<u32>,
    /// Entries pushed, and final completions taken.
    pushed: u64,
    completed: u64,
    /// Whether the ring was made disabled and is not enabled yet.
    disabled: AtomicBool,
    /// The registered region [`wait`](Self::wait) reads its arguments
    /// from, if there is one.
    wait_region: Option<NonNull<sys::RegWait>>,
    // Dropped in this order: the descriptor, then what it mapped.
    fd: OwnedHandle,
    _sq_map: Map,
    _cq_map: Option<Map>,
    _sqes_map: Map,
    _wait_map: Option<Map>,
}

// SAFETY: the pointers are into mappings the ring owns, which are shared
// with the kernel and with nothing else in the process; a ring is used
// through `&mut self`, by whichever thread has it.
unsafe impl Send for Ring {}
// SAFETY: what `&self` gives is loads of atomics, the descriptor, and
// registrations, which the kernel serialises.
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

/// The queues of a ring, mapped as the kernel describes them in the
/// parameters it wrote back: when the ring is made, and when it is
/// [resized](Ring::resize).
struct Queues {
    sq_head: NonNull<AtomicU32>,
    sq_tail: NonNull<AtomicU32>,
    sq_flags: NonNull<AtomicU32>,
    sqes: NonNull<RawSqe>,
    cq_head: NonNull<AtomicU32>,
    cq_tail: NonNull<AtomicU32>,
    cq_overflow: NonNull<AtomicU32>,
    cqes: NonNull<Cqe>,
    sq_map: Map,
    cq_map: Option<Map>,
    sqes_map: Map,
}

impl Queues {
    fn map(
        fd: BorrowedHandle<'_>,
        params: &sys::Params,
        sqe_shift: u32,
        cqe_shift: u32,
    ) -> Result<Self> {
        let sq = &params.sq_off;
        let cq = &params.cq_off;
        let no_array = params.flags & sys::IORING_SETUP_NO_SQARRAY != 0;
        let (sq_entries, cq_entries) = (params.sq_entries as usize, params.cq_entries as usize);
        // How many 64-byte and 16-byte places the entries take.
        let (sqe_places, cqe_places) = (sq_entries << sqe_shift, cq_entries << cqe_shift);
        let (Some(sq_len), Some(cq_len), Some(sqes_len)) = (
            sq_entries
                .checked_mul(size_of::<u32>())
                .and_then(|len| len.checked_add(sq.array as usize)),
            cqe_places
                .checked_mul(size_of::<Cqe>())
                .and_then(|len| len.checked_add(cq.cqes as usize)),
            sqe_places.checked_mul(size_of::<RawSqe>()),
        ) else {
            return Err(ErrorKind::Other.into());
        };
        if !params.sq_entries.is_power_of_two() || !params.cq_entries.is_power_of_two() {
            return Err(ErrorKind::Other.into());
        }
        let (sq_map, cq_map) = if params.features & sys::IORING_FEAT_SINGLE_MMAP != 0 {
            // Without the array, the submission ring is its counters,
            // which come before the completions.
            let len = if no_array { cq_len } else { sq_len.max(cq_len) };
            (Map::new(fd, sys::IORING_OFF_SQ_RING, len)?, None)
        } else if no_array {
            // Every kernel that has the option has a single mapping.
            return Err(ErrorKind::Other.into());
        } else {
            (
                Map::new(fd, sys::IORING_OFF_SQ_RING, sq_len)?,
                Some(Map::new(fd, sys::IORING_OFF_CQ_RING, cq_len)?),
            )
        };
        let sqes_map = Map::new(fd, sys::IORING_OFF_SQES, sqes_len)?;
        let cq_ring = cq_map.as_ref().unwrap_or(&sq_map);

        if !no_array {
            // The kernel submits `sqes[array[i]]`: make the indirection
            // the identity, once and for all. (Without the array, it
            // submits `sqes[i]`.)
            let array = sq_map.at::<u32>(sq.array as usize, sq_entries)?;
            for index in 0..params.sq_entries {
                // SAFETY: `at` checked that the array has that many
                // entries; the kernel reads none of them before the ring
                // is entered, which takes `&mut` of the ring this is for.
                unsafe { array.add(index as usize).write(index) };
            }
        }
        Ok(Self {
            sq_head: sq_map.at(sq.head as usize, 1)?,
            sq_tail: sq_map.at(sq.tail as usize, 1)?,
            sq_flags: sq_map.at(sq.flags as usize, 1)?,
            sqes: sqes_map.at(0, sqe_places)?,
            cq_head: cq_ring.at(cq.head as usize, 1)?,
            cq_tail: cq_ring.at(cq.tail as usize, 1)?,
            cq_overflow: cq_ring.at(cq.overflow as usize, 1)?,
            cqes: cq_ring.at(cq.cqes as usize, cqe_places)?,
            sq_map,
            cq_map,
            sqes_map,
        })
    }
}

impl Ring {
    /// Creates a ring whose submission queue holds `entries` entries,
    /// rounded up to a power of two (at most 32768), and whose completion
    /// queue holds twice as many.
    ///
    /// `io_uring_setup`, `mmap` for the queues, and one
    /// `io_uring_register` that asks which operations the kernel has
    /// ([`probe`](Self::probe)). The descriptor is close-on-exec. See the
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
            sq_thread_cpu: setup.sq_thread_cpu,
            sq_thread_idle: setup.sq_thread_idle,
            wq_fd: setup.wq_fd,
            ..sys::Params::default()
        };
        let fd = sys::setup(entries, &mut params)?;
        let sqe_shift = u32::from(setup.flags & sys::IORING_SETUP_SQE128 != 0);
        let cqe_shift = u32::from(setup.flags & sys::IORING_SETUP_CQE32 != 0);
        let queues = Queues::map(fd.as_handle(), &params, sqe_shift, cqe_shift)?;
        let mut ring = Self {
            sq_head: queues.sq_head,
            sq_tail: queues.sq_tail,
            sq_flags: queues.sq_flags,
            sq_mask: params.sq_entries - 1,
            sq_entries: params.sq_entries,
            sqe_shift,
            sqes: queues.sqes,
            cq_head: queues.cq_head,
            cq_tail: queues.cq_tail,
            cq_overflow: queues.cq_overflow,
            cq_mask: params.cq_entries - 1,
            cq_entries: params.cq_entries,
            cqe_shift,
            cqe_mixed: setup.flags & sys::IORING_SETUP_CQE_MIXED != 0,
            cqes: queues.cqes,
            features: Features(params.features),
            probe: Probe {
                last: 0,
                supported: [0; 8],
            },
            sqpoll: setup.flags & sys::IORING_SETUP_SQPOLL != 0,
            sq_array: setup.flags & sys::IORING_SETUP_NO_SQARRAY == 0,
            ring_index: None,
            pushed: 0,
            completed: 0,
            disabled: AtomicBool::new(setup.flags & sys::IORING_SETUP_R_DISABLED != 0),
            wait_region: None,
            fd,
            _sq_map: queues.sq_map,
            _cq_map: queues.cq_map,
            _sqes_map: queues.sqes_map,
            _wait_map: None,
        };
        ring.probe = ring.ask_probe()?;
        Ok(ring)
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

    /// How many entries are pushed and not yet taken by the kernel.
    #[inline]
    pub fn unsubmitted(&self) -> u32 {
        // The kernel moves the head as it takes entries: during
        // `io_uring_enter`, or at any time if it has a thread for that.
        let head = self.atomic(self.sq_head).load(Ordering::Acquire);
        let tail = self.atomic(self.sq_tail).load(Ordering::Relaxed);
        tail.wrapping_sub(head)
    }

    /// Adds an entry to the submission queue. Nothing happens to it until
    /// [`submit`](Self::submit) or [`wait`](Self::wait), unless the ring
    /// has a [thread that submits](self#a-thread-of-the-kernel-that-submits),
    /// which may take it at once.
    ///
    /// Fails with [`WouldBlock`](ErrorKind::WouldBlock) when the queue is
    /// full: submit, and push again. Fails with
    /// [`Unsupported`](ErrorKind::Unsupported), and queues nothing, when
    /// the running kernel does not have the operation of the entry
    /// ([`probe`](Self::probe)).
    ///
    /// This is safe because what an entry may point to was promised when
    /// the entry was made.
    pub fn push(&mut self, sqe: Sqe) -> Result<()> {
        self.push_entry(sqe, None)
    }

    /// [`push`](Self::push) on a ring of 128-byte entries
    /// ([`Setup::sqe128`]): `more` is the second half of the entry, which
    /// for a [command](Sqe::uring_cmd) is the rest of its 80 bytes. Fails
    /// with [`InvalidInput`](ErrorKind::InvalidInput) on a ring of
    /// ordinary entries.
    pub fn push_wide(&mut self, sqe: Sqe, more: &[u8; 64]) -> Result<()> {
        if self.sqe_shift == 0 {
            return Err(ErrorKind::InvalidInput.into());
        }
        self.push_entry(sqe, Some(more))
    }

    fn push_entry(&mut self, sqe: Sqe, more: Option<&[u8; 64]>) -> Result<()> {
        if !self.probe.supports_raw(sqe.0.opcode) {
            return Err(ErrorKind::Unsupported.into());
        }
        let head = self.atomic(self.sq_head).load(Ordering::Acquire);
        let tail = self.atomic(self.sq_tail).load(Ordering::Relaxed);
        if tail.wrapping_sub(head) >= self.sq_entries {
            return Err(ErrorKind::WouldBlock.into());
        }
        let place = ((tail & self.sq_mask) as usize) << self.sqe_shift;
        // SAFETY: the index is within the array (which has two places an
        // entry when they are 128 bytes), and the kernel does not read the
        // slot before the tail says it is there: the queue has room, so
        // the slot is beyond what was published.
        unsafe {
            let slot = self.sqes.add(place);
            slot.write(sqe.0);
            if self.sqe_shift != 0 {
                let rest = slot.add(1).cast::<[u8; 64]>();
                rest.write(more.copied().unwrap_or([0; 64]));
            }
        }
        // Published with `Release`: the kernel's load of the tail sees the
        // entry written above.
        self.atomic(self.sq_tail)
            .store(tail.wrapping_add(1), Ordering::Release);
        self.pushed += 1;
        Ok(())
    }

    /// Whether the thread that reads the submission queue
    /// ([`Setup::sqpoll`]) has gone to sleep and must be woken, which
    /// [`submit`](Self::submit) and [`wait`](Self::wait) do. Always false
    /// on a ring without one.
    #[inline]
    pub fn needs_wakeup(&self) -> bool {
        // The thread sets the flag and then looks at the tail once more;
        // the program wrote the tail and now looks at the flag. One of
        // the two must see the other's write, which takes a full barrier
        // between this side's store and its load.
        fence(Ordering::SeqCst);
        self.atomic(self.sq_flags).load(Ordering::Relaxed) & sys::IORING_SQ_NEED_WAKEUP != 0
    }

    fn enter(
        &mut self,
        want: u32,
        mut flags: u32,
        arg: *const c_void,
        size: usize,
    ) -> Result<usize> {
        let to_submit = self.unsubmitted();
        if self.sqpoll && self.needs_wakeup() {
            flags |= sys::IORING_ENTER_SQ_WAKEUP;
        }
        let fd = match self.ring_index {
            Some(index) => {
                flags |= sys::IORING_ENTER_REGISTERED_RING;
                index as i32
            }
            None => self.fd.as_raw(),
        };
        // SAFETY: `arg` and `size` are null and the size of a signal set,
        // or what the flags say, from `wait`; what the entries name is
        // their makers' promise.
        unsafe { sys::enter(fd, to_submit, want, flags, arg, size) }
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
    /// On a ring with a [thread that submits](self#a-thread-of-the-kernel-that-submits)
    /// this is a system call only when the thread sleeps and there is
    /// something for it, and what is returned is how many entries the
    /// thread had not taken yet.
    ///
    /// Fails with [`ResourceBusy`](ErrorKind::ResourceBusy) while
    /// completions are [held back](self#the-two-queues-can-be-full) for
    /// want of room, on the kernels that insist: take completions, and
    /// call [`wait`](Self::wait). `io_uring_enter`.
    pub fn submit(&mut self) -> Result<usize> {
        let pending = self.unsubmitted();
        if pending == 0 || (self.sqpoll && !self.needs_wakeup()) {
            return Ok(pending as usize);
        }
        self.enter(0, 0, ptr::null(), sys::SIGSET_SIZE)
    }

    /// Waits until the submission queue has room, on a ring with a
    /// [thread that submits](self#a-thread-of-the-kernel-that-submits):
    /// what to do when [`push`](Self::push) says
    /// [`WouldBlock`](ErrorKind::WouldBlock) there
    /// (`IORING_ENTER_SQ_WAIT`). On any other ring room is made by
    /// submitting, and this is [`submit`](Self::submit).
    pub fn wait_for_room(&mut self) -> Result<()> {
        if !self.sqpoll {
            return self.submit().map(drop);
        }
        self.enter(0, sys::IORING_ENTER_SQ_WAIT, ptr::null(), sys::SIGSET_SIZE)
            .map(drop)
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
    ///
    /// On a ring with a [region for waits](Self::register_wait_region),
    /// the timeout is written there for the kernel to read, rather than
    /// passed for it to copy.
    pub fn wait(&mut self, want: u32, timeout: Option<Duration>) -> Result<usize> {
        let Some(timeout) = timeout else {
            return self.enter(
                want,
                sys::IORING_ENTER_GETEVENTS,
                ptr::null(),
                sys::SIGSET_SIZE,
            );
        };
        if !self.features.contains(Features::EXT_ARG) {
            return Err(ErrorKind::Unsupported.into());
        }
        let time = Timespec::from(timeout);
        if let Some(region) = self.wait_region {
            let arg = sys::RegWait {
                ts_sec: time.sec,
                ts_nsec: time.nsec,
                min_wait_usec: 0,
                flags: sys::IORING_REG_WAIT_TS,
                sigmask: 0,
                sigmask_sz: 0,
                pad: [0; 3],
                pad2: [0; 2],
            };
            // SAFETY: the region has room for one at its start, and the
            // kernel reads it only while the ring is entered, which takes
            // `&mut self`.
            unsafe { region.write(arg) };
            let flags = sys::IORING_ENTER_GETEVENTS
                | sys::IORING_ENTER_EXT_ARG
                | sys::IORING_ENTER_EXT_ARG_REG;
            // The argument is the offset of the one in the region: 0.
            return match self.enter(want, flags, ptr::null(), size_of::<sys::RegWait>()) {
                Err(error) if error.raw_os_error() == crate::sys::errno::ETIME => Ok(0),
                result => result,
            };
        }
        let arg = sys::GeteventsArg {
            sigmask: 0,
            sigmask_sz: 0,
            min_wait_usec: 0,
            ts: (&raw const time).addr() as u64,
        };
        let flags = sys::IORING_ENTER_GETEVENTS | sys::IORING_ENTER_EXT_ARG;
        match self.enter(want, flags, (&raw const arg).cast(), size_of_val(&arg)) {
            // The time passed, and nothing was submitted (the kernel
            // returns the count rather than this when something was).
            Err(error) if error.raw_os_error() == crate::sys::errno::ETIME => Ok(0),
            result => result,
        }
    }

    /// How many completions are in the queue, to [`pop`](Self::pop): on a
    /// ring of [mixed sizes](Setup::cqe_mixed), how many places they take.
    #[inline]
    pub fn ready(&self) -> u32 {
        let tail = self.atomic(self.cq_tail).load(Ordering::Acquire);
        let head = self.atomic(self.cq_head).load(Ordering::Relaxed);
        tail.wrapping_sub(head)
    }

    /// Takes the oldest completion from the queue, if there is one. No
    /// system call.
    pub fn pop(&mut self) -> Option<Cqe> {
        self.pop_wide().map(|(cqe, _)| cqe)
    }

    /// [`pop`](Self::pop), with the second half of a 32-byte completion
    /// ([`Setup::cqe32`], or one of the wide ones of [`Setup::cqe_mixed`]):
    /// two numbers whose meaning is the operation's. They are zeros for a
    /// completion of 16 bytes.
    pub fn pop_wide(&mut self) -> Option<(Cqe, [u64; 2])> {
        loop {
            let head = self.atomic(self.cq_head).load(Ordering::Relaxed);
            // `Acquire`: the entry the kernel wrote before it moved the
            // tail is seen.
            let tail = self.atomic(self.cq_tail).load(Ordering::Acquire);
            if head == tail {
                return None;
            }
            let index = head & self.cq_mask;
            let place = (index as usize) << self.cqe_shift;
            // SAFETY: the index is within the array (which has two places
            // an entry when they are 32 bytes), and the kernel wrote the
            // entry before publishing it; it does not write it again
            // before the head has moved past it.
            let cqe = unsafe { self.cqes.add(place).read() };
            let wide = if self.cqe_shift != 0 {
                true
            } else if self.cqe_mixed {
                if cqe.flags & sys::IORING_CQE_F_SKIP != 0 {
                    // A place left empty at the end of the queue.
                    self.atomic(self.cq_head)
                        .store(head.wrapping_add(1), Ordering::Release);
                    continue;
                }
                let wide = cqe.flags & sys::IORING_CQE_F_32 != 0;
                if wide && tail.wrapping_sub(head) < 2 {
                    // The kernel publishes both halves at once: not yet.
                    return None;
                }
                // It puts a wide one where both its places come before the
                // end of the queue; the second half of one that would not
                // is not read.
                wide && index < self.cq_mask
            } else {
                false
            };
            let more = if wide {
                // SAFETY: as above, for the place after the entry, which
                // is within the array: two per entry, or (mixed) not the
                // last place.
                unsafe { self.cqes.add(place + 1).cast::<[u64; 2]>().read() }
            } else {
                [0; 2]
            };
            let step = if wide && self.cqe_mixed { 2 } else { 1 };
            // `Release`: the kernel may reuse the places once it sees this.
            self.atomic(self.cq_head)
                .store(head.wrapping_add(step), Ordering::Release);
            if !cqe.has_more() {
                self.completed += 1;
            }
            return Some((cqe, more));
        }
    }

    /// How many entries the kernel has taken whose last completion has not
    /// been [popped](Self::pop): the operations that may still use the
    /// memory they were given.
    ///
    /// It counts on every entry having one final completion and on every
    /// completion being of an entry, which is so for everything this
    /// module makes but an entry with [`SqeFlags::CQE_SKIP_SUCCESS`] and a
    /// [message from another ring](Sqe::msg_ring) (and an entry made
    /// [raw](Sqe::from_raw) may ask for none).
    #[inline]
    pub fn in_flight(&self) -> u64 {
        self.pushed
            .wrapping_sub(u64::from(self.unsubmitted()))
            .wrapping_sub(self.completed)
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
    unsafe fn register(&self, opcode: u32, arg: *const c_void, count: usize) -> Result<usize> {
        let count = u32::try_from(count).map_err(|_| Error::from(ErrorKind::InvalidInput))?;
        // SAFETY: the caller's contract.
        unsafe { sys::register(self.fd.as_raw(), opcode, arg, count) }
    }

    /// What to say of a registration the kernel refused: it answers
    /// `EINVAL` to one it does not know, as to one it finds wrong. When
    /// the kernel also lacks `witness`, an operation that came with the
    /// same release, the first is meant.
    fn or_unsupported(&self, error: Error, witness: Opcode) -> Error {
        if error.raw_os_error() == crate::sys::errno::EINVAL && !self.probe.supports(witness) {
            ErrorKind::Unsupported.into()
        } else {
            error
        }
    }

    fn ask_probe(&self) -> Result<Probe> {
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

    /// Which operations the kernel has, as it said when the ring was made
    /// (`io_uring_register` with `IORING_REGISTER_PROBE`): no system
    /// call. It is what makes [`push`](Self::push) refuse an entry the
    /// kernel would not know.
    ///
    /// An operation may be there and a way of using it not: the
    /// [multishot](self#multishot) forms came after their operations, and
    /// a kernel that does not know one says
    /// [`InvalidInput`](ErrorKind::InvalidInput) in the completion.
    #[inline]
    pub fn probe(&self) -> &Probe {
        &self.probe
    }

    /// Lets a ring that started [disabled](Setup::disabled) work
    /// (`IORING_REGISTER_ENABLE_RINGS`). Fails with an error whose
    /// [`raw_os_error`](Error::raw_os_error) is `EBADFD` on a ring that
    /// works already.
    pub fn enable(&self) -> Result<()> {
        // SAFETY: the operation takes no argument.
        unsafe { self.register(sys::IORING_REGISTER_ENABLE_RINGS, ptr::null(), 0) }?;
        self.disabled.store(false, Ordering::Relaxed);
        Ok(())
    }

    /// Restricts what the ring will do once it is
    /// [enabled](Self::enable), for good: only the operations, the
    /// registrations and the flags `allowed` lists
    /// (`IORING_REGISTER_RESTRICTIONS`). An entry that asks for anything
    /// else completes with
    /// [`PermissionDenied`](ErrorKind::PermissionDenied) (`EACCES`), and a
    /// registration fails with it. This is for a ring that is then handed
    /// to code that is trusted less.
    ///
    /// The ring must have started [disabled](Setup::disabled) and not be
    /// enabled yet (`EBADFD` otherwise), and can be restricted once
    /// ([`ResourceBusy`](ErrorKind::ResourceBusy)).
    pub fn register_restrictions(&self, allowed: &[Restriction]) -> Result<()> {
        // SAFETY: a `Restriction` is a `struct io_uring_restriction`, and
        // the slice has `len` of them.
        unsafe {
            self.register(
                sys::IORING_REGISTER_RESTRICTIONS,
                allowed.as_ptr().cast(),
                allowed.len(),
            )
        }
        .map(drop)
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
        .map(drop)
    }

    /// Releases the registered buffers. Fails with
    /// [`InvalidInput`](ErrorKind::InvalidInput) (`ENXIO` on some kernels)
    /// if there are none.
    pub fn unregister_buffers(&self) -> Result<()> {
        // SAFETY: the operation takes no argument.
        unsafe { self.register(sys::IORING_UNREGISTER_BUFFERS, ptr::null(), 0) }.map(drop)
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
        .map(drop)
    }

    /// Registers a table of `count` places with no file in any, to be
    /// filled by [`register_files_update`](Self::register_files_update)
    /// (Linux 5.19: `IORING_REGISTER_FILES2` with
    /// `IORING_RSRC_REGISTER_SPARSE`;
    /// [`Unsupported`](ErrorKind::Unsupported) before). It is the ring's
    /// one set of files, as [`register_files`](Self::register_files)
    /// makes.
    pub fn register_files_sparse(&self, count: u32) -> Result<()> {
        let table = sys::RsrcRegister {
            nr: count,
            flags: sys::IORING_RSRC_REGISTER_SPARSE,
            resv2: 0,
            data: 0,
            tags: 0,
        };
        // SAFETY: the operation reads one structure, whose size is the
        // count it is given.
        unsafe {
            self.register(
                sys::IORING_REGISTER_FILES2,
                (&raw const table).cast(),
                size_of::<sys::RsrcRegister>(),
            )
        }
        .map(drop)
        .map_err(|error| self.or_unsupported(error, Opcode::Socket))
    }

    /// Changes the places of the table of registered files from `offset`
    /// on, one for each of `files`: a file, nothing, or what was there
    /// (`IORING_REGISTER_FILES_UPDATE`). Returns how many places were
    /// done, which is fewer than asked if one failed after others
    /// succeeded.
    ///
    /// Fails with [`InvalidInput`](ErrorKind::InvalidInput) for places
    /// beyond the table, and with an error whose
    /// [`raw_os_error`](Error::raw_os_error) is `ENXIO` if no table is
    /// registered.
    pub fn register_files_update(&self, offset: u32, files: &[FileSlot<'_>]) -> Result<usize> {
        let update = sys::RsrcUpdate {
            offset,
            resv: 0,
            data: files.as_ptr().addr() as u64,
        };
        // SAFETY: the structure names `len` descriptors, which is what a
        // `FileSlot` is.
        unsafe {
            self.register(
                sys::IORING_REGISTER_FILES_UPDATE,
                (&raw const update).cast(),
                files.len(),
            )
        }
    }

    /// Releases the registered files.
    pub fn unregister_files(&self) -> Result<()> {
        // SAFETY: the operation takes no argument.
        unsafe { self.register(sys::IORING_UNREGISTER_FILES, ptr::null(), 0) }.map(drop)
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
        unsafe { self.register(sys::IORING_REGISTER_EVENTFD, (&raw const fd).cast(), 1) }.map(drop)
    }

    /// Stops telling the registered event descriptor.
    pub fn unregister_eventfd(&self) -> Result<()> {
        // SAFETY: the operation takes no argument.
        unsafe { self.register(sys::IORING_UNREGISTER_EVENTFD, ptr::null(), 0) }.map(drop)
    }

    /// Keeps the worker threads the kernel runs blocking operations on,
    /// for the calling thread's use of io_uring, to the processors of
    /// `mask`: one bit a processor, in the layout of
    /// [`thread::linux::affinity`](crate::thread::linux::affinity)
    /// (`IORING_REGISTER_IOWQ_AFF`, Linux 5.14). The workers belong to
    /// the thread that submits, not to the ring.
    ///
    /// Fails with [`Unsupported`](ErrorKind::Unsupported) on a kernel
    /// older than 5.13; Linux 5.13 itself, which has no such
    /// registration either, says
    /// [`InvalidInput`](ErrorKind::InvalidInput). A mask with no
    /// processor in it is accepted (Linux 6.18), and means nothing.
    pub fn set_iowq_affinity(&self, mask: &[usize]) -> Result<()> {
        // SAFETY: the kernel reads the bytes of `mask`, whose count is
        // given.
        unsafe {
            self.register(
                sys::IORING_REGISTER_IOWQ_AFF,
                mask.as_ptr().cast(),
                size_of_val(mask),
            )
        }
        .map(drop)
        .map_err(|error| self.iowq_unsupported(error))
    }

    /// Lets the workers run on any processor again
    /// (`IORING_UNREGISTER_IOWQ_AFF`).
    pub fn clear_iowq_affinity(&self) -> Result<()> {
        // SAFETY: the operation takes no argument.
        unsafe { self.register(sys::IORING_UNREGISTER_IOWQ_AFF, ptr::null(), 0) }
            .map(drop)
            .map_err(|error| self.iowq_unsupported(error))
    }

    /// `EINVAL` from a kernel that tells by its features that it is older
    /// than the registrations about workers.
    fn iowq_unsupported(&self, error: Error) -> Error {
        if error.raw_os_error() == crate::sys::errno::EINVAL
            && !self.features.contains(Features::RSRC_TAGS)
        {
            ErrorKind::Unsupported.into()
        } else {
            error
        }
    }

    /// Sets how many worker threads the kernel may run for the calling
    /// thread's use of io_uring: `bounded` for operations that end by
    /// themselves (on files), `unbounded` for those that may wait for
    /// ever (on sockets and pipes); 0 leaves a limit as it is. Returns
    /// the two limits as they were, so that two zeros only ask
    /// (`IORING_REGISTER_IOWQ_MAX_WORKERS`, Linux 5.15;
    /// [`Unsupported`](ErrorKind::Unsupported) before).
    ///
    /// The second limit starts as the number of processes the user may
    /// have (`RLIMIT_NPROC`), and reads as 0 when that is unlimited, as
    /// it is for root in a container.
    pub fn set_iowq_max_workers(&self, bounded: u32, unbounded: u32) -> Result<(u32, u32)> {
        let mut limits = [bounded, unbounded];
        // SAFETY: the operation reads and writes two numbers.
        unsafe {
            self.register(
                sys::IORING_REGISTER_IOWQ_MAX_WORKERS,
                (&raw mut limits).cast(),
                2,
            )
        }
        .map_err(|error| self.or_unsupported(error, Opcode::Mkdirat))?;
        Ok((limits[0], limits[1]))
    }

    /// Registers the descriptor of the ring with the calling thread, so
    /// that [`submit`](Self::submit) and [`wait`](Self::wait) name it by
    /// an index and spare the kernel the look-up and the reference count
    /// of a descriptor, which costs in a process with several threads
    /// (`IORING_REGISTER_RING_FDS`, Linux 5.18;
    /// [`Unsupported`](ErrorKind::Unsupported) before).
    ///
    /// **The registration is the thread's, not the ring's.** From then on
    /// the ring is to be used by this thread only, until
    /// [`unregister_ring_fd`](Self::unregister_ring_fd): in another
    /// thread the index names nothing (`submit` and `wait` then fail with
    /// [`BadHandle`](ErrorKind::BadHandle) or
    /// [`InvalidInput`](ErrorKind::InvalidInput)), or names the ring that
    /// thread registered, which would then be entered in place of this
    /// one. Unregister before sending the ring elsewhere, and before
    /// dropping it: dropping does not unregister (it may happen in
    /// another thread), and the kernel keeps a registered ring alive
    /// until the thread that registered it ends.
    ///
    /// Fails with [`AlreadyExists`](ErrorKind::AlreadyExists) if the ring
    /// is registered already, and with
    /// [`ResourceBusy`](ErrorKind::ResourceBusy) when the thread has
    /// registered as many rings as the kernel lets it (16).
    pub fn register_ring_fd(&mut self) -> Result<()> {
        if self.ring_index.is_some() {
            return Err(ErrorKind::AlreadyExists.into());
        }
        let mut update = sys::RsrcUpdate {
            // Any index that is free.
            offset: u32::MAX,
            resv: 0,
            data: self.fd.as_raw() as u64,
        };
        // SAFETY: the operation reads one structure, and writes the index
        // it chose to it.
        unsafe { self.register(sys::IORING_REGISTER_RING_FDS, (&raw mut update).cast(), 1) }
            .map_err(|error| self.or_unsupported(error, Opcode::MsgRing))?;
        self.ring_index = Some(update.offset);
        Ok(())
    }

    /// Ends the [registration](Self::register_ring_fd) of the descriptor
    /// with the calling thread, which must be the one that registered it.
    /// Fails with [`InvalidInput`](ErrorKind::InvalidInput) if the ring is
    /// not registered.
    pub fn unregister_ring_fd(&mut self) -> Result<()> {
        let Some(index) = self.ring_index else {
            return Err(ErrorKind::InvalidInput.into());
        };
        let update = sys::RsrcUpdate {
            offset: index,
            resv: 0,
            data: 0,
        };
        // SAFETY: the operation reads one structure.
        unsafe {
            self.register(
                sys::IORING_UNREGISTER_RING_FDS,
                (&raw const update).cast(),
                1,
            )
        }?;
        self.ring_index = None;
        Ok(())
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
