//! The operations of io_uring that came after the common ones: `openat2`,
//! epoll, extended attributes, `sync_file_range`, `ftruncate`, `bind`,
//! `listen`, `pipe`, updating a timeout or a poll, the forms of accept,
//! open, socket and pipe that make a
//! [direct descriptor](super#direct-descriptors), waiting on several
//! futexes, vectors of registered buffers, and `recvmsg` as a multishot.

use core::ffi::c_char;
use core::fmt;
use core::ptr;
use core::sync::atomic::AtomicU32;

use super::{MsgHdr, Opcode, SockAddr, Sqe, Timespec, fd, socket_fd};
use crate::event::{Interest, Readiness};
use crate::fs::OpenOptions;
use crate::fs::unix::XattrMode;
use crate::io::{IoSlice, IoSliceMut};
use crate::macros::flags;
use crate::net::{Address, AsSocket, Family, Protocol, RawAddr, RecvFlags, Type};
use crate::sys::uring as sys;
use crate::{AsHandle, BorrowedHandle};

flags! {
    /// How [`OpenHow`] resolves a path. The values are the kernel's
    /// (`RESOLVE_*`, `include/uapi/linux/openat2.h`).
    pub struct ResolveFlags: u64 {
        /// Fail rather than cross a mount point, bind mounts included.
        const NO_XDEV = 0x01;
        /// Fail rather than follow a link of `/proc` (`/proc/self/fd/3`).
        const NO_MAGICLINKS = 0x02;
        /// Fail rather than follow any symbolic link.
        const NO_SYMLINKS = 0x04;
        /// Fail rather than leave the directory, by `..`, by an absolute
        /// path or by a symbolic link: what
        /// [`fs::open_beneath`](crate::fs::open_beneath) asks of the
        /// kernel.
        const BENEATH = 0x08;
        /// Take the directory as the root: `..` and absolute paths stay
        /// within it.
        const IN_ROOT = 0x10;
        /// Fail with [`WouldBlock`](crate::ErrorKind::WouldBlock) rather
        /// than read the disk: only what the kernel has cached is looked
        /// at (Linux 5.12).
        const CACHED = 0x20;
    }
}

/// `struct open_how`: how [`Sqe::openat2`] opens, which is
/// [`OpenOptions`] and a way of [resolving](ResolveFlags) the path.
///
/// The kernel copies it when the entry is submitted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

impl OpenHow {
    /// Opens as `options` say, resolving the path as `open` does. The
    /// handle is close-on-exec.
    pub fn new(options: &OpenOptions) -> Self {
        let flags = crate::sys::fs::open_flags(options) as u32;
        Self {
            flags: flags.into(),
            // A mode without a file to create is refused.
            mode: if flags & (sys::O_CREAT | sys::O_TMPFILE) != 0 {
                options.mode.into()
            } else {
                0
            },
            resolve: 0,
        }
    }

    /// Resolves the path as `resolve` says.
    #[inline]
    pub const fn resolve(mut self, resolve: ResolveFlags) -> Self {
        self.resolve = resolve.bits();
        self
    }

    /// The same, for [`Sqe::openat2_direct`]: a
    /// [direct descriptor](super#direct-descriptors) has no number to be
    /// closed on `exec`, and the kernel refuses the flag for one.
    #[inline]
    pub const fn direct(mut self) -> Self {
        self.flags &= !(sys::O_CLOEXEC as u64);
        self
    }
}

/// A place in the table of registered files for an operation that makes a
/// [direct descriptor](super#direct-descriptors).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DirectSlot {
    /// The place of this index, which must exist (the table is made by
    /// [`Ring::register_files_sparse`](super::Ring::register_files_sparse)).
    /// What was there is replaced, and the completion has 0.
    Index(u32),
    /// Any free place, which the completion has the index of: an error
    /// whose [`raw_os_error`](crate::Error::raw_os_error) is `ENFILE`
    /// when there is none. Where the kernel looks is the table, or the
    /// range [`Ring::register_file_alloc_range`](super::Ring::register_file_alloc_range)
    /// set.
    Any,
}

impl DirectSlot {
    /// As the kernel takes it in `file_index`: the index plus one, 0
    /// being "no direct descriptor".
    const fn file_index(self) -> u32 {
        match self {
            Self::Index(index) => index.wrapping_add(1),
            Self::Any => sys::IORING_FILE_INDEX_ALLOC,
        }
    }
}

/// What [`Sqe::epoll_ctl`] does: the kernel's `EPOLL_CTL_*`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
#[repr(u32)]
pub enum EpollOp {
    /// Watches a handle that is not watched.
    Add = 1,
    /// Stops watching it; the event is not read.
    Delete = 2,
    /// Changes what is watched for, or the data.
    Modify = 3,
}

/// `EPOLLET` and `EPOLLONESHOT`.
const EPOLLET: u32 = 1 << 31;
const EPOLLONESHOT: u32 = 1 << 30;

/// `struct epoll_event`: what [`Sqe::epoll_ctl`] reads, and what
/// [`Sqe::epoll_wait`] writes. Packed on x86_64 alone, as the kernel has
/// it.
#[cfg_attr(target_arch = "x86_64", repr(C, packed))]
#[cfg_attr(not(target_arch = "x86_64"), repr(C))]
#[derive(Clone, Copy, Default)]
pub struct EpollEvent {
    events: u32,
    data: u64,
}

const _: () = {
    let size = if cfg!(any(target_arch = "x86_64", target_arch = "x86")) {
        12
    } else {
        16
    };
    assert!(size_of::<EpollEvent>() == size);
};

impl EpollEvent {
    /// Watches for `interest`, while it lasts (level-triggered), with
    /// `data` to tell the events apart.
    pub fn new(interest: Interest, data: u64) -> Self {
        let events = crate::sys::event::PollFd::new(-1, interest).events();
        Self {
            events: u32::from(events as u16),
            data,
        }
    }

    /// Reports a change only, once (`EPOLLET`).
    #[inline]
    pub const fn edge_triggered(mut self) -> Self {
        self.events |= EPOLLET;
        self
    }

    /// Reports once, and then stops watching until the next
    /// [`EpollOp::Modify`] (`EPOLLONESHOT`).
    #[inline]
    pub const fn oneshot(mut self) -> Self {
        self.events |= EPOLLONESHOT;
        self
    }

    /// The data given when the handle was added.
    #[inline]
    pub const fn data(&self) -> u64 {
        self.data
    }

    /// For an event the kernel wrote: what is true of the handle.
    pub fn readiness(&self) -> Readiness {
        crate::sys::event::PollFd::answered(self.events as u16 as i16).readiness()
    }
}

impl fmt::Debug for EpollEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (events, data) = (self.events, self.data);
        f.debug_struct("EpollEvent")
            .field("events", &events)
            .field("data", &data)
            .finish()
    }
}

flags! {
    /// What [`Sqe::sync_file_range`] waits for and starts. The values are
    /// the kernel's (`SYNC_FILE_RANGE_*`).
    pub struct SyncRangeFlags: u32 {
        /// Wait for the writes of the range that have started.
        const WAIT_BEFORE = 1;
        /// Start writing what of the range is not written.
        const WRITE = 2;
        /// Wait for the writes of the range, those started here included.
        const WAIT_AFTER = 4;
    }
}

/// `XATTR_CREATE` and `XATTR_REPLACE`.
const fn xattr_flags(mode: XattrMode) -> u32 {
    match mode {
        XattrMode::Any => 0,
        XattrMode::Create => 1,
        XattrMode::Replace => 2,
    }
}

impl Sqe {
    /// Runs the entry with the credentials registered as `id`
    /// ([`Ring::register_personality`](super::Ring::register_personality))
    /// instead of those of the thread that submits it: an unknown id fails
    /// the entry with [`InvalidInput`](crate::ErrorKind::InvalidInput).
    #[inline]
    pub const fn personality(mut self, id: u16) -> Self {
        self.0.personality = id;
        self
    }

    // -- Files ------------------------------------------------------------

    /// Opens `path` as `*how` says, relative to `dir` if there is one
    /// (`openat2`): [`openat`](Self::openat), with a way of resolving the
    /// path. The completion has the number of the new handle, which
    /// nothing owns until it is given an owner.
    ///
    /// # Safety
    ///
    /// `path` must point to a NUL-terminated string and `how` to an
    /// [`OpenHow`], both valid until the entry has been submitted.
    #[inline]
    pub unsafe fn openat2(
        dir: Option<BorrowedHandle<'_>>,
        path: *const c_char,
        how: *const OpenHow,
    ) -> Self {
        let dir = dir.map_or(crate::sys::fs::AT_FDCWD, BorrowedHandle::as_raw);
        let mut raw = Self::op(Opcode::Openat2, dir);
        raw.addr = path.addr() as u64;
        raw.off = how.addr() as u64;
        raw.len = size_of::<OpenHow>() as u32;
        Self(raw)
    }

    /// Asks the kernel to write the file's data in `len` bytes at
    /// `offset` (all of it from there with 0) to its storage, as `flags`
    /// say (`sync_file_range`). Nothing of the metadata is written: this
    /// is no [`fsync`](Self::fsync).
    #[inline]
    pub fn sync_file_range(
        handle: impl AsHandle,
        offset: u64,
        len: u32,
        flags: SyncRangeFlags,
    ) -> Self {
        let mut raw = Self::op(Opcode::SyncFileRange, fd(handle));
        raw.off = offset;
        raw.len = len;
        raw.op_flags = flags.bits();
        Self(raw)
    }

    /// Makes the file `len` bytes long, cutting it or extending it with
    /// zeros, as [`fs::set_len`](crate::fs::set_len) does (`ftruncate`;
    /// Linux 6.9).
    #[inline]
    pub fn ftruncate(handle: impl AsHandle, len: u64) -> Self {
        let mut raw = Self::op(Opcode::Ftruncate, fd(handle));
        raw.off = len;
        Self(raw)
    }

    /// Reads the extended attribute `name` of the file of `handle` into
    /// `value`, as [`fs::unix::fget_xattr`](crate::fs::unix::fget_xattr)
    /// does (`fgetxattr`; Linux 5.19): the completion has the length of
    /// the value, or, with a `len` of 0, the length it would have.
    ///
    /// # Safety
    ///
    /// `name` must point to a NUL-terminated string that is valid until
    /// the entry has been submitted, and `value` must be valid for writes
    /// of `len` bytes, and not used otherwise, until the completion of the
    /// entry has been taken.
    #[inline]
    pub unsafe fn fgetxattr(
        handle: impl AsHandle,
        name: *const c_char,
        value: *mut u8,
        len: u32,
    ) -> Self {
        let mut raw = Self::op(Opcode::Fgetxattr, fd(handle));
        raw.addr = name.addr() as u64;
        raw.off = value.addr() as u64;
        raw.len = len;
        Self(raw)
    }

    /// Sets the extended attribute `name` of the file of `handle` to the
    /// `len` bytes at `value`, as
    /// [`fs::unix::fset_xattr`](crate::fs::unix::fset_xattr) does
    /// (`fsetxattr`; Linux 5.19). The completion has 0.
    ///
    /// # Safety
    ///
    /// `name` must point to a NUL-terminated string, and `value` be valid
    /// for reads of `len` bytes, both until the entry has been submitted:
    /// the kernel copies them then.
    #[inline]
    pub unsafe fn fsetxattr(
        handle: impl AsHandle,
        name: *const c_char,
        value: *const u8,
        len: u32,
        mode: XattrMode,
    ) -> Self {
        let mut raw = Self::op(Opcode::Fsetxattr, fd(handle));
        raw.addr = name.addr() as u64;
        raw.off = value.addr() as u64;
        raw.len = len;
        raw.op_flags = xattr_flags(mode);
        Self(raw)
    }

    /// [`fgetxattr`](Self::fgetxattr) for the file `path` names, following
    /// symbolic links (`getxattr`; Linux 5.19). A relative path is
    /// relative to the current directory: the kernel takes no other.
    ///
    /// # Safety
    ///
    /// As [`fgetxattr`](Self::fgetxattr); `path` is a NUL-terminated
    /// string, valid until the entry has been submitted.
    #[inline]
    pub unsafe fn getxattr(
        path: *const c_char,
        name: *const c_char,
        value: *mut u8,
        len: u32,
    ) -> Self {
        let mut raw = Self::op(Opcode::Getxattr, 0);
        raw.addr = name.addr() as u64;
        raw.off = value.addr() as u64;
        raw.len = len;
        raw.addr3 = path.addr() as u64;
        Self(raw)
    }

    /// [`fsetxattr`](Self::fsetxattr) for the file `path` names, following
    /// symbolic links (`setxattr`; Linux 5.19), relative to the current
    /// directory.
    ///
    /// # Safety
    ///
    /// As [`fsetxattr`](Self::fsetxattr); `path` is a NUL-terminated
    /// string, valid until the entry has been submitted.
    #[inline]
    pub unsafe fn setxattr(
        path: *const c_char,
        name: *const c_char,
        value: *const u8,
        len: u32,
        mode: XattrMode,
    ) -> Self {
        let mut raw = Self::op(Opcode::Setxattr, 0);
        raw.addr = name.addr() as u64;
        raw.off = value.addr() as u64;
        raw.len = len;
        raw.op_flags = xattr_flags(mode);
        raw.addr3 = path.addr() as u64;
        Self(raw)
    }

    /// Creates a pipe, as [`io::pipe`](crate::io::pipe) does (Linux
    /// 6.16): the completion has 0, and the kernel writes the numbers of
    /// the two ends to `*fds`, the end to read first. They are
    /// close-on-exec, and nothing owns them until they are given an owner.
    ///
    /// # Safety
    ///
    /// `fds` must be valid for writes, and not used otherwise, until the
    /// completion of the entry has been taken.
    #[inline]
    pub unsafe fn pipe(fds: *mut [i32; 2]) -> Self {
        let mut raw = Self::op(Opcode::Pipe, 0);
        raw.addr = fds.addr() as u64;
        raw.op_flags = sys::O_CLOEXEC;
        Self(raw)
    }

    // -- Sockets ----------------------------------------------------------

    /// Binds `socket` to the address `*addr`, as
    /// [`net::bind`](crate::net::bind) does (Linux 6.11). The completion
    /// has 0, or the error.
    ///
    /// # Safety
    ///
    /// As [`connect`](Self::connect): the kernel copies the address when
    /// the entry is submitted.
    #[inline]
    pub unsafe fn bind(socket: impl AsSocket, addr: *const SockAddr) -> Self {
        let mut raw = Self::op(Opcode::Bind, socket_fd(socket));
        raw.addr = addr.addr() as u64;
        // SAFETY: the caller's contract: `addr` points to a `SockAddr`.
        raw.off = u64::from(unsafe { (*addr).0.len() });
        Self(raw)
    }

    /// Makes `socket` listen for connections, with room for `backlog` of
    /// them waiting, as [`net::listen`](crate::net::listen) does (Linux
    /// 6.11).
    #[inline]
    pub fn listen(socket: impl AsSocket, backlog: u32) -> Self {
        let mut raw = Self::op(Opcode::Listen, socket_fd(socket));
        raw.len = backlog;
        Self(raw)
    }

    // -- epoll ------------------------------------------------------------

    /// Adds `target` to the epoll instance `epoll`, changes what it is
    /// watched for, or removes it, as `op` says (`epoll_ctl`). The
    /// completion has 0, or the error.
    ///
    /// The instance is one of the program's own: an
    /// [`event::Poller`](crate::event::Poller) keeps its own and does not
    /// lend it.
    ///
    /// # Safety
    ///
    /// For [`EpollOp::Add`] and [`EpollOp::Modify`], `event` must point
    /// to an [`EpollEvent`] that is valid until the entry has been
    /// submitted, when the kernel copies it. It is not read for
    /// [`EpollOp::Delete`], and may be null.
    #[inline]
    pub unsafe fn epoll_ctl(
        epoll: impl AsHandle,
        op: EpollOp,
        target: impl AsHandle,
        event: *const EpollEvent,
    ) -> Self {
        let mut raw = Self::op(Opcode::EpollCtl, fd(epoll));
        raw.len = op as u32;
        raw.off = fd(target) as u64;
        raw.addr = event.addr() as u64;
        Self(raw)
    }

    /// Waits for events of the epoll instance `epoll`, without a thread
    /// blocked in `epoll_wait` (Linux 6.15): the completion comes when
    /// there is at least one, and has how many the kernel wrote to
    /// `events`, `max` at most.
    ///
    /// # Safety
    ///
    /// `events` must be valid for writes of `max` [`EpollEvent`]s, and not
    /// used otherwise, until the completion of the entry has been taken.
    #[inline]
    pub unsafe fn epoll_wait(epoll: impl AsHandle, events: *mut EpollEvent, max: u32) -> Self {
        let mut raw = Self::op(Opcode::EpollWait, fd(epoll));
        raw.addr = events.addr() as u64;
        raw.len = max;
        Self(raw)
    }

    // -- Updating ---------------------------------------------------------

    /// Gives the [timeout](Self::timeout) whose user data is `user_data` a
    /// new time, `*time` from now, or with `absolute` the time `*time` of
    /// the monotonic clock (`IORING_TIMEOUT_UPDATE`, Linux 5.11). This
    /// entry completes with 0, or with
    /// [`NotFound`](crate::ErrorKind::NotFound) if there is no such
    /// timeout (any more); the timeout itself goes on, and completes when
    /// the new time has come.
    ///
    /// # Safety
    ///
    /// `time` must point to a [`Timespec`] that is valid until the entry
    /// has been submitted.
    #[inline]
    pub unsafe fn timeout_update(user_data: u64, time: *const Timespec, absolute: bool) -> Self {
        let mut raw = Self::op(Opcode::TimeoutRemove, -1);
        raw.addr = user_data;
        raw.off = time.addr() as u64;
        raw.op_flags = sys::IORING_TIMEOUT_UPDATE;
        if absolute {
            raw.op_flags |= sys::IORING_TIMEOUT_ABS;
        }
        Self(raw)
    }

    /// As [`timeout_update`](Self::timeout_update), for a
    /// [link timeout](Self::link_timeout) (`IORING_LINK_TIMEOUT_UPDATE`,
    /// Linux 5.15; `InvalidInput` in the completion before).
    ///
    /// # Safety
    ///
    /// As [`timeout_update`](Self::timeout_update).
    #[inline]
    pub unsafe fn link_timeout_update(user_data: u64, time: *const Timespec) -> Self {
        let mut raw = Self::op(Opcode::TimeoutRemove, -1);
        raw.addr = user_data;
        raw.off = time.addr() as u64;
        // Both flags: the kernel takes an entry without the first for a
        // removal.
        raw.op_flags = sys::IORING_TIMEOUT_UPDATE | sys::IORING_LINK_TIMEOUT_UPDATE;
        Self(raw)
    }

    /// Changes the [poll](Self::poll_add) whose user data is `user_data`
    /// (`IORING_POLL_UPDATE_*`, Linux 5.13): its user data becomes
    /// `new_user_data` if that is given, and what it waits for becomes
    /// `interest` if that is given; what is not given stays, and so does
    /// whether it is a [multishot](super#multishot) poll. This entry
    /// completes with 0, or with [`NotFound`](crate::ErrorKind::NotFound);
    /// the poll goes on, and its completions carry the new user data.
    #[inline]
    pub fn poll_update(
        user_data: u64,
        new_user_data: Option<u64>,
        interest: Option<Interest>,
    ) -> Self {
        let mut raw = Self::op(Opcode::PollRemove, -1);
        raw.addr = user_data;
        if let Some(new_user_data) = new_user_data {
            raw.len |= sys::IORING_POLL_UPDATE_USER_DATA;
            raw.off = new_user_data;
        }
        if let Some(interest) = interest {
            // The kernel keeps the poll a multishot one or not as it was,
            // whatever `IORING_POLL_ADD_MULTI` says here (Linux 6.18).
            raw.len |= sys::IORING_POLL_UPDATE_EVENTS;
            let events = crate::sys::event::PollFd::new(-1, interest).events();
            raw.op_flags = u32::from(events as u16);
        }
        Self(raw)
    }

    // -- Direct descriptors -----------------------------------------------

    /// [`openat`](Self::openat), whose file goes into the table of
    /// registered files at `slot` instead of having a number: a
    /// [direct descriptor](super#direct-descriptors) (Linux 5.15). The
    /// close-on-exec flag, which would mean nothing, is not given.
    ///
    /// # Safety
    ///
    /// As [`openat`](Self::openat).
    #[inline]
    pub unsafe fn openat_direct(
        dir: Option<BorrowedHandle<'_>>,
        path: *const c_char,
        options: &OpenOptions,
        slot: DirectSlot,
    ) -> Self {
        // SAFETY: the caller's contract.
        let mut sqe = unsafe { Self::openat(dir, path, options) };
        sqe.0.op_flags &= !sys::O_CLOEXEC;
        sqe.0.file_index = slot.file_index();
        sqe
    }

    /// [`openat2`](Self::openat2) into the table of registered files at
    /// `slot` (Linux 5.15). `*how` must be [`direct`](OpenHow::direct):
    /// the kernel refuses one that is close-on-exec
    /// ([`InvalidInput`](crate::ErrorKind::InvalidInput)).
    ///
    /// # Safety
    ///
    /// As [`openat2`](Self::openat2).
    #[inline]
    pub unsafe fn openat2_direct(
        dir: Option<BorrowedHandle<'_>>,
        path: *const c_char,
        how: *const OpenHow,
        slot: DirectSlot,
    ) -> Self {
        // SAFETY: the caller's contract.
        let mut sqe = unsafe { Self::openat2(dir, path, how) };
        sqe.0.file_index = slot.file_index();
        sqe
    }

    /// [`accept`](Self::accept) into the table of registered files at
    /// `slot` (Linux 5.15).
    ///
    /// # Safety
    ///
    /// As [`accept`](Self::accept).
    #[inline]
    pub unsafe fn accept_direct(
        socket: impl AsSocket,
        addr: *mut SockAddr,
        slot: DirectSlot,
    ) -> Self {
        // SAFETY: the caller's contract.
        let mut sqe = unsafe { Self::accept(socket, addr) };
        sqe.0.op_flags = 0;
        sqe.0.file_index = slot.file_index();
        sqe
    }

    /// [`accept_multishot`](Self::accept_multishot) into the table of
    /// registered files (Linux 5.19): each connection takes a free place,
    /// which its completion has the index of. The kernel picks the places:
    /// it takes no index here.
    #[inline]
    pub fn accept_multishot_direct(socket: impl AsSocket) -> Self {
        let mut sqe = Self::accept_multishot(socket);
        sqe.0.op_flags = 0;
        sqe.0.file_index = DirectSlot::Any.file_index();
        sqe
    }

    /// [`socket`](Self::socket) into the table of registered files at
    /// `slot` (Linux 5.19).
    #[inline]
    pub fn socket_direct(family: Family, ty: Type, protocol: Protocol, slot: DirectSlot) -> Self {
        let mut sqe = Self::socket(family, ty, protocol);
        sqe.0.off &= !u64::from(sys::O_CLOEXEC);
        sqe.0.file_index = slot.file_index();
        sqe
    }

    /// [`pipe`](Self::pipe) into the table of registered files (Linux
    /// 6.16): the end to read goes at `slot` and the end to write at the
    /// next index, or each in a free place with [`DirectSlot::Any`]. The
    /// kernel writes the two indexes to `*fds`.
    ///
    /// # Safety
    ///
    /// As [`pipe`](Self::pipe).
    #[inline]
    pub unsafe fn pipe_direct(fds: *mut [i32; 2], slot: DirectSlot) -> Self {
        // SAFETY: the caller's contract.
        let mut sqe = unsafe { Self::pipe(fds) };
        sqe.0.op_flags = 0;
        sqe.0.file_index = slot.file_index();
        sqe
    }

    /// Closes the direct descriptor at `index` in the table of registered
    /// files, which is then empty (Linux 5.15): what
    /// [`close`](Self::close) is to a handle.
    #[inline]
    pub const fn close_direct(index: u32) -> Self {
        let mut raw = Self::op(Opcode::Close, 0);
        raw.file_index = index.wrapping_add(1);
        Self(raw)
    }

    /// Gives the registered file at `index` a number, a handle of the
    /// process like any other, that is close-on-exec (Linux 6.8:
    /// `IORING_OP_FIXED_FD_INSTALL`). The completion has the number, which
    /// nothing owns until it is given an owner. The file stays in the
    /// table too.
    ///
    /// An entry with a [personality](Self::personality) is refused
    /// ([`PermissionDenied`](crate::ErrorKind::PermissionDenied)): the
    /// handle is the thread's own.
    #[inline]
    pub const fn fixed_fd_install(index: u32) -> Self {
        let mut raw = Self::op(Opcode::FixedFdInstall, index as i32);
        raw.flags = sys::IOSQE_FIXED_FILE;
        Self(raw)
    }
}

// ---------------------------------------------------------------------------
// Several futexes, vectors of registered buffers, messages as a multishot
// ---------------------------------------------------------------------------

/// One futex of [`Sqe::futex_waitv`]: `struct futex_waitv`, a 32-bit futex
/// of this process and the value it is expected to have.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct FutexWaitv {
    val: u64,
    uaddr: u64,
    flags: u32,
    reserved: u32,
}

impl FutexWaitv {
    /// The futex at `addr`, which is expected to hold `expected`. The
    /// address is kept as a number: it is [`Sqe::futex_waitv`] that says
    /// how long it must stay valid.
    #[inline]
    pub fn new(addr: *const AtomicU32, expected: u32) -> Self {
        Self {
            val: u64::from(expected),
            uaddr: addr.addr() as u64,
            flags: sys::FUTEX2_U32_PRIVATE as u32,
            reserved: 0,
        }
    }
}

const _: () = assert!(size_of::<FutexWaitv>() == 24);

/// What the kernel put in a buffer filled by [`Sqe::recvmsg_multishot`]:
/// `struct io_uring_recvmsg_out`, then the address of the sender, the
/// control messages and the data, each in the room the [`MsgHdr`] of the
/// entry reserved. [`parse`](Self::parse) reads it, and checks every
/// length against the buffer.
#[derive(Clone, Copy)]
pub struct RecvMsgOut<'a> {
    name: &'a [u8],
    name_len: u32,
    control: &'a [u8],
    payload: &'a [u8],
    payload_len: u32,
    flags: i32,
}

/// The size of `struct io_uring_recvmsg_out`.
const RECVMSG_OUT: usize = 16;
/// `MSG_CTRUNC` and `MSG_TRUNC`.
const MSG_CTRUNC: i32 = 0x08;
const MSG_TRUNC: i32 = 0x20;

impl<'a> RecvMsgOut<'a> {
    /// Reads `buf`, the bytes of a buffer a completion of
    /// [`Sqe::recvmsg_multishot`] named
    /// ([`BufRing::bytes`](super::BufRing::bytes)), as the kernel laid
    /// them out for `msg`, the header the entry was made with: the room it
    /// gives the address ([`name_len`](MsgHdr::name_len)) and the control
    /// messages ([`control_len`](MsgHdr::control_len)) is reserved in
    /// every buffer, whatever was received. `None` if the buffer is
    /// shorter than its header and that room.
    pub fn parse(buf: &'a [u8], msg: &MsgHdr) -> Option<Self> {
        let field = |at: usize| -> Option<u32> {
            let bytes = buf.get(at..at + 4)?;
            Some(u32::from_ne_bytes(bytes.try_into().ok()?))
        };
        let (name_len, control_len) = (field(0)?, field(4)?);
        let (payload_len, flags) = (field(8)?, field(12)?);
        let control_at = RECVMSG_OUT.checked_add(msg.name_len as usize)?;
        let payload_at = control_at.checked_add(msg.control_len)?;
        let payload = buf.get(payload_at..)?;
        let name = &buf[RECVMSG_OUT..control_at];
        let control = &buf[control_at..payload_at];
        Some(Self {
            name: &name[..(name_len as usize).min(name.len())],
            name_len,
            control: &control[..(control_len as usize).min(control.len())],
            payload: &payload[..(payload_len as usize).min(payload.len())],
            payload_len,
            flags: flags as i32,
        })
    }

    /// The address of the sender, as the kernel wrote it: as much of it as
    /// there was room for.
    #[inline]
    pub fn name(&self) -> &'a [u8] {
        self.name
    }

    /// The address of the sender, if there was room for all of it and it
    /// is of a family oscall has a type for.
    pub fn address(&self) -> Option<Address> {
        if self.name_truncated() {
            return None;
        }
        let mut raw = RawAddr::new();
        let len = self.name.len().min(RawAddr::CAPACITY);
        // SAFETY: `raw` has room for `CAPACITY` bytes, and `len` is no
        // more; the two do not overlap.
        unsafe { ptr::copy_nonoverlapping(self.name.as_ptr(), raw.as_mut_ptr(), len) };
        raw.set_len(len);
        raw.decode()
    }

    /// Whether the address was longer than the room for it.
    #[inline]
    pub fn name_truncated(&self) -> bool {
        self.name_len as usize > self.name.len()
    }

    /// The control messages (`cmsg(3)`), as the kernel wrote them.
    #[inline]
    pub fn control(&self) -> &'a [u8] {
        self.control
    }

    /// Whether control messages were lost for want of room (`MSG_CTRUNC`).
    #[inline]
    pub fn control_truncated(&self) -> bool {
        self.flags & MSG_CTRUNC != 0
    }

    /// The data received: as much of it as the buffer had room for.
    #[inline]
    pub fn payload(&self) -> &'a [u8] {
        self.payload
    }

    /// Whether the data was longer than what [`payload`](Self::payload)
    /// has: a datagram whose end did not fit in the buffer, and is lost.
    #[inline]
    pub fn truncated(&self) -> bool {
        self.payload_len as usize > self.payload.len() || self.flags & MSG_TRUNC != 0
    }

    /// The flags of the message, as the kernel gave them (`MSG_*`).
    #[inline]
    pub fn flags(&self) -> i32 {
        self.flags
    }
}

impl fmt::Debug for RecvMsgOut<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecvMsgOut")
            .field("name_len", &self.name_len)
            .field("control", &self.control.len())
            .field("payload", &self.payload.len())
            .field("payload_len", &self.payload_len)
            .field("flags", &self.flags)
            .finish()
    }
}

impl Sqe {
    /// Waits on several 32-bit futexes at once, as
    /// [`futex_wait`](Self::futex_wait) waits on one (Linux 6.7:
    /// `IORING_OP_FUTEX_WAITV`): `count` of them, from 1 to 128, at
    /// `futexes`. If one does not hold the value it is expected to, the
    /// completion is [`WouldBlock`](crate::ErrorKind::WouldBlock);
    /// otherwise it comes when one of them is woken, and has its index.
    ///
    /// # Safety
    ///
    /// `futexes` must point to `count` [`FutexWaitv`] until the entry has
    /// been submitted, when the kernel copies them; the futexes they name
    /// must be valid for reads until the completion of the entry has been
    /// taken.
    #[inline]
    pub unsafe fn futex_waitv(futexes: *const FutexWaitv, count: u32) -> Self {
        let mut raw = Self::op(Opcode::FutexWaitv, 0);
        raw.addr = futexes.addr() as u64;
        raw.len = count;
        Self(raw)
    }

    /// [`readv`](Self::readv) into memory of the
    /// [registered buffer](super::Ring::register_buffers) at `index`, in
    /// which each of the `count` buffers at `bufs` must lie (Linux 6.15:
    /// `IORING_OP_READV_FIXED`).
    ///
    /// # Safety
    ///
    /// As [`readv`](Self::readv). The array is copied when the entry is
    /// submitted; a buffer beyond the registered one fails the operation.
    #[inline]
    pub unsafe fn readv_fixed(
        handle: impl AsHandle,
        bufs: *const IoSliceMut<'_>,
        count: u32,
        offset: u64,
        index: u16,
    ) -> Self {
        let mut raw = Self::op(Opcode::ReadvFixed, fd(handle));
        raw.addr = bufs.addr() as u64;
        raw.len = count;
        raw.off = offset;
        raw.buf_index = index;
        Self(raw)
    }

    /// [`writev`](Self::writev) from memory of the
    /// [registered buffer](super::Ring::register_buffers) at `index`
    /// (Linux 6.15: `IORING_OP_WRITEV_FIXED`).
    ///
    /// # Safety
    ///
    /// As [`readv_fixed`](Self::readv_fixed); the buffers are read.
    #[inline]
    pub unsafe fn writev_fixed(
        handle: impl AsHandle,
        bufs: *const IoSlice<'_>,
        count: u32,
        offset: u64,
        index: u16,
    ) -> Self {
        let mut raw = Self::op(Opcode::WritevFixed, fd(handle));
        raw.addr = bufs.addr() as u64;
        raw.len = count;
        raw.off = offset;
        raw.buf_index = index;
        Self(raw)
    }

    /// Receives messages on `socket` again and again, each into a buffer
    /// the kernel picks from the group `group`, as
    /// [`recv_multishot`](Self::recv_multishot) receives (Linux 6.0:
    /// `IORING_OP_RECVMSG` with `IORING_RECV_MULTISHOT`). Of `*msg` only
    /// the lengths of the address and of the control messages count: each
    /// buffer starts with a header of the kernel's, then that much room for
    /// each, then the data, and [`RecvMsgOut::parse`] reads it given the
    /// same `msg`. Each completion has the count of bytes used, all of
    /// that included. [`RecvFlags::WAIT_ALL`] is refused.
    ///
    /// # Safety
    ///
    /// As [`buffer_select`](Self::buffer_select); `msg` must point to a
    /// [`MsgHdr`] until the entry has been submitted, when the kernel
    /// copies it.
    #[inline]
    pub unsafe fn recvmsg_multishot(
        socket: impl AsSocket,
        msg: *const MsgHdr,
        group: u16,
        flags: RecvFlags,
    ) -> Self {
        let mut raw = Self::op(Opcode::Recvmsg, socket_fd(socket));
        raw.addr = msg.addr() as u64;
        raw.len = 1;
        raw.op_flags = crate::sys::net::recv_flags(flags) as u32;
        raw.ioprio = sys::IORING_RECV_MULTISHOT;
        // SAFETY: the caller's contract.
        unsafe { Self(raw).buffer_select(group) }
    }
}
