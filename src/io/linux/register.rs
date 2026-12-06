//! The registrations of io_uring that came after the common ones:
//! personalities, the range direct descriptors are allocated from, busy
//! polling (NAPI), the clock of waits, buffers cloned from another ring,
//! new sizes for the queues, cancelling in the calling thread, and the
//! region a wait reads its arguments from.

use core::ptr;
use core::sync::atomic::Ordering;
use core::time::Duration;

use super::{Features, Map, Opcode, Queues, Ring};
use crate::sys::uring as sys;
use crate::time::Clock;
use crate::{AsHandle, BorrowedHandle, Error, ErrorKind, Result};

/// What [`Ring::cancel_sync`] cancels: the operations an entry made by
/// [`Sqe::cancel`](super::Sqe::cancel),
/// [`Sqe::cancel_all`](super::Sqe::cancel_all),
/// [`Sqe::cancel_fd`](super::Sqe::cancel_fd) or
/// [`Sqe::cancel_any`](super::Sqe::cancel_any) would.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub enum Cancel<'a> {
    /// The first operation found whose user data is this.
    UserData(u64),
    /// Every operation whose user data is this.
    AllUserData(u64),
    /// Every operation on the file of this handle.
    Handle(BorrowedHandle<'a>),
    /// Every operation in flight.
    Any,
}

/// `IO_URING_NAPI_REGISTER_OP`, `IO_URING_NAPI_STATIC_ADD_ID` and
/// `IO_URING_NAPI_STATIC_DEL_ID`; `IO_URING_NAPI_TRACKING_DYNAMIC` and
/// `IO_URING_NAPI_TRACKING_STATIC`.
const NAPI_REGISTER_OP: u8 = 0;
const NAPI_STATIC_ADD_ID: u8 = 1;
const NAPI_STATIC_DEL_ID: u8 = 2;
const NAPI_TRACKING_DYNAMIC: u32 = 0;
const NAPI_TRACKING_STATIC: u32 = 1;

/// `CLOCK_MONOTONIC` and `CLOCK_BOOTTIME`.
const CLOCK_MONOTONIC: u32 = 1;
const CLOCK_BOOTTIME: u32 = 7;

impl Ring {
    /// `EINVAL` from a kernel that says by its features that it is older
    /// than Linux 6.12, whose registrations have no operation to tell
    /// them by (`IORING_FEAT_MIN_TIMEOUT` came with them).
    fn or_unsupported_612(&self, error: Error) -> Error {
        if error.raw_os_error() == crate::sys::errno::EINVAL
            && !self.features.contains(Features::MIN_TIMEOUT)
        {
            ErrorKind::Unsupported.into()
        } else {
            error
        }
    }

    /// Registers the credentials of the calling thread (its user, groups
    /// and capabilities) with the ring, and returns the number they are
    /// known by: an entry made with [`Sqe::personality`](super::Sqe::personality)
    /// runs with them, whichever thread submits it, and whatever the
    /// thread has become since (`IORING_REGISTER_PERSONALITY`). A program
    /// that gives up its privileges keeps them for its ring this way, and
    /// only for what it submits with the number.
    ///
    /// The ring holds the credentials until
    /// [`unregister_personality`](Self::unregister_personality) or its
    /// end.
    pub fn register_personality(&self) -> Result<u16> {
        // SAFETY: the operation takes no argument.
        let id = unsafe { self.register(sys::IORING_REGISTER_PERSONALITY, ptr::null(), 0) }?;
        // The kernel numbers them from 0 to 65535.
        u16::try_from(id).map_err(|_| ErrorKind::Other.into())
    }

    /// Releases the credentials registered as `id`. Fails with
    /// [`InvalidInput`](ErrorKind::InvalidInput) for a number that names
    /// none.
    pub fn unregister_personality(&self, id: u16) -> Result<()> {
        // SAFETY: the operation reads nothing: the number is the count.
        unsafe { self.register(sys::IORING_UNREGISTER_PERSONALITY, ptr::null(), id.into()) }
            .map(drop)
    }

    /// Makes [`DirectSlot::Any`](super::DirectSlot::Any) pick its places
    /// among the `len` from `offset` of the table of registered files,
    /// and no other: the rest of the table is the program's to fill by
    /// index (`IORING_REGISTER_FILE_ALLOC_RANGE`, Linux 6.0;
    /// [`Unsupported`](ErrorKind::Unsupported) before). Fails with
    /// [`InvalidInput`](ErrorKind::InvalidInput) for a range beyond the
    /// table, and so for any range when there is no table.
    pub fn register_file_alloc_range(&self, offset: u32, len: u32) -> Result<()> {
        let range = sys::FileIndexRange {
            off: offset,
            len,
            resv: 0,
        };
        // SAFETY: the operation reads one structure, and is given no
        // count.
        unsafe {
            self.register(
                sys::IORING_REGISTER_FILE_ALLOC_RANGE,
                (&raw const range).cast(),
                0,
            )
        }
        .map(drop)
        .map_err(|error| self.or_unsupported(error, Opcode::SendZc))
    }

    /// Makes [`wait`](Self::wait) poll the network devices the ring's
    /// sockets receive from, for up to `busy_poll` before it sleeps,
    /// instead of waiting for their interrupts: less latency, for a
    /// processor kept busy (`IORING_REGISTER_NAPI`, Linux 6.9;
    /// [`Unsupported`](ErrorKind::Unsupported) before, and on a kernel
    /// built without `CONFIG_NET_RX_BUSY_POLL`). The devices are those the
    /// sockets of the ring's operations were last seen on, which the
    /// kernel keeps track of by itself. With `prefer_busy_poll` the
    /// devices' own interrupts are held back while the ring polls.
    ///
    /// The time is counted in microseconds; replaces what was registered.
    pub fn register_napi(&self, busy_poll: Duration, prefer_busy_poll: bool) -> Result<()> {
        self.napi(
            NAPI_REGISTER_OP,
            NAPI_TRACKING_DYNAMIC,
            busy_poll,
            prefer_busy_poll,
        )
        .map_err(|error| self.napi_unsupported(error))
    }

    /// [`register_napi`](Self::register_napi), for the devices the program
    /// names ([`napi_add_id`](Self::napi_add_id)) and no other: the kernel
    /// does not keep track of them by itself (`IORING_REGISTER_NAPI` with
    /// `IO_URING_NAPI_TRACKING_STATIC`, Linux 6.13;
    /// [`Unsupported`](ErrorKind::Unsupported) before). It starts with none,
    /// and replaces what was registered.
    pub fn register_napi_static(&self, busy_poll: Duration, prefer_busy_poll: bool) -> Result<()> {
        self.napi(
            NAPI_REGISTER_OP,
            NAPI_TRACKING_STATIC,
            busy_poll,
            prefer_busy_poll,
        )
        .map_err(|error| {
            // A kernel that has busy polling but not this mode finds a
            // member it takes as reserved set: `EINVAL`.
            if error.raw_os_error() == crate::sys::errno::EINVAL {
                ErrorKind::Unsupported.into()
            } else {
                self.napi_unsupported(error)
            }
        })
    }

    /// Adds the queue of a network device whose identifier is `id`
    /// ([`net::linux::napi_id`](crate::net::linux::napi_id)) to those the
    /// ring polls in the mode of
    /// [`register_napi_static`](Self::register_napi_static)
    /// (`IO_URING_NAPI_STATIC_ADD_ID`). Fails with
    /// [`AlreadyExists`](ErrorKind::AlreadyExists) if it is there, and with
    /// [`InvalidInput`](ErrorKind::InvalidInput) in the other mode, or for
    /// an identifier no queue can have (0, which a socket has before it
    /// receives or on the loopback interface, and those below the number of
    /// processors the kernel was built for). The kernel does not check
    /// that the queue is there: one it does not find is not polled, and is
    /// dropped once it has not been for a while.
    pub fn napi_add_id(&self, id: u32) -> Result<()> {
        self.napi(NAPI_STATIC_ADD_ID, id, Duration::ZERO, false)
    }

    /// Removes the queue `id` from those [`napi_add_id`](Self::napi_add_id)
    /// added (`IO_URING_NAPI_STATIC_DEL_ID`). Fails with
    /// [`NotFound`](ErrorKind::NotFound) if it is not there, and with
    /// [`InvalidInput`](ErrorKind::InvalidInput) in the other mode.
    pub fn napi_remove_id(&self, id: u32) -> Result<()> {
        self.napi(NAPI_STATIC_DEL_ID, id, Duration::ZERO, false)
    }

    fn napi(&self, opcode: u8, op_param: u32, busy_poll: Duration, prefer: bool) -> Result<()> {
        let mut napi = sys::Napi {
            busy_poll_to: u32::try_from(busy_poll.as_micros()).unwrap_or(u32::MAX),
            prefer_busy_poll: prefer.into(),
            opcode,
            pad: [0; 2],
            op_param,
            resv: 0,
        };
        // SAFETY: the operation reads one structure, and writes the
        // settings it replaces to it.
        unsafe { self.register(sys::IORING_REGISTER_NAPI, (&raw mut napi).cast(), 1) }.map(drop)
    }

    /// Stops the busy polling of [`register_napi`](Self::register_napi)
    /// (`IORING_UNREGISTER_NAPI`). Nothing registered is no error.
    pub fn unregister_napi(&self) -> Result<()> {
        // SAFETY: the operation takes a null pointer, for the settings it
        // would write back otherwise.
        unsafe { self.register(sys::IORING_UNREGISTER_NAPI, ptr::null(), 1) }
            .map(drop)
            .map_err(|error| self.napi_unsupported(error))
    }

    /// Cancels operations in flight as [`Sqe::cancel`](super::Sqe::cancel)
    /// and its kin do, but in the calling thread, and waits for it
    /// (`IORING_REGISTER_SYNC_CANCEL`, Linux 6.0;
    /// [`Unsupported`](ErrorKind::Unsupported) before): no entry, no
    /// completion of its own, and no room needed in either queue, which is
    /// what a program that winds down with full queues lacks.
    ///
    /// For one operation ([`Cancel::UserData`]), the call returns once it
    /// is cancelled, or once it has completed if it was running already,
    /// with 0; or fails with [`TimedOut`](ErrorKind::TimedOut) when
    /// `timeout` has passed first, and with
    /// [`NotFound`](ErrorKind::NotFound) if there is no such operation.
    /// (While it waits, the kernel looks again each time a completion is
    /// posted, and only then: an operation that a worker of the kernel
    /// hands over to waiting for readiness just as it is first asked about
    /// may be found only by the next call, after the timeout.)
    /// For several, it returns how many it found, 0 included, without
    /// waiting for those that were running. Either way, what was cancelled
    /// still completes in the queue as usual
    /// ([`Canceled`](ErrorKind::Canceled)), and its memory is in use until
    /// that completion is taken.
    pub fn cancel_sync(&self, what: Cancel<'_>, timeout: Option<Duration>) -> Result<u32> {
        let (addr, fd, flags) = match what {
            Cancel::UserData(user_data) => (user_data, 0, 0),
            Cancel::AllUserData(user_data) => (user_data, 0, sys::IORING_ASYNC_CANCEL_ALL),
            Cancel::Handle(handle) => (
                0,
                handle.as_raw(),
                sys::IORING_ASYNC_CANCEL_FD | sys::IORING_ASYNC_CANCEL_ALL,
            ),
            Cancel::Any => (
                0,
                0,
                sys::IORING_ASYNC_CANCEL_ANY | sys::IORING_ASYNC_CANCEL_ALL,
            ),
        };
        // All ones: no timeout.
        let (timeout_sec, timeout_nsec) = match timeout {
            Some(timeout) => {
                let time = super::Timespec::from(timeout);
                (time.sec, time.nsec)
            }
            None => (-1, -1),
        };
        let cancel = sys::SyncCancelReg {
            addr,
            fd,
            flags,
            timeout_sec,
            timeout_nsec,
            opcode: 0,
            pad: [0; 7],
            pad2: [0; 3],
        };
        // SAFETY: the operation reads one structure.
        let found = unsafe {
            self.register(
                sys::IORING_REGISTER_SYNC_CANCEL,
                (&raw const cancel).cast(),
                1,
            )
        }
        .map_err(|error| self.or_unsupported(error, Opcode::SendZc))?;
        Ok(found as u32)
    }

    /// Gives the ring a page of memory, registered with the kernel, that
    /// [`wait`](Self::wait) writes its timeout to and the kernel reads it
    /// from, instead of copying it in at each call
    /// (`IORING_REGISTER_MEM_REGION` with memory of the program's and
    /// `IORING_MEM_REGION_REG_WAIT_ARG`, then `IORING_ENTER_EXT_ARG_REG`;
    /// Linux 6.13, [`Unsupported`](ErrorKind::Unsupported) before). The
    /// ring owns the page, which the kernel keeps pinned, for the rest of
    /// its life: there is no taking it back.
    ///
    /// The ring must have started [disabled](super::Setup::disabled) and
    /// not be [enabled](Self::enable) yet: the kernel will not change where
    /// a wait reads from while one may be waiting.
    /// [`InvalidInput`](ErrorKind::InvalidInput) otherwise, and
    /// [`ResourceBusy`](ErrorKind::ResourceBusy) for a ring that has a
    /// region already. The page counts against the locked memory limit of
    /// the user on the kernels that count it
    /// ([`OutOfMemory`](ErrorKind::OutOfMemory)).
    pub fn register_wait_region(&mut self) -> Result<()> {
        if !self.disabled.load(Ordering::Relaxed) {
            return Err(ErrorKind::InvalidInput.into());
        }
        if self.wait_region.is_some() {
            return Err(ErrorKind::ResourceBusy.into());
        }
        let size = crate::sys::mem::page_size();
        let map = Map::anonymous(size)?;
        let region = map.at::<sys::RegWait>(0, 1)?;
        let mut desc = sys::RegionDesc {
            user_addr: map.ptr.addr().get() as u64,
            size: size as u64,
            flags: sys::IORING_MEM_REGION_TYPE_USER,
            id: 0,
            mmap_offset: 0,
            resv: [0; 4],
        };
        let reg = sys::MemRegionReg {
            region_uptr: (&raw mut desc).addr() as u64,
            flags: sys::IORING_MEM_REGION_REG_WAIT_ARG,
            resv: [0; 2],
        };
        // SAFETY: the operation reads the structure, and the description
        // it points to, which it writes back; the memory described is a
        // mapping the ring keeps for the rest of its life (the kernel pins
        // its pages besides).
        unsafe { self.register(sys::IORING_REGISTER_MEM_REGION, (&raw const reg).cast(), 1) }
            .map_err(|error| {
                // The ring is disabled: `EINVAL` is a kernel that has no such
                // registration.
                if error.raw_os_error() == crate::sys::errno::EINVAL {
                    ErrorKind::Unsupported.into()
                } else {
                    error
                }
            })?;
        self.wait_region = Some(region);
        self._wait_map = Some(map);
        Ok(())
    }

    /// `EINVAL` from a kernel older than Linux 6.9, and `EOPNOTSUPP` from
    /// one without busy polling, are `Unsupported`.
    fn napi_unsupported(&self, error: Error) -> Error {
        if error.raw_os_error() == crate::sys::errno::EOPNOTSUPP {
            return ErrorKind::Unsupported.into();
        }
        self.or_unsupported(error, Opcode::Ftruncate)
    }

    /// Makes the timeouts of [`wait`](Self::wait) count on `clock`:
    /// [`Clock::Monotonic`], as they do by default, or
    /// [`Clock::Boottime`], which goes on while the system is suspended
    /// (`IORING_REGISTER_CLOCK`, Linux 6.12;
    /// [`Unsupported`](ErrorKind::Unsupported) before). Another clock
    /// fails with [`InvalidInput`](ErrorKind::InvalidInput). The timeouts
    /// of entries ([`Sqe::timeout`](super::Sqe::timeout)) are not
    /// concerned.
    pub fn register_clock(&self, clock: Clock) -> Result<()> {
        let clockid = match clock {
            Clock::Monotonic => CLOCK_MONOTONIC,
            Clock::Boottime => CLOCK_BOOTTIME,
            _ => return Err(ErrorKind::InvalidInput.into()),
        };
        let reg = sys::ClockRegister {
            clockid,
            resv: [0; 3],
        };
        // SAFETY: the operation reads one structure, and is given no
        // count.
        unsafe { self.register(sys::IORING_REGISTER_CLOCK, (&raw const reg).cast(), 0) }
            .map(drop)
            .map_err(|error| self.or_unsupported_612(error))
    }

    /// Registers, as this ring's [registered buffers](Self::register_buffers),
    /// those `from` has: the same memory, pinned once, which entries of
    /// both rings then name by the same indexes
    /// (`IORING_REGISTER_CLONE_BUFFERS`, Linux 6.12;
    /// [`Unsupported`](ErrorKind::Unsupported) before).
    ///
    /// Fails with [`ResourceBusy`](ErrorKind::ResourceBusy) if this ring
    /// has buffers already, with an error whose
    /// [`raw_os_error`](Error::raw_os_error) is `ENXIO` if `from` has
    /// none, and with
    /// [`AlreadyExists`](ErrorKind::AlreadyExists) if `from` belongs to
    /// [one thread](super::Setup::single_issuer) and that is not the
    /// calling thread. Each ring keeps the memory pinned until it
    /// unregisters its buffers.
    pub fn clone_buffers(&self, from: &Ring) -> Result<()> {
        let clone = sys::CloneBuffers {
            src_fd: from.fd.as_raw() as u32,
            flags: 0,
            src_off: 0,
            dst_off: 0,
            nr: 0,
            pad: [0; 3],
        };
        // SAFETY: the operation reads one structure, which names a ring
        // that `from` keeps open for the call.
        unsafe {
            self.register(
                sys::IORING_REGISTER_CLONE_BUFFERS,
                (&raw const clone).cast(),
                1,
            )
        }
        .map(drop)
        .map_err(|error| self.or_unsupported_612(error))
    }

    /// Gives the queues new sizes: `entries` submissions, rounded up to a
    /// power of two, and twice as many completions, or `cq_entries`
    /// (`IORING_REGISTER_RESIZE_RINGS`, Linux 6.13). What is queued and
    /// not taken yet, either way, is moved to the new queues, which must
    /// have room for it ([`InvalidInput`](ErrorKind::InvalidInput)
    /// otherwise, as for sizes the kernel refuses). The sizes of the
    /// entries and the [array of indexes](super::Setup::no_sqarray) are as
    /// the ring was made.
    ///
    /// Only a ring made with [`Setup::defer_taskrun`](super::Setup::defer_taskrun)
    /// and [`Setup::no_sqarray`](super::Setup::no_sqarray) can be resized;
    /// another fails with [`InvalidInput`](ErrorKind::InvalidInput), as
    /// does any ring on Linux 6.12 and
    /// [`Unsupported`](ErrorKind::Unsupported) before. (The kernel does
    /// not say where the array of indexes of the new queue is, nor fill
    /// it: it would read every entry from the first place.)
    ///
    /// The kernel moves the queues, and the ring maps them again where
    /// they now are: if that fails (memory), the ring is no use any more,
    /// and is to be dropped.
    pub fn resize(&mut self, entries: u32, cq_entries: Option<u32>) -> Result<()> {
        if self.sq_array {
            return Err(ErrorKind::InvalidInput.into());
        }
        let mut params = sys::Params {
            sq_entries: entries,
            cq_entries: cq_entries.unwrap_or(0),
            flags: if cq_entries.is_some() {
                sys::IORING_SETUP_CQSIZE
            } else {
                0
            },
            ..sys::Params::default()
        };
        // SAFETY: the operation reads one structure, and writes the new
        // sizes and offsets to it.
        let resized = unsafe {
            self.register(
                sys::IORING_REGISTER_RESIZE_RINGS,
                (&raw mut params).cast(),
                1,
            )
        };
        resized.map_err(|error| match error.raw_os_error() {
            // Too much queued for the new sizes.
            crate::sys::errno::EOVERFLOW => ErrorKind::InvalidInput.into(),
            _ => self.or_unsupported_612(error),
        })?;
        // The kernel leaves the features out of what it writes back.
        params.features = self.features.bits();
        let queues = Queues::map(self.fd.as_handle(), &params, self.sqe_shift, self.cqe_shift)?;
        self.sq_head = queues.sq_head;
        self.sq_tail = queues.sq_tail;
        self.sq_flags = queues.sq_flags;
        self.sq_mask = params.sq_entries - 1;
        self.sq_entries = params.sq_entries;
        self.sqes = queues.sqes;
        self.cq_head = queues.cq_head;
        self.cq_tail = queues.cq_tail;
        self.cq_overflow = queues.cq_overflow;
        self.cq_mask = params.cq_entries - 1;
        self.cq_entries = params.cq_entries;
        self.cqes = queues.cqes;
        // The old mappings go, now that nothing points into them.
        self._sq_map = queues.sq_map;
        self._cq_map = queues.cq_map;
        self._sqes_map = queues.sqes_map;
        Ok(())
    }
}
