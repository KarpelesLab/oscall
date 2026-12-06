//! The registrations of io_uring that came after the common ones:
//! personalities, the range direct descriptors are allocated from, busy
//! polling (NAPI), the clock of waits, buffers cloned from another ring,
//! and new sizes for the queues.

use core::ptr;
use core::time::Duration;

use super::{Features, Opcode, Queues, Ring};
use crate::sys::uring as sys;
use crate::time::Clock;
use crate::{AsHandle, Error, ErrorKind, Result};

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
        let mut napi = sys::Napi {
            busy_poll_to: u32::try_from(busy_poll.as_micros()).unwrap_or(u32::MAX),
            prefer_busy_poll: prefer_busy_poll.into(),
            // `IO_URING_NAPI_REGISTER_OP`, with
            // `IO_URING_NAPI_TRACKING_DYNAMIC`.
            opcode: 0,
            pad: [0; 2],
            op_param: 0,
            resv: 0,
        };
        // SAFETY: the operation reads one structure, and writes the
        // settings it replaces to it.
        unsafe { self.register(sys::IORING_REGISTER_NAPI, (&raw mut napi).cast(), 1) }
            .map(drop)
            .map_err(|error| self.napi_unsupported(error))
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
