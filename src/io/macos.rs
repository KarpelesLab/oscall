//! What macOS alone has: POSIX asynchronous I/O, which is for files.
//!
//! `aio_read`, `aio_write` and `aio_fsync` hand an operation to the kernel,
//! which runs it on a thread of its own while the caller goes on. It is a
//! small thing next to io_uring (`io::linux`) and to completion ports
//! (`io::windows`), and this module is all of it:
//!
//! - **An [`Operation`]** (with the `alloc` feature): the memory the kernel
//!   refers to while an operation runs — the control block and the buffer —
//!   owned by one object, which starts a read, a write or a flush, tells
//!   its outcome, cancels it and hands the buffer back.
//! - **[`wait`]**: waiting until one of several operations is over, or a
//!   timeout passes (`aio_suspend`).
//! - **[`limits`]**: how few operations the system takes.
//!
//! ```no_run
//! # #[cfg(feature = "alloc")]
//! # fn main() -> oscall::Result<()> {
//! use oscall::fs::{self, OpenOptions};
//! use oscall::io::macos::{self, Operation};
//!
//! let file = fs::open("data", &OpenOptions::new().read(true))?;
//! let mut reads = [Operation::new(), Operation::new()];
//! reads[0].read(&file, Vec::with_capacity(4096), 0)?;
//! reads[1].read(&file, Vec::with_capacity(4096), 1 << 20)?;
//!
//! // ... the thread does something else, then wants one of them.
//! let over = macos::wait(&[&reads[0], &reads[1]], None)?.expect("no timeout");
//! let count = reads[over].result().expect("it is over")?;
//! let data = reads[over].take_buffer().expect("it was a read");
//! assert_eq!(data.len(), count);
//! # Ok(())
//! # }
//! # #[cfg(not(feature = "alloc"))]
//! # fn main() {}
//! ```
//!
//! # What it does, and what it does not
//!
//! Everything here was measured on macOS 15 (x86_64) and macOS 26
//! (aarch64), which differ where it is said.
//!
//! - **Files, not pipes or sockets.** An operation is taken on what has
//!   positions: a file, and also a device or a FIFO, which are files to the
//!   kernel. On a pipe or a socket it is refused
//!   ([`NotSeekable`](crate::ErrorKind::NotSeekable)). Waiting until those
//!   can be read or written is what [`event`](crate::event) is for.
//! - **Few at a time.** A process has 16 operations at once, and the whole
//!   system 90 ([`limits`]): one more is refused with
//!   [`WouldBlock`](crate::ErrorKind::WouldBlock). The 16 are those of
//!   everything in the process that uses asynchronous I/O, and an
//!   operation counts from its start until its outcome is *taken*, not
//!   until it is over: see `Operation::result`.
//! - **Before macOS 26, every refusal is `WouldBlock`.** Whatever keeps an
//!   operation from being started — a handle that is closed, or not open
//!   for the operation, a pipe, too many operations — the kernel of macOS
//!   15 answers `EAGAIN`. macOS 26 tells them apart:
//!   [`BadHandle`](crate::ErrorKind::BadHandle),
//!   [`NotSeekable`](crate::ErrorKind::NotSeekable),
//!   [`InvalidInput`](crate::ErrorKind::InvalidInput).
//! - **A few threads of the kernel do the work**, and an operation that
//!   waits holds one. On macOS 15 they are four (`kern.aiothreads`), for
//!   all the processes of the system: with four reads waiting on a FIFO
//!   that nobody writes to, a read of a file was not started in two
//!   seconds, in that process or in another one. macOS 26 ran the sixteen
//!   reads of a process at once, and another process was not kept
//!   waiting. Keep this for files, which do not wait.
//! - **Nothing tells that an operation is over.** There is no queue of
//!   completions: `kevent` refuses the filter made for it (`EVFILT_AIO`:
//!   `ENOTSUP` on macOS 15, `EPERM` on macOS 26), and the only notice the
//!   kernel accepts is a signal, which this module does not ask for. The
//!   program asks (`Operation::result`) or waits ([`wait`]), for the
//!   operations it names: an `event::Poller` cannot wait for them.
//! - **Only what has not begun is cancelled.** `Operation::cancel` takes
//!   an operation no thread has started on out of the queue; one that runs,
//!   runs to its end. A read that waits on a FIFO cannot be stopped.
//! - **An operation that runs keeps its handle, and on macOS 15 its
//!   process.** Closing a handle cancels the operations still queued on
//!   it, and then *waits* for those that run: with a read of a FIFO in
//!   flight, `close` returned when the FIFO was written to, three seconds
//!   later. A process that exits waits for them too on macOS 15 (it was
//!   still there four seconds after it called `exit`), and not on macOS
//!   26. With files neither lasts.
//!
//! # Whose memory it is
//!
//! The kernel knows an operation by the address of its control block, and
//! writes what it reads to the buffer when the operation runs, wherever the
//! program has gone by then. An [`Operation`] makes that sound without
//! `unsafe`:
//!
//! - it owns the control block and the buffer, on the heap: moving the
//!   `Operation`, or forgetting it, moves or frees neither;
//! - while its operation is in flight it lends nothing out
//!   (`take_buffer` returns `None`) and starts nothing else
//!   ([`ResourceBusy`](crate::ErrorKind::ResourceBusy));
//! - **dropped in flight, it cancels the operation and waits for it to be
//!   over** (`aio_cancel`, `aio_suspend`) before the memory is freed, and
//!   takes its outcome so that the place it held is free again. An
//!   operation on a file that has begun is over in the time the file
//!   takes; one that waits (a FIFO) may never be: after a few seconds the
//!   memory is leaked instead, never freed under the kernel, and the place
//!   is lost to the process. Its handle is still not one to close: see
//!   above.

#[cfg(feature = "alloc")]
use crate::ErrorKind;
use crate::Result;
use crate::sys::aio as sys;

/// How much asynchronous I/O the system takes: see [`limits`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Limits {
    /// How many operations the whole system has at a time, all processes
    /// together (`kern.aiomax`): 90 unless the administrator changed it.
    pub system: u32,
    /// How many operations one process has at a time (`kern.aioprocmax`):
    /// 16 unless the administrator changed it. An operation counts from
    /// its start until its outcome is taken.
    pub process: u32,
    /// The value of `kern.aiothreads`, 4 by default: on macOS 15, how many
    /// threads of the kernel run the operations of all the processes.
    /// macOS 26 has the value, and runs more operations at once than it
    /// says.
    pub threads: u32,
}

/// Reads the limits of asynchronous I/O.
///
/// `sysctlbyname`, three times. The values are the system's as a whole;
/// how many operations other parts of the process, or other processes,
/// have in flight is not told.
pub fn limits() -> Result<Limits> {
    let (system, process, threads) = sys::limits()?;
    Ok(Limits {
        system,
        process,
        threads,
    })
}

#[cfg(feature = "alloc")]
pub use operation::{Operation, wait};

#[cfg(feature = "alloc")]
mod operation {
    use alloc::boxed::Box;
    use alloc::vec::Vec;
    use core::cell::{Cell, UnsafeCell};
    use core::fmt;
    use core::ptr::NonNull;
    use core::time::Duration;

    use super::{ErrorKind, Result, sys};
    use crate::AsHandle;
    use crate::sys::aio::{Aiocb, Request};
    use crate::time::Clock;

    /// How long a dropped operation is waited for, once cancelled, before
    /// its memory is given up for lost.
    const DROP_PATIENCE: Duration = Duration::from_secs(5);

    /// How many operations [`wait`] lists without allocating: twice what a
    /// process may have in flight by default.
    const INLINE: usize = 32;

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum State {
        /// Nothing was started, or the start was refused.
        Idle,
        /// The kernel has the operation, which holds a place.
        InFlight,
        /// The outcome was taken from the kernel, which has forgotten the
        /// operation.
        Done,
    }

    /// What the kernel refers to while an operation runs. It lives on the
    /// heap, at an address that does not change, until no operation is in
    /// flight.
    struct Inner {
        /// The kernel knows the operation by this address.
        cb: UnsafeCell<Aiocb>,
        state: Cell<State>,
        /// What the operation came to, once `state` is `Done`.
        outcome: Cell<Option<Result<usize>>>,
        /// The descriptor the operation was started on, which `aio_cancel`
        /// wants.
        fd: i32,
        request: Request,
        buf: Vec<u8>,
        /// Whether `buf` is a buffer the caller gave and has not taken
        /// back.
        has_buf: bool,
    }

    /// The memory of one asynchronous operation at a time, and the means
    /// to start it, to know its outcome and to cancel it. See the
    /// [module documentation](super#whose-memory-it-is).
    ///
    /// An `Operation` is made once and used again and again: starting an
    /// operation takes `&mut self` and fails with
    /// [`ResourceBusy`](ErrorKind::ResourceBusy) while the previous one is
    /// in flight. It holds one allocation for its lifetime.
    ///
    /// The handle an operation is started on is not borrowed. Closing it
    /// while the operation is in flight is not unsound, and waits: see the
    /// [module documentation](super#what-it-does-and-what-it-does-not).
    ///
    /// It is `Send` and not `Sync`: an operation does not belong to the
    /// thread that started it, and goes on when that thread ends, but its
    /// outcome is taken from the kernel once, by whoever asks first.
    pub struct Operation(NonNull<Inner>);

    // SAFETY: the memory is owned, and the kernel does not care which
    // thread started an operation or asks about it.
    unsafe impl Send for Operation {}

    impl Operation {
        /// Makes an operation that has not started anything. This
        /// allocates, and asks nothing of the system.
        pub fn new() -> Self {
            let inner = Box::new(Inner {
                cb: UnsafeCell::new(Aiocb::new()),
                state: Cell::new(State::Idle),
                outcome: Cell::new(None),
                fd: -1,
                request: Request::Read,
                buf: Vec::new(),
                has_buf: false,
            });
            Self(NonNull::from(Box::leak(inner)))
        }

        fn inner(&self) -> &Inner {
            // SAFETY: the allocation lives as long as `self`. The block
            // the kernel is given is in an `UnsafeCell`, and what `&self`
            // changes is in `Cell`s: an `Operation` is not `Sync`.
            unsafe { self.0.as_ref() }
        }

        /// Whether the kernel still has an operation whose outcome was
        /// not taken.
        fn in_flight(&self) -> bool {
            self.inner().state.get() == State::InFlight
        }

        /// Whether an operation was started and is not over yet: the
        /// kernel may still read or write the buffer.
        ///
        /// This asks the kernel, as [`result`](Self::result) does.
        pub fn is_pending(&self) -> bool {
            self.result().is_none() && self.in_flight()
        }

        /// What the kernel does not touch, for an operation that is not
        /// in flight.
        fn idle(&mut self) -> Result<&mut Inner> {
            if self.is_pending() {
                return Err(ErrorKind::ResourceBusy.into());
            }
            // SAFETY: nothing is in flight: the kernel has no use of the
            // allocation, and `self` is borrowed mutably.
            Ok(unsafe { self.0.as_mut() })
        }

        fn start(
            &mut self,
            handle: impl AsHandle,
            request: Request,
            buf: Option<Vec<u8>>,
            offset: u64,
        ) -> Result<()> {
            let fd = handle.as_handle().as_raw();
            let offset = i64::try_from(offset).map_err(|_| ErrorKind::InvalidInput)?;
            let inner = self.idle()?;
            inner.state.set(State::Idle);
            inner.outcome.set(None);
            inner.has_buf = buf.is_some();
            inner.buf = buf.unwrap_or_default();
            inner.fd = fd;
            inner.request = request;
            let len = match request {
                Request::Read => inner.buf.capacity(),
                _ => inner.buf.len(),
            };
            let ptr = inner.buf.as_mut_ptr();
            let cb = inner.cb.get_mut();
            cb.set(fd, ptr, len, offset);
            // SAFETY: the block and the buffer are owned by the
            // allocation, which lives until the outcome of the operation
            // was taken: `Drop` sees to it.
            unsafe { sys::submit(cb, request) }?;
            inner.state.set(State::InFlight);
            Ok(())
        }

        /// Starts reading from `handle` into `buf`, at `offset` bytes from
        /// the start of the file: up to the capacity of `buf`, replacing
        /// what it holds.
        ///
        /// Once the operation is over, [`result`](Self::result) has the
        /// count and [`take_buffer`](Self::take_buffer) the buffer, whose
        /// length is that count. At or after the end of the file the
        /// count is 0, which is not an error.
        ///
        /// The position of the handle is neither used nor moved. On what
        /// has none to speak of (a device, a FIFO), `offset` is ignored.
        /// At most `i32::MAX` bytes are read at once.
        ///
        /// On an error nothing was started and the buffer can be taken
        /// back. What is wrong with the handle is told here, when the
        /// operation is started (see the
        /// [module documentation](super#what-it-does-and-what-it-does-not)
        /// for the errors, and for macOS 15); what goes wrong with the
        /// reading itself is the outcome of the operation (a directory:
        /// [`IsADirectory`](ErrorKind::IsADirectory)). Fails with
        /// [`ResourceBusy`](ErrorKind::ResourceBusy) if the previous
        /// operation is still in flight, and then leaves `buf` to be
        /// dropped.
        ///
        /// `aio_read`.
        pub fn read(&mut self, handle: impl AsHandle, mut buf: Vec<u8>, offset: u64) -> Result<()> {
            buf.clear();
            self.start(handle, Request::Read, Some(buf), offset)
        }

        /// Starts writing `buf` to `handle`, at `offset` bytes from the
        /// start of the file; at its end, whatever `offset` is, on a
        /// handle opened for appending.
        ///
        /// The outcome is the count of bytes written. Writing past the end
        /// extends the file, and the gap reads as zeroes. Errors are as
        /// for [`read`](Self::read).
        ///
        /// `aio_write`.
        pub fn write(&mut self, handle: impl AsHandle, buf: Vec<u8>, offset: u64) -> Result<()> {
            self.start(handle, Request::Write, Some(buf), offset)
        }

        /// Starts writing what the system holds of the file to its
        /// storage: all of it, or with `data_only` what is needed to read
        /// the data back. The outcome is 0.
        ///
        /// **The handle must be open for writing**
        /// ([`BadHandle`](ErrorKind::BadHandle) otherwise), which
        /// [`fs::sync_all`](crate::fs::sync_all) does not ask. And this is
        /// the system's `fsync`, which hands the data to the drive without
        /// asking the drive to write its cache: `fs::sync_all` does ask
        /// (`F_FULLFSYNC`), and there is no asynchronous form of that.
        ///
        /// `aio_fsync`, with `O_SYNC` or `O_DSYNC`.
        pub fn sync(&mut self, handle: impl AsHandle, data_only: bool) -> Result<()> {
            let request = if data_only {
                Request::SyncData
            } else {
                Request::Sync
            };
            self.start(handle, request, None, 0)
        }

        /// The outcome of the operation: `None` while it is in flight, or
        /// if none was started; then the count of bytes transferred, or
        /// the error. An operation that was cancelled fails with
        /// [`Canceled`](ErrorKind::Canceled).
        ///
        /// The first call that finds the operation over takes its outcome
        /// from the kernel, which **frees the place the operation held**
        /// among the few a process has ([`limits`](super::limits)): an
        /// operation that is over and was not asked about still counts.
        /// The outcome is kept, and told again until another operation is
        /// started. [`is_pending`](Self::is_pending),
        /// [`take_buffer`](Self::take_buffer), [`wait`] and dropping the
        /// `Operation` take it as well.
        ///
        /// `aio_error`, then `aio_return` the first time the operation is
        /// over.
        pub fn result(&self) -> Option<Result<usize>> {
            let inner = self.inner();
            match inner.state.get() {
                State::Idle => None,
                State::Done => inner.outcome.get(),
                State::InFlight => {
                    // SAFETY: the block is the one the operation in flight
                    // was started with, and its outcome was not taken: the
                    // state says both.
                    let outcome = unsafe { sys::take(inner.cb.get()) }?;
                    inner.outcome.set(Some(outcome));
                    inner.state.set(State::Done);
                    Some(outcome)
                }
            }
        }

        /// Asks the kernel to give up the operation in flight. `Ok(true)`
        /// if it did: the operation is over, and its outcome is
        /// [`Canceled`](ErrorKind::Canceled). `Ok(false)` if there is
        /// nothing to cancel (no operation, or one that is over), or if a
        /// thread of the kernel has started on the operation: it then
        /// runs to its end, and has its own outcome.
        ///
        /// `aio_cancel`.
        pub fn cancel(&self) -> Result<bool> {
            if !self.is_pending() {
                return Ok(false);
            }
            let inner = self.inner();
            // SAFETY: the block is allocated, and is the one of an
            // operation in flight.
            unsafe { sys::cancel(inner.fd, inner.cb.get()) }
        }

        /// The buffer of the operation, once it is not in flight: `None`
        /// until then, for a [`sync`](Self::sync), and once taken.
        ///
        /// After a read its length is the count of bytes read (0 if the
        /// operation failed); after a write it is as it was given.
        pub fn take_buffer(&mut self) -> Option<Vec<u8>> {
            let count = self.result().and_then(Result::ok).unwrap_or(0);
            let inner = self.idle().ok()?;
            if !inner.has_buf {
                return None;
            }
            inner.has_buf = false;
            let mut buf = core::mem::take(&mut inner.buf);
            if inner.request == Request::Read {
                // SAFETY: the kernel wrote that many bytes at the start of
                // the buffer, and never more than its capacity.
                unsafe { buf.set_len(count.min(buf.capacity())) };
            }
            Some(buf)
        }
    }

    impl Default for Operation {
        fn default() -> Self {
            Self::new()
        }
    }

    impl Drop for Operation {
        fn drop(&mut self) {
            if self.is_pending() {
                // Whatever this says, the operation has to be over before
                // the memory goes.
                let _ = self.cancel();
                let list = [self.inner().cb.get().cast_const()];
                let start = Clock::Monotonic.now();
                while self.result().is_none() {
                    let left = match (start, Clock::Monotonic.now()) {
                        (Ok(start), Ok(now)) => {
                            DROP_PATIENCE.checked_sub(now.saturating_sub(start))
                        }
                        _ => None,
                    };
                    let Some(left) = left.filter(|left| !left.is_zero()) else {
                        // The kernel still refers to the buffer: it is
                        // its own from now on.
                        return;
                    };
                    // SAFETY: the operation of the block is in flight. A
                    // wait that a signal interrupted is started again.
                    let _ = unsafe { sys::suspend(&list, Some(left)) };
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
                .field("result", &self.result())
                .finish_non_exhaustive()
        }
    }

    /// Waits until one of `operations` is over, or `timeout` passes, and
    /// returns its place in the slice: `None` means the timeout passed.
    ///
    /// The first operation of the slice that is over is told, **and is
    /// told again by the next call** for as long as it is listed: an
    /// outcome stays until its `Operation` starts something else. Leave
    /// out those that were seen. An operation that has started nothing is
    /// passed over; if none of them is in flight or over, there is
    /// nothing to wait for and this fails with
    /// [`InvalidInput`](ErrorKind::InvalidInput).
    ///
    /// The outcome of the operation that is told has been taken from the
    /// kernel: [`Operation::result`] has it. Only the operations listed
    /// end the wait; there is no waiting for whichever operation of the
    /// process comes first.
    ///
    /// `timeout` never ends early; `None` waits for as long as it takes,
    /// zero only looks. A signal that is handled ends the wait with
    /// [`Interrupted`](ErrorKind::Interrupted).
    ///
    /// `aio_suspend`, once, unless an operation is over already.
    pub fn wait(operations: &[&Operation], timeout: Option<Duration>) -> Result<Option<usize>> {
        let mut inline = [core::ptr::null::<Aiocb>(); INLINE];
        let mut spilled = Vec::new();
        let mut count = 0;
        for (index, operation) in operations.iter().enumerate() {
            if operation.result().is_some() {
                return Ok(Some(index));
            }
            if !operation.in_flight() {
                continue;
            }
            let cb = operation.inner().cb.get().cast_const();
            if count < INLINE {
                inline[count] = cb;
            } else {
                // More than a process has by default: the limit was
                // raised.
                if spilled.is_empty() {
                    spilled.extend_from_slice(&inline);
                }
                spilled.push(cb);
            }
            count += 1;
        }
        if count == 0 {
            return Err(ErrorKind::InvalidInput.into());
        }
        let list = if count <= INLINE {
            &inline[..count]
        } else {
            &spilled[..]
        };
        // SAFETY: every block of the list is the one of an operation in
        // flight, whose outcome was not taken.
        if !unsafe { sys::suspend(list, timeout) }? {
            return Ok(None);
        }
        Ok(operations
            .iter()
            .position(|operation| operation.result().is_some()))
    }
}
