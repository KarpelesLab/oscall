//! Reading and writing on any handle, pipes, and the standard handles.
//!
//! The functions take anything that holds a handle ([`AsHandle`]): an
//! [`OwnedHandle`] by reference, or a [`BorrowedHandle`]. They work on
//! files, pipes, terminals and every other object the system reads and
//! writes through a handle. Sockets have their own functions in
//! [`net`](crate::net).
//!
//! Each function is one system call. A read or a write may transfer fewer
//! bytes than asked; a call interrupted by a signal fails with
//! [`ErrorKind::Interrupted`] and may be
//! retried.
//!
//! On Windows a handle may be open for overlapped (asynchronous) operation,
//! when it was not opened by oscall: a file opened with
//! `FILE_FLAG_OVERLAPPED`, the pipe of a child process. The functions here
//! are synchronous on such a handle too: each returns when its operation is
//! complete, as `std`'s do (`NtReadFile`, `NtWriteFile`, and a wait). A
//! file opened that way has no position, so that only [`read_at`] and
//! [`write_at`] work on it; [`read()`] and [`write()`] fail with
//! [`ErrorKind::InvalidInput`].
//!
//! On WebAssembly without WASI every function fails with
//! [`ErrorKind::Unsupported`]. What WASI
//! itself lacks is said in each function.
//!
//! # Terminals
//!
//! [`is_terminal`] identifies a terminal and [`terminal_size`] reads the
//! number of rows and columns. Linux, fullrust and macOS also provide
//! `unix::termios` for changing terminal settings and window dimensions.
#![cfg_attr(
    any(target_os = "linux", target_os = "fullrust", target_os = "macos"),
    doc = "See the [raw mode example](unix::termios)."
)]
//!
//! # I/O that completes later
//!
//! Everything above is synchronous: a call returns when its operation is
//! done. Starting an operation and being told later that it completed is
//! something each system does in its own way, and for its own things:
//! there is no portable form of it (`docs/design.md` says why), and three
//! extension modules.
//!
//! - `io::linux`: io_uring. A `Ring` of submissions and completions shared
//!   with the kernel (with a kernel thread that submits, if asked), typed
//!   entries for the operations on files, sockets, timers, futexes and
//!   children, the multishot ones included, groups of buffers the kernel
//!   picks from, and the raw entry for what is left.
//! - `io::windows`: handles opened for overlapped operation (files, with
//!   the system's cache or without it, pipes, named pipes), a
//!   `CompletionPort`, and an `Operation` that owns the memory of an
//!   operation in flight: on files, pipes, sockets and directories.
//! - `io::macos`: POSIX asynchronous I/O, which is for files, and for 16
//!   operations of a process at a time. An `Operation` that owns the
//!   memory of a read, a write or a flush in flight, several started at
//!   once, a wait for one of several, and a signal that tells of them.
//!
//! What is portable is waiting until a socket can be read or written
//! without waiting, and then doing it: [`event`](crate::event).

use core::fmt;
use core::marker::PhantomData;

use crate::{AsHandle, BorrowedHandle, ErrorKind, OwnedHandle, Result, sys};

/// Reads from `handle` into `buf`, at the handle's current position for
/// those that have one, and returns the number of bytes read.
///
/// `Ok(0)` means the end of the file, or of a pipe whose write end is
/// closed (or that `buf` is empty).
#[inline]
pub fn read(handle: impl AsHandle, buf: &mut [u8]) -> Result<usize> {
    sys::io::read(handle.as_handle(), buf)
}

/// Writes `buf` to `handle`, at the handle's current position for those that
/// have one (at the end of the file for one opened for appending), and
/// returns the number of bytes written, which may be less than `buf.len()`.
///
/// Writing to a pipe whose read end is closed fails with
/// [`ErrorKind::BrokenPipe`]. On Linux and
/// macOS the system also raises `SIGPIPE`, which kills the process unless
/// it is ignored, as it is in every program with Rust's `main`.
#[inline]
pub fn write(handle: impl AsHandle, buf: &[u8]) -> Result<usize> {
    sys::io::write(handle.as_handle(), buf)
}

/// Reads from `handle` at `offset` bytes from the start of the file, and
/// returns the number of bytes read: `Ok(0)` at or after the end.
///
/// The handle must be seekable. On Linux, macOS and WASI the handle's
/// position is neither used nor changed (`pread`). **On Windows the
/// position moves** to the end of what was read, as there is no way to
/// avoid it on a synchronous handle: do not mix positional and sequential
/// I/O on one handle, nor share a handle between threads that do.
#[inline]
pub fn read_at(handle: impl AsHandle, buf: &mut [u8], offset: u64) -> Result<usize> {
    sys::io::read_at(handle.as_handle(), buf, offset)
}

/// Writes `buf` to `handle` at `offset` bytes from the start of the file,
/// and returns the number of bytes written.
///
/// Writing past the end extends the file, and the gap reads as zeroes.
///
/// The handle must be seekable. As for [`read_at`], the handle's position
/// is left alone, except on Windows where it moves to the end of what was
/// written. On a handle opened for appending, Linux appends the data
/// whatever `offset` is; macOS and Windows honour `offset`. Do not rely on
/// either.
#[inline]
pub fn write_at(handle: impl AsHandle, buf: &[u8], offset: u64) -> Result<usize> {
    sys::io::write_at(handle.as_handle(), buf, offset)
}

/// Reads from `handle` into several buffers, filling each one before using
/// the next, and returns the total number of bytes read.
///
/// One system call (`readv`) on Linux, macOS and WASI, where at most 1024
/// buffers are used. Windows has no such call for files and pipes: only the
/// first buffer that is not empty is read into, which is what a short read
/// looks like. Some WASI hosts (wasmtime) do the same.
#[inline]
pub fn read_vectored(handle: impl AsHandle, bufs: &mut [IoSliceMut<'_>]) -> Result<usize> {
    sys::io::read_vectored(handle.as_handle(), bufs)
}

/// Writes the content of several buffers to `handle`, in order, and returns
/// the total number of bytes written.
///
/// One system call (`writev`) on Linux, macOS and WASI, where at most 1024
/// buffers are used. Windows has no such call for files and pipes: only the
/// first buffer that is not empty is written, which is what a short write
/// looks like. Some WASI hosts (wasmtime) do the same.
#[inline]
pub fn write_vectored(handle: impl AsHandle, bufs: &[IoSlice<'_>]) -> Result<usize> {
    sys::io::write_vectored(handle.as_handle(), bufs)
}

/// A position to [`seek`] to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SeekFrom {
    /// This many bytes from the start of the file.
    Start(u64),
    /// This many bytes from the current position; negative to go back.
    Current(i64),
    /// This many bytes from the end of the file; negative to go back.
    End(i64),
}

/// Moves the position of `handle` and returns the new position, in bytes
/// from the start of the file.
///
/// `seek(handle, SeekFrom::Current(0))` reads the position. A position
/// after the end is allowed (writing there extends the file); one before
/// the start fails with [`ErrorKind::InvalidInput`]. A pipe or a terminal
/// has no position: Linux, macOS and WASI fail with
/// [`ErrorKind::NotSeekable`]; Windows may succeed and do nothing.
#[inline]
pub fn seek(handle: impl AsHandle, pos: SeekFrom) -> Result<u64> {
    if let SeekFrom::Start(offset) = pos
        && offset > i64::MAX as u64
    {
        return Err(ErrorKind::InvalidInput.into());
    }
    sys::io::seek(handle.as_handle(), pos)
}

/// Creates a pipe and returns its read end and its write end, in that order.
///
/// What is written to the second handle can be read from the first. Both
/// are blocking and private to the process (close-on-exec, not
/// inheritable): see [`set_inheritable`] to give one to a child process.
///
/// `pipe2` on Linux, `CreatePipe` on Windows. macOS has no call that
/// creates the pipe close-on-exec at once: the flag is set right after
/// `pipe`, and a process spawned by another thread in between inherits the
/// pipe.
///
/// WASI has no pipes: fails with [`ErrorKind::Unsupported`].
#[inline]
pub fn pipe() -> Result<(OwnedHandle, OwnedHandle)> {
    sys::io::pipe()
}

/// Creates a second handle to the object `handle` refers to.
///
/// The two handles share everything: the position in a file, its open mode,
/// its locks. Closing one leaves the other open. The new handle is private
/// to the process, whatever `handle` is.
///
/// `fcntl(F_DUPFD_CLOEXEC)` on Linux and macOS, `DuplicateHandle` on
/// Windows.
///
/// WASI cannot duplicate a descriptor: fails with
/// [`ErrorKind::Unsupported`].
#[inline]
pub fn duplicate(handle: impl AsHandle) -> Result<OwnedHandle> {
    sys::io::duplicate(handle.as_handle())
}

/// The standard input of the process.
///
/// `None` when the process has none, which only Windows can tell (a
/// graphical program, a detached process) and WebAssembly without WASI.
/// Elsewhere it is always descriptor 0, which the parent process may have
/// left closed: using it then fails with [`ErrorKind::BadHandle`].
///
/// The handle is not owned: it is never closed by oscall.
#[inline]
pub fn stdin() -> Option<BorrowedHandle<'static>> {
    sys::io::stdin()
}

/// The standard output of the process. See [`stdin`].
#[inline]
pub fn stdout() -> Option<BorrowedHandle<'static>> {
    sys::io::stdout()
}

/// The standard error output of the process. See [`stdin`].
#[inline]
pub fn stderr() -> Option<BorrowedHandle<'static>> {
    sys::io::stderr()
}

/// Whether `handle` is a terminal (a console on Windows).
///
/// `false` for anything else, including a handle that is not valid. On
/// Windows, the pseudo-terminals of MSYS and Cygwin are pipes and are not
/// recognised.
#[inline]
pub fn is_terminal(handle: impl AsHandle) -> bool {
    sys::io::is_terminal(handle.as_handle())
}

/// The size of a terminal, in characters: see [`terminal_size`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TerminalSize {
    pub(crate) rows: u16,
    pub(crate) columns: u16,
}

impl TerminalSize {
    /// The number of lines the terminal shows.
    #[inline]
    pub const fn rows(&self) -> u16 {
        self.rows
    }

    /// The number of characters a line of the terminal holds.
    #[inline]
    pub const fn columns(&self) -> u16 {
        self.columns
    }
}

/// The size of the terminal `handle` is open on: its visible window, in
/// rows and columns of characters.
///
/// A terminal that was never told its size (a pseudo-terminal whose master
/// never set it, a serial line) may report zero for both: callers that lay
/// out text should take that as "unknown".
///
/// `ioctl(TIOCGWINSZ)` on Linux and macOS. On Windows, the window of the
/// console screen buffer (`GetConsoleScreenBufferInfo`): the handle must be
/// one of an output console, standard output or standard error, as the
/// input console has no size. WASI cannot tell: fails with
/// [`ErrorKind::Unsupported`].
///
/// ```no_run
/// use oscall::io;
///
/// let columns = io::stdout()
///     .and_then(|out| io::terminal_size(out).ok())
///     .map_or(80, |size| size.columns());
/// # let _ = columns;
/// ```
///
/// # Errors
///
/// `ENOTTY` on Linux and macOS for a handle that is not a terminal;
/// [`ErrorKind::BadHandle`] on Windows for one that is not an output
/// console.
#[inline]
pub fn terminal_size(handle: impl AsHandle) -> Result<TerminalSize> {
    sys::io::terminal_size(handle.as_handle())
}

/// Sets whether child processes inherit `handle`.
///
/// New handles default to private unless a call explicitly requests
/// inheritance, as the Unix `dup` and `dup2` calls do. An inheritable handle
/// stays open across `exec` on Linux and macOS (this clears `FD_CLOEXEC`),
/// and is given to the child processes created with handle inheritance on
/// Windows (`HANDLE_FLAG_INHERIT`).
///
/// WASI has no processes: fails with [`ErrorKind::Unsupported`].
#[inline]
pub fn set_inheritable(handle: impl AsHandle, inheritable: bool) -> Result<()> {
    sys::io::set_inheritable(handle.as_handle(), inheritable)
}

/// Whether child processes inherit `handle`. See [`set_inheritable`].
///
/// WASI has no processes: fails with [`ErrorKind::Unsupported`].
#[inline]
pub fn is_inheritable(handle: impl AsHandle) -> Result<bool> {
    sys::io::is_inheritable(handle.as_handle())
}

/// Sets whether [`read`] and [`write()`] on a pipe return at once instead of
/// waiting: for data to read, or for room to write.
///
/// On a non-blocking pipe:
///
/// - reading an empty pipe fails with [`ErrorKind::WouldBlock`], unless
///   its write end is closed, which is the end as ever: `Ok(0)`;
/// - writing transfers what fits and returns that count, and fails with
///   [`ErrorKind::WouldBlock`] when nothing fits.
///
/// The mode belongs to the end of the pipe, not to the handle: its
/// [duplicates](duplicate) share it, and so does a process that inherited
/// the handle. Each end of a [`pipe`] has its own, and both start blocking.
///
/// `fcntl(F_SETFL)` with `O_NONBLOCK` on Linux and macOS, where it works on
/// the other handles that can make a call wait as well: FIFOs, terminals
/// and devices (and has no effect on files). `SetNamedPipeHandleState`
/// with `PIPE_NOWAIT` on Windows, where it only works on pipes, anonymous
/// or named, and fails on anything else. Sockets have
/// [`net::set_nonblocking`](crate::net::set_nonblocking).
///
/// On Windows the system reports a non-blocking read that would wait with
/// the error it uses for a broken pipe: oscall makes it
/// [`ErrorKind::WouldBlock`] (the code of `WSAEWOULDBLOCK`). And a pipe
/// there takes a non-blocking write whole or not at all, which it reports
/// as a write of nothing: oscall then asks how much room the pipe has
/// (`NtQueryInformationFile`) and writes that much, or tries shorter and
/// shorter writes when the system reports none. A write is one system call
/// when the data fits, a few when part of it does, and about as many as
/// the length has bits before it reports a pipe that is full.
///
/// WASI has no pipes of its own, but its standard handles may be some:
/// `fd_fdstat_set_flags`, which hosts honour as they can.
#[inline]
pub fn set_nonblocking(handle: impl AsHandle, nonblocking: bool) -> Result<()> {
    sys::io::set_nonblocking(handle.as_handle(), nonblocking)
}

/// A buffer to write from, for [`write_vectored`].
///
/// It is a `&[u8]` with the layout the system wants for vectored I/O:
/// `struct iovec` on Linux, macOS and WASI, `WSABUF` on Windows. A slice of
/// `IoSlice` can therefore be handed to the system as it is.
///
/// On Windows a buffer cannot be longer than `u32::MAX` bytes: a longer
/// slice is cut to that length, which a write reports as a short write.
#[derive(Clone, Copy)]
#[repr(transparent)]
pub struct IoSlice<'a>(sys::io::RawIoSlice, PhantomData<&'a [u8]>);

// SAFETY: an `IoSlice` is a `&[u8]`.
unsafe impl Send for IoSlice<'_> {}
// SAFETY: as above.
unsafe impl Sync for IoSlice<'_> {}

impl<'a> IoSlice<'a> {
    /// Wraps a slice.
    #[inline]
    pub fn new(buf: &'a [u8]) -> Self {
        Self(
            sys::io::RawIoSlice::new(buf.as_ptr().cast_mut(), buf.len()),
            PhantomData,
        )
    }

    /// The slice.
    #[inline]
    pub fn as_slice(&self) -> &'a [u8] {
        // SAFETY: the pointer and the length come from a `&'a [u8]`, and the
        // length was only ever reduced.
        unsafe { core::slice::from_raw_parts(self.0.ptr(), self.0.len()) }
    }
}

impl core::ops::Deref for IoSlice<'_> {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl fmt::Debug for IoSlice<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_slice(), f)
    }
}

/// A buffer to read into, for [`read_vectored`].
///
/// It is a `&mut [u8]` with the layout the system wants for vectored I/O:
/// see [`IoSlice`], including the limit on its length on Windows.
#[repr(transparent)]
pub struct IoSliceMut<'a>(sys::io::RawIoSlice, PhantomData<&'a mut [u8]>);

// SAFETY: an `IoSliceMut` is a `&mut [u8]`.
unsafe impl Send for IoSliceMut<'_> {}
// SAFETY: as above.
unsafe impl Sync for IoSliceMut<'_> {}

impl<'a> IoSliceMut<'a> {
    /// Wraps a slice.
    #[inline]
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self(
            sys::io::RawIoSlice::new(buf.as_mut_ptr(), buf.len()),
            PhantomData,
        )
    }

    /// The slice.
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: the pointer and the length come from a `&'a mut [u8]`
        // that `self` holds, and the length was only ever reduced.
        unsafe { core::slice::from_raw_parts(self.0.ptr(), self.0.len()) }
    }

    /// The slice, mutably.
    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: as in `as_slice`, and `self` is borrowed mutably.
        unsafe { core::slice::from_raw_parts_mut(self.0.ptr(), self.0.len()) }
    }
}

impl core::ops::Deref for IoSliceMut<'_> {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl core::ops::DerefMut for IoSliceMut<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut [u8] {
        self.as_mut_slice()
    }
}

impl fmt::Debug for IoSliceMut<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_slice(), f)
    }
}

// ---------------------------------------------------------------------------
// Extensions
// ---------------------------------------------------------------------------

// Their documentation is in the files: a module each.
/// What Linux and macOS have in common and the other systems lack: the
/// terminal control via [`termios`](unix::termios), device driver commands
/// via `ioctl`, and the holes of sparse files.
#[cfg(any(target_os = "linux", target_os = "fullrust", target_os = "macos"))]
pub mod unix {
    pub mod pty;
    pub mod termios;

    use core::ffi::{c_int, c_ulong, c_void};

    use crate::{AsHandle, ErrorKind, OwnedHandle, Result, sys};

    /// Returns the lowest available descriptor as an **inheritable**
    /// duplicate of `source` (POSIX `dup`). Use [`super::duplicate`] for a
    /// private duplicate.
    pub fn dup(source: impl AsHandle) -> Result<OwnedHandle> {
        sys::io::duplicate_min(source.as_handle(), 0, false)
    }

    /// Duplicates `source` onto the lowest free descriptor at least `minimum`.
    /// Like [`super::duplicate`], the result is private to this process
    /// (`F_DUPFD_CLOEXEC`). A negative minimum is invalid.
    pub fn duplicate_min(source: impl AsHandle, minimum: i32) -> Result<OwnedHandle> {
        if minimum < 0 {
            return Err(ErrorKind::InvalidInput.into());
        }
        sys::io::duplicate_min(source.as_handle(), minimum, true)
    }

    /// Replaces the descriptor owned by `target` with a private duplicate
    /// of `source`. Its number stays the same. The two handles now share
    /// the file position and status flags.
    ///
    /// On Linux the replacement sets close-on-exec atomically. On macOS
    /// a concurrent exec can inherit the descriptor between `dup2` and
    /// `fcntl`. If `fcntl` fails, the replacement has already happened.
    pub fn duplicate_into(source: impl AsHandle, target: &mut OwnedHandle) -> Result<()> {
        let source = source.as_handle();
        if source.as_raw() == target.as_raw() {
            return super::set_inheritable(source, false);
        }
        // SAFETY: the exclusive borrow permits replacing this descriptor.
        unsafe { sys::io::duplicate_to(source, target.as_raw(), true) }
    }

    /// Duplicates `source` onto exactly `target`, atomically closing any
    /// descriptor there. The result is inheritable across exec. When the
    /// numbers match, checks the descriptor and leaves its flags alone.
    ///
    /// Prefer [`duplicate_into`] for a target you already own.
    ///
    /// # Safety
    ///
    /// For a different descriptor, the caller must have exclusive control
    /// of the target number, including any previous descriptor and its
    /// borrows, and take responsibility for closing the result once.
    pub unsafe fn dup2<H: AsHandle + ?Sized>(source: &H, target: i32) -> Result<()> {
        let source = source.as_handle();
        if source.as_raw() == target {
            return sys::io::is_inheritable(source).map(drop);
        }
        // SAFETY: the caller permits replacing this descriptor.
        unsafe { sys::io::duplicate_to(source, target, false) }
    }

    /// Like [`dup2`], with an atomic choice of close-on-exec. Equal
    /// descriptor numbers fail with [`ErrorKind::InvalidInput`].
    ///
    /// # Safety
    ///
    /// The caller must meet the target ownership requirements of [`dup2`].
    #[cfg(any(target_os = "linux", target_os = "fullrust"))]
    pub unsafe fn dup3<H: AsHandle + ?Sized>(
        source: &H,
        target: i32,
        close_on_exec: bool,
    ) -> Result<()> {
        // SAFETY: the caller permits replacing this descriptor.
        unsafe { sys::io::duplicate_to(source.as_handle(), target, close_on_exec) }
    }

    /// Moves the position of `handle` to the first byte of data at or
    /// after `offset`, and returns it; `None` when there is none, from
    /// `offset` to the end of the file (`ENXIO`, which an `offset` at or
    /// past the end also gets). The position is then left as it was.
    ///
    /// Data is what the file holds, written or allocated; a hole is a range
    /// that takes no room and reads as zeros. With [`seek_hole`], this is
    /// how a sparse file is walked, or copied without filling its holes:
    /// the data at `seek_data(offset)`, up to `seek_hole` of that.
    ///
    /// The system may report a hole as data (never the reverse): a
    /// filesystem that does not track holes reports the whole file as
    /// data, and one that does may still count a range written with zeros,
    /// or allocated, as data, or align what it reports to its blocks.
    ///
    /// `lseek` with `SEEK_DATA` on Linux and macOS, which number it
    /// differently (3 and 4).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`] for an `offset` beyond `i64::MAX`;
    /// otherwise what the system reports: `EINVAL` where the filesystem
    /// does not know the request (older macOS filesystems), and
    /// [`ErrorKind::NotSeekable`] for a pipe, a socket or a terminal.
    #[inline]
    pub fn seek_data(handle: impl AsHandle, offset: u64) -> Result<Option<u64>> {
        if offset > i64::MAX as u64 {
            return Err(ErrorKind::InvalidInput.into());
        }
        sys::io::seek_data(handle.as_handle(), offset, false)
    }

    /// Moves the position of `handle` to the first byte of a hole at or
    /// after `offset`, and returns it; `None` when `offset` is at or past
    /// the end of the file (`ENXIO`). The position is then left as it was.
    ///
    /// The end of the file counts as a hole: a file with none, or with
    /// none after `offset`, returns its size. See [`seek_data`] for what
    /// a hole is and what the system may report.
    ///
    /// `lseek` with `SEEK_HOLE` on Linux and macOS.
    ///
    /// # Errors
    ///
    /// As [`seek_data`].
    #[inline]
    pub fn seek_hole(handle: impl AsHandle, offset: u64) -> Result<Option<u64>> {
        if offset > i64::MAX as u64 {
            return Err(ErrorKind::InvalidInput.into());
        }
        sys::io::seek_data(handle.as_handle(), offset, true)
    }

    /// Sends `request` to the driver of what `handle` is open on, with
    /// `arg`, and returns what the driver returns (zero, for most
    /// requests).
    ///
    /// The requests and what their argument is differ between systems
    /// and between drivers: take them from the system's headers. Linux
    /// encodes them in 32 bits (`<asm-generic/ioctl.h>`), macOS in an
    /// `unsigned long` of which it uses 32 bits (`<sys/ioccom.h>`): the
    /// same `_IOR`, `_IOW` and `_IOWR` scheme on both, with different
    /// numbers. A request whose argument is an integer rather than a
    /// pointer takes it as `arg`, as
    /// [`ptr::without_provenance_mut`](core::ptr::without_provenance_mut)
    /// makes one.
    ///
    /// ```no_run
    /// # #[cfg(any(target_os = "linux", target_os = "fullrust"))] {
    /// use oscall::fs::{self, OpenOptions};
    /// use oscall::io::unix::ioctl;
    ///
    /// // The size of a block device, in bytes (`<linux/fs.h>`).
    /// const BLKGETSIZE64: core::ffi::c_ulong = 0x80081272;
    ///
    /// let device = fs::open("/dev/sda", &OpenOptions::new().read(true))?;
    /// let mut size = 0u64;
    /// // SAFETY: the request writes a `u64`.
    /// unsafe { ioctl(&device, BLKGETSIZE64, (&raw mut size).cast()) }?;
    /// # }
    /// # Ok::<(), oscall::Error>(())
    /// ```
    ///
    /// `ioctl` on Linux, with the system call itself; `ioctl` of
    /// `libSystem` on macOS.
    ///
    /// # Safety
    ///
    /// `arg` must be what `request` takes: when it is a pointer, to memory
    /// the driver may read or write as the request says, of the size the
    /// request says, for the duration of the call. Some requests change
    /// what a handle is, or close it, behind oscall's back: that is the
    /// caller's to keep sound.
    ///
    /// # Errors
    ///
    /// What the driver reports: `ENOTTY` for a request it does not know
    /// (whatever the handle is, despite the name), `EINVAL` for an
    /// argument it refuses.
    #[inline]
    pub unsafe fn ioctl(
        handle: impl AsHandle,
        request: c_ulong,
        arg: *mut c_void,
    ) -> Result<c_int> {
        // SAFETY: the caller's contract.
        unsafe { sys::io::ioctl(handle.as_handle(), request, arg) }
    }

    /// As [`ioctl`], for a request whose success value is a new
    /// descriptor, which is returned as an owned handle: `KVM_CREATE_VM`
    /// and `KVM_CREATE_VCPU`, the requests of DRM and of `userfaultfd`
    /// that make one, and others.
    ///
    /// The handle is made private to the process (close-on-exec), as
    /// every handle oscall makes is, if the driver did not: these requests
    /// take no `O_CLOEXEC` of their own, and some make their descriptor
    /// inheritable. If that fails, the handle is closed and the error
    /// returned.
    ///
    /// # Safety
    ///
    /// As [`ioctl`], and `request` must be one whose success value is a
    /// descriptor that the call made and that nothing else owns: it is
    /// closed when the handle is dropped.
    ///
    /// # Errors
    ///
    /// As [`ioctl`].
    pub unsafe fn ioctl_new_handle(
        handle: impl AsHandle,
        request: c_ulong,
        arg: *mut c_void,
    ) -> Result<crate::OwnedHandle> {
        // SAFETY: the caller's contract.
        let fd = unsafe { sys::io::ioctl(handle.as_handle(), request, arg) }?;
        // SAFETY: the caller vouches that the value is a new descriptor of
        // nobody else's.
        let new = unsafe { crate::OwnedHandle::from_raw(fd) };
        if super::is_inheritable(&new)? {
            super::set_inheritable(&new, false)?;
        }
        Ok(new)
    }
}

#[cfg(any(target_os = "linux", target_os = "fullrust"))]
pub mod linux;

#[cfg(target_os = "macos")]
pub mod macos;

#[cfg(windows)]
pub mod windows;
