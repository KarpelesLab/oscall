//! Receiving signals on macOS: `sigaction`, and a handler that only
//! records the signal and writes a byte to a pipe.

use core::cell::UnsafeCell;
use core::ffi::{c_int, c_void};
use core::mem::ManuallyDrop;
use core::sync::atomic::Ordering::SeqCst;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32};
use core::time::Duration;

use crate::process::Wake;
use crate::sys::{cvt, errno, last_error};
use crate::{AsHandle, BorrowedHandle, ErrorKind, OwnedHandle, Result};

// <sys/signal.h>
pub(crate) const HANGUP: i32 = 1;
pub(crate) const INTERRUPT: i32 = 2;
pub(crate) const TERMINATE: i32 = 15;
const SIGILL: i32 = 4;
const SIGTRAP: i32 = 5;
const SIGFPE: i32 = 8;
const SIGKILL: i32 = 9;
const SIGBUS: i32 = 10;
const SIGSEGV: i32 = 11;
const SIGSYS: i32 = 12;
const SIGSTOP: i32 = 17;
/// The highest signal number (`NSIG - 1`).
const SIGNALS: usize = 31;

const SIG_DFL: usize = 0;
const SIG_IGN: usize = 1;

const SA_ONSTACK: c_int = 0x0001;
const SA_RESTART: c_int = 0x0002;

/// `struct sigaction`: the handler (a union of two function pointers), a
/// `sigset_t` of 32 bits, the flags.
#[repr(C)]
#[derive(Clone, Copy)]
struct Action {
    handler: usize,
    mask: u32,
    flags: c_int,
}

impl Action {
    const fn new(handler: usize, flags: c_int) -> Self {
        Self {
            handler,
            mask: 0,
            flags,
        }
    }
}

/// `struct pollfd`.
#[repr(C)]
struct PollFd {
    fd: c_int,
    events: i16,
    revents: i16,
}

const POLLIN: i16 = 1;

unsafe extern "C" {
    #[link_name = "sigaction"]
    fn c_sigaction(signal: c_int, new: *const Action, old: *mut Action) -> c_int;
    fn __error() -> *mut c_int;
    fn write(fd: c_int, buf: *const c_void, len: usize) -> isize;
    fn read(fd: c_int, buf: *mut c_void, len: usize) -> isize;
    fn poll(fds: *mut PollFd, count: u32, timeout: c_int) -> c_int;
    fn sched_yield() -> c_int;
}

fn sigaction(signal: i32, new: Option<&Action>, old: Option<&mut Action>) -> Result<()> {
    let new = new.map_or(core::ptr::null(), core::ptr::from_ref);
    let old = old.map_or(core::ptr::null_mut(), core::ptr::from_mut);
    // SAFETY: each pointer is null or to a `struct sigaction`, writable
    // for `old`.
    cvt(unsafe { c_sigaction(signal, new, old) }).map(drop)
}

/// What the process knows about one signal.
struct Slot {
    /// Whether a `Signals`, or a call that changes the disposition, has
    /// the signal for itself.
    owned: AtomicBool,
    /// The write end of the pipe of the `Signals` that listens, or -1.
    wake: AtomicI32,
    /// Whether the signal was delivered since it was last asked about.
    pending: AtomicBool,
    /// The action in place before the handler was installed. Only the
    /// owner of the slot touches it.
    previous: UnsafeCell<Action>,
}

// SAFETY: `previous` is only accessed by the one that set `owned`.
unsafe impl Sync for Slot {}

static SLOTS: [Slot; SIGNALS + 1] = [const {
    Slot {
        owned: AtomicBool::new(false),
        wake: AtomicI32::new(-1),
        pending: AtomicBool::new(false),
        previous: UnsafeCell::new(Action::new(SIG_DFL, 0)),
    }
}; SIGNALS + 1];

/// The number of threads inside [`handler`].
static ACTIVE: AtomicU32 = AtomicU32::new(0);

/// The signal handler. It runs on whichever thread the system chose, in
/// the middle of whatever that thread was doing: it touches atomics and
/// calls `write`, which is async-signal-safe, and nothing else. `errno` is
/// the interrupted code's, and is put back.
unsafe extern "C" fn handler(signal: c_int) {
    // Announced before the descriptor is read: whoever wants to close it
    // takes it away first, then waits for this count to drop to zero.
    ACTIVE.fetch_add(1, SeqCst);
    if let Some(slot) = SLOTS.get(signal as usize) {
        let fd = slot.wake.load(SeqCst);
        // Without a listener the delivery raced with the end of a
        // subscription, and is dropped like those that came just before.
        if fd >= 0 {
            slot.pending.store(true, SeqCst);
            let byte = 0u8;
            // SAFETY: `__error` returns the address of the thread's
            // `errno`. One readable byte, for a descriptor that stays open
            // while `ACTIVE` counts this thread; the pipe does not block,
            // and when it is full it is readable, which is all that is
            // wanted.
            unsafe {
                let errno = __error();
                let saved = *errno;
                let _ = write(fd, (&raw const byte).cast(), 1);
                *errno = saved;
            }
        }
    }
    ACTIVE.fetch_sub(1, SeqCst);
}

/// Whether no thread is inside the handler, waiting a little for it: a
/// handler runs for microseconds, unless its thread is not scheduled.
fn handlers_done() -> bool {
    for round in 0..2000 {
        if ACTIVE.load(SeqCst) == 0 {
            return true;
        }
        if round < 1000 {
            // SAFETY: no argument.
            unsafe { sched_yield() };
        } else {
            let _ = crate::sys::time::sleep(Duration::from_micros(100));
        }
    }
    false
}

/// Takes the slot of `signal` for the caller, who must release it.
fn claim(signal: i32) -> Result<&'static Slot> {
    if signal < 1 {
        return Err(ErrorKind::InvalidInput.into());
    }
    let slot = SLOTS.get(signal as usize).ok_or(ErrorKind::InvalidInput)?;
    if slot.owned.swap(true, SeqCst) {
        return Err(ErrorKind::ResourceBusy.into());
    }
    Ok(slot)
}

/// Sets the disposition of `signal` to "ignore" or to its default.
pub(crate) fn set_disposition(signal: i32, ignore: bool) -> Result<()> {
    let slot = claim(signal)?;
    let action = Action::new(if ignore { SIG_IGN } else { SIG_DFL }, 0);
    let result = sigaction(signal, Some(&action), None);
    slot.owned.store(false, SeqCst);
    result
}

pub(crate) struct Signals {
    /// The pipe the handler writes to: readable when a signal of the set
    /// may be pending. Both ends are left open for ever in the unlikely
    /// case where a handler could still be about to write to it.
    read: ManuallyDrop<OwnedHandle>,
    write: ManuallyDrop<OwnedHandle>,
    /// Bit `n - 1` for signal `n`.
    set: u32,
}

impl Signals {
    pub(crate) fn new(signals: &[i32]) -> Result<Self> {
        let (read, write) = crate::sys::io::pipe()?;
        // The handler must never wait for room in the pipe, nor the
        // program for a byte.
        crate::sys::io::set_nonblocking(read.as_handle(), true)?;
        crate::sys::io::set_nonblocking(write.as_handle(), true)?;
        let fd = write.as_raw();
        // Dropped on failure, which undoes what was done.
        let mut this = Self {
            read: ManuallyDrop::new(read),
            write: ManuallyDrop::new(write),
            set: 0,
        };
        // SA_RESTART: a system call the signal interrupts in code that
        // knows nothing of it is restarted, where the system can.
        // SA_ONSTACK: on the thread's alternate stack if it has one, as
        // runtimes with small stacks ask of every handler in the process.
        let mut action = Action::new(handler as *const () as usize, SA_RESTART | SA_ONSTACK);
        // Every signal is blocked while the handler runs: handlers do not
        // pile up on one stack, each with the frame the system saves the
        // thread's state in.
        action.mask = u32::MAX;
        for &signal in signals {
            // What cannot be caught; and the faults of the thread itself,
            // which make no sense as notifications: returning from the
            // handler would run the faulting instruction again.
            if matches!(
                signal,
                SIGKILL | SIGSTOP | SIGILL | SIGTRAP | SIGBUS | SIGFPE | SIGSEGV | SIGSYS
            ) {
                return Err(ErrorKind::InvalidInput.into());
            }
            if this.contains(signal) {
                continue;
            }
            let slot = claim(signal)?;
            slot.pending.store(false, SeqCst);
            slot.wake.store(fd, SeqCst);
            this.set |= 1 << (signal - 1);
            // SAFETY: the slot is ours; nothing else accesses `previous`.
            sigaction(
                signal,
                Some(&action),
                Some(unsafe { &mut *slot.previous.get() }),
            )?;
        }
        Ok(this)
    }

    fn contains(&self, signal: i32) -> bool {
        (1..=SIGNALS as i32).contains(&signal) && self.set & 1 << (signal - 1) != 0
    }

    /// The signals of the set, with their slots.
    fn slots(&self) -> impl Iterator<Item = (i32, &'static Slot)> {
        let set = self.set;
        (1..=SIGNALS as i32)
            .filter(move |signal| set & 1 << (signal - 1) != 0)
            .map(|signal| (signal, &SLOTS[signal as usize]))
    }

    /// A signal that is pending, which no longer is.
    fn take(&self) -> Option<i32> {
        self.slots()
            .find(|(_, slot)| slot.pending.swap(false, SeqCst))
            .map(|(signal, _)| signal)
    }

    pub(crate) fn try_next(&self) -> Option<i32> {
        if let Some(signal) = self.take() {
            return Some(signal);
        }
        // Nothing is pending: the pipe need not be readable any more. The
        // handler sets its flag before it writes, so looking again after
        // the pipe is emptied misses nothing.
        let mut buf = [0u8; 64];
        loop {
            // SAFETY: the buffer is writable for its length; the
            // descriptor does not block.
            let n = unsafe { read(self.read.as_raw(), buf.as_mut_ptr().cast(), buf.len()) };
            if n < buf.len() as isize {
                break;
            }
        }
        self.take()
    }

    pub(crate) fn wait_once(&self, timeout: Option<Duration>) -> Result<Wake> {
        let mut fd = PollFd {
            fd: self.read.as_raw(),
            events: POLLIN,
            revents: 0,
        };
        // Milliseconds, rounded up; what does not fit is waited for in
        // several times by the caller.
        let timeout = match timeout {
            None => -1,
            Some(timeout) => {
                let millis = timeout.as_nanos().div_ceil(1_000_000);
                c_int::try_from(millis).unwrap_or(c_int::MAX)
            }
        };
        // SAFETY: one `pollfd`, which the system writes to.
        match unsafe { poll(&raw mut fd, 1, timeout) } {
            0 => Ok(Wake::TimedOut),
            -1 => {
                let error = last_error();
                if error.raw_os_error() == errno::EINTR {
                    Ok(Wake::Interrupted)
                } else {
                    Err(error)
                }
            }
            _ => Ok(Wake::Ready),
        }
    }

    pub(crate) fn handle(&self) -> BorrowedHandle<'_> {
        self.read.as_handle()
    }
}

impl Drop for Signals {
    fn drop(&mut self) {
        let ours = handler as *const () as usize;
        for (signal, slot) in self.slots() {
            // The action that was there, unless other code has installed
            // its own since: that one is not ours to remove.
            let mut current = Action::new(SIG_DFL, 0);
            // SAFETY: the slot is ours; nothing else accesses `previous`,
            // which was written when the handler was installed.
            let previous = unsafe { &*slot.previous.get() };
            // A signal that was ignored is not set to "ignore" again: the
            // handler stays, which drops it now that nobody listens. The
            // system does not make the change safely: a signal it is
            // delivering at that moment is delivered to the "handler"
            // `SIG_IGN`, the address 1, and the process dies of the jump
            // (seen under load on x86_64 and arm64).
            if previous.handler != SIG_IGN
                && sigaction(signal, None, Some(&mut current)).is_ok()
                && current.handler == ours
            {
                let _ = sigaction(signal, Some(previous), None);
            }
            slot.wake.store(-1, SeqCst);
        }
        // A handler that read the descriptor before it was taken away is
        // counted in `ACTIVE`, and one that starts now does not see it:
        // once the count is zero nobody writes to it any more.
        if handlers_done() {
            // SAFETY: not used afterwards.
            unsafe {
                ManuallyDrop::drop(&mut self.read);
                ManuallyDrop::drop(&mut self.write);
            }
        }
        for (_, slot) in self.slots() {
            slot.pending.store(false, SeqCst);
            slot.owned.store(false, SeqCst);
        }
    }
}

impl core::fmt::Debug for Signals {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Signals")
            .field("read", &*self.read)
            .field("write", &*self.write)
            .field("set", &format_args!("{:#x}", self.set))
            .finish()
    }
}
