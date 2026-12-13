//! Receiving signals on macOS: `sigaction`, and a handler that only
//! records the signal and writes a byte to a pipe.

use core::cell::UnsafeCell;
use core::ffi::{c_int, c_void};
use core::mem::ManuallyDrop;
use core::sync::atomic::Ordering::SeqCst;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU8, AtomicU32};
use core::time::Duration;

use crate::process::Wake;
use crate::process::unix::signals::Disposition;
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
pub(crate) const SIGBUS: i32 = 10;
const SIGSEGV: i32 = 11;
pub(crate) const SIGSYS: i32 = 12;
pub(crate) const SIGURG: i32 = 16;
const SIGSTOP: i32 = 17;
pub(crate) const SIGTSTP: i32 = 18;
const SIGCONT: i32 = 19;
const SIGCHLD: i32 = 20;
pub(crate) const SIGIO: i32 = 23;
const SIGWINCH: i32 = 28;
const SIGINFO: i32 = 29;
/// The highest signal number (`NSIG - 1`).
pub(crate) const SIGNALS: usize = 31;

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
    fn raise(signal: c_int) -> c_int;
    fn pthread_sigmask(how: c_int, set: *const Mask, old: *mut Mask) -> c_int;
    fn pthread_self() -> *mut c_void;
    fn pthread_kill(thread: *mut c_void, signal: c_int) -> c_int;
    fn sigpending(set: *mut Mask) -> c_int;
    fn sigsuspend(set: *const Mask) -> c_int;
    fn sigwait(set: *const Mask, signal: *mut c_int) -> c_int;
}

pub(crate) type Mask = u32;
pub(crate) const BLOCK: c_int = 1;
pub(crate) const UNBLOCK: c_int = 2;
pub(crate) const SETMASK: c_int = 3;

// The pthread routines and sigwait return the error number directly.
fn check(ret: c_int) -> Result<()> {
    match ret {
        0 => Ok(()),
        code => Err(crate::Error::from_raw_os_error(code)),
    }
}

pub(crate) fn mask(how: c_int, set: Option<Mask>) -> Result<Mask> {
    let set = set.as_ref().map_or(core::ptr::null(), core::ptr::from_ref);
    let mut old = 0;
    // SAFETY: set is null or a sigset_t and old is writable.
    check(unsafe { pthread_sigmask(how, set, &raw mut old) })?;
    Ok(old)
}

pub(crate) fn pending() -> Result<Mask> {
    let mut set = 0;
    // SAFETY: space for one sigset_t.
    cvt(unsafe { sigpending(&raw mut set) })?;
    Ok(set)
}

pub(crate) fn suspend(set: Mask) -> Result<()> {
    // SAFETY: set is a sigset_t for the duration of the call.
    cvt(unsafe { sigsuspend(&raw const set) }).map(drop)
}

pub(crate) fn wait(set: Mask) -> Result<i32> {
    let mut signal = 0;
    // SAFETY: set is a sigset_t of blocked signals and signal is writable.
    check(unsafe { sigwait(&raw const set, &raw mut signal) })?;
    // Darwin's libpthread translates EINTR to success even when the
    // kernel left the output untouched. Zero is never a delivered signal.
    if signal == 0 {
        return Err(ErrorKind::Interrupted.into());
    }
    Ok(signal)
}

pub(crate) fn raise_thread(signal: i32) -> Result<()> {
    // SAFETY: the current thread remains valid during the call.
    check(unsafe { pthread_kill(pthread_self(), signal) })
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
    /// Who has the signal for itself: nobody ([`FREE`]), a `Signals` or a
    /// call that changes the disposition ([`OWNED`]), or for an instant
    /// the handler, when it finds itself installed with nobody listening
    /// ([`HANDLER`]).
    state: AtomicU8,
    /// The write end of the pipe of the `Signals` that listens, or -1.
    wake: AtomicI32,
    /// Whether the signal was delivered since it was last asked about.
    pending: AtomicBool,
    /// The number of handlers between setting `pending` and having woken
    /// the descriptor.
    waking: AtomicU32,
    /// The action the signal has when nobody listens: the one in place
    /// before the handler was first installed, or set since by
    /// [`set_disposition`]. It is never the handler itself. Only the one
    /// that holds `state` touches it.
    previous: UnsafeCell<Action>,
}

const FREE: u8 = 0;
const OWNED: u8 = 1;
const HANDLER: u8 = 2;

// SAFETY: `previous` is only accessed by the one that holds `state`.
unsafe impl Sync for Slot {}

/// Whether `action` cannot be put in the place of a handler, for
/// `signal`.
///
/// The system decides that a signal is caught and reads its action again
/// to deliver it, without checking it a second time (`issignal_locked`,
/// then `postsig_locked`, in xnu's `kern_sig.c`). If the action became
/// "ignore" in between, the process jumps to `SIG_IGN`, the address 1; if
/// it became "default", the process is terminated, which is wrong for the
/// signals whose default is to do nothing. So an action that amounts to
/// ignoring the signal never replaces a handler: oscall's handler stays,
/// or is installed, and discards the signal, which is the same to the
/// process.
fn discards(signal: i32, action: &Action) -> bool {
    action.handler == SIG_IGN
        || (action.handler == SIG_DFL
            && matches!(
                signal,
                SIGURG | SIGCONT | SIGCHLD | SIGIO | SIGWINCH | SIGINFO
            ))
}

static SLOTS: [Slot; SIGNALS + 1] = [const {
    Slot {
        state: AtomicU8::new(FREE),
        wake: AtomicI32::new(-1),
        pending: AtomicBool::new(false),
        waking: AtomicU32::new(0),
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
        if fd >= 0 {
            slot.waking.fetch_add(1, SeqCst);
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
            slot.waking.fetch_sub(1, SeqCst);
        } else if slot
            .state
            .compare_exchange(FREE, HANDLER, SeqCst, SeqCst)
            .is_ok()
        {
            // Nobody listens and nobody is changing that. Either the
            // signal is one to discard, and this is how it is discarded
            // (see `discards`); or the handler is an orphan: the
            // subscription ended while other code had put an action of
            // its own in place, and that code has since put back what it
            // had found, this handler. Then do now what the end of the
            // subscription could not: give the signal the action it has
            // without us, and send it again for that action to take it.
            // It is blocked until this handler returns.
            // SAFETY: `state` is held: nothing else accesses `previous`.
            // `sigaction` and `raise` are async-signal-safe; `errno` is
            // put back.
            unsafe {
                let previous = &*slot.previous.get();
                if !discards(signal, previous) {
                    let errno = __error();
                    let saved = *errno;
                    let mut current = Action::new(SIG_DFL, 0);
                    if c_sigaction(signal, core::ptr::null(), &raw mut current) == 0
                        && current.handler == handler as *const () as usize
                        && c_sigaction(signal, previous, core::ptr::null_mut()) == 0
                    {
                        let _ = raise(signal);
                    }
                    *errno = saved;
                }
            }
            slot.state.store(FREE, SeqCst);
        }
        // Otherwise the delivery raced with the end of a subscription, or
        // with the start of one, and is dropped like those that came just
        // before.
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

/// A signal the program can use.
pub(crate) const fn valid(signal: i32) -> bool {
    signal >= 1 && signal <= SIGNALS as i32
}

/// The numbers accepted by both `Signals` and `SignalSet`.
pub(crate) const fn asynchronous(signal: i32) -> bool {
    valid(signal)
        && !matches!(
            signal,
            SIGKILL | SIGSTOP | SIGILL | SIGTRAP | SIGBUS | SIGFPE | SIGSEGV | SIGSYS
        )
}

pub(crate) fn disposition(signal: i32) -> Result<Disposition> {
    // XNU rejects even a read-only sigaction for these fixed actions.
    if matches!(signal, SIGKILL | SIGSTOP) {
        return Ok(Disposition::Default);
    }
    let mut current = Action::new(SIG_DFL, 0);
    sigaction(signal, None, Some(&mut current))?;
    Ok(match current.handler {
        SIG_DFL => Disposition::Default,
        SIG_IGN => Disposition::Ignored,
        _ => Disposition::Handler,
    })
}

/// Takes the slot of `signal` for the caller, who must release it.
fn claim(signal: i32) -> Result<&'static Slot> {
    if !valid(signal) {
        return Err(ErrorKind::InvalidInput.into());
    }
    let slot = SLOTS.get(signal as usize).ok_or(ErrorKind::InvalidInput)?;
    loop {
        match slot.state.compare_exchange(FREE, OWNED, SeqCst, SeqCst) {
            Ok(_) => return Ok(slot),
            // The handler has it for the time of a few system calls.
            Err(HANDLER) => core::hint::spin_loop(),
            Err(_) => return Err(ErrorKind::ResourceBusy.into()),
        }
    }
}

/// The action that makes [`handler`] run.
fn handler_action() -> Action {
    // SA_RESTART: a system call the signal interrupts in code that knows
    // nothing of it is restarted, where the system can. SA_ONSTACK: on the
    // thread's alternate stack if it has one, as runtimes with small
    // stacks ask of every handler in the process.
    let mut action = Action::new(handler as *const () as usize, SA_RESTART | SA_ONSTACK);
    // Every signal is blocked while the handler runs: handlers do not pile
    // up on one stack, each with the frame the system saves the thread's
    // state in.
    action.mask = u32::MAX;
    action
}

/// Sets the disposition of `signal` to "ignore" or to its default.
pub(crate) fn set_disposition(signal: i32, ignore: bool) -> Result<()> {
    if matches!(signal, SIGKILL | SIGSTOP) {
        return Err(ErrorKind::InvalidInput.into());
    }
    let slot = claim(signal)?;
    let action = Action::new(if ignore { SIG_IGN } else { SIG_DFL }, 0);
    let result = (|| {
        let mut current = Action::new(SIG_DFL, 0);
        sigaction(signal, None, Some(&mut current))?;
        let caught = current.handler != SIG_DFL && current.handler != SIG_IGN;
        if caught && discards(signal, &action) {
            // Not in the place of a handler: ours discards the signal.
            // (One handler replaces another safely.)
            sigaction(signal, Some(&handler_action()), None)
        } else {
            sigaction(signal, Some(&action), None)
        }
    })();
    if result.is_ok() {
        // What the signal does from now on when nobody listens.
        // SAFETY: the slot is ours; nothing else accesses `previous`.
        unsafe { *slot.previous.get() = action };
    }
    slot.state.store(FREE, SeqCst);
    result
}

// <sys/signal.h>
pub(crate) const HANDLER_RESTART: usize = SA_RESTART as usize;
pub(crate) const HANDLER_ON_STACK: usize = SA_ONSTACK as usize;
pub(crate) const HANDLER_NO_DEFER: usize = 0x0010;
pub(crate) const HANDLER_RESET: usize = 0x0004;

/// # Safety
///
/// `handler` is an `extern "C" fn(i32)` that may run at any point of any thread.
pub(crate) unsafe fn set_handler(
    signal: i32,
    handler: usize,
    flags: usize,
    mask: Mask,
) -> Result<()> {
    if matches!(signal, SIGKILL | SIGSTOP) {
        return Err(ErrorKind::InvalidInput.into());
    }
    let slot = claim(signal)?;
    let action = Action {
        handler,
        flags: flags as c_int,
        mask,
    };
    let result = sigaction(signal, Some(&action), None);
    if result.is_ok() {
        // SAFETY: the slot is ours and nothing else accesses previous.
        unsafe { *slot.previous.get() = action };
    }
    slot.state.store(FREE, SeqCst);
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
        let action = handler_action();
        for &signal in signals {
            // What cannot be caught; and the faults of the thread itself,
            // which make no sense as notifications: returning from the
            // handler would run the faulting instruction again.
            if !asynchronous(signal) {
                return Err(ErrorKind::InvalidInput.into());
            }
            if this.contains(signal) {
                continue;
            }
            let slot = claim(signal)?;
            slot.pending.store(false, SeqCst);
            slot.wake.store(fd, SeqCst);
            this.set |= 1 << (signal - 1);
            let mut old = Action::new(SIG_DFL, 0);
            sigaction(signal, Some(&action), Some(&mut old))?;
            // The handler found in place is not what to go back to: it
            // was left there with no subscription (see the handler), and
            // the slot still has the action from before.
            if old.handler != action.handler {
                // SAFETY: the slot is ours; nothing else accesses
                // `previous`.
                unsafe { *slot.previous.get() = old };
            }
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

    /// Waits for the handlers that have set a flag of this set to have
    /// woken the descriptor too: an instant, unless the thread of one is
    /// not running, and then not for long.
    fn settle(&self) {
        for _ in 0..1000 {
            if self.slots().all(|(_, slot)| slot.waking.load(SeqCst) == 0) {
                return;
            }
            // SAFETY: no argument.
            unsafe { sched_yield() };
        }
    }

    pub(crate) fn try_next(&self) -> Option<i32> {
        if let Some(signal) = self.take() {
            return Some(signal);
        }
        // Nothing is pending: the descriptor must not stay readable. A
        // handler sets its flag, then wakes the descriptor. One that is
        // between the two had its flag taken by an earlier call, and its
        // wake-up is for nothing: it is waited for, so that the wake-up is
        // cleared with the others. One that starts after this wait sets
        // its flag after it too, and the last look below either finds the
        // flag, or leaves it set with its wake-up to come: in no case is
        // the descriptor left readable with nothing to take, nor a flag
        // set with nothing to wake for it.
        self.settle();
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
            // An action that amounts to ignoring the signal is not put
            // back: the handler stays, and discards the signal now that
            // nobody listens (see `discards`; the jump to `SIG_IGN` was
            // seen under load on x86_64 and arm64).
            if !discards(signal, previous)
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
            slot.state.store(FREE, SeqCst);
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
