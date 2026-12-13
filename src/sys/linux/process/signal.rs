//! Receiving signals on Linux and fullrust: `rt_sigaction` with the
//! kernel's own `struct sigaction`, and a handler that only records the
//! signal and wakes an `eventfd`.
//!
//! There is no libc to install the handler for us, and when there is one in
//! the process it is not told: it keeps no state about the dispositions of
//! the signals this module accepts.

use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::mem::ManuallyDrop;
use core::sync::atomic::Ordering::SeqCst;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU8, AtomicU32};
use core::time::Duration;

use crate::process::Wake;
use crate::process::unix::signals::Disposition;
use crate::sys::time::Timespec;
use crate::sys::{errno, syscall};
use crate::{AsHandle, BorrowedHandle, ErrorKind, OwnedHandle, Result};

// include/uapi/asm-generic/signal.h: the numbers are the same on the six
// architectures supported.
pub(crate) const HANGUP: i32 = 1;
pub(crate) const INTERRUPT: i32 = 2;
pub(crate) const TERMINATE: i32 = 15;
const SIGILL: i32 = 4;
const SIGTRAP: i32 = 5;
pub(crate) const SIGBUS: i32 = 7;
const SIGFPE: i32 = 8;
const SIGKILL: i32 = 9;
const SIGSEGV: i32 = 11;
const SIGSTOP: i32 = 19;
pub(crate) const SIGSYS: i32 = 31;
pub(crate) const SIGTSTP: i32 = 20;
pub(crate) const SIGURG: i32 = 23;
pub(crate) const SIGIO: i32 = 29;
/// The highest signal number (`_NSIG`).
pub(crate) const SIGNALS: usize = 64;

/// The first three real-time signals are not the program's: glibc keeps 32
/// and 33 (thread cancellation, `setuid` across threads), musl 32 to 34.
const LIBC_FIRST: i32 = 32;
const LIBC_LAST: i32 = 34;

const SIG_DFL: usize = 0;
const SIG_IGN: usize = 1;

// include/uapi/asm-generic/signal-defs.h, and the same values in
// arch/{x86,arm,arm64}/include/uapi/asm/signal.h.
const SA_SIGINFO: usize = 0x0000_0004;
#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "arm"))]
const SA_RESTORER: usize = 0x0400_0000;
const SA_ONSTACK: usize = 0x0800_0000;
const SA_RESTART: usize = 0x1000_0000;

/// The size of the kernel's `sigset_t`: 64 signals, on every architecture.
const SIGSET_SIZE: usize = 8;

pub(crate) type Mask = u64;
pub(crate) const BLOCK: usize = 0;
pub(crate) const UNBLOCK: usize = super::SIG_UNBLOCK;
pub(crate) const SETMASK: usize = 2;

pub(crate) fn mask(how: usize, set: Option<Mask>) -> Result<Mask> {
    let set = set.as_ref().map_or(core::ptr::null(), core::ptr::from_ref);
    let mut old: Mask = 0;
    // SAFETY: on the supported little-endian architectures a u64 is
    // the kernel's one or two native words. A null set only queries.
    unsafe { syscall!(RT_SIGPROCMASK, how, set, &raw mut old, SIGSET_SIZE)? };
    Ok(old)
}

pub(crate) fn pending() -> Result<Mask> {
    let mut set: Mask = 0;
    // SAFETY: space for the kernel's entire sigset_t.
    unsafe { syscall!(RT_SIGPENDING, &raw mut set, SIGSET_SIZE)? };
    Ok(set)
}

pub(crate) fn suspend(set: Mask) -> Result<()> {
    // SAFETY: set holds a kernel sigset_t.
    unsafe { syscall!(RT_SIGSUSPEND, &raw const set, SIGSET_SIZE) }.map(drop)
}

pub(crate) fn wait(set: Mask) -> Result<i32> {
    timed_wait(set, None)
}

pub(crate) fn timed_wait(set: Mask, timeout: Option<Duration>) -> Result<i32> {
    let ts = timeout.map(Timespec::from_duration);
    let timeout = ts.as_ref().map_or(core::ptr::null(), core::ptr::from_ref);
    // SAFETY: set holds a kernel sigset_t, the siginfo output is optional
    // and the timeout is null or points to a 64-bit kernel timespec.
    let signal = unsafe {
        #[cfg(target_pointer_width = "64")]
        {
            syscall!(RT_SIGTIMEDWAIT, &raw const set, 0, timeout, SIGSET_SIZE)?
        }
        #[cfg(target_pointer_width = "32")]
        {
            syscall!(
                RT_SIGTIMEDWAIT_TIME64,
                &raw const set,
                0,
                timeout,
                SIGSET_SIZE
            )?
        }
    };
    Ok(signal as i32)
}

pub(crate) fn raise_thread(signal: i32) -> Result<()> {
    // SAFETY: all arguments are numbers, targeting only the current thread.
    unsafe {
        let pid = syscall!(GETPID)?;
        let tid = syscall!(GETTID)?;
        syscall!(TGKILL, pid, tid, signal).map(drop)
    }
}

/// The kernel's `struct sigaction` (`include/linux/signal_types.h`), which
/// is not libc's: the handler, the flags as an `unsigned long`, the
/// restorer on the architectures that define `SA_RESTORER` (x86, arm,
/// arm64; not riscv), and last the mask, 64 bits in `unsigned long`s.
#[repr(C)]
#[derive(Clone, Copy)]
struct Action {
    handler: usize,
    flags: usize,
    #[cfg(not(any(target_arch = "riscv32", target_arch = "riscv64")))]
    restorer: usize,
    mask: [usize; SIGSET_SIZE / size_of::<usize>()],
}

impl Action {
    const fn new(handler: usize, flags: usize) -> Self {
        Self {
            handler,
            flags,
            #[cfg(not(any(target_arch = "riscv32", target_arch = "riscv64")))]
            restorer: 0,
            mask: [0; SIGSET_SIZE / size_of::<usize>()],
        }
    }
}

/// Where the kernel makes a handler return to: a call to `rt_sigreturn`,
/// which restores the context the signal interrupted from the frame the
/// kernel left on the stack. A libc provides it with `sigaction`; x86_64
/// has no other way, and on x86 and arm the kernel's own trampoline needs
/// a vDSO or an executable stack that a process need not have. arm64 and
/// riscv always use the trampoline of the vDSO: no restorer is given there.
///
/// The handler is installed with `SA_SIGINFO`, so that the frame is an
/// `rt` one on x86 and arm, where two kinds exist.
#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
unsafe extern "C" fn restorer() -> ! {
    core::arch::naked_asm!(
        "mov eax, {rt_sigreturn}",
        "syscall",
        "ud2",
        rt_sigreturn = const crate::sys::nr::RT_SIGRETURN,
    )
}

/// See the x86_64 version.
#[cfg(target_arch = "x86")]
#[unsafe(naked)]
unsafe extern "C" fn restorer() -> ! {
    // The handler's `ret` popped the return address: `esp` is where
    // `rt_sigreturn` expects it for an `rt` frame.
    core::arch::naked_asm!(
        "mov eax, {rt_sigreturn}",
        "int 0x80",
        "ud2",
        rt_sigreturn = const crate::sys::nr::RT_SIGRETURN,
    )
}

/// See the x86_64 version. The kernel enters it in the instruction set the
/// low bit of its address says, as for the handler.
#[cfg(target_arch = "arm")]
#[unsafe(naked)]
unsafe extern "C" fn restorer() -> ! {
    core::arch::naked_asm!(
        "mov r7, #{rt_sigreturn}",
        "svc 0",
        "udf #0",
        rt_sigreturn = const crate::sys::nr::RT_SIGRETURN,
    )
}

/// The action that makes [`handler`] run.
fn handler_action() -> Action {
    // SA_RESTART: a system call the signal interrupts in code that knows
    // nothing of it is restarted, where the kernel can. SA_ONSTACK: on the
    // thread's alternate stack if it has one, as runtimes with small
    // stacks ask of every handler in the process.
    #[allow(unused_mut)]
    let mut action = Action::new(
        handler as *const () as usize,
        SA_SIGINFO | SA_RESTART | SA_ONSTACK,
    );
    // Every signal is blocked while the handler runs: handlers do not
    // pile up on one stack, each with the frame the kernel saves the
    // thread's state in, which an alternate stack of the usual size holds
    // one or two of.
    action.mask = [usize::MAX; SIGSET_SIZE / size_of::<usize>()];
    #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "arm"))]
    {
        action.flags |= SA_RESTORER;
        action.restorer = restorer as *const () as usize;
    }
    action
}

/// `rt_sigaction`.
fn sigaction(signal: i32, new: Option<&Action>, old: Option<&mut Action>) -> Result<()> {
    let new = new.map_or(core::ptr::null(), core::ptr::from_ref);
    let old = old.map_or(core::ptr::null_mut(), core::ptr::from_mut);
    // SAFETY: each pointer is null or to a `struct sigaction` as the kernel
    // defines it, writable for `old`.
    unsafe { syscall!(RT_SIGACTION, signal, new, old, SIGSET_SIZE) }.map(drop)
}

/// What the process knows about one signal.
struct Slot {
    /// Who has the signal for itself: nobody ([`FREE`]), a `Signals` or a
    /// call that changes the disposition ([`OWNED`]), or for an instant
    /// the handler, when it finds itself installed with nobody listening
    /// ([`HANDLER`]).
    state: AtomicU8,
    /// The `eventfd` of the `Signals` that listens, or -1.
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

/// The signal handler. It runs on whichever thread the kernel chose, in
/// the middle of whatever that thread was doing, perhaps a thread that the
/// Rust runtime knows nothing about: it touches atomics and makes one
/// system call, and nothing else. No thread-local storage (the raw system
/// call does not set `errno`), no allocation, no lock, no panic.
unsafe extern "C" fn handler(signal: i32, _info: *mut c_void, _context: *mut c_void) {
    // Announced before the descriptor is read: whoever wants to close it
    // takes it away first, then waits for this count to drop to zero.
    ACTIVE.fetch_add(1, SeqCst);
    if let Some(slot) = SLOTS.get(signal as usize) {
        let fd = slot.wake.load(SeqCst);
        if fd >= 0 {
            slot.waking.fetch_add(1, SeqCst);
            slot.pending.store(true, SeqCst);
            let one: u64 = 1;
            // SAFETY: eight readable bytes, for a descriptor that stays
            // open while `ACTIVE` counts this thread. Adding to an
            // `eventfd` does not block; it can only fail when the count is
            // at its maximum, and the descriptor is then readable anyway.
            let _ = unsafe { syscall!(WRITE, fd, &raw const one, size_of::<u64>()) };
            slot.waking.fetch_sub(1, SeqCst);
        } else if slot
            .state
            .compare_exchange(FREE, HANDLER, SeqCst, SeqCst)
            .is_ok()
        {
            // Nobody listens and nobody is changing that: the handler is
            // an orphan. The subscription ended while other code had
            // put an action of its own in place, and that code has since
            // put back what it had found, this handler. Do now what the
            // end of the subscription could not: give the signal the
            // action it has without us, and send it again for that action
            // to take it. It is blocked until this handler returns.
            let mut current = Action::new(SIG_DFL, 0);
            if sigaction(signal, None, Some(&mut current)).is_ok()
                && current.handler == handler as *const () as usize
            {
                // SAFETY: `state` is held: nothing else accesses
                // `previous`. The calls are raw system calls, to this very
                // thread for the second.
                // Sent again only once this handler is out of the way:
                // it would otherwise receive the signal for ever.
                unsafe {
                    if sigaction(signal, Some(&*slot.previous.get()), None).is_ok()
                        && let (Ok(pid), Ok(tid)) = (syscall!(GETPID), syscall!(GETTID))
                    {
                        let _ = syscall!(TGKILL, pid, tid, signal);
                    }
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
            let _ = unsafe { syscall!(SCHED_YIELD) };
        } else {
            let _ = crate::sys::time::sleep(Duration::from_micros(100));
        }
    }
    false
}

/// A signal the program can use.
pub(crate) const fn valid(signal: i32) -> bool {
    signal >= 1 && signal <= SIGNALS as i32 && (signal < LIBC_FIRST || signal > LIBC_LAST)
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
            // The handler has it for the time of two system calls.
            Err(HANDLER) => core::hint::spin_loop(),
            Err(_) => return Err(ErrorKind::ResourceBusy.into()),
        }
    }
}

/// Sets the disposition of `signal` to "ignore" or to its default.
pub(crate) fn set_disposition(signal: i32, ignore: bool) -> Result<()> {
    let slot = claim(signal)?;
    let action = Action::new(if ignore { SIG_IGN } else { SIG_DFL }, 0);
    let result = sigaction(signal, Some(&action), None);
    if result.is_ok() {
        // What the signal does from now on when nobody listens, should
        // the handler be put back by code that had saved it.
        // SAFETY: the slot is ours; nothing else accesses `previous`.
        unsafe { *slot.previous.get() = action };
    }
    slot.state.store(FREE, SeqCst);
    result
}

// The flags `set_handler` takes, in include/uapi/asm-generic/signal-defs.h
// and the same in arch/{x86,arm,arm64}/include/uapi/asm/signal.h.
pub(crate) const HANDLER_RESTART: usize = SA_RESTART;
pub(crate) const HANDLER_ON_STACK: usize = SA_ONSTACK;
pub(crate) const HANDLER_NO_DEFER: usize = 0x4000_0000;
pub(crate) const HANDLER_RESET: usize = 0x8000_0000;

/// Installs `handler` for `signal`, with the `HANDLER_*` flags `flags` and
/// an additional mask.
///
/// # Safety
///
/// `handler` is an `extern "C" fn(i32)` that may run at any point of any
/// thread, as the caller of `process::unix::signals::set_signal_handler` vouches.
pub(crate) unsafe fn set_handler(
    signal: i32,
    handler: usize,
    flags: usize,
    mask: Mask,
) -> Result<()> {
    let slot = claim(signal)?;
    // SA_SIGINFO, for the `rt` frame that the restorer returns from on x86
    // and arm; the two arguments more are ignored by a handler of one, in
    // the C convention of the six architectures.
    let mut action = Action::new(handler, SA_SIGINFO | flags);
    action.mask = core::array::from_fn(|i| (mask >> (i * usize::BITS as usize)) as usize);
    #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "arm"))]
    {
        action.flags |= SA_RESTORER;
        action.restorer = restorer as *const () as usize;
    }
    let result = sigaction(signal, Some(&action), None);
    if result.is_ok() {
        // What the signal does when nobody listens, as for
        // `set_disposition`.
        // SAFETY: the slot is ours; nothing else accesses `previous`.
        unsafe { *slot.previous.get() = action };
    }
    slot.state.store(FREE, SeqCst);
    result
}

/// `struct pollfd`.
#[repr(C)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

const POLLIN: i16 = 1;

// The same on every architecture.
const EFD_CLOEXEC: usize = 0o2000000;
const EFD_NONBLOCK: usize = 0o4000;

pub(crate) struct Signals {
    /// The `eventfd` the handler adds to: readable when a signal of the
    /// set may be pending. Left open for ever in the unlikely case where a
    /// handler could still be about to write to it.
    wake: ManuallyDrop<OwnedHandle>,
    /// Bit `n - 1` for signal `n`.
    set: u64,
}

impl Signals {
    pub(crate) fn new(signals: &[i32]) -> Result<Self> {
        // SAFETY: no memory is involved.
        let fd = unsafe { syscall!(EVENTFD2, 0, EFD_CLOEXEC | EFD_NONBLOCK) }? as i32;
        // SAFETY: the descriptor was just created.
        let wake = ManuallyDrop::new(unsafe { OwnedHandle::from_raw(fd) });
        // Dropped on failure, which undoes what was done.
        let mut this = Self { wake, set: 0 };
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
            let _ = unsafe { syscall!(SCHED_YIELD) };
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
        let mut count: u64 = 0;
        // SAFETY: eight writable bytes; the descriptor does not block.
        let _ = unsafe { syscall!(READ, self.wake.as_raw(), &raw mut count, size_of::<u64>()) };
        self.take()
    }

    pub(crate) fn wait_once(&self, timeout: Option<Duration>) -> Result<Wake> {
        let mut fd = PollFd {
            fd: self.wake.as_raw(),
            events: POLLIN,
            revents: 0,
        };
        let timeout = timeout.map(Timespec::from_duration);
        let timeout = timeout
            .as_ref()
            .map_or(core::ptr::null(), core::ptr::from_ref);
        // SAFETY: one `pollfd` the kernel writes to, a `__kernel_timespec`
        // or null, and no signal mask.
        #[cfg(target_pointer_width = "32")]
        let result = unsafe { syscall!(PPOLL_TIME64, &raw mut fd, 1, timeout, 0, SIGSET_SIZE) };
        // SAFETY: as above; `timespec` has that layout on 64-bit
        // architectures.
        #[cfg(target_pointer_width = "64")]
        let result = unsafe { syscall!(PPOLL, &raw mut fd, 1, timeout, 0, SIGSET_SIZE) };
        match result {
            Ok(0) => Ok(Wake::TimedOut),
            Ok(_) => Ok(Wake::Ready),
            Err(error) if error.raw_os_error() == errno::EINTR => Ok(Wake::Interrupted),
            Err(error) => Err(error),
        }
    }

    pub(crate) fn handle(&self) -> BorrowedHandle<'_> {
        self.wake.as_handle()
    }
}

impl Drop for Signals {
    fn drop(&mut self) {
        let ours = handler as *const () as usize;
        for (signal, slot) in self.slots() {
            // The action that was there, unless other code has installed
            // its own since: that one is not ours to remove.
            let mut current = Action::new(SIG_DFL, 0);
            if sigaction(signal, None, Some(&mut current)).is_ok() && current.handler == ours {
                // SAFETY: the slot is ours; nothing else accesses
                // `previous`, which was written when the handler was
                // installed.
                let _ = sigaction(signal, Some(unsafe { &*slot.previous.get() }), None);
            }
            slot.wake.store(-1, SeqCst);
        }
        // A handler that read the descriptor before it was taken away is
        // counted in `ACTIVE`, and one that starts now does not see it:
        // once the count is zero nobody writes to it any more.
        if handlers_done() {
            // SAFETY: not used afterwards.
            unsafe { ManuallyDrop::drop(&mut self.wake) };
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
            .field("wake", &*self.wake)
            .field("set", &format_args!("{:#x}", self.set))
            .finish()
    }
}
