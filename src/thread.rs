//! The calling thread: its identity, its name, yielding the processor, and
//! how many processors there are to share.
//!
//! Everything portable here acts on the thread that calls it. What the
//! systems do differently is in the extension modules `linux`, `macos` and
//! `windows`, each present on its own system only: processor affinity
//! (Linux and Windows, in different shapes; macOS has none), how urgent a
//! thread is (a nice value, a quality of service class, a priority: three
//! scales with no meaning in common), how its disk requests queue against
//! the others (a class and a level, a policy, a hint and a background
//! mode: no more in common), where the stack of the thread is
//! (macOS and Windows; on Linux, which keeps no such record, the threads
//! oscall made and the first one), and creating threads.
//!
//! The processor time a thread has used is a clock:
//! [`Clock::ThreadCpu`](crate::time::Clock::ThreadCpu).
//!
//! # Creating threads
//!
//! There is no portable function for it, and the reason is Linux.
//!
//! A thread needs more than a stack: the *runtime* of the program keeps a
//! block of memory per thread (thread-local storage, and what it hangs
//! there: its allocator's caches, the identity of the thread, the state of
//! a panic), found through a register the thread is created with.
//!
//! - On **macOS** and **Windows** the runtime is the system's.
//!   `pthread_create` and `CreateThread` make threads that are complete,
//!   whoever calls them, and `std` adopts a thread it did not create the
//!   first time one asks it something. `macos::spawn` and `windows::spawn`
//!   are safe, and their threads may do anything.
//! - On **Linux** the kernel knows nothing of that block: `clone` makes a
//!   thread with a stack and no more, and the block is made by whatever
//!   runtime the program has: glibc, musl, or the `std` of fullrust, none
//!   of which offers to make one for a thread it did not create (fullrust
//!   exports nothing of the kind; a C library offers `pthread_create`
//!   itself). oscall calls no library on Linux: that is what lets it work
//!   under fullrust and in a program with no runtime at all, and a
//!   function that imported `pthread_create` where there is a C library
//!   would not exist where there is none, which is not a portable function
//!   either. What oscall can make there is `linux::spawn_raw`, an
//!   `unsafe` function whose thread may only run code that needs no
//!   runtime: no `std`, no allocation, no thread-local variable, no panic.
//!
//! A portable `spawn` would have to hold to the contract of the weakest of
//! the three, and would then be `linux::spawn_raw` under another name:
//! safe code could not call it and its thread could not allocate. A
//! program that wants threads everywhere uses `std::thread`, which is the
//! runtime's own way in; the functions here are for programs that have no
//! `std`, or that want what `std` does not offer.

use crate::sys;
use crate::{ErrorKind, Result};

#[cfg(any(windows, target_os = "macos"))]
pub(crate) mod spawn;

/// The identifier the system gives the calling thread.
///
/// It is unique among the threads that exist at the same time, in the whole
/// system on Linux, macOS and Windows; the system may give it to a new
/// thread once this one has exited. It is the number the system's own tools
/// show (`ps -L`, `/proc/<pid>/task/<tid>`, debuggers, Process Explorer).
///
/// Linux: `gettid`, which is the process id in the first thread of a
/// process. macOS: `pthread_threadid_np`. Windows: `GetCurrentThreadId`.
/// WebAssembly has one thread, and the identifier is always 1.
///
/// This is a system call on Linux: keep the result rather than asking in a
/// loop.
#[must_use]
pub fn id() -> u64 {
    sys::thread::id()
}

/// Offers the processor to another thread that is ready to run. Returns at
/// once if there is none.
///
/// This is a hint to the scheduler, and useful only for spinning a few
/// times before blocking: to wait for something, block on it
/// ([`sync::wait`](crate::sync::wait)).
///
/// Linux, macOS and WASI: `sched_yield`. Windows: `SwitchToThread`. Does
/// nothing on WebAssembly without WASI.
pub fn yield_now() {
    sys::thread::yield_now();
}

/// The number of threads that can run at the same time: the count of
/// logical processors available.
///
/// Linux: the processors the calling thread is allowed to run on
/// (`sched_getaffinity`), which accounts for `taskset` and for the CPU sets
/// of containers, but not for CPU-time quotas (cgroup `cpu.max`), which
/// `std::thread::available_parallelism` also reads. macOS: the processors
/// currently active (`sysctl hw.activecpu`). Windows: the active processors
/// of all processor groups (`GetActiveProcessorCount`), whatever the
/// affinity of the process. WebAssembly: 1.
///
/// The result is at least 1.
pub fn available_parallelism() -> Result<usize> {
    match sys::thread::available_parallelism()? {
        0 => Err(ErrorKind::Other.into()),
        count => Ok(count),
    }
}

/// Names the calling thread, for debuggers, profilers and the system's
/// process listings.
///
/// The systems keep names of different lengths: 15 bytes on Linux, 63 on
/// macOS, and oscall passes at most 255 on Windows. A longer name is cut to
/// the limit, at a character boundary. A name with a NUL character in it
/// fails with [`InvalidInput`](ErrorKind::InvalidInput).
///
/// Linux: `prctl(PR_SET_NAME)`; in the first thread of a process this also
/// changes the name of the process that `ps` and `top` show (`comm`).
/// macOS: `pthread_setname_np`. Windows: `SetThreadDescription`, which
/// Windows 10 has since version 1607; before that the call fails with
/// [`Unsupported`](ErrorKind::Unsupported).
///
/// Fails with [`Unsupported`](ErrorKind::Unsupported) on WebAssembly.
pub fn set_name(name: &str) -> Result<()> {
    if name.as_bytes().contains(&0) {
        return Err(ErrorKind::InvalidInput.into());
    }
    let end = name.floor_char_boundary(sys::thread::NAME_MAX);
    sys::thread::set_name(&name[..end])
}

/// Reads the name of the calling thread into `buf`, and returns it.
///
/// A thread that was never named has the name the system gave it: that of
/// the program on Linux, none (an empty string) on macOS and Windows.
///
/// If `buf` is too small for the name the call fails with
/// [`BufferTooSmall`](ErrorKind::BufferTooSmall); 64 bytes are enough on Linux
/// and macOS, and 256 for any name set through [`set_name`]. A name that
/// is not valid UTF-8, which only another library can have set, is returned
/// up to its first invalid byte.
///
/// Linux: `prctl(PR_GET_NAME)`. macOS: `pthread_getname_np`. Windows:
/// `GetThreadDescription`, with the same condition as [`set_name`].
///
/// Fails with [`Unsupported`](ErrorKind::Unsupported) on WebAssembly.
pub fn name(buf: &mut [u8]) -> Result<&str> {
    let len = sys::thread::name(buf)?;
    let bytes = buf.get(..len).ok_or(ErrorKind::Other)?;
    Ok(match core::str::from_utf8(bytes) {
        Ok(name) => name,
        Err(error) => {
            let valid = &bytes[..error.valid_up_to()];
            // SAFETY: `valid_up_to` bytes were just checked to be UTF-8.
            unsafe { core::str::from_utf8_unchecked(valid) }
        }
    })
}

/// What Linux alone offers for threads.
#[cfg(any(target_os = "linux", target_os = "fullrust"))]
pub mod linux {
    use crate::Result;
    use crate::sys;

    /// Reads the set of processors the calling thread may run on
    /// (`sched_getaffinity`).
    ///
    /// The set is a bit mask: processor `n` is bit `n % usize::BITS` of
    /// `mask[n / usize::BITS]`. The whole of `mask` is written, with zeros
    /// beyond the processors the system has.
    ///
    /// Fails with [`InvalidInput`](crate::ErrorKind::InvalidInput) if `mask`
    /// has fewer bits than the system has possible processors: 1024 bits
    /// (`[usize; 1024 / usize::BITS as usize]`) suit all but the largest
    /// machines, and 8192 any kernel.
    pub fn affinity(mask: &mut [usize]) -> Result<()> {
        sys::thread::affinity(mask)
    }

    /// Restricts the calling thread to the processors of `mask`
    /// (`sched_setaffinity`), in the layout [`affinity`] describes. The
    /// thread moves to one of them if it is running on another.
    ///
    /// Bits for processors the system does not have are ignored. Fails with
    /// [`InvalidInput`](crate::ErrorKind::InvalidInput) if the mask has none
    /// of the processors the thread is permitted (by its cgroup's CPU set,
    /// among others).
    ///
    /// Threads created afterwards by this one inherit the mask.
    pub fn set_affinity(mask: &[usize]) -> Result<()> {
        sys::thread::set_affinity(mask)
    }

    /// The nice value of the calling thread: from -20, which the scheduler
    /// favours most, to 19; 0 unless something changed it
    /// (`getpriority(PRIO_PROCESS, 0)`).
    ///
    /// Linux keeps the value per thread, where POSIX has one for the whole
    /// process: this is the calling thread's, which a thread it creates
    /// inherits.
    pub fn nice() -> Result<i32> {
        crate::process::getpriority(0)
    }

    /// Sets the nice value of the calling thread
    /// (`setpriority(PRIO_PROCESS, 0, nice)`). A value outside -20 to 19
    /// is brought to the nearest end.
    ///
    /// Any thread may raise its value. Lowering it, even back to what it
    /// was, takes `CAP_SYS_NICE` or a limit that allows it
    /// (`RLIMIT_NICE`); otherwise the call fails with
    /// [`PermissionDenied`](crate::ErrorKind::PermissionDenied).
    pub fn set_nice(nice: i32) -> Result<()> {
        crate::process::setpriority(0, nice)
    }

    /// A class of I/O priority (`IOPRIO_CLASS_*`): how the I/O scheduler
    /// of a disk weighs the requests of a thread against those of the
    /// others.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    #[non_exhaustive]
    pub enum IoClass {
        /// No class was chosen (`IOPRIO_CLASS_NONE`): the kernel derives
        /// one from how the thread is scheduled, real-time for a thread
        /// of a real-time policy and best-effort otherwise, at the level
        /// `(nice + 20) / 5`.
        None,
        /// Served before every other class, whatever else waits
        /// (`IOPRIO_CLASS_RT`): it can starve the rest of the system.
        RealTime,
        /// The class of ordinary work (`IOPRIO_CLASS_BE`).
        BestEffort,
        /// Served only when nothing else wants the disk
        /// (`IOPRIO_CLASS_IDLE`). It has no levels.
        Idle,
    }

    /// An I/O priority: a class and, within the real-time and best-effort
    /// classes, a level from 0, the highest, to 7.
    ///
    /// It is the 16-bit value of `ioprio_get` and `ioprio_set`, kept
    /// whole: the class in its three high bits, the level in its three low
    /// bits, and between them the hints newer kernels define
    /// (`IOPRIO_HINT_*`, Linux 6.6), which a value read from the kernel
    /// may carry and [`new`](Self::new) leaves at zero.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct IoPriority(u16);

    // include/uapi/linux/ioprio.h
    const IOPRIO_CLASS_SHIFT: u32 = 13;
    const IOPRIO_CLASS_MASK: u16 = 7;
    const IOPRIO_LEVEL_MASK: u16 = 7;
    const IOPRIO_WHO_PROCESS: u32 = 1;
    const IOPRIO_WHO_PGRP: u32 = 2;
    const IOPRIO_WHO_USER: u32 = 3;

    impl IoPriority {
        /// No class and no level: what a thread has until one is set, and
        /// what puts a thread back to it.
        pub const NONE: Self = Self(0);

        /// The idle class.
        pub const IDLE: Self = Self(3 << IOPRIO_CLASS_SHIFT);

        /// The priority of a class and a level (`IOPRIO_PRIO_VALUE`).
        ///
        /// Fails with [`InvalidInput`](crate::ErrorKind::InvalidInput) for
        /// a level above 7, which would not be a level but a hint, and for
        /// a level other than 0 with [`IoClass::None`], which the kernel
        /// refuses. The idle class takes any level and ignores it.
        pub fn new(class: IoClass, level: u8) -> Result<Self> {
            let class = match class {
                IoClass::None => 0,
                IoClass::RealTime => 1,
                IoClass::BestEffort => 2,
                IoClass::Idle => 3,
            };
            if level > 7 || (class == 0 && level != 0) {
                return Err(crate::ErrorKind::InvalidInput.into());
            }
            Ok(Self((class << IOPRIO_CLASS_SHIFT) | level as u16))
        }

        /// The priority of a value of the kernel's, as it is.
        #[inline]
        #[must_use]
        pub const fn from_raw(raw: u16) -> Self {
            Self(raw)
        }

        /// The value of the kernel's.
        #[inline]
        #[must_use]
        pub const fn raw(self) -> u16 {
            self.0
        }

        /// The class (`IOPRIO_PRIO_CLASS`), or `None` for one of the four
        /// numbers that name no class yet.
        #[must_use]
        pub const fn class(self) -> Option<IoClass> {
            match (self.0 >> IOPRIO_CLASS_SHIFT) & IOPRIO_CLASS_MASK {
                0 => Some(IoClass::None),
                1 => Some(IoClass::RealTime),
                2 => Some(IoClass::BestEffort),
                3 => Some(IoClass::Idle),
                _ => None,
            }
        }

        /// The level within the class (`IOPRIO_PRIO_LEVEL`): from 0, the
        /// highest, to 7. It means nothing in the idle class.
        #[inline]
        #[must_use]
        pub const fn level(self) -> u8 {
            (self.0 & IOPRIO_LEVEL_MASK) as u8
        }
    }

    /// Whose I/O priority is read or set: the `which` and `who` of
    /// `ioprio_get` and `ioprio_set`.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    #[non_exhaustive]
    pub enum IoPriorityOf {
        /// One thread, by its identifier ([`id`](crate::thread::id)); 0 is
        /// the calling thread (`IOPRIO_WHO_PROCESS`). The name the kernel
        /// gives it is misleading: the identifier of a process is that of
        /// its first thread, and names that thread alone.
        Thread(u32),
        /// Every thread of every process of a process group; 0 is the
        /// group of the caller (`IOPRIO_WHO_PGRP`).
        ProcessGroup(u32),
        /// Every thread whose real user is this one (`IOPRIO_WHO_USER`).
        /// 0 is the caller's own user and not the superuser, whom this
        /// cannot name from another account.
        User(u32),
    }

    impl IoPriorityOf {
        /// The calling thread.
        pub const CALLING_THREAD: Self = Self::Thread(0);

        const fn raw(self) -> (u32, u32) {
            match self {
                Self::Thread(id) => (IOPRIO_WHO_PROCESS, id),
                Self::ProcessGroup(id) => (IOPRIO_WHO_PGRP, id),
                Self::User(id) => (IOPRIO_WHO_USER, id),
            }
        }
    }

    /// Reads an I/O priority (`ioprio_get`).
    ///
    /// The kernel keeps the priority per thread, as it does the nice
    /// value: there is none for a process as a whole. For a process group
    /// or a user the answer is the highest priority among the threads
    /// named, where a thread with no class counts as best-effort at level
    /// 4 once there is more than one to compare.
    ///
    /// A thread that never had a priority set answers
    /// [`IoPriority::NONE`], whatever the kernel derives for it (see
    /// [`IoClass::None`]).
    ///
    /// # Errors
    ///
    /// [`NoSuchProcess`](crate::ErrorKind::NoSuchProcess) (`ESRCH`) if no
    /// thread matches.
    pub fn io_priority(of: IoPriorityOf) -> Result<IoPriority> {
        let (which, who) = of.raw();
        sys::thread::io_priority(which, who).map(IoPriority)
    }

    /// Sets an I/O priority (`ioprio_set`), of every thread `of` names.
    ///
    /// The priority is the thread's own, and a thread or a process it
    /// creates afterwards starts with it; the threads that exist keep
    /// theirs. It weighs on reads and on writes that go to the disk at
    /// once (direct or synchronous); what the kernel writes back later
    /// from the page cache is not always accounted to the thread that
    /// wrote. Only some I/O schedulers look at it: BFQ and mq-deadline do,
    /// `none` and Kyber do not.
    ///
    /// # Errors
    ///
    /// - [`PermissionDenied`](crate::ErrorKind::PermissionDenied) (`EPERM`)
    ///   for [`IoClass::RealTime`] without `CAP_SYS_ADMIN` or, since Linux
    ///   5.14, `CAP_SYS_NICE`; and for a thread of another user without
    ///   `CAP_SYS_NICE`. The best-effort class and, since Linux 2.6.25,
    ///   the idle class take no privilege.
    /// - [`InvalidInput`](crate::ErrorKind::InvalidInput) (`EINVAL`) for a
    ///   value the kernel does not accept: an unknown class, or
    ///   [`IoClass::None`] with a level.
    /// - [`NoSuchProcess`](crate::ErrorKind::NoSuchProcess) (`ESRCH`) if
    ///   no thread matches.
    pub fn set_io_priority(of: IoPriorityOf, priority: IoPriority) -> Result<()> {
        let (which, who) = of.raw();
        sys::thread::set_io_priority(which, who, priority.0)
    }

    /// The memory the calling thread's stack is in: from its lowest
    /// address to one past its highest, where it starts. The kernel keeps
    /// no such record; what oscall knows is:
    ///
    /// - For a thread of [`spawn_raw`], the stack it mapped for it,
    ///   recorded when it made it ([`RawThread::stack_bounds`]): no system
    ///   call, no lock, and so allowed in a signal handler.
    /// - For the first thread of the process, the mapping the kernel names
    ///   `[stack]` in `/proc/self/maps` (asked of
    ///   [`mem::linux::query`](crate::mem::linux::query)), which ends where
    ///   the stack starts; it goes down to the soft limit on the size of
    ///   the stack (`RLIMIT_STACK`), what the kernel lets it grow to, as
    ///   macOS says of its first thread. The stack may meet another mapping
    ///   before that (the kernel keeps a gap of `stack_guard_gap` pages,
    ///   256 by default, below it), and the limit may change: the kernel
    ///   reads it when the stack grows. With no limit, the bottom is what
    ///   is mapped now.
    ///
    /// The answer is about the stack the thread runs on: a signal handler
    /// on an alternate signal stack (`sigaltstack`) is not on either.
    ///
    /// # Errors
    ///
    /// [`Unsupported`](crate::ErrorKind::Unsupported) for any other
    /// thread: one of a C library or of `std`, whose stack the library
    /// knows (`pthread_getattr_np`), and a thread on another stack than
    /// its own. For the first thread, those of
    /// [`mem::linux::query`](crate::mem::linux::query): it needs `/proc`.
    pub fn stack_bounds() -> Result<core::ops::Range<usize>> {
        sys::thread::stack_bounds()
    }

    /// A thread created by [`spawn_raw`].
    ///
    /// Dropping it detaches the thread: it runs to its end on its own, and
    /// unmaps its stack as it leaves.
    pub struct RawThread(sys::thread::spawn::RawThread);

    impl RawThread {
        /// The identifier of the thread: what [`id`](crate::thread::id)
        /// returns in it, and what `clone` returned.
        #[inline]
        #[must_use]
        pub fn id(&self) -> u32 {
            self.0.id()
        }

        /// The stack of the thread: from its lowest address, above the
        /// guard page, to one past its highest, where it starts. What
        /// [`stack_bounds`] returns in the thread, of the size asked of
        /// [`spawn_raw`] and a little more (whole pages, and the room the
        /// thread needs to start and to end).
        #[inline]
        #[must_use]
        pub fn stack_bounds(&self) -> core::ops::Range<usize> {
            self.0.stack()
        }

        /// Whether the thread has ended, and no longer uses its stack: the
        /// kernel has cleared the word it was asked to clear
        /// (`CLONE_CHILD_CLEARTID`).
        #[inline]
        #[must_use]
        pub fn is_finished(&self) -> bool {
            self.0.is_finished()
        }

        /// Waits until the thread has ended (a `futex` wait on that word),
        /// and unmaps its stack.
        pub fn join(self) -> Result<()> {
            self.0.join()
        }

        /// Lets the thread run on its own, which dropping the value does
        /// too.
        #[inline]
        pub fn detach(self) {}
    }

    impl core::fmt::Debug for RawThread {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("RawThread").field("id", &self.id()).finish()
        }
    }

    /// Creates a thread with `clone`, on a stack of its own, that calls
    /// `f(arg)` and ends when `f` returns.
    ///
    /// The stack is a mapping of `stack_size` bytes rounded up to whole
    /// pages, with a page below it that nothing may touch: a stack that
    /// overflows ends the process with `SIGSEGV`. The thread shares
    /// everything with its creator, as any thread does (`CLONE_VM | CLONE_FS
    /// | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | CLONE_SYSVSEM`), and
    /// starts with every signal blocked. `f` may unblock signals; once it
    /// returns, every signal is blocked again until the thread is gone.
    ///
    /// **No runtime knows this thread** (see [the module](crate::thread)).
    /// It has no thread-local storage of its own: the register that points
    /// to it has the value it had in the creator, so that what reads
    /// thread-local storage finds the *creator's*, at the same time as the
    /// creator. The thread is not in the C library's list either: what a
    /// library does to every thread (`setuid`, which tells each of them;
    /// cancellation) does not reach it.
    ///
    /// # Safety
    ///
    /// From the call of `f` to its return, the thread must run nothing
    /// that depends on the runtime of the program. That is:
    ///
    /// - nothing of `std`, which keeps the current thread, the state of
    ///   panics and its output capture in thread-local storage;
    /// - no thread-local variable (`thread_local!`, `#[thread_local]`,
    ///   C's `errno`), and no function of a C library;
    /// - no use of the global allocator, unless the program has given
    ///   itself one that keeps nothing per thread: the system's keep
    ///   caches there, and the `std` of fullrust a whole heap;
    /// - no panic, and so nothing that unwinds out of `f`.
    ///
    /// What it may run: `core`, atomics, and the Linux backend of oscall,
    /// which makes system calls and keeps nothing per thread. `arg` is the
    /// function's business; if it is the address of something, that thing
    /// must stay valid for as long as the thread uses it, and be safe to
    /// use from another thread.
    pub unsafe fn spawn_raw(stack_size: usize, f: fn(usize), arg: usize) -> Result<RawThread> {
        // SAFETY: the caller's contract.
        unsafe { sys::thread::spawn::spawn_raw(stack_size, f, arg) }.map(RawThread)
    }
}

/// What macOS alone offers for threads.
#[cfg(target_os = "macos")]
pub mod macos {
    use core::ops::Range;

    use crate::sys;
    use crate::{ErrorKind, Result};

    pub use super::spawn::{Builder, Thread, spawn_fn};
    #[cfg(feature = "alloc")]
    pub use super::spawn::{JoinHandle, spawn};

    /// The memory the calling thread's stack is in: from its lowest
    /// address to one past its highest, where it starts
    /// (`pthread_get_stackaddr_np`, `pthread_get_stacksize_np`).
    ///
    /// For the first thread of a process the size is the limit the stack
    /// may grow to, not what is mapped.
    #[must_use]
    pub fn stack_bounds() -> Range<usize> {
        sys::thread::stack_bounds()
    }

    /// A quality of service class: how the system weighs the work of a
    /// thread against the rest, in processor time, in which cores run it,
    /// in timer accuracy and in I/O priority. From the most urgent to the
    /// least.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    #[non_exhaustive]
    pub enum Qos {
        /// Work the user is waiting for at this instant: drawing, input
        /// (`QOS_CLASS_USER_INTERACTIVE`).
        UserInteractive,
        /// Work the user asked for and waits to see done
        /// (`QOS_CLASS_USER_INITIATED`).
        UserInitiated,
        /// What a thread has when nothing was said (`QOS_CLASS_DEFAULT`).
        Default,
        /// Work the user does not follow closely: a long computation, a
        /// download (`QOS_CLASS_UTILITY`).
        Utility,
        /// Work the user does not see: indexing, backups
        /// (`QOS_CLASS_BACKGROUND`). On Apple silicon it runs on the
        /// efficiency cores only.
        Background,
    }

    // sys/qos.h
    const CLASSES: [(Qos, u32); 5] = [
        (Qos::UserInteractive, 0x21),
        (Qos::UserInitiated, 0x19),
        (Qos::Default, 0x15),
        (Qos::Utility, 0x11),
        (Qos::Background, 0x09),
    ];

    /// The quality of service class of the calling thread
    /// (`qos_class_self`), or `None` when it has none: a thread created
    /// without one that never chose, or one whose scheduling was set by
    /// other means.
    #[must_use]
    pub fn qos() -> Option<Qos> {
        let raw = sys::thread::qos();
        CLASSES
            .iter()
            .find(|(_, value)| *value == raw)
            .map(|(class, _)| *class)
    }

    /// Sets the quality of service class of the calling thread
    /// (`pthread_set_qos_class_self_np`).
    ///
    /// Fails with [`PermissionDenied`](ErrorKind::PermissionDenied) for a
    /// thread whose scheduling policy or priority was set through the
    /// `pthread` scheduling functions, which takes it out of the classes
    /// for good.
    pub fn set_qos(class: Qos) -> Result<()> {
        let raw = CLASSES
            .iter()
            .find(|(candidate, _)| *candidate == class)
            .map(|(_, value)| *value)
            .ok_or(ErrorKind::InvalidInput)?;
        sys::thread::set_qos(raw)
    }
    /// A disk I/O policy (`IOPOL_*`): how the system treats the disk
    /// requests of a thread or of a process when others compete for the
    /// same disk. A lower policy is not served more slowly on an idle
    /// disk: its requests are delayed while requests of a higher policy
    /// are, or have just been, in progress.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    #[non_exhaustive]
    pub enum IoPolicy {
        /// No policy in particular (`IOPOL_DEFAULT`), which the system
        /// takes as [`Important`](Self::Important).
        Default,
        /// Never delayed (`IOPOL_IMPORTANT`): what a process and its
        /// threads have unless told otherwise. The system keeps no
        /// difference from [`Default`](Self::Default): a thread or a
        /// process set to this one reads `Default`.
        Important,
        /// Ordinary work, which may be delayed a little behind important
        /// requests (`IOPOL_STANDARD`).
        Standard,
        /// Work the user does not wait for, delayed behind the two above
        /// (`IOPOL_UTILITY`).
        Utility,
        /// Background work, delayed behind everything else
        /// (`IOPOL_THROTTLE`).
        Throttle,
        /// As important, and its requests delay nobody else's: for what
        /// does I/O on behalf of others, a disk image or a filesystem in
        /// user space (`IOPOL_PASSIVE`).
        Passive,
    }

    // sys/resource.h
    const POLICIES: [(IoPolicy, i32); 6] = [
        (IoPolicy::Default, 0),
        (IoPolicy::Important, 1),
        (IoPolicy::Passive, 2),
        (IoPolicy::Throttle, 3),
        (IoPolicy::Utility, 4),
        (IoPolicy::Standard, 5),
    ];

    /// What an I/O policy is that of (`IOPOL_SCOPE_*`).
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    #[non_exhaustive]
    pub enum IoPolicyScope {
        /// The calling process, and so each of its threads, next to the
        /// thread's own policy (`IOPOL_SCOPE_PROCESS`).
        Process,
        /// The calling thread (`IOPOL_SCOPE_THREAD`).
        Thread,
    }

    impl IoPolicyScope {
        const fn raw(self) -> i32 {
            match self {
                Self::Process => 0,
                Self::Thread => 1,
            }
        }
    }

    /// The disk I/O policy of the calling process or of the calling
    /// thread (`getiopolicy_np` with `IOPOL_TYPE_DISK`).
    ///
    /// The two are kept apart: the policy of a thread is what was set for
    /// the thread, and does not tell that of its process.
    ///
    /// Fails with [`ErrorKind::Other`] for a policy this enumeration has
    /// no name for.
    pub fn io_policy(scope: IoPolicyScope) -> Result<IoPolicy> {
        let raw = sys::thread::io_policy(scope.raw())?;
        POLICIES
            .iter()
            .find(|(_, value)| *value == raw)
            .map(|(policy, _)| *policy)
            .ok_or_else(|| ErrorKind::Other.into())
    }

    /// Sets the disk I/O policy of the calling process or of the calling
    /// thread (`setiopolicy_np` with `IOPOL_TYPE_DISK`). No privilege is
    /// needed, to lower it or to raise it.
    ///
    /// A quality of service class carries an I/O policy of its own, and
    /// the system does not let a thread have both: for a thread that was
    /// given a class ([`set_qos`]), the thread scope fails with
    /// [`InvalidInput`](ErrorKind::InvalidInput).
    pub fn set_io_policy(scope: IoPolicyScope, policy: IoPolicy) -> Result<()> {
        let raw = POLICIES
            .iter()
            .find(|(candidate, _)| *candidate == policy)
            .map(|(_, value)| *value)
            .ok_or(ErrorKind::InvalidInput)?;
        sys::thread::set_io_policy(scope.raw(), raw)
    }

    /// Tells whether the calling thread is in the background state
    /// [`set_background`] puts a thread in: `getpriority` with
    /// `PRIO_DARWIN_THREAD`.
    ///
    /// It is the state of the thread alone: that of its process
    /// (`process::macos::background`) is another, and neither tells the
    /// other. A thread of the [`Qos::Background`] class is not in it
    /// either.
    pub fn background() -> Result<bool> {
        sys::thread::background()
    }

    /// Puts the calling thread in the background state, or takes it out
    /// of it: `setpriority` with `PRIO_DARWIN_THREAD`, and
    /// `PRIO_DARWIN_BG` or 0. No privilege is needed, and the system has
    /// no form of it for another thread.
    ///
    /// A thread in the background state is scheduled at the lowest
    /// priority, has its disk I/O throttled, and its network I/O
    /// throttled on the sockets it opens from then on. The rest of the
    /// process is not touched; `process::macos::set_background` does the
    /// same to all of it.
    ///
    /// **It can remove the quality of service class of the thread.** The
    /// system does not let a thread have both a class and this state: for
    /// a thread that has a class ([`set_qos`], or the one it was created
    /// with), either call, entering or leaving, takes the class away and
    /// succeeds.
    ///
    /// # Errors
    ///
    /// [`PermissionDenied`](ErrorKind::PermissionDenied) for a thread of
    /// a dispatch work queue, and for one whose scheduling policy or
    /// priority was set through the `pthread` scheduling functions.
    pub fn set_background(background: bool) -> Result<()> {
        sys::thread::set_background(background)
    }
}

/// What Windows alone offers for threads.
#[cfg(windows)]
pub mod windows {
    use crate::Result;
    use crate::sys;

    /// Reads the set of processors the calling thread may run on, within
    /// its processor group (`GetThreadGroupAffinity`): processor `n` of the
    /// group is bit `n`.
    ///
    /// A group has at most 64 processors (32 on 32-bit Windows); systems
    /// with more have several groups, and a thread runs in one.
    pub fn affinity() -> Result<usize> {
        sys::thread::affinity()
    }

    /// Restricts the calling thread to the processors of `mask`, within its
    /// processor group (`SetThreadAffinityMask`), in the layout
    /// [`affinity`] describes.
    ///
    /// Fails with [`InvalidInput`](crate::ErrorKind::InvalidInput) if the
    /// mask is empty or has a processor that the process may not use.
    pub fn set_affinity(mask: usize) -> Result<()> {
        sys::thread::set_affinity(mask)
    }

    pub use super::spawn::{Builder, Thread, spawn_fn};
    #[cfg(feature = "alloc")]
    pub use super::spawn::{JoinHandle, spawn};

    /// The memory reserved for the calling thread's stack: from its lowest
    /// address to one past its highest, where it starts
    /// (`GetCurrentThreadStackLimits`). Only the upper part of it is
    /// committed, and the system commits more as the stack grows.
    #[must_use]
    pub fn stack_bounds() -> core::ops::Range<usize> {
        sys::thread::stack_bounds()
    }

    /// The priority of the calling thread within the priority class of its
    /// process (`GetThreadPriority`): 0 is normal, and the values the
    /// system has names for are -2 (lowest), -1, 1, 2 (highest), -15
    /// (idle) and 15 (time critical).
    pub fn priority() -> Result<i32> {
        sys::thread::priority()
    }

    /// Sets the priority of the calling thread within the priority class
    /// of its process (`SetThreadPriority`), to one of the values
    /// [`priority`] lists. Any thread may set any of them for itself.
    ///
    /// Fails with [`InvalidInput`](crate::ErrorKind::InvalidInput) for
    /// another value.
    pub fn set_priority(priority: i32) -> Result<()> {
        sys::thread::set_priority(priority)
    }

    /// Puts the calling thread in background mode
    /// (`SetThreadPriority` with `THREAD_MODE_BACKGROUND_BEGIN`), or takes
    /// it out of it (`THREAD_MODE_BACKGROUND_END`): for work that must not
    /// get in the way of what the user does.
    ///
    /// In background mode the system lowers the priorities the thread is
    /// given resources with: its I/O priority, which becomes
    /// [`IoPriority::VeryLow`], and the priority of the memory it touches,
    /// so that its pages are the first to leave when memory is short.
    /// Leaving the mode puts back what the thread had when it entered.
    ///
    /// A thread can only do this to itself.
    ///
    /// # Errors
    ///
    /// The system counts nothing: entering the mode twice fails with
    /// `ERROR_THREAD_MODE_ALREADY_BACKGROUND` (400), and leaving it when
    /// not in it with `ERROR_THREAD_MODE_NOT_BACKGROUND` (401).
    pub fn set_background(background: bool) -> Result<()> {
        sys::thread::set_background(background)
    }

    /// An I/O priority (`IO_PRIORITY_HINT`): how the requests of a thread,
    /// or those made through a file handle, queue against the others.
    /// From the lowest to the highest.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    #[non_exhaustive]
    pub enum IoPriority {
        /// Background work (`IoPriorityVeryLow`): what a thread in
        /// background mode has, and what the system's own indexing and
        /// defragmenting use.
        VeryLow,
        /// Below normal (`IoPriorityLow`).
        Low,
        /// What everything has unless told otherwise (`IoPriorityNormal`).
        Normal,
        /// Above normal (`IoPriorityHigh`), which takes the privilege to
        /// raise base priorities (`SeIncreaseBasePriorityPrivilege`).
        High,
        /// The memory manager's own (`IoPriorityCritical`), which no
        /// program can ask for.
        Critical,
    }

    impl IoPriority {
        pub(crate) const fn from_raw(raw: u32) -> Option<Self> {
            Some(match raw {
                0 => Self::VeryLow,
                1 => Self::Low,
                2 => Self::Normal,
                3 => Self::High,
                4 => Self::Critical,
                _ => return None,
            })
        }

        pub(crate) const fn raw(self) -> u32 {
            match self {
                Self::VeryLow => 0,
                Self::Low => 1,
                Self::Normal => 2,
                Self::High => 3,
                Self::Critical => 4,
            }
        }
    }

    /// The I/O priority of the calling thread (`NtQueryInformationThread`
    /// with `ThreadIoPriority`): [`IoPriority::Normal`] unless something
    /// changed it, [`set_io_priority`] or [`set_background`], or the
    /// process was started with less: the threads of a process that a
    /// service runs below the normal priority class were seen to read
    /// [`IoPriority::Low`] from the start.
    ///
    /// Fails with [`ErrorKind::Other`](crate::ErrorKind::Other) for a
    /// priority this enumeration has no name for.
    pub fn io_priority() -> Result<IoPriority> {
        IoPriority::from_raw(sys::thread::io_priority()?)
            .ok_or_else(|| crate::ErrorKind::Other.into())
    }

    /// Sets the I/O priority of the calling thread alone, leaving its
    /// scheduling and memory priorities as they are
    /// (`NtSetInformationThread` with `ThreadIoPriority`). Win32 has no
    /// function for it: [`set_background`] is the one it offers, and it
    /// lowers the three together.
    ///
    /// # Errors
    ///
    /// Any thread may choose among very low, low and normal.
    /// [`IoPriority::High`] fails without the privilege it names, and
    /// [`IoPriority::Critical`] always.
    pub fn set_io_priority(priority: IoPriority) -> Result<()> {
        sys::thread::set_io_priority(priority.raw())
    }
}
