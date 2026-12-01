//! Tracing another thread: `ptrace`.
//!
//! A *tracer* stops a thread (the *tracee*) at the events it asked for,
//! looks at its registers and its memory while it is stopped, changes
//! them, and lets it go on. This is what a debugger, a system call tracer
//! and some sandboxes are made of. The functions here are the requests of
//! the one `ptrace` system call, each with the arguments it takes; what
//! they mean is the kernel's (`ptrace(2)`), which this module does not
//! hide: it is thin.
//!
//! # Becoming a tracer
//!
//! - Of a child, from its first instruction:
//!   [`ConfineExt::trace_me`](super::ConfineExt::trace_me). The program
//!   stops as it starts, with `SIGTRAP` ([`Stop::Signal`]), and waits for
//!   the caller.
//! - Of a thread that runs: [`seize`], which does not stop it
//!   ([`interrupt`] does), or the older [`attach`], which sends it
//!   `SIGSTOP`. The system may forbid it: see [`seize`].
//!
//! # The loop
//!
//! A tracer waits for its tracee to stop ([`wait`](super::wait), with
//! [`WaitFlags::STOPPED`](super::WaitFlags::STOPPED) and
//! [`ALL_CHILDREN`](super::WaitFlags::ALL_CHILDREN)), which gives a
//! [`Stop`]; while the tracee is stopped it reads and writes
//! ([`registers`], [`peek`], [`syscall_info`]...); then it restarts it:
//! [`cont`] until the next event, [`syscall`] until the next system call
//! as well, [`single_step`] for one instruction. Each takes the signal to
//! deliver to the tracee as it restarts: 0 for none, or the one a
//! [`Stop::Signal`] reported, which is otherwise swallowed.
//!
//! ```no_run
//! # #[cfg(all(feature = "alloc", any(target_os = "linux", target_os = "fullrust")))] {
//! use oscall::process::Command;
//! use oscall::process::linux::ptrace::{self, Options, Stop, SyscallStop};
//! use oscall::process::linux::{self, ConfineExt as _, WaitEvent, WaitFlags, WaitFor};
//!
//! // Prints the system calls of a program.
//! let child = Command::new("/bin/true").trace_me().spawn()?;
//! let pid = child.id();
//! let flags = WaitFlags::EXITED | WaitFlags::STOPPED | WaitFlags::ALL_CHILDREN;
//! let mut first = true;
//! while let Some(waited) = linux::wait(WaitFor::Process(pid), flags)? {
//!     let signal = match waited.event {
//!         WaitEvent::Trapped(Stop::Signal(_)) if first => {
//!             // The stop of a program that starts.
//!             first = false;
//!             ptrace::set_options(pid, Options::TRACE_SYSGOOD | Options::EXIT_KILL)?;
//!             0
//!         }
//!         WaitEvent::Trapped(Stop::Syscall) => {
//!             if let SyscallStop::Entry { number, .. } = ptrace::syscall_info(pid)?.stop {
//!                 println!("{number}");
//!             }
//!             0
//!         }
//!         WaitEvent::Trapped(Stop::Signal(signal)) => signal,
//!         WaitEvent::Trapped(_) => 0,
//!         // It ended.
//!         _ => break,
//!     };
//!     ptrace::syscall(pid, signal)?;
//! }
//! # }
//! # Ok::<(), oscall::Error>(())
//! ```
//!
//! # A thread traces a thread
//!
//! The tracee is one thread, named by its thread identifier (that of a
//! process is its first thread's), and the tracer is the **thread** that
//! attached, or that spawned the child: a request made by another thread
//! of the same process fails with
//! [`NoSuchProcess`](crate::ErrorKind::NoSuchProcess), as does a request
//! that needs the tracee stopped when it is not. Waiting is not so
//! strict: any thread of the tracer's process may wait for the tracee.
//!
//! A tracee that is not a child of its tracer is waited for like one, and
//! goes back to its parent when the tracer [`detach`]es or ends. A tracer
//! that ends leaves its tracees running, unless [`Options::EXIT_KILL`].
//!
//! # With a system call filter
//!
//! A [`seccomp`](super::seccomp) filter that answers
//! [`Action::Trace`](super::seccomp::Action::Trace) stops the thread
//! before the call for a tracer that asked for it
//! ([`Options::TRACE_SECCOMP`]): [`Stop::Seccomp`], with the number the
//! filter gave as [`event_message`]. The tracer may change the call (its
//! number and arguments are registers), skip it, or let it be. Without a
//! tracer that asked, the call fails with `ENOSYS`.
//!
//! # What is needed of the system
//!
//! `ptrace` is in every kernel. qemu-user has none of it
//! ([`Unsupported`](crate::ErrorKind::Unsupported)), and the default
//! system call filter of an older container runtime refuses it
//! ([`PermissionDenied`](crate::ErrorKind::PermissionDenied)). What may
//! be traced is restricted by the system: see [`seize`].

use crate::{Result, sys};

crate::macros::flags! {
    /// What a tracer asks of its tracee: the `PTRACE_O_*` options of
    /// [`seize`] and [`set_options`].
    pub struct Options: u32 {
        /// A stop at a system call reports as [`Stop::Syscall`], and not
        /// as a `SIGTRAP` no different from the signal
        /// (`PTRACE_O_TRACESYSGOOD`).
        const TRACE_SYSGOOD = 1;
        /// Stops the tracee when it has created a process by `fork` (a
        /// `clone` whose exit signal is `SIGCHLD`), and traces that
        /// process too: [`Stop::Fork`], with its identifier as
        /// [`event_message`] (`PTRACE_O_TRACEFORK`).
        const TRACE_FORK = 1 << 1;
        /// The same for `vfork` (`CLONE_VFORK`): [`Stop::Vfork`]
        /// (`PTRACE_O_TRACEVFORK`).
        const TRACE_VFORK = 1 << 2;
        /// The same for every other `clone`, a new thread among them:
        /// [`Stop::Clone`] (`PTRACE_O_TRACECLONE`).
        const TRACE_CLONE = 1 << 3;
        /// Stops the tracee when it has run a program, before the first
        /// instruction of it: [`Stop::Exec`], instead of the `SIGTRAP` it
        /// is otherwise sent (`PTRACE_O_TRACEEXEC`).
        const TRACE_EXEC = 1 << 4;
        /// Stops the tracee when the child it created by `vfork` has let
        /// it go: [`Stop::VforkDone`] (`PTRACE_O_TRACEVFORKDONE`).
        const TRACE_VFORK_DONE = 1 << 5;
        /// Stops the tracee as it ends, while its registers can still be
        /// read: [`Stop::Exit`], with its exit status as
        /// [`event_message`] (`PTRACE_O_TRACEEXIT`).
        const TRACE_EXIT = 1 << 6;
        /// Stops the tracee when its system call filter answers
        /// [`Action::Trace`](super::seccomp::Action::Trace):
        /// [`Stop::Seccomp`] (`PTRACE_O_TRACESECCOMP`).
        const TRACE_SECCOMP = 1 << 7;
        /// Kills the tracee (`SIGKILL`) when the tracer ends
        /// (`PTRACE_O_EXITKILL`): for a sandbox, whose tracee must not
        /// outlive what watches it.
        const EXIT_KILL = 1 << 20;
        /// Suspends the system call filters of the tracee while it is
        /// traced (`PTRACE_O_SUSPEND_SECCOMP`). It takes `CAP_SYS_ADMIN`,
        /// a tracer without a filter of its own, and a kernel built for
        /// checkpoints (`CONFIG_CHECKPOINT_RESTORE`).
        const SUSPEND_SECCOMP = 1 << 21;
    }
}

/// Why a traced thread stopped: what the status of a wait says of it
/// ([`WaitEvent::Trapped`](super::WaitEvent::Trapped)).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Stop {
    /// A signal is about to be delivered to the tracee, this one. The
    /// tracer decides: restarting with the signal delivers it, with 0 or
    /// another delivers nothing or that other.
    ///
    /// A stop at a system call looks the same, with `SIGTRAP` (5), unless
    /// [`Options::TRACE_SYSGOOD`]; so do the `SIGTRAP` a program is sent
    /// when it starts under [`trace_me`] without
    /// [`Options::TRACE_EXEC`], and the stop after a [`single_step`].
    Signal(i32),
    /// The tracee enters or leaves a system call, restarted by
    /// [`syscall`] under [`Options::TRACE_SYSGOOD`]. [`syscall_info`]
    /// says which of the two.
    Syscall,
    /// The tracee created a process by `fork` ([`Options::TRACE_FORK`]).
    Fork,
    /// The tracee created a process by `vfork`
    /// ([`Options::TRACE_VFORK`]).
    Vfork,
    /// The tracee created a thread, or a process by another kind of
    /// `clone` ([`Options::TRACE_CLONE`]).
    Clone,
    /// The tracee has run a program ([`Options::TRACE_EXEC`]). When
    /// another thread than the first did, [`event_message`] is the
    /// identifier that thread had: it now has the first's.
    Exec,
    /// The child the tracee created by `vfork` has let it go
    /// ([`Options::TRACE_VFORK_DONE`]).
    VforkDone,
    /// The tracee is ending ([`Options::TRACE_EXIT`]).
    Exit,
    /// The system call filter of the tracee handed a call to the tracer
    /// ([`Options::TRACE_SECCOMP`]).
    Seccomp,
    /// The tracee stopped because its tracer asked ([`interrupt`]), or,
    /// for a thread that was [`seize`]d, because it was created by a
    /// traced thread: nothing happened to it.
    Interrupted,
    /// The tracee, which was [`seize`]d, is stopped with its process by
    /// this stop signal (`SIGSTOP`, `SIGTSTP`...): a *group-stop*.
    /// [`listen`] leaves it stopped, as the signal meant it to be, and
    /// goes on reporting events.
    GroupStop(i32),
    /// A status this list has no name for: the number as the kernel
    /// gave it.
    Unknown(i32),
}

impl Stop {
    /// What the status of a traced thread that stopped means: the
    /// `si_status` of a `waitid`, or the high bits (`status >> 8`) of
    /// what the older `wait4` writes.
    pub const fn from_status(status: i32) -> Self {
        sys::process::ptrace::stop_from(status)
    }
}

/// The general registers of a thread of the target architecture: what
/// [`registers`] reads (the `NT_PRSTATUS` register set, the kernel's
/// `struct user_regs_struct`).
#[cfg(target_arch = "x86_64")]
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[allow(missing_docs)]
pub struct Registers {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub rbp: u64,
    pub rbx: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    /// The result of a system call, once it returned.
    pub rax: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    /// The number of the system call the thread is in, or -1.
    pub orig_rax: u64,
    pub rip: u64,
    pub cs: u64,
    pub eflags: u64,
    pub rsp: u64,
    pub ss: u64,
    pub fs_base: u64,
    pub gs_base: u64,
    pub ds: u64,
    pub es: u64,
    pub fs: u64,
    pub gs: u64,
}

/// The general registers of a thread of the target architecture: what
/// [`registers`] reads (the `NT_PRSTATUS` register set, the kernel's
/// `struct user_regs_struct`).
#[cfg(target_arch = "x86")]
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[allow(missing_docs)]
pub struct Registers {
    pub ebx: u32,
    pub ecx: u32,
    pub edx: u32,
    pub esi: u32,
    pub edi: u32,
    pub ebp: u32,
    /// The result of a system call, once it returned.
    pub eax: u32,
    pub xds: u32,
    pub xes: u32,
    pub xfs: u32,
    pub xgs: u32,
    /// The number of the system call the thread is in, or -1.
    pub orig_eax: u32,
    pub eip: u32,
    pub xcs: u32,
    pub eflags: u32,
    pub esp: u32,
    pub xss: u32,
}

/// The general registers of a thread of the target architecture: what
/// [`registers`] reads (the `NT_PRSTATUS` register set, the kernel's
/// `struct user_pt_regs`).
#[cfg(target_arch = "aarch64")]
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Registers {
    /// `x0` to `x30`. The number of a system call is in `x8`, its
    /// arguments and its result in `x0` and after.
    pub regs: [u64; 31],
    /// The stack pointer.
    pub sp: u64,
    /// The address of the next instruction.
    pub pc: u64,
    /// The state of the processor: the condition flags, among others.
    pub pstate: u64,
}

/// The general registers of a thread of the target architecture: what
/// [`registers`] reads (the `NT_PRSTATUS` register set, the kernel's
/// `struct pt_regs`).
#[cfg(target_arch = "arm")]
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Registers {
    /// `r0` to `r15`: the stack pointer is `r13`, the address of the next
    /// instruction `r15`. The number of a system call is in `r7`.
    pub r: [u32; 16],
    /// The state of the processor: the condition flags, and whether the
    /// instructions are Thumb ones.
    pub cpsr: u32,
    /// What `r0` held when the thread entered the system call it is in.
    pub orig_r0: u32,
}

/// The general registers of a thread of the target architecture: what
/// [`registers`] reads (the `NT_PRSTATUS` register set, the kernel's
/// `struct user_regs_struct`). Each is 64 bits on riscv64, 32 on riscv32.
#[cfg(any(target_arch = "riscv64", target_arch = "riscv32"))]
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[allow(missing_docs)]
pub struct Registers {
    /// The address of the next instruction.
    pub pc: usize,
    pub ra: usize,
    pub sp: usize,
    pub gp: usize,
    pub tp: usize,
    pub t0: usize,
    pub t1: usize,
    pub t2: usize,
    pub s0: usize,
    pub s1: usize,
    /// The first argument of a system call, and its result.
    pub a0: usize,
    pub a1: usize,
    pub a2: usize,
    pub a3: usize,
    pub a4: usize,
    pub a5: usize,
    pub a6: usize,
    /// The number of a system call.
    pub a7: usize,
    pub s2: usize,
    pub s3: usize,
    pub s4: usize,
    pub s5: usize,
    pub s6: usize,
    pub s7: usize,
    pub s8: usize,
    pub s9: usize,
    pub s10: usize,
    pub s11: usize,
    pub t3: usize,
    pub t4: usize,
    pub t5: usize,
    pub t6: usize,
}

const _: () = assert!(
    size_of::<Registers>()
        == if cfg!(target_arch = "x86_64") {
            27 * 8
        } else if cfg!(target_arch = "x86") {
            17 * 4
        } else if cfg!(target_arch = "aarch64") {
            34 * 8
        } else if cfg!(target_arch = "arm") {
            18 * 4
        } else {
            32 * size_of::<usize>()
        }
);

impl Registers {
    /// The address of the next instruction the thread executes.
    pub const fn instruction_pointer(&self) -> usize {
        #[cfg(target_arch = "x86_64")]
        return self.rip as usize;
        #[cfg(target_arch = "x86")]
        return self.eip as usize;
        #[cfg(target_arch = "aarch64")]
        return self.pc as usize;
        #[cfg(target_arch = "arm")]
        return self.r[15] as usize;
        #[cfg(any(target_arch = "riscv64", target_arch = "riscv32"))]
        return self.pc;
    }

    /// Sets the address of the next instruction.
    pub const fn set_instruction_pointer(&mut self, address: usize) {
        #[cfg(target_arch = "x86_64")]
        {
            self.rip = address as u64;
        }
        #[cfg(target_arch = "x86")]
        {
            self.eip = address as u32;
        }
        #[cfg(target_arch = "aarch64")]
        {
            self.pc = address as u64;
        }
        #[cfg(target_arch = "arm")]
        {
            self.r[15] = address as u32;
        }
        #[cfg(any(target_arch = "riscv64", target_arch = "riscv32"))]
        {
            self.pc = address;
        }
    }

    /// The stack pointer of the thread.
    pub const fn stack_pointer(&self) -> usize {
        #[cfg(target_arch = "x86_64")]
        return self.rsp as usize;
        #[cfg(target_arch = "x86")]
        return self.esp as usize;
        #[cfg(target_arch = "aarch64")]
        return self.sp as usize;
        #[cfg(target_arch = "arm")]
        return self.r[13] as usize;
        #[cfg(any(target_arch = "riscv64", target_arch = "riscv32"))]
        return self.sp;
    }
}

/// The register set of the general registers (`NT_PRSTATUS`): what
/// [`Registers`] is. For [`get_regset`] and [`set_regset`].
pub const REGSET_GENERAL: u32 = sys::process::ptrace::NT_PRSTATUS;
/// The register set of the floating-point registers (`NT_PRFPREG`), whose
/// layout is the architecture's (`struct user_fpregs_struct`,
/// `user_fpsimd_state`, `__riscv_d_ext_state`...).
pub const REGSET_FLOATING_POINT: u32 = sys::process::ptrace::NT_PRFPREG;

/// What the kernel says of the signal a tracee stopped for, or of the
/// event that stopped it: what [`signal_info`] reads (`siginfo_t`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct SignalInfo {
    /// The number of the signal.
    pub signal: i32,
    /// An error number, for the few signals that have one; 0 otherwise.
    pub errno: i32,
    /// Where the signal came from, or what it is about: `SI_USER` (0) for
    /// one sent by `kill`, `SI_TKILL` (-6) for one sent to a thread, and
    /// positive numbers whose meaning depends on the signal
    /// (`SEGV_MAPERR`, `TRAP_BRKPT`...). For a stop that is an event of
    /// `ptrace` and no signal, the status of the stop.
    pub code: i32,
    raw: [i32; 32],
}

impl SignalInfo {
    pub(crate) fn from_raw(raw: [i32; 32]) -> Self {
        Self {
            signal: raw[0],
            errno: raw[1],
            code: raw[2],
            raw,
        }
    }

    /// The process that sent the signal, for one a process sent (a
    /// [`code`](Self::code) of 0 or less), and the child a `SIGCHLD` is
    /// about (`si_pid`). Meaningless for a signal of another kind.
    pub const fn sender_pid(&self) -> u32 {
        self.raw[sys::process::ptrace::SI_FIELDS] as u32
    }

    /// The real user of the process that sent the signal (`si_uid`),
    /// under the same condition.
    pub const fn sender_uid(&self) -> u32 {
        self.raw[sys::process::ptrace::SI_FIELDS + 1] as u32
    }

    /// The address a fault is about, for `SIGSEGV`, `SIGBUS`, `SIGILL`,
    /// `SIGFPE` and `SIGTRAP` raised by the processor (`si_addr`).
    /// Meaningless for a signal of another kind.
    pub const fn address(&self) -> usize {
        let at = sys::process::ptrace::SI_FIELDS;
        let low = self.raw[at] as u32 as u64;
        let high = self.raw[at + 1] as u32 as u64;
        // A pointer: 64 bits of the two numbers on a 64-bit
        // architecture, the first of them on a 32-bit one.
        if cfg!(target_pointer_width = "64") {
            (low | high << 32) as usize
        } else {
            low as usize
        }
    }
}

/// Where in a system call a tracee is stopped: part of [`SyscallInfo`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SyscallStop {
    /// The tracee is not stopped at a system call.
    None,
    /// It is about to make this call: the kernel has not looked at the
    /// arguments yet.
    Entry {
        /// The number of the call, in the architecture
        /// [`arch`](SyscallInfo::arch).
        number: u64,
        /// Its six arguments.
        args: [u64; 6],
    },
    /// The call is over.
    Exit {
        /// What it returned: a value, or an error number negated.
        value: i64,
        /// Whether that is an error.
        is_error: bool,
    },
    /// Its filter stopped it before this call ([`Stop::Seccomp`]).
    Seccomp {
        /// The number of the call.
        number: u64,
        /// Its six arguments.
        args: [u64; 6],
        /// The number the filter gave with
        /// [`Action::Trace`](super::seccomp::Action::Trace).
        data: u32,
    },
}

/// The system call a tracee is stopped at: what [`syscall_info`] reads
/// (`struct ptrace_syscall_info`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct SyscallInfo {
    /// The architecture of the call, an `AUDIT_ARCH_*` value
    /// ([`seccomp::AUDIT_ARCH`](super::seccomp::AUDIT_ARCH) for code like
    /// the caller's): the numbers of a 32-bit tracee on a 64-bit kernel
    /// are those of the 32-bit architecture.
    pub arch: u32,
    /// The address of the next instruction of the tracee.
    pub instruction_pointer: u64,
    /// Its stack pointer.
    pub stack_pointer: u64,
    /// The stop, and what goes with it.
    pub stop: SyscallStop,
}

/// Makes the calling **thread** a tracee of its parent:
/// `ptrace(PTRACE_TRACEME)`. Nothing stops yet: the thread stops, for its
/// parent to see, at every signal it is sent from then on, and with a
/// `SIGTRAP` when it runs a program.
///
/// This is for a child that will run a program, between `fork` and
/// `execve`. [`ConfineExt::trace_me`](super::ConfineExt::trace_me) does it
/// in the child of a [`Command`](crate::process::Command).
///
/// # Errors
///
/// [`PermissionDenied`](crate::ErrorKind::PermissionDenied) for a thread
/// that is traced already, and where a security module forbids it.
pub fn trace_me() -> Result<()> {
    sys::process::ptrace::trace_me()
}

/// Makes the calling thread the tracer of the thread `pid`, without
/// stopping it: `ptrace(PTRACE_SEIZE)` (Linux 3.4). [`interrupt`] stops
/// it. `options` are set at once, with no moment at which the tracee runs
/// without them.
///
/// A thread that was seized reports the stops of its process as
/// [`Stop::GroupStop`], can be [`interrupt`]ed and [`listen`]ed to, and
/// gets no `SIGTRAP` when it runs a program: this is the attachment to
/// use.
///
/// # Errors
///
/// [`PermissionDenied`](crate::ErrorKind::PermissionDenied) when the
/// caller may not trace that thread. It must have the same user and
/// groups and no fewer capabilities, or `CAP_SYS_PTRACE`; the target must
/// be dumpable ([`set_dumpable`](super::set_dumpable)); and a security
/// module may ask for more: Yama, in its usual setting
/// (`kernel.yama.ptrace_scope` 1), only lets a process trace its
/// descendants. Also for a thread that is traced already.
/// [`NoSuchProcess`](crate::ErrorKind::NoSuchProcess) for no such thread.
pub fn seize(pid: u32, options: Options) -> Result<()> {
    sys::process::ptrace::seize(pid, options)
}

/// Makes the calling thread the tracer of the thread `pid` and sends it
/// `SIGSTOP`: `ptrace(PTRACE_ATTACH)`. The stop that follows is a
/// [`Stop::Signal`] of `SIGSTOP`, which must be waited for before
/// anything else, and which cannot be told from a `SIGSTOP` someone else
/// sent meanwhile: [`seize`] has no such flaw.
///
/// # Errors
///
/// As [`seize`].
pub fn attach(pid: u32) -> Result<()> {
    sys::process::ptrace::attach(pid)
}

/// Stops the tracee `pid`, which was [`seize`]d:
/// `ptrace(PTRACE_INTERRUPT)`. It reports [`Stop::Interrupted`], or
/// whatever else stopped it first.
///
/// # Errors
///
/// `EIO` for a tracee that was attached another way.
pub fn interrupt(pid: u32) -> Result<()> {
    sys::process::ptrace::interrupt(pid)
}

/// Restarts the tracee `pid`, which is in a [`Stop::GroupStop`], without
/// letting it run: `ptrace(PTRACE_LISTEN)`. It stays stopped as the
/// signal that stopped its process wants, and its tracer is told when
/// that changes (`SIGCONT`, a new stop, a signal that kills). For a
/// tracee that was [`seize`]d.
pub fn listen(pid: u32) -> Result<()> {
    sys::process::ptrace::listen(pid)
}

/// Stops tracing the thread `pid`, which goes on running:
/// `ptrace(PTRACE_DETACH)`. `signal` is delivered to it as it restarts; 0
/// for none. The tracee must be stopped.
pub fn detach(pid: u32, signal: i32) -> Result<()> {
    sys::process::ptrace::detach(pid, signal)
}

/// Restarts the stopped tracee `pid` until its next event:
/// `ptrace(PTRACE_CONT)`. `signal` is delivered to it as it restarts; 0
/// for none.
///
/// # Errors
///
/// [`NoSuchProcess`](crate::ErrorKind::NoSuchProcess) for a thread the
/// caller does not trace, one that is not stopped, and one that was
/// killed meanwhile; `EIO` for a number that is no signal.
pub fn cont(pid: u32, signal: i32) -> Result<()> {
    sys::process::ptrace::cont(pid, signal)
}

/// Restarts the stopped tracee `pid` as [`cont`] does, until it next
/// enters or leaves a system call: `ptrace(PTRACE_SYSCALL)`. The two
/// stops of a call alternate; [`syscall_info`] says which one it is.
pub fn syscall(pid: u32, signal: i32) -> Result<()> {
    sys::process::ptrace::syscall(pid, signal)
}

/// Restarts the stopped tracee `pid` for one instruction:
/// `ptrace(PTRACE_SINGLESTEP)`. It then stops with a `SIGTRAP`
/// ([`Stop::Signal`]).
///
/// # Errors
///
/// `EIO` on a kernel that cannot do it: those of 32-bit ARM and of
/// RISC-V, of 32 and 64 bits, have no such request (a debugger there
/// puts a breakpoint after the instruction). It is the kernel that
/// counts: a 32-bit ARM program on an aarch64 kernel is stepped.
pub fn single_step(pid: u32, signal: i32) -> Result<()> {
    sys::process::ptrace::single_step(pid, signal)
}

/// Replaces the options of the stopped tracee `pid`:
/// `ptrace(PTRACE_SETOPTIONS)`.
///
/// # Errors
///
/// [`InvalidInput`](crate::ErrorKind::InvalidInput) for an option the
/// kernel does not have.
pub fn set_options(pid: u32, options: Options) -> Result<()> {
    sys::process::ptrace::set_options(pid, options)
}

/// The number that goes with the event the tracee `pid` is stopped at:
/// `ptrace(PTRACE_GETEVENTMSG)`. The identifier of the new process or
/// thread for [`Stop::Fork`], [`Stop::Vfork`] and [`Stop::Clone`]; the
/// exit status, as `wait4` would encode it, for [`Stop::Exit`]; what the
/// filter gave for [`Stop::Seccomp`]; 1 or 2 at the entry or the exit of
/// a system call (Linux 5.3).
pub fn event_message(pid: u32) -> Result<u64> {
    sys::process::ptrace::event_message(pid)
}

/// Reads a set of registers of the stopped tracee `pid` into `buf`, and
/// returns how many bytes of it were written:
/// `ptrace(PTRACE_GETREGSET)`. `kind` names the set: [`REGSET_GENERAL`],
/// [`REGSET_FLOATING_POINT`], or one of the `NT_*` numbers the
/// architecture has (`elf.h`). A set longer than `buf` is cut.
///
/// [`registers`] is this for the general registers, as a structure.
///
/// # Errors
///
/// [`InvalidInput`](crate::ErrorKind::InvalidInput) for a set the
/// architecture, or this processor, does not have.
pub fn get_regset(pid: u32, kind: u32, buf: &mut [u8]) -> Result<usize> {
    sys::process::ptrace::get_regset(pid, kind, buf)
}

/// Writes a set of registers of the stopped tracee `pid`:
/// `ptrace(PTRACE_SETREGSET)`. `data` is the set, or the beginning of it,
/// as [`get_regset`] read it.
pub fn set_regset(pid: u32, kind: u32, data: &[u8]) -> Result<()> {
    sys::process::ptrace::set_regset(pid, kind, data)
}

/// The general registers of the stopped tracee `pid`:
/// `ptrace(PTRACE_GETREGSET)` with `NT_PRSTATUS`.
///
/// # Errors
///
/// [`Other`](crate::ErrorKind::Other) for a tracee of another
/// architecture than the caller (a 32-bit program traced by a 64-bit
/// one), whose registers are not this structure: [`get_regset`] reads
/// them as bytes.
pub fn registers(pid: u32) -> Result<Registers> {
    sys::process::ptrace::registers(pid)
}

/// Replaces the general registers of the stopped tracee `pid`:
/// `ptrace(PTRACE_SETREGSET)` with `NT_PRSTATUS`. The kernel keeps what a
/// program may not change (the privileged bits of the flags, the segment
/// registers it does not allow).
pub fn set_registers(pid: u32, registers: &Registers) -> Result<()> {
    sys::process::ptrace::set_registers(pid, registers)
}

/// Reads one word of the memory of the stopped tracee `pid`, at
/// `address`: `ptrace(PTRACE_PEEKDATA)`. The address need not be aligned.
///
/// [`read_memory`](super::read_memory) reads any length in one call, and
/// does not need the target stopped, nor traced.
///
/// # Errors
///
/// `EIO` or `EFAULT` for an address the tracee has nothing readable at.
pub fn peek(pid: u32, address: usize) -> Result<usize> {
    sys::process::ptrace::peek(pid, address)
}

/// Writes one word to the memory of the stopped tracee `pid`, at
/// `address`: `ptrace(PTRACE_POKEDATA)`. Unlike
/// [`write_memory`](super::write_memory), this writes to memory the
/// tracee itself may not write: its code, for a breakpoint. A page of a
/// file mapped privately is copied first, as if the tracee had written.
pub fn poke(pid: u32, address: usize, word: usize) -> Result<()> {
    sys::process::ptrace::poke(pid, address, word)
}

/// What the kernel says of the signal the tracee `pid` is stopped for:
/// `ptrace(PTRACE_GETSIGINFO)`.
///
/// For a stop that is an event and no signal, a tracee that was
/// [`seize`]d answers with the status of the stop as
/// [`code`](SignalInfo::code) (measured for a [`Stop::GroupStop`]).
///
/// # Errors
///
/// [`InvalidInput`](crate::ErrorKind::InvalidInput) for the stop of its
/// process by a stop signal, of a tracee that was [`attach`]ed: that stop
/// reports as a [`Stop::Signal`] like the signal before it, and this
/// error is how the two are told apart.
pub fn signal_info(pid: u32) -> Result<SignalInfo> {
    sys::process::ptrace::signal_info(pid)
}

/// The system call the tracee `pid` is stopped at:
/// `ptrace(PTRACE_GET_SYSCALL_INFO)` (Linux 5.3). The same on every
/// architecture, where [`registers`] needs to know which register is
/// what.
pub fn syscall_info(pid: u32) -> Result<SyscallInfo> {
    sys::process::ptrace::syscall_info(pid)
}
