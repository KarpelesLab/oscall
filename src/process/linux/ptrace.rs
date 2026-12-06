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
//! # What one architecture alone has
//!
//! The general registers are [`Registers`], and the floating-point and
//! vector ones [`FpRegisters`] ([`fp_registers`]), one structure for each
//! of the six architectures; x86 has `FxRegisters` besides. The sets whose
//! length the processor decides are read into a buffer the caller
//! provides, and a view names their parts where the processor put them:
//! `xstate` on x86 (`XState`: the `ymm` registers of AVX, the `zmm` and
//! mask registers of AVX-512, `PKRU`, the configuration and the tiles of
//! AMX, each where `cpuid` says), `sve_registers` on aarch64
//! (`SveRegisters`: the `z` and `p` registers of the vector length of the
//! thread, streaming or not), with `za_registers` (`ZaRegisters`: the
//! array of SME, row by row) and `zt0` (SME2's table register), and
//! `vector_registers` on RISC-V (`VectorRegisters`, of `vlenb` bytes
//! each); any other set is read as bytes, with [`get_regset`]. Hardware
//! breakpoints and
//! watchpoints are the debug registers of x86 (`debug_register`,
//! `debug_control`), two register sets of aarch64 (`hw_breakpoints`,
//! `hw_watchpoints`), and two requests of 32-bit ARM
//! (`hw_debug_register`). RISC-V has none a tracer can set.
//!
//! # Changing a system call, and reading filters
//!
//! [`set_syscall_info`] (Linux 6.16) changes the call a tracee is stopped
//! at, its number, its arguments or what it returns, in the same terms on
//! every architecture. [`seccomp_filter`] reads the filters a tracee runs
//! under, for a tracer with `CAP_SYS_ADMIN` and no filter of its own.
//!
//! # Following every thread of a process
//!
//! Each thread is a tracee of its own: [`seize`] each of those
//! `/proc/<pid>/task` lists, with [`Options::TRACE_CLONE`], and those it
//! creates afterwards are traced from their start ([`Stop::Clone`], then
//! [`Stop::Interrupted`] in the new thread). Which thread stopped is what
//! [`wait`](super::wait) answers; which ones exist is the tracer's to
//! keep, from those events and the ends it waits for: oscall keeps no
//! list.
//!
//! # What is needed of the system
//!
//! `ptrace` is in every kernel. qemu-user has none of it
//! ([`Unsupported`](crate::ErrorKind::Unsupported)), and the default
//! system call filter of an older container runtime refuses it
//! ([`PermissionDenied`](crate::ErrorKind::PermissionDenied)). What may
//! be traced is restricted by the system: see [`seize`].

mod vector;

#[cfg(not(target_arch = "arm"))]
pub use vector::*;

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

/// The floating-point and vector registers of a thread of the target
/// architecture: what [`fp_registers`] reads. On x86_64, the kernel's
/// `struct user_fpregs_struct`: the 512 bytes `fxsave` stores, the x87
/// unit and the 16 `xmm` registers ([`REGSET_FLOATING_POINT`]). The
/// upper halves of the `ymm` registers and what came after them are in
/// [`REGSET_X86_XSTATE`].
#[cfg(target_arch = "x86_64")]
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FpRegisters {
    /// The x87 control word.
    pub cwd: u16,
    /// The x87 status word.
    pub swd: u16,
    /// Which x87 registers are in use, one bit each (the abridged tag
    /// word of `fxsave`).
    pub ftw: u16,
    /// The last x87 opcode.
    pub fop: u16,
    /// The address of the last x87 instruction.
    pub rip: u64,
    /// The address of its operand.
    pub rdp: u64,
    /// The SSE control and status register.
    pub mxcsr: u32,
    /// The bits of `mxcsr` the processor has.
    pub mxcsr_mask: u32,
    /// `st0` to `st7` (or `mm0` to `mm7`): 80 bits each, in 16 bytes.
    pub st: [u128; 8],
    /// `xmm0` to `xmm15`.
    pub xmm: [u128; 16],
    /// Room `fxsave` leaves free.
    pub padding: [u64; 12],
}

/// The floating-point registers of a thread of the target architecture:
/// what [`fp_registers`] reads. On x86, the kernel's `struct
/// user_i387_struct`: the 108 bytes `fsave` stores, the x87 unit alone
/// ([`REGSET_FLOATING_POINT`]). The SSE registers are in [`FxRegisters`].
#[cfg(target_arch = "x86")]
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[allow(missing_docs)]
pub struct FpRegisters {
    /// The control word, in the low 16 bits.
    pub cwd: u32,
    /// The status word.
    pub swd: u32,
    /// The tag word: two bits per register.
    pub twd: u32,
    pub fip: u32,
    pub fcs: u32,
    pub foo: u32,
    pub fos: u32,
    /// `st0` to `st7`, 10 bytes each, one after the other.
    pub st_space: [u32; 20],
}

/// The registers of a thread of an x86 processor as `fxsave` stores them:
/// the x87 unit and the 8 `xmm` registers (`NT_PRXFPREG`, the kernel's
/// `struct user_fxsr_struct`). [`fx_registers`] reads them.
#[cfg(target_arch = "x86")]
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[allow(missing_docs)]
pub struct FxRegisters {
    pub cwd: u16,
    pub swd: u16,
    /// The abridged tag word: one bit per register.
    pub twd: u16,
    pub fop: u16,
    pub fip: u32,
    pub fcs: u32,
    pub foo: u32,
    pub fos: u32,
    /// The SSE control and status register.
    pub mxcsr: u32,
    pub reserved: u32,
    /// `st0` to `st7`: 80 bits each, in 16 bytes.
    pub st: [u128; 8],
    /// `xmm0` to `xmm7`.
    pub xmm: [u128; 8],
    pub padding: [u64; 28],
}

/// The floating-point and SIMD registers of a thread of the target
/// architecture: what [`fp_registers`] reads. On aarch64, the kernel's
/// `struct user_fpsimd_state` ([`REGSET_FLOATING_POINT`]). The scalable
/// vectors of SVE, where the processor has them, are in another set
/// (`NT_ARM_SVE`, 0x405, of a length the vectors decide).
#[cfg(target_arch = "aarch64")]
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FpRegisters {
    /// `v0` to `v31`.
    pub vregs: [u128; 32],
    /// The floating-point status register.
    pub fpsr: u32,
    /// The floating-point control register.
    pub fpcr: u32,
    /// Unused.
    pub reserved: [u32; 2],
}

/// The floating-point registers of a thread of the target architecture:
/// what [`fp_registers`] reads. On 32-bit ARM, those of VFP and NEON
/// (`NT_ARM_VFP`, the kernel's `struct user_vfp`): [`REGSET_FLOATING_POINT`]
/// there is the obsolete FPA unit, which nothing has.
#[cfg(target_arch = "arm")]
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FpRegisters {
    /// `d0` to `d31` (16 of them on a processor with VFPv3-D16).
    pub fpregs: [u64; 32],
    /// The status and control register.
    pub fpscr: u32,
}

/// The floating-point registers of a thread of the target architecture:
/// what [`fp_registers`] reads. On RISC-V, those of the D extension
/// (the kernel's `struct __riscv_d_ext_state`), 64 bits each on riscv32
/// too. The vector registers are in another set (`NT_RISCV_VECTOR`,
/// 0x901, of a length the vectors decide).
#[cfg(any(target_arch = "riscv64", target_arch = "riscv32"))]
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FpRegisters {
    /// `f0` to `f31`.
    pub f: [u64; 32],
    /// The control and status register.
    pub fcsr: u32,
}

const _: () = assert!(
    size_of::<FpRegisters>()
        == if cfg!(target_arch = "x86_64") {
            512
        } else if cfg!(target_arch = "x86") {
            108
        } else if cfg!(target_arch = "aarch64") {
            528
        } else {
            // 32 registers of 64 bits, the control register, and room to
            // align the whole to 8 bytes.
            264
        }
);
#[cfg(target_arch = "x86_64")]
const _: () = assert!(
    core::mem::offset_of!(FpRegisters, st) == 32
        && core::mem::offset_of!(FpRegisters, xmm) == 160
        && core::mem::offset_of!(FpRegisters, padding) == 416
);
#[cfg(target_arch = "x86")]
const _: () = assert!(
    size_of::<FxRegisters>() == 512
        && core::mem::offset_of!(FxRegisters, st) == 32
        && core::mem::offset_of!(FxRegisters, xmm) == 160
);
#[cfg(target_arch = "aarch64")]
const _: () = assert!(core::mem::offset_of!(FpRegisters, fpsr) == 512);

/// The register set of the whole state `xsave` stores (`NT_X86_XSTATE`),
/// of a length the processor decides, for [`get_regset`]. Its first 512
/// bytes are what `fxsave` stores ([`FpRegisters`] on x86_64,
/// `FxRegisters` on x86); the 64 bits at 512 say which parts of the
/// state follow (`XSTATE_BV`); in what comes after, each part is where
/// leaf 0xD of `cpuid` says, the upper halves of the `ymm` registers
/// (AVX) at 576.
#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
pub const REGSET_X86_XSTATE: u32 = 0x202;

/// The floating-point registers of the stopped tracee `pid`:
/// `ptrace(PTRACE_GETREGSET)` with `NT_PRFPREG` (with `NT_ARM_VFP` on
/// 32-bit ARM). [`FpRegisters`] says what they are on the target
/// architecture.
///
/// # Errors
///
/// [`Other`](crate::ErrorKind::Other) for a tracee of another
/// architecture than the caller, whose registers are not this structure,
/// and for a processor that has fewer (an ARM one with no VFP, a RISC-V
/// one with no D extension); [`InvalidInput`](crate::ErrorKind::InvalidInput)
/// where the kernel has no floating point to show.
pub fn fp_registers(pid: u32) -> Result<FpRegisters> {
    sys::process::ptrace::fp_registers(pid)
}

/// Replaces the floating-point registers of the stopped tracee `pid`:
/// `ptrace(PTRACE_SETREGSET)`, with the set [`fp_registers`] reads.
pub fn set_fp_registers(pid: u32, registers: &FpRegisters) -> Result<()> {
    sys::process::ptrace::set_fp_registers(pid, registers)
}

/// The registers of the stopped tracee `pid` as `fxsave` stores them, its
/// `xmm` registers among them: `ptrace(PTRACE_GETREGSET)` with
/// `NT_PRXFPREG`. x86 alone: on x86_64 [`fp_registers`] reads these.
///
/// # Errors
///
/// [`InvalidInput`](crate::ErrorKind::InvalidInput) for a processor with
/// no SSE.
#[cfg(target_arch = "x86")]
pub fn fx_registers(pid: u32) -> Result<FxRegisters> {
    sys::process::ptrace::fx_registers(pid)
}

/// Replaces the registers [`fx_registers`] reads.
#[cfg(target_arch = "x86")]
pub fn set_fx_registers(pid: u32, registers: &FxRegisters) -> Result<()> {
    sys::process::ptrace::set_fx_registers(pid, registers)
}

/// What a hardware breakpoint or watchpoint stops the tracee at.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Trigger {
    /// Running the instruction at the address: a breakpoint, which
    /// needs no change to the code (and so works in memory that cannot
    /// be written, and in code shared with other processes).
    Execute,
    /// Writing to the bytes watched.
    Write,
    /// Reading or writing them.
    ReadWrite,
    /// Reading them alone: ARM has it, x86 has not.
    Read,
}

/// The number of a debug register of x86 that says which watched address
/// stopped the tracee: `DR6`. [`debug_register`] reads it after a
/// `SIGTRAP`, with a bit for each of `DR0` to `DR3` that was reached.
#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
pub const DEBUG_STATUS: usize = 6;
/// The number of the debug register of x86 that turns the others on:
/// `DR7`, of which [`debug_control`] makes the bits.
#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
pub const DEBUG_CONTROL: usize = 7;

/// Reads the debug register `index` of the stopped tracee `pid`:
/// `ptrace(PTRACE_PEEKUSER)` at the offset of `u_debugreg[index]` in the
/// kernel's `struct user`. x86 alone.
///
/// The processor has four addresses to watch, `DR0` to `DR3` (indexes 0
/// to 3), what happened, [`DEBUG_STATUS`] (6), and what to do,
/// [`DEBUG_CONTROL`] (7). The kernel keeps them per thread, and a
/// hardware breakpoint is the writing of an address and then of the
/// control:
///
/// ```no_run
/// # #[cfg(any(target_arch = "x86_64", target_arch = "x86"))] {
/// use oscall::process::linux::ptrace::{self, Trigger};
///
/// # let (pid, address) = (0, 0);
/// // Stops the tracee when it writes the 4 bytes at `address`.
/// ptrace::set_debug_register(pid, 0, address)?;
/// let control = ptrace::debug_control(0, Trigger::Write, 4).unwrap();
/// ptrace::set_debug_register(pid, ptrace::DEBUG_CONTROL, control)?;
/// # }
/// # Ok::<(), oscall::Error>(())
/// ```
///
/// The tracee then stops with a `SIGTRAP` ([`Stop::Signal`]) after the
/// write, with the bit of the register in [`DEBUG_STATUS`]; a breakpoint
/// ([`Trigger::Execute`]) stops it before the instruction.
///
/// # Errors
///
/// [`InvalidInput`](crate::ErrorKind::InvalidInput) for an index past 7.
#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
pub fn debug_register(pid: u32, index: usize) -> Result<usize> {
    sys::process::ptrace::debug_register(pid, index)
}

/// Writes the debug register `index` of the stopped tracee `pid`:
/// `ptrace(PTRACE_POKEUSER)`. See [`debug_register`].
///
/// # Errors
///
/// [`InvalidInput`](crate::ErrorKind::InvalidInput) for an index past 7,
/// 4 and 5 (which do not exist), an address in the kernel's half of the
/// address space, and a control the kernel refuses: a watched length
/// other than 1, 2, 4 and 8 (8 on x86_64 alone), an address that is not
/// a multiple of it, a breakpoint of another length than 1;
/// [`StorageFull`](crate::ErrorKind::StorageFull) (`ENOSPC`) when the
/// processor's debug registers are all taken, by the kernel's own users
/// among them.
#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
pub fn set_debug_register(pid: u32, index: usize, value: usize) -> Result<()> {
    sys::process::ptrace::set_debug_register(pid, index, value)
}

/// The bits of [`DEBUG_CONTROL`] that turn on the address register `slot`
/// (0 to 3) for `trigger` and `len` bytes: its local enable bit, its two
/// bits of condition and its two bits of length. A control that turns on
/// several is the union of theirs.
///
/// `None` for a slot past 3, for [`Trigger::Read`], which x86 has not,
/// for a breakpoint ([`Trigger::Execute`]) of another length than 1, and
/// for a length other than 1, 2, 4 and 8.
#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
pub const fn debug_control(slot: usize, trigger: Trigger, len: usize) -> Option<usize> {
    if slot > 3 {
        return None;
    }
    let condition = match trigger {
        Trigger::Execute if len == 1 => 0b00,
        Trigger::Execute | Trigger::Read => return None,
        Trigger::Write => 0b01,
        Trigger::ReadWrite => 0b11,
    };
    let length = match len {
        1 => 0b00,
        2 => 0b01,
        4 => 0b11,
        8 => 0b10,
        _ => return None,
    };
    Some(1 << (2 * slot) | condition << (16 + 4 * slot) | length << (18 + 4 * slot))
}

/// The control of a breakpoint or watchpoint register of ARM, enabled for
/// a program (`DBGBCR`, `DBGWCR`): which bytes of the doubleword at the
/// address are watched, the condition, and the level of privilege it
/// stops at. For `HwDebugRegister` on aarch64, and
/// `set_hw_debug_register` on 32-bit ARM.
///
/// A breakpoint ([`Trigger::Execute`]) is 4 bytes for an A64 or A32
/// instruction, 2 for a Thumb one; a watchpoint 1 to 8 bytes, within the
/// 8-byte-aligned doubleword its address is in. `None` otherwise, and for
/// [`Trigger::Execute`] given another length than 2 and 4.
#[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
pub const fn hw_debug_control(trigger: Trigger, len: usize) -> Option<u32> {
    // arch/arm64/include/asm/hw_breakpoint.h: ARM_BREAKPOINT_EXECUTE, LOAD,
    // STORE; AARCH64_BREAKPOINT_EL0 (ARM_BREAKPOINT_USER on ARM).
    let kind = match trigger {
        Trigger::Execute if len == 2 || len == 4 => 0,
        Trigger::Execute => return None,
        Trigger::Read => 1,
        Trigger::Write => 2,
        Trigger::ReadWrite => 3,
    };
    if len == 0 || len > 8 {
        return None;
    }
    let bytes = (1u32 << len) - 1;
    Some(bytes << 5 | kind << 3 | 2 << 1 | 1)
}

/// One breakpoint or watchpoint register of aarch64, as the kernel shows
/// it to a tracer: part of [`HwDebugState`].
#[cfg(target_arch = "aarch64")]
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct HwDebugRegister {
    /// The address watched.
    pub address: u64,
    /// What is watched there, and whether the register is on: 0 for off,
    /// [`hw_debug_control`] for on.
    pub control: u32,
    pad: u32,
}

#[cfg(target_arch = "aarch64")]
impl HwDebugRegister {
    /// A register that stops the tracee at `address` for `trigger` and
    /// `len` bytes; `None` where [`hw_debug_control`] is.
    pub const fn new(address: u64, trigger: Trigger, len: usize) -> Option<Self> {
        match hw_debug_control(trigger, len) {
            Some(control) => Some(Self {
                address,
                control,
                pad: 0,
            }),
            None => None,
        }
    }
}

/// The hardware breakpoints, or watchpoints, of a thread of aarch64: the
/// `NT_ARM_HW_BREAK` and `NT_ARM_HW_WATCH` register sets (the kernel's
/// `struct user_hwdebug_state`), which [`hw_breakpoints`] and
/// [`hw_watchpoints`] read.
#[cfg(target_arch = "aarch64")]
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct HwDebugState {
    /// How many registers the processor has, in the low 8 bits
    /// ([`slots`](Self::slots)), and the version of its debug
    /// architecture in the 8 above. Not written.
    pub info: u32,
    pad: u32,
    /// The registers; those past [`slots`](Self::slots) do not exist.
    pub registers: [HwDebugRegister; 16],
}

#[cfg(target_arch = "aarch64")]
impl HwDebugState {
    /// How many registers of the kind the processor has, which the
    /// kernel lets a tracer use: 2 to 16.
    pub const fn slots(&self) -> usize {
        (self.info & 0xff) as usize
    }
}

#[cfg(target_arch = "aarch64")]
const _: () = assert!(size_of::<HwDebugState>() == 8 + 16 * 16);

/// The hardware breakpoints of the stopped tracee `pid`:
/// `ptrace(PTRACE_GETREGSET)` with `NT_ARM_HW_BREAK`. aarch64 alone (a
/// 32-bit ARM program on an aarch64 kernel is traced with the requests of
/// 32-bit ARM, `set_hw_debug_register`).
///
/// A breakpoint is set by reading the set, writing a register
/// ([`HwDebugRegister::new`] with [`Trigger::Execute`]) and the set back
/// ([`set_hw_breakpoints`]). The tracee stops with a `SIGTRAP`
/// ([`Stop::Signal`]) before the instruction, whose
/// [`code`](SignalInfo::code) is `TRAP_HWBKPT` (4) and whose
/// [`address`](SignalInfo::address) is the one watched.
///
/// # Errors
///
/// [`InvalidInput`](crate::ErrorKind::InvalidInput) on a kernel built
/// without hardware breakpoints. A processor, or a hypervisor, that has
/// none says 0 [`slots`](HwDebugState::slots).
#[cfg(target_arch = "aarch64")]
pub fn hw_breakpoints(pid: u32) -> Result<HwDebugState> {
    sys::process::ptrace::hw_debug(pid, sys::process::ptrace::NT_ARM_HW_BREAK)
}

/// Replaces the hardware breakpoints of the stopped tracee `pid`:
/// `ptrace(PTRACE_SETREGSET)` with `NT_ARM_HW_BREAK`. The registers the
/// processor has are written, as many as [`HwDebugState::slots`] says:
/// `state` is one [`hw_breakpoints`] read, changed.
///
/// # Errors
///
/// [`InvalidInput`](crate::ErrorKind::InvalidInput) for a control that is
/// no breakpoint and an address the program cannot have code at;
/// [`StorageFull`](crate::ErrorKind::StorageFull) (`ENOSPC`) when the
/// registers are taken by the kernel's own users.
#[cfg(target_arch = "aarch64")]
pub fn set_hw_breakpoints(pid: u32, state: &HwDebugState) -> Result<()> {
    sys::process::ptrace::set_hw_debug(pid, sys::process::ptrace::NT_ARM_HW_BREAK, state)
}

/// The hardware watchpoints of the stopped tracee `pid`:
/// `ptrace(PTRACE_GETREGSET)` with `NT_ARM_HW_WATCH`, as
/// [`hw_breakpoints`] for data. The tracee stops with a `SIGTRAP` after
/// the access, whose [`address`](SignalInfo::address) is the one
/// accessed.
#[cfg(target_arch = "aarch64")]
pub fn hw_watchpoints(pid: u32) -> Result<HwDebugState> {
    sys::process::ptrace::hw_debug(pid, sys::process::ptrace::NT_ARM_HW_WATCH)
}

/// Replaces the hardware watchpoints of the stopped tracee `pid`:
/// `ptrace(PTRACE_SETREGSET)` with `NT_ARM_HW_WATCH`, as
/// [`set_hw_breakpoints`].
#[cfg(target_arch = "aarch64")]
pub fn set_hw_watchpoints(pid: u32, state: &HwDebugState) -> Result<()> {
    sys::process::ptrace::set_hw_debug(pid, sys::process::ptrace::NT_ARM_HW_WATCH, state)
}

/// Reads a hardware breakpoint or watchpoint register of the stopped
/// tracee `pid`: `ptrace(PTRACE_GETHBPREGS)`. 32-bit ARM alone.
///
/// `number` names the register: 0 for what the processor has (the
/// version of its debug architecture in bits 24 to 31, the largest length
/// a watchpoint may have in 16 to 23, how many watchpoint registers in 8
/// to 15, and how many breakpoint registers in 0 to 7); for breakpoint
/// `n`, `2n + 1` for its address and `2n + 2` for its control
/// ([`hw_debug_control`]); for watchpoint `n`, `-(2n + 1)` and
/// `-(2n + 2)`. A register is set by writing its address, then its
/// control.
///
/// # Errors
///
/// [`InvalidInput`](crate::ErrorKind::InvalidInput) for a register the
/// processor has not; `EIO` on a kernel built without hardware
/// breakpoints.
#[cfg(target_arch = "arm")]
pub fn hw_debug_register(pid: u32, number: i32) -> Result<u32> {
    sys::process::ptrace::hw_debug_register(pid, number)
}

/// Writes a register [`hw_debug_register`] reads:
/// `ptrace(PTRACE_SETHBPREGS)`.
#[cfg(target_arch = "arm")]
pub fn set_hw_debug_register(pid: u32, number: i32, value: u32) -> Result<()> {
    sys::process::ptrace::set_hw_debug_register(pid, number, value)
}

/// Changes the system call the tracee `pid` is stopped at:
/// `ptrace(PTRACE_SET_SYSCALL_INFO)` (Linux 6.16). `info` is what
/// [`syscall_info`] read, with its [`stop`](SyscallInfo::stop) changed:
///
/// - at [`SyscallStop::Entry`] or [`SyscallStop::Seccomp`], the number
///   of the call and its arguments: the call made is that one, or none
///   for the number -1 (`u64::MAX`), which then fails with `ENOSYS`
///   unless the tracer sets what it returns at its exit;
/// - at [`SyscallStop::Exit`], what the call returns.
///
/// The same on every architecture, where [`set_registers`] needs to know
/// which register is what, and which ones the kernel reads again. The
/// kind of stop cannot be changed, and the architecture, the instruction
/// pointer and the stack pointer are not written.
///
/// # Errors
///
/// [`InvalidInput`](crate::ErrorKind::InvalidInput) for a stop of another
/// kind than the one the tracee is at, and for [`SyscallStop::None`];
/// `ERANGE` for a number or an argument that does not fit in the
/// registers of the tracee (a 32-bit one); `EIO` before Linux 6.16.
pub fn set_syscall_info(pid: u32, info: &SyscallInfo) -> Result<()> {
    sys::process::ptrace::set_syscall_info(pid, info)
}

/// The most instructions a filter may have (`BPF_MAXINSNS`): the size of
/// the buffer [`seccomp_filter`] writes to.
pub const MAX_FILTER_LEN: usize = 4096;

/// The number of instructions of the system call filter `index` of the
/// stopped tracee `pid`: `ptrace(PTRACE_SECCOMP_GET_FILTER)` with no
/// buffer. Filter 0 is the first installed, which the thread inherited
/// from the furthest; the one installed last, which runs first, has the
/// highest index.
///
/// # Errors
///
/// [`NotFound`](crate::ErrorKind::NotFound) for an index past the last
/// filter; [`InvalidInput`](crate::ErrorKind::InvalidInput) for a tracee
/// that has no filter, or the strict mode, and for a kernel built without
/// `CONFIG_CHECKPOINT_RESTORE`;
/// [`PermissionDenied`](crate::ErrorKind::PermissionDenied) without
/// `CAP_SYS_ADMIN` in the initial user namespace, and for a tracer that
/// has a filter itself (the kernel will not show a filter to a process it
/// could help to escape its own); `EMEDIUMTYPE` for a filter that was
/// installed as eBPF, and has no classic form.
pub fn seccomp_filter_len(pid: u32, index: usize) -> Result<usize> {
    sys::process::ptrace::seccomp_filter_len(pid, index)
}

/// Reads the system call filter `index` of the stopped tracee `pid`:
/// `ptrace(PTRACE_SECCOMP_GET_FILTER)`. The instructions are those it was
/// installed with ([`seccomp::install`](super::seccomp::install)), which
/// a checkpoint program installs again elsewhere.
///
/// The kernel writes the whole filter, and is told no length: `buf` holds
/// the largest a filter can be, 32 KiB (put it on the heap, or in a
/// static, rather than on a small stack).
///
/// # Errors
///
/// As [`seccomp_filter_len`].
pub fn seccomp_filter(
    pid: u32,
    index: usize,
    buf: &mut [super::seccomp::Instruction; MAX_FILTER_LEN],
) -> Result<&[super::seccomp::Instruction]> {
    let len = sys::process::ptrace::seccomp_filter(pid, index, buf)?;
    Ok(&buf[..len])
}

/// Whether the system call filter `index` of the stopped tracee `pid` was
/// installed with
/// [`FilterFlags::LOG`](super::seccomp::FilterFlags::LOG), the one flag
/// the kernel remembers of a filter: `ptrace(PTRACE_SECCOMP_GET_METADATA)`.
///
/// # Errors
///
/// As [`seccomp_filter_len`].
pub fn seccomp_filter_logs(pid: u32, index: usize) -> Result<bool> {
    sys::process::ptrace::seccomp_filter_logs(pid, index)
}
