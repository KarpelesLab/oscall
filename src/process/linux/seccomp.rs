//! System call filters: `seccomp`.
//!
//! A filter is a small program the kernel runs before every system call of
//! a thread, and whose result says what becomes of the call: an
//! [`Action`]. It is written for the classic BPF machine (the one of
//! socket filters), as a slice of [`Instruction`]s, reads the number of
//! the call, the architecture it is made for and its arguments (as
//! numbers: it cannot follow a pointer), and cannot loop.
//!
//! [`build`], [`allow_list`] and [`deny_list`] write the usual program:
//! check the architecture, then compare the number of the call with a
//! list. [`install`] takes any program, theirs or one written by hand
//! ([`Instruction::new`] and the kernel's `linux/filter.h`).
//!
//! ```no_run
//! # #[cfg(any(target_os = "linux", target_os = "fullrust"))] {
//! use oscall::process::linux::{self, seccomp};
//! use oscall::raw::linux::nr;
//!
//! // From here on this thread may read, write and exit, and gets
//! // `EPERM` (1) for anything else.
//! let allowed = [nr::READ, nr::WRITE, nr::EXIT, nr::EXIT_GROUP];
//! let mut buf = [seccomp::Instruction::default(); seccomp::len_for(4)];
//! let program = seccomp::allow_list(&mut buf, &allowed, seccomp::Action::Errno(1))?;
//! linux::set_no_new_privileges()?;
//! seccomp::install(program, seccomp::FilterFlags::empty())?;
//! # }
//! # Ok::<(), oscall::Error>(())
//! ```
//!
//! # What a filter is attached to
//!
//! - **A thread.** [`install`] filters the calling thread, and the threads
//!   and processes it creates afterwards; the other threads of the process
//!   are not touched, unless [`FilterFlags::ALL_THREADS`] is given.
//!   [`CommandExt::seccomp`](super::CommandExt::seccomp) installs one in a
//!   child alone, just before its program starts.
//! - **For good.** A filter cannot be removed, and survives `execve`.
//!   Installing another adds to it: every filter runs, and the most
//!   restrictive result wins (in the order of [`Action`]'s documentation).
//! - **To who may not gain privileges.** The caller must have set
//!   [`set_no_new_privileges`](super::set_no_new_privileges), or have
//!   `CAP_SYS_ADMIN` in its user namespace:
//!   [`PermissionDenied`](crate::ErrorKind::PermissionDenied) (`EACCES`)
//!   otherwise. A filter could otherwise be used to make a privileged
//!   program misbehave.
//!
//! # Writing a list
//!
//! System call numbers are those of the architecture
//! ([`raw::linux::nr`](crate::raw::linux::nr)), and so are the calls a
//! program makes: aarch64 and riscv have `openat` and no `open`, 32-bit
//! architectures have `clock_gettime64`, `mmap2`, `_llseek`... A list
//! made for one architecture means nothing on another, which is why the
//! programs written here start by checking it and end the process if it
//! is not the one they were built for. On x86_64 they also end the
//! process for a number of the x32 ABI, whose calls have the same
//! architecture value and other numbers.
//!
//! That check outlives `execve` like the rest of the filter: a 32-bit
//! process that installs such a program and then runs a 64-bit one (an
//! i686 program that runs the `/bin/sh` of an x86_64 system, an armv7 one
//! on aarch64) has it ended at its first system call. A filter that is to
//! hold for programs of several architectures is written by hand, with a
//! list per architecture value ([`DATA_ARCH`], [`Instruction`]).
//!
//! An allow-list has to hold what the runtime of the program needs
//! besides what the program asks for: a libc and `std` make calls of
//! their own (memory, signals, thread exit, `futex`...), which vary with
//! their version. For a child ([`CommandExt::seccomp`](super::CommandExt::seccomp))
//! it must allow `execve`, which is the call that starts the program.
//! A deny-list (forbid a few calls, allow the rest) has none of these
//! problems, and protects against what is listed only.
//!
//! # What is needed of the system
//!
//! `seccomp` filters are in every kernel oscall supports that was built
//! with them (`CONFIG_SECCOMP_FILTER`). qemu-user does not offer the
//! call: [`Unsupported`](crate::ErrorKind::Unsupported).

use crate::{ErrorKind, Result, sys};

/// What becomes of a system call: the `SECCOMP_RET_*` values. When several
/// filters are installed, the action that comes first in this order is the
/// one taken: `KillProcess`, `KillThread`, `Trap`, `Errno`, `Log`,
/// `Allow`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Action {
    /// The call is made (`SECCOMP_RET_ALLOW`).
    Allow,
    /// The call is made, and logged (`SECCOMP_RET_LOG`), where the system
    /// logs that action (`/proc/sys/kernel/seccomp/actions_logged`).
    Log,
    /// The call is not made, and fails with this error number
    /// (`SECCOMP_RET_ERRNO`); the kernel keeps the number under 4096.
    Errno(u16),
    /// The call is not made, and the thread receives `SIGSYS`, whose
    /// handler can find out which call it was (`SECCOMP_RET_TRAP`). The
    /// default action of the signal ends the process, with a core dump.
    Trap,
    /// The thread is ended, as if by `SIGSYS`, without a handler being
    /// run (`SECCOMP_RET_KILL_THREAD`). The rest of the process goes on,
    /// rarely in a state it can cope with: prefer
    /// [`KillProcess`](Self::KillProcess).
    KillThread,
    /// The process is ended, as if by `SIGSYS`, without a handler being
    /// run (`SECCOMP_RET_KILL_PROCESS`).
    KillProcess,
}

impl Action {
    /// The value a filter returns for this action: `SECCOMP_RET_*`, with
    /// the error number in the low 16 bits of `Errno`.
    pub const fn value(self) -> u32 {
        match self {
            Self::Allow => 0x7fff_0000,
            Self::Log => 0x7ffc_0000,
            Self::Errno(errno) => 0x0005_0000 | errno as u32,
            Self::Trap => 0x0003_0000,
            Self::KillThread => 0,
            Self::KillProcess => 0x8000_0000,
        }
    }
}

/// One instruction of a filter: the kernel's `struct sock_filter`, an
/// instruction of the classic BPF machine.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Instruction {
    /// What to do: a class, a size or an operation, and a source
    /// (`BPF_LD | BPF_W | BPF_ABS`...).
    pub code: u16,
    /// For a conditional jump, how many instructions to skip when the
    /// condition holds.
    pub jt: u8,
    /// For a conditional jump, how many instructions to skip when it does
    /// not.
    pub jf: u8,
    /// The operand: a constant, or an offset in the data.
    pub k: u32,
}

/// The offset of the system call number in what a filter reads (`struct
/// seccomp_data`): an `int`.
pub const DATA_NUMBER: u32 = 0;
/// The offset of the architecture, an `AUDIT_ARCH_*` value of 32 bits.
pub const DATA_ARCH: u32 = 4;
/// The offset of the address of the instruction that made the call, 64
/// bits.
pub const DATA_INSTRUCTION_POINTER: u32 = 8;
/// The offset of the six arguments of the call, 64 bits each whatever the
/// architecture. A filter loads 32 bits at a time: on the little-endian
/// architectures oscall supports, the low half of argument `n` is at
/// `DATA_ARGS + 8 * n`, and the high half 4 bytes further.
pub const DATA_ARGS: u32 = 16;

impl Instruction {
    /// An instruction from its four fields: `BPF_STMT` and `BPF_JUMP`.
    pub const fn new(code: u16, jt: u8, jf: u8, k: u32) -> Self {
        Self { code, jt, jf, k }
    }

    /// Loads the 32 bits at `offset` of the data into the accumulator:
    /// `BPF_LD | BPF_W | BPF_ABS`.
    pub const fn load(offset: u32) -> Self {
        Self::new(0x20, 0, 0, offset)
    }

    /// Skips `if_equal` instructions when the accumulator is `value`, and
    /// `otherwise` instructions when it is not: `BPF_JMP | BPF_JEQ |
    /// BPF_K`.
    pub const fn jump_if_equal(value: u32, if_equal: u8, otherwise: u8) -> Self {
        Self::new(0x15, if_equal, otherwise, value)
    }

    /// Skips `if_reached` instructions when the accumulator, as an
    /// unsigned number, is `value` or more, and `otherwise` instructions
    /// when it is less: `BPF_JMP | BPF_JGE | BPF_K`.
    pub const fn jump_if_at_least(value: u32, if_reached: u8, otherwise: u8) -> Self {
        Self::new(0x35, if_reached, otherwise, value)
    }

    /// Ends the filter with `action`: `BPF_RET | BPF_K`.
    pub const fn ret(action: Action) -> Self {
        Self::new(0x06, 0, 0, action.value())
    }
}

/// The architecture value (`AUDIT_ARCH_*`) of system calls made by code of
/// the target architecture: what [`DATA_ARCH`] holds for them.
pub const AUDIT_ARCH: u32 = sys::process::seccomp::AUDIT_ARCH;
/// `AUDIT_ARCH_X86_64`. The calls of the x32 ABI have it too, with bit 30
/// set in their number.
pub const AUDIT_ARCH_X86_64: u32 = sys::process::seccomp::AUDIT_ARCH_X86_64;
/// `AUDIT_ARCH_I386`: 32-bit x86, also when the kernel is x86_64.
pub const AUDIT_ARCH_X86: u32 = sys::process::seccomp::AUDIT_ARCH_X86;
/// `AUDIT_ARCH_AARCH64`.
pub const AUDIT_ARCH_AARCH64: u32 = sys::process::seccomp::AUDIT_ARCH_AARCH64;
/// `AUDIT_ARCH_ARM`: 32-bit ARM, also when the kernel is aarch64.
pub const AUDIT_ARCH_ARM: u32 = sys::process::seccomp::AUDIT_ARCH_ARM;
/// `AUDIT_ARCH_RISCV64`.
pub const AUDIT_ARCH_RISCV64: u32 = sys::process::seccomp::AUDIT_ARCH_RISCV64;
/// `AUDIT_ARCH_RISCV32`.
pub const AUDIT_ARCH_RISCV32: u32 = sys::process::seccomp::AUDIT_ARCH_RISCV32;

/// The instructions before the rules: the architecture check and, on
/// x86_64, the refusal of the x32 numbers.
const PREAMBLE: usize = if cfg!(target_arch = "x86_64") { 6 } else { 4 };

/// The bit that marks a system call number of the x32 ABI
/// (`__X32_SYSCALL_BIT`).
const X32_SYSCALL_BIT: u32 = 0x4000_0000;

/// The number of instructions [`build`] writes for `rules` rules: the size
/// of the buffer to give it, usable as the length of an array.
pub const fn len_for(rules: usize) -> usize {
    PREAMBLE + 2 * rules + 1
}

/// Writes into `buf` a filter that takes, for a system call whose number
/// is the first of a pair of `rules`, the action that is the second, and
/// for any other call the action `otherwise`. Returns the program, which
/// is the start of `buf`.
///
/// The numbers are those of the target architecture
/// ([`raw::linux::nr`](crate::raw::linux::nr)). A call made for another
/// architecture (32-bit code in a 64-bit process, where the kernel has
/// that), and on x86_64 a call of the x32 ABI, ends the process
/// ([`Action::KillProcess`]): the numbers would not mean the same calls.
/// When a number is listed twice, its first rule applies.
///
/// # Errors
///
/// [`BufferTooSmall`](crate::ErrorKind::BufferTooSmall) if `buf` is
/// shorter than [`len_for`]`(rules.len())`;
/// [`InvalidInput`](crate::ErrorKind::InvalidInput) for a number that does
/// not fit in 32 bits, and for more rules than a filter can hold (4096
/// instructions: 2044 rules).
pub fn build<'b>(
    buf: &'b mut [Instruction],
    rules: &[(usize, Action)],
    otherwise: Action,
) -> Result<&'b [Instruction]> {
    emit(buf, rules.len(), rules.iter().copied(), otherwise)
}

/// Writes the program of `count` rules.
fn emit(
    buf: &mut [Instruction],
    count: usize,
    rules: impl Iterator<Item = (usize, Action)>,
    otherwise: Action,
) -> Result<&[Instruction]> {
    let len = len_for(count);
    if len > 4096 {
        return Err(ErrorKind::InvalidInput.into());
    }
    let program = buf.get_mut(..len).ok_or(ErrorKind::BufferTooSmall)?;
    let kill = Instruction::ret(Action::KillProcess);
    program[0] = Instruction::load(DATA_ARCH);
    program[1] = Instruction::jump_if_equal(AUDIT_ARCH, 1, 0);
    program[2] = kill;
    program[3] = Instruction::load(DATA_NUMBER);
    if PREAMBLE == 6 {
        program[4] = Instruction::jump_if_at_least(X32_SYSCALL_BIT, 0, 1);
        program[5] = kill;
    }
    let mut at = PREAMBLE;
    for (number, action) in rules.take(count) {
        let number = u32::try_from(number).map_err(|_| ErrorKind::InvalidInput)?;
        program[at] = Instruction::jump_if_equal(number, 0, 1);
        program[at + 1] = Instruction::ret(action);
        at += 2;
    }
    program[at] = Instruction::ret(otherwise);
    Ok(program)
}

/// A filter that allows the system calls whose numbers are in `allowed`,
/// and takes the action `otherwise` for every other: [`build`] with
/// [`Action::Allow`] for each number. See the
/// [module documentation](self#writing-a-list) for what such a list must
/// hold.
pub fn allow_list<'b>(
    buf: &'b mut [Instruction],
    allowed: &[usize],
    otherwise: Action,
) -> Result<&'b [Instruction]> {
    let rules = allowed.iter().map(|&number| (number, Action::Allow));
    emit(buf, allowed.len(), rules, otherwise)
}

/// A filter that takes `action` for the system calls whose numbers are in
/// `denied`, and allows every other: [`build`] with `action` for each
/// number and [`Action::Allow`] for the rest.
pub fn deny_list<'b>(
    buf: &'b mut [Instruction],
    denied: &[usize],
    action: Action,
) -> Result<&'b [Instruction]> {
    let rules = denied.iter().map(|&number| (number, action));
    emit(buf, denied.len(), rules, Action::Allow)
}

crate::macros::flags! {
    /// How a filter is installed: the `SECCOMP_FILTER_FLAG_*`.
    pub struct FilterFlags: u32 {
        /// Every thread of the process gets the filter, not the caller
        /// alone (`SECCOMP_FILTER_FLAG_TSYNC`). It fails, with no thread
        /// changed, if one of them has a filter the caller does not have
        /// (the error is then the identifier of that thread, as the
        /// kernel returns it, which no [`ErrorKind`] names), or is in
        /// strict mode.
        const ALL_THREADS = 1;
        /// Every action of the filter but [`Action::Allow`] is logged,
        /// where the system logs that action
        /// (`SECCOMP_FILTER_FLAG_LOG`).
        const LOG = 1 << 1;
        /// Leaves the mitigation of speculative store bypass as it is,
        /// which installing a filter otherwise switches on for the thread
        /// (`SECCOMP_FILTER_FLAG_SPEC_ALLOW`).
        const ALLOW_SPECULATION = 1 << 2;
    }
}

/// Installs `program` as a system call filter of the calling **thread**:
/// `seccomp(SECCOMP_SET_MODE_FILTER)`. See the
/// [module documentation](self#what-a-filter-is-attached-to) for what
/// that means, and for what the caller must have done first.
///
/// The kernel checks the program (every jump lands inside it, it ends
/// with a return, it only reads the data of a system call) and copies it:
/// the slice is not needed afterwards.
///
/// From the moment this returns, the calling thread makes the system
/// calls its filter allows, and no other: what the rest of the program,
/// its runtime included, does about a call that fails or about a thread
/// that is killed is the caller's concern.
///
/// # Errors
///
/// [`PermissionDenied`](crate::ErrorKind::PermissionDenied) without
/// [`set_no_new_privileges`](super::set_no_new_privileges) nor
/// `CAP_SYS_ADMIN`; [`InvalidInput`](crate::ErrorKind::InvalidInput) for
/// an empty program, one of more than 4096 instructions, and one the
/// kernel refuses; [`OutOfMemory`](crate::ErrorKind::OutOfMemory) when the
/// filters of the thread would exceed what the kernel allows in total;
/// [`Unsupported`](crate::ErrorKind::Unsupported) where there is no such
/// call (qemu-user).
pub fn install(program: &[Instruction], flags: FilterFlags) -> Result<()> {
    sys::process::seccomp::install(program, flags)
}

/// Puts the calling **thread** in strict mode:
/// `seccomp(SECCOMP_SET_MODE_STRICT)`. From then on it may only call
/// `read`, `write`, `exit` (of the thread: not `exit_group`, which is what
/// [`exit`](crate::process::exit) and every runtime call) and
/// `rt_sigreturn`; any other call ends it with `SIGKILL`.
///
/// This is the filter of a computation that needs nothing but descriptors
/// it already has. A thread in that mode can only leave by the `exit`
/// system call ([`raw::linux`](crate::raw::linux)), and what is left of a
/// process whose main thread did so is for its other threads to end.
///
/// Unlike a filter, it needs no privilege and no
/// [`set_no_new_privileges`](super::set_no_new_privileges).
///
/// # Errors
///
/// [`InvalidInput`](crate::ErrorKind::InvalidInput) if the thread has a
/// filter already.
pub fn set_strict() -> Result<()> {
    sys::process::seccomp::set_strict()
}

/// Whether the system calls of a thread are filtered: what [`mode`]
/// returns.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Mode {
    /// They are not.
    Disabled,
    /// Strict mode: [`set_strict`].
    Strict,
    /// One filter or more: [`install`].
    Filter,
}

/// Whether the system calls of the calling thread are filtered:
/// `prctl(PR_GET_SECCOMP)`.
///
/// The question is itself a system call. In strict mode it ends the
/// thread, so [`Mode::Strict`] is never seen; and a filter may forbid it,
/// with whatever action it chose.
pub fn mode() -> Result<Mode> {
    sys::process::seccomp::mode()
}
