//! `process` on Linux and fullrust.
//!
//! Signal numbers and the structures used here are the same on the six
//! architectures supported (`include/uapi/asm-generic/signal.h`,
//! `siginfo.h`); what differs is said where it matters.

pub(crate) mod contain;
pub(crate) mod cred;
pub(crate) mod landlock;
pub(crate) mod ptrace;
pub(crate) mod seccomp;
pub(crate) mod signal;

use core::time::Duration;

use crate::path::with_cstr;
use crate::process::ResourceUsage;
use crate::process::unix::{Limit, Resource};
use crate::sys::{errno, syscall};
use crate::{Error, Result};

const SIGABRT: usize = 6;
const SIGKILL: usize = 9;
pub(crate) const SIGUSR1: i32 = 10;
pub(crate) const SIGUSR2: i32 = 12;
pub(crate) const SIGCHLD: i32 = 17;
pub(crate) const SIGCONT: i32 = 18;
pub(crate) const SIGSTOP: i32 = 19;

const AT_FDCWD: i32 = -100;

const SIG_UNBLOCK: usize = 1;
#[cfg(feature = "alloc")]
const SIG_SETMASK: usize = 2;

/// The size of the kernel's `sigset_t`, which the `rt_sig*` calls take as
/// an argument: 64 signals, on 32-bit and 64-bit architectures alike. A
/// `u64` holds it, and the two values used here, no signal and every
/// signal, read the same whatever the word size and the byte order.
const SIGSET_SIZE: usize = 8;

/// A `struct sigaction` (the kernel's, not libc's) that sets the default
/// disposition: `sa_handler = SIG_DFL` (0), no flag, no restorer, an empty
/// mask. Its layout is `handler, flags, [restorer,] mask`, with the
/// restorer on x86, arm and aarch64 only (`SA_RESTORER`): all zeroes is
/// the same value in every layout, and eight words cover the largest.
type DefaultAction = [usize; 8];

pub(crate) fn id() -> u32 {
    // SAFETY: no argument, and the call cannot fail.
    unsafe { syscall!(GETPID) }.map_or(0, |pid| pid as u32)
}

pub(crate) fn parent_id() -> u32 {
    // SAFETY: no argument, and the call cannot fail.
    unsafe { syscall!(GETPPID) }.map_or(0, |pid| pid as u32)
}

pub(crate) fn exit(code: i32) -> ! {
    loop {
        // SAFETY: terminates every thread of the process; does not return.
        let _ = unsafe { syscall!(EXIT_GROUP, code) };
    }
}

pub(crate) fn abort() -> ! {
    // What libc's `abort` does. First the signal as it is: a handler the
    // program installed runs. If that did not end the process (the handler
    // returned, the signal is ignored or blocked), restore the default
    // disposition, send it again and unblock it.
    let action: DefaultAction = [0; 8];
    let set: u64 = 1 << (SIGABRT - 1);
    // SAFETY: the structures are valid for the calls that read them, and
    // the signal is sent to the calling thread only.
    unsafe {
        let pid = syscall!(GETPID).unwrap_or(0);
        let tid = syscall!(GETTID).unwrap_or(0);
        let _ = syscall!(TGKILL, pid, tid, SIGABRT);
        let _ = syscall!(RT_SIGACTION, SIGABRT, action.as_ptr(), 0, SIGSET_SIZE);
        let _ = syscall!(TGKILL, pid, tid, SIGABRT);
        let _ = syscall!(RT_SIGPROCMASK, SIG_UNBLOCK, &raw const set, 0, SIGSET_SIZE);
    }
    // Not reached, unless the kernel refused all of the above.
    exit(127)
}

pub(crate) const HAS_PROCESSES: bool = true;
/// What separates the directories of a search path.
pub(crate) const SEARCH_SEPARATOR: u8 = b':';
/// What goes between a directory and a name.
pub(crate) const DIR_SEPARATOR: &[u8] = b"/";
/// What a program's name ends with when it has no extension.
pub(crate) const PROGRAM_SUFFIX: &[u8] = b"";

/// An entry of a search path, as the directory it names.
pub(crate) fn search_dir(entry: &[u8]) -> &[u8] {
    entry
}

/// Whether `name` is a name to search for, and not a path.
pub(crate) fn is_bare_name(name: &[u8]) -> bool {
    !name.contains(&b'/')
}

/// Whether `path` is a regular file the caller may execute.
pub(crate) fn is_program(path: &[u8]) -> bool {
    const X_OK: usize = 1;
    const AT_EACCESS: usize = 0x200;

    if !crate::sys::fs::metadata(path, true).is_ok_and(|metadata| metadata.is_file()) {
        return false;
    }
    with_cstr(path, |path| {
        // SAFETY: `path` is a NUL-terminated string.
        let result = unsafe { syscall!(FACCESSAT2, AT_FDCWD, path.as_ptr(), X_OK, AT_EACCESS) };
        match result {
            // An emulator older than the call (Linux 5.8): the same check
            // with the real identity, which is nearly always the same.
            Err(error) if error.raw_os_error() == errno::ENOSYS => {
                // SAFETY: as above.
                unsafe { syscall!(FACCESSAT, AT_FDCWD, path.as_ptr(), X_OK) }
            }
            result => result,
        }
    })
    .is_ok()
}

/// `kill`: `pid` may be negative, for a process group.
pub(crate) fn send_signal(pid: i32, signal: i32) -> Result<()> {
    // SAFETY: no memory is involved.
    unsafe { syscall!(KILL, pid, signal) }.map(drop)
}

pub(crate) fn exists(pid: u32) -> Result<bool> {
    match send_signal(pid as i32, 0) {
        Ok(()) => Ok(true),
        Err(error) => exists_from(error),
    }
}

/// What a failure to send signal 0 says.
fn exists_from(error: Error) -> Result<bool> {
    match error.raw_os_error() {
        errno::ESRCH => Ok(false),
        // It is there, and someone else's.
        errno::EPERM => Ok(true),
        _ => Err(error),
    }
}

pub(crate) fn kill(pid: u32) -> Result<()> {
    send_signal(pid as i32, SIGKILL as i32)
}

/// `struct rusage`: two `__kernel_old_timeval` (seconds and microseconds,
/// each a `long`) and fourteen `long`s, the first of which is the peak
/// resident set size in kibibytes.
pub(crate) type RUsage = [isize; 18];

pub(crate) fn usage_from(usage: &RUsage) -> ResourceUsage {
    let time = |seconds: isize, micros: isize| {
        Duration::new(seconds.max(0) as u64, 0)
            + Duration::from_micros(micros.clamp(0, 999_999) as u64)
    };
    ResourceUsage {
        user_time: time(usage[0], usage[1]),
        system_time: time(usage[2], usage[3]),
        max_resident_memory: (usage[4].max(0) as u64).saturating_mul(1024),
    }
}

pub(crate) fn resource_usage() -> Result<ResourceUsage> {
    const RUSAGE_SELF: usize = 0;
    let mut usage: RUsage = [0; 18];
    // SAFETY: the kernel writes one `struct rusage`.
    unsafe { syscall!(GETRUSAGE, RUSAGE_SELF, &raw mut usage) }?;
    Ok(usage_from(&usage))
}

/// `RLIM64_INFINITY`.
const UNLIMITED: u64 = u64::MAX;

/// The `RLIMIT_*` number: `include/uapi/asm-generic/resource.h`, which the
/// six architectures supported share.
fn resource_number(resource: Resource) -> usize {
    match resource {
        Resource::CpuTime => 0,
        Resource::FileSize => 1,
        Resource::Data => 2,
        Resource::Stack => 3,
        Resource::CoreSize => 4,
        Resource::Processes => 6,
        Resource::OpenFiles => 7,
        Resource::LockedMemory => 8,
        Resource::AddressSpace => 9,
    }
}

pub(crate) fn limit(resource: Resource) -> Result<Limit> {
    // `struct rlimit64`: the soft limit, then the hard one.
    let mut old = [0u64; 2];
    // SAFETY: the kernel writes one `struct rlimit64`; process 0 is the
    // caller.
    unsafe { syscall!(PRLIMIT64, 0, resource_number(resource), 0, &raw mut old) }?;
    let value = |raw: u64| (raw != UNLIMITED).then_some(raw);
    Ok(Limit {
        soft: value(old[0]),
        hard: value(old[1]),
    })
}

/// `limit` as a `struct rlimit64`: the soft limit, then the hard one.
fn raw_limit(limit: Limit) -> Result<[u64; 2]> {
    let raw = |value: Option<u64>| match value {
        None => Ok(UNLIMITED),
        Some(UNLIMITED) => Err(Error::from(crate::ErrorKind::InvalidInput)),
        Some(value) => Ok(value),
    };
    Ok([raw(limit.soft)?, raw(limit.hard)?])
}

pub(crate) fn set_limit(resource: Resource, limit: Limit) -> Result<()> {
    let new = raw_limit(limit)?;
    // SAFETY: the kernel reads one `struct rlimit64`.
    unsafe { syscall!(PRLIMIT64, 0, resource_number(resource), &raw const new, 0) }.map(drop)
}

pub(crate) fn get_priority(pid: u32) -> Result<i32> {
    nice(0, pid)
}

pub(crate) fn set_priority(pid: u32, value: i32) -> Result<()> {
    set_nice(0, pid, value)
}

/// `which` is `PRIO_PROCESS` (0), `PRIO_PGRP` (1) or `PRIO_USER` (2), from
/// `include/uapi/linux/resource.h`.
pub(crate) fn nice(which: u32, who: u32) -> Result<i32> {
    // The system call answers 20 less the value, so that no answer is
    // negative and none is taken for an error.
    // SAFETY: getpriority takes two integers.
    let raw = unsafe { syscall!(GETPRIORITY, which, who) }?;
    Ok(20 - raw as i32)
}

pub(crate) fn set_nice(which: u32, who: u32, nice: i32) -> Result<()> {
    // SAFETY: setpriority takes three integers.
    unsafe { syscall!(SETPRIORITY, which, who, nice) }.map(drop)
}

pub(crate) fn process_group(pid: u32) -> Result<u32> {
    // SAFETY: no memory is involved.
    unsafe { syscall!(GETPGID, pid) }.map(|pgid| pgid as u32)
}

pub(crate) fn session(pid: u32) -> Result<u32> {
    // SAFETY: no memory is involved.
    unsafe { syscall!(GETSID, pid) }.map(|sid| sid as u32)
}

pub(crate) fn set_process_group(pid: u32, group: u32) -> Result<()> {
    // SAFETY: the call takes two integer IDs.
    unsafe { syscall!(SETPGID, pid, group) }.map(drop)
}

pub(crate) fn create_session() -> Result<u32> {
    // SAFETY: the call takes no arguments.
    unsafe { syscall!(SETSID) }.map(|id| id as u32)
}

#[cfg(feature = "alloc")]
pub(crate) use spawn::{Child, fork, spawn, wait_pidfd};

#[cfg(feature = "alloc")]
mod setup;

#[cfg(feature = "alloc")]
mod spawn {
    use core::ffi::{c_char, c_void};

    use super::contain::{self, CloneArgs};
    use super::cred::ChildSecurity;
    use super::setup::Setup;
    use super::{
        AT_FDCWD, DefaultAction, RUsage, SIG_SETMASK, SIGCHLD, SIGKILL, SIGSET_SIZE, SIGSTOP,
        usage_from,
    };
    use crate::mem::Protection;
    use crate::process::{CStrings, Command, ExitStatus, ResourceUsage, Stdio};
    use crate::sys::io::fcntl;
    use crate::sys::{check, errno, mem, nr, syscall};
    use crate::{AsHandle, BorrowedHandle, Error, ErrorKind, OwnedHandle, Result};

    const O_RDONLY: usize = 0;
    const O_RDWR: usize = 2;
    /// The same on every architecture.
    const O_CLOEXEC: usize = 0o2000000;
    const F_SETFD: usize = 2;
    const F_DUPFD_CLOEXEC: usize = 1030;

    /// The bits of the flags of `clone` that are the exit signal.
    const CSIGNAL: usize = 0xff;
    pub(crate) const CLONE_VM: usize = 0x100;
    pub(crate) const CLONE_FILES: usize = 0x400;
    const CLONE_PIDFD: usize = 0x1000;
    const CLONE_VFORK: usize = 0x4000;

    pub(crate) const P_PID: usize = 1;
    const P_PIDFD: usize = 3;
    const WNOHANG: usize = 1;
    pub(crate) const WEXITED: usize = 4;
    const CLD_EXITED: i32 = 1;
    const CLD_KILLED: i32 = 2;
    const CLD_DUMPED: i32 = 3;

    /// The highest signal number (`_NSIG`).
    const SIGNALS: usize = 64;

    /// The stack the child runs on until it calls `execve`. It runs a few
    /// small functions that make system calls.
    pub(crate) const STACK_SIZE: usize = 64 * 1024;

    /// What the child needs. Everything is prepared by the parent: the
    /// child only makes system calls.
    #[repr(C)]
    struct Exec {
        program: *const c_char,
        argv: *const *const c_char,
        envp: *const *const c_char,
        /// Null to stay in the parent's directory.
        dir: *const c_char,
        /// The descriptor to install as each standard one; -1 to leave the
        /// parent's alone. One that is not its own target is 3 or more.
        stdio: [i32; 3],
        /// The write end of a close-on-exec pipe, 3 or more: the child
        /// writes the error number there if it cannot run the program.
        error: i32,
        /// Whether to start a session.
        session: bool,
        /// The process group to join, 0 for a new one, -1 for the parent's.
        group: i32,
        /// The two ends of a pipe, or -1: the child closes the second and
        /// reads a byte from the first before anything else, which the
        /// parent writes once it has written the maps of the child's user
        /// namespace and the offsets of its time namespace.
        sync: [i32; 2],
        /// The write end of a pipe, or -1: the child first makes itself a
        /// time namespace for its program (`unshare`), and writes a byte
        /// there to say that the parent may write its offsets.
        unshare_time: i32,
        /// The directory of a cgroup to join by writing to its
        /// `cgroup.procs`, where `clone3` could not put the child there;
        /// -1 otherwise.
        cgroup: i32,
        /// Whether to set `PR_SET_NO_NEW_PRIVS`.
        no_new_privileges: bool,
        /// The mask, the limits, the identity and the parent death signal.
        setup: Setup,
        /// The capabilities and the system call filter.
        security: ChildSecurity,
    }

    /// Creates a child process that shares the memory of the caller, runs
    /// `f(arg)` on the stack that ends at `stack`, and suspends the caller
    /// until the child calls `execve` or exits (`flags` has
    /// `CLONE_VM | CLONE_VFORK`; without the second the two run at once,
    /// and without the first the child runs the same code on a copy).
    /// Returns the child's process identifier, or a negative error number.
    ///
    /// The first three arguments of `clone` are the same on every
    /// architecture (flags, stack, parent tid pointer, which with
    /// `CLONE_PIDFD` receives the pidfd); the order of the last two varies,
    /// and they are not used with these flags.
    ///
    /// The function and its argument travel on the child's stack. The
    /// child never returns into the caller's frames: it has its own stack,
    /// and `f` does not return.
    ///
    /// # Safety
    ///
    /// `stack` must be the end of a writable region large enough for `f`.
    /// `f` runs in a copy of the calling thread that shares its memory and
    /// its thread-local storage: it must only make system calls, and must
    /// not allocate, panic, take locks nor touch thread-local state.
    #[cfg(target_arch = "x86_64")]
    #[unsafe(naked)]
    pub(crate) unsafe extern "C" fn clone_vfork(
        flags: usize,
        stack: *mut u8,
        pidfd: *mut i32,
        f: unsafe extern "C" fn(*mut c_void) -> !,
        arg: *mut c_void,
    ) -> isize {
        // rdi = flags, rsi = stack, rdx = pidfd, rcx = f, r8 = arg.
        // clone(rdi = flags, rsi = stack, rdx = ptid, r10 = ctid, r8 = tls).
        core::arch::naked_asm!(
            "and rsi, -16",
            "sub rsi, 16",
            "mov [rsi], rcx",
            "mov [rsi + 8], r8",
            "xor r10d, r10d",
            "xor r8d, r8d",
            "mov eax, {clone}",
            "syscall",
            "test rax, rax",
            "jz 2f",
            "ret",
            // The child: rsp is the new stack, 16-byte aligned once the
            // two words are popped, as the ABI wants before a call.
            "2:",
            "xor ebp, ebp",
            "pop rax",
            "pop rdi",
            "call rax",
            "ud2",
            clone = const nr::CLONE,
        )
    }

    /// See the x86_64 version.
    #[cfg(target_arch = "x86")]
    #[unsafe(naked)]
    pub(crate) unsafe extern "C" fn clone_vfork(
        flags: usize,
        stack: *mut u8,
        pidfd: *mut i32,
        f: unsafe extern "C" fn(*mut c_void) -> !,
        arg: *mut c_void,
    ) -> isize {
        // After the push: [esp + 8] = flags, + 12 = stack, + 16 = pidfd,
        // + 20 = f, + 24 = arg.
        // clone(ebx = flags, ecx = stack, edx = ptid, esi = tls, edi = ctid).
        core::arch::naked_asm!(
            "push ebx",
            "mov ecx, [esp + 12]",
            "and ecx, -16",
            "sub ecx, 16",
            "mov eax, [esp + 24]",
            "mov [ecx], eax",
            "mov eax, [esp + 20]",
            "mov [ecx + 4], eax",
            "mov ebx, [esp + 8]",
            "mov edx, [esp + 16]",
            "mov eax, {clone}",
            "int 0x80",
            "test eax, eax",
            "jz 2f",
            "pop ebx",
            "ret",
            // The child: esp is 16-byte aligned and points to the argument,
            // as the ABI wants at a call.
            "2:",
            "xor ebp, ebp",
            "mov eax, [esp + 4]",
            "call eax",
            "ud2",
            clone = const nr::CLONE,
        )
    }

    /// See the x86_64 version.
    #[cfg(target_arch = "aarch64")]
    #[unsafe(naked)]
    pub(crate) unsafe extern "C" fn clone_vfork(
        flags: usize,
        stack: *mut u8,
        pidfd: *mut i32,
        f: unsafe extern "C" fn(*mut c_void) -> !,
        arg: *mut c_void,
    ) -> isize {
        // x0 = flags, x1 = stack, x2 = pidfd, x3 = f, x4 = arg.
        // clone(x0 = flags, x1 = stack, x2 = ptid, x3 = tls, x4 = ctid).
        core::arch::naked_asm!(
            // `bti c`, a no-op where branch target identification is off.
            "hint #34",
            "and x1, x1, #-16",
            "stp x3, x4, [x1, #-16]!",
            "mov x3, #0",
            "mov x4, #0",
            "mov x8, {clone}",
            "svc #0",
            "cbz x0, 2f",
            "ret",
            // The child: sp is the new stack, 16-byte aligned.
            "2:",
            "mov x29, #0",
            "mov x30, #0",
            "ldp x1, x0, [sp]",
            "blr x1",
            "brk #1",
            clone = const nr::CLONE,
        )
    }

    /// See the x86_64 version.
    #[cfg(target_arch = "arm")]
    #[unsafe(naked)]
    pub(crate) unsafe extern "C" fn clone_vfork(
        flags: usize,
        stack: *mut u8,
        pidfd: *mut i32,
        f: unsafe extern "C" fn(*mut c_void) -> !,
        arg: *mut c_void,
    ) -> isize {
        // r0 = flags, r1 = stack, r2 = pidfd, r3 = f, [sp] = arg.
        // clone(r0 = flags, r1 = stack, r2 = ptid, r3 = tls, r4 = ctid),
        // with the number in r7. Every instruction exists in both the ARM
        // and the Thumb-2 instruction sets.
        core::arch::naked_asm!(
            "push {{r4, r7}}",
            "ldr r4, [sp, #8]",
            "bic r1, r1, #15",
            "str r4, [r1, #-4]!",
            "str r3, [r1, #-4]!",
            "mov r7, #{clone}",
            "svc 0",
            "cmp r0, #0",
            "beq 2f",
            "pop {{r4, r7}}",
            "bx lr",
            // The child: sp is the new stack, 8-byte aligned.
            "2:",
            "mov r11, #0",
            "mov lr, #0",
            "ldr r1, [sp]",
            "ldr r0, [sp, #4]",
            "blx r1",
            "udf #0",
            clone = const nr::CLONE,
        )
    }

    /// See the x86_64 version.
    #[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
    #[unsafe(naked)]
    pub(crate) unsafe extern "C" fn clone_vfork(
        flags: usize,
        stack: *mut u8,
        pidfd: *mut i32,
        f: unsafe extern "C" fn(*mut c_void) -> !,
        arg: *mut c_void,
    ) -> isize {
        // a0 = flags, a1 = stack, a2 = pidfd, a3 = f, a4 = arg.
        // clone(a0 = flags, a1 = stack, a2 = ptid, a3 = tls, a4 = ctid),
        // with the number in a7.
        #[cfg(target_arch = "riscv64")]
        core::arch::naked_asm!(
            "andi a1, a1, -16",
            "addi a1, a1, -16",
            "sd a3, 0(a1)",
            "sd a4, 8(a1)",
            "li a7, {clone}",
            "ecall",
            "beqz a0, 2f",
            "ret",
            // The child: sp is the new stack, 16-byte aligned.
            "2:",
            "mv s0, zero",
            "mv ra, zero",
            "ld a1, 0(sp)",
            "ld a0, 8(sp)",
            "jalr a1",
            "unimp",
            clone = const nr::CLONE,
        );
        #[cfg(target_arch = "riscv32")]
        core::arch::naked_asm!(
            "andi a1, a1, -16",
            "addi a1, a1, -16",
            "sw a3, 0(a1)",
            "sw a4, 4(a1)",
            "li a7, {clone}",
            "ecall",
            "beqz a0, 2f",
            "ret",
            "2:",
            "mv s0, zero",
            "mv ra, zero",
            "lw a1, 0(sp)",
            "lw a0, 4(sp)",
            "jalr a1",
            "unimp",
            clone = const nr::CLONE,
        );
    }

    /// What the child runs. It shares the parent's memory: see
    /// [`clone_vfork`] for what it may do.
    ///
    /// # Safety
    ///
    /// `arg` must point to an [`Exec`] whose pointers are valid, in a
    /// process created by `clone_vfork` with every signal blocked.
    unsafe extern "C" fn child(arg: *mut c_void) -> ! {
        // SAFETY: the caller's contract.
        let exec = unsafe { &*arg.cast::<Exec>() };
        // SAFETY: as above.
        let code = unsafe { exec_program(exec) }.raw_os_error();
        // SAFETY: `code` is four readable bytes; then the child exits,
        // without running anything of the program it shares memory with.
        unsafe {
            let _ = syscall!(WRITE, exec.error, &raw const code, size_of::<i32>());
            exec.security.exit(127)
        }
    }

    /// Sets the child up and runs the program. Only returns if that failed.
    ///
    /// # Safety
    ///
    /// As for [`child`].
    unsafe fn exec_program(exec: &Exec) -> Error {
        // SAFETY: the pointers of `exec` are valid C strings and arrays;
        // the descriptors closed and replaced are the child's own copies.
        let result: Result<usize> = unsafe {
            (|| {
                if exec.unshare_time >= 0 {
                    syscall!(UNSHARE, contain::CLONE_NEWTIME)?;
                    syscall!(WRITE, exec.unshare_time, b"t".as_ptr(), 1usize)?;
                }
                if exec.sync[0] >= 0 {
                    // The copy of the parent's end first: the read must
                    // end if the parent dies.
                    let _ = syscall!(CLOSE, exec.sync[1]);
                    let mut byte = 0u8;
                    if syscall!(READ, exec.sync[0], &raw mut byte, 1usize)? != 1 {
                        // The parent gave up, and does not listen.
                        return Err(Error::from_raw_os_error(errno::ECANCELED));
                    }
                }
                if exec.cgroup >= 0 {
                    contain::join_cgroup(exec.cgroup)?;
                }

                // The dispositions are the child's own (no CLONE_SIGHAND).
                // Defaults for all: a handler must not run in this process
                // once signals are unblocked, and the program should not
                // start with signals ignored because its parent chose so.
                let action: DefaultAction = [0; 8];
                let mut signal = 1;
                while signal <= SIGNALS {
                    if signal != SIGKILL && signal != SIGSTOP as usize {
                        let _ = syscall!(RT_SIGACTION, signal, action.as_ptr(), 0, SIGSET_SIZE);
                    }
                    signal += 1;
                }

                if exec.session {
                    syscall!(SETSID)?;
                } else if exec.group >= 0 {
                    syscall!(SETPGID, 0, exec.group)?;
                }

                let mut target = 0;
                while target < 3 {
                    let fd = exec.stdio[target as usize];
                    if fd == target {
                        // Already in place, but close-on-exec perhaps.
                        fcntl(fd, F_SETFD, 0)?;
                    } else if fd >= 0 {
                        // The duplicate is not close-on-exec.
                        syscall!(DUP3, fd, target, 0)?;
                    }
                    target += 1;
                }

                // Nothing else passes: close every other descriptor, which
                // catches those opened without close-on-exec by code that
                // is not oscall's. The error pipe stays, and closes itself
                // when the program starts, as does the socket the listener
                // of a filter is sent through.
                // The ruleset of Landlock closes itself likewise.
                // `close_range` is from Linux 5.9, an emulator may lack it,
                // and a system call filter may refuse it (older container
                // runtimes, systemd's `SystemCallFilter=`): the list of
                // `/proc/self/fd` is then closed one by one, and a child
                // that can do neither fails rather than let them through.
                let [relay, ruleset] = exec.security.kept();
                let mut kept = [exec.error, relay, ruleset];
                // In ascending order; those that are not there (-1) come
                // first, and keep nothing.
                if kept[0] > kept[1] {
                    kept.swap(0, 1);
                }
                if kept[1] > kept[2] {
                    kept.swap(1, 2);
                }
                if kept[0] > kept[1] {
                    kept.swap(0, 1);
                }
                let mut first = 3;
                let mut closed = Ok(0);
                for keep in kept {
                    if keep > first {
                        closed = closed.and(syscall!(CLOSE_RANGE, first, keep - 1, 0));
                    }
                    first = first.max(keep + 1);
                }
                closed = closed.and(syscall!(CLOSE_RANGE, first, u32::MAX, 0));
                if let Err(error) = closed {
                    // What `close_range` said is the reason; that of the
                    // list would only say why there is no way around it.
                    close_listed(&kept).map_err(|_| error)?;
                }

                // While the child has the privileges it started with.
                exec.security.before_identity()?;
                exec.setup.apply()?;

                if !exec.dir.is_null() {
                    syscall!(CHDIR, exec.dir)?;
                }

                let none: u64 = 0;
                syscall!(RT_SIGPROCMASK, SIG_SETMASK, &raw const none, 0, SIGSET_SIZE)?;

                if exec.no_new_privileges {
                    syscall!(
                        PRCTL,
                        contain::PR_SET_NO_NEW_PRIVS,
                        1usize,
                        0usize,
                        0usize,
                        0usize
                    )?;
                }

                // Last: under a filter, little else may be called.
                exec.security.before_exec()?;

                syscall!(EXECVE, exec.program, exec.argv, exec.envp)
            })()
        };
        match result {
            Err(error) => error,
            // `execve` does not return when it succeeds.
            Ok(_) => Error::from_raw_os_error(errno::EIO),
        }
    }

    /// Closes every descriptor from 3 on but those of `kept`, by the list
    /// of `/proc/self/fd`: what the child does where `close_range` fails.
    /// System calls only, on a buffer of this stack, and nothing that can
    /// panic.
    ///
    /// The kernel lists the descriptors in the order of their numbers and
    /// goes on from the number after the last it gave, so that closing
    /// those already listed skips none.
    ///
    /// # Safety
    ///
    /// As for [`child`].
    unsafe fn close_listed(kept: &[i32; 3]) -> Result<()> {
        /// Where the name starts in a `struct linux_dirent64`.
        const NAME: usize = 19;
        let path = c"/proc/self/fd";
        // SAFETY: the path is a C string.
        let dir =
            unsafe { syscall!(OPENAT, AT_FDCWD, path.as_ptr(), O_RDONLY | O_CLOEXEC, 0) }? as i32;
        let mut buf = [0u8; 512];
        let result = loop {
            // SAFETY: `buf` is writable for its length.
            let len = match unsafe { syscall!(GETDENTS64, dir, buf.as_mut_ptr(), buf.len()) } {
                Ok(0) => break Ok(()),
                Ok(len) => len.min(buf.len()),
                Err(error) => break Err(error),
            };
            let mut pos = 0;
            while pos < len {
                let record = match buf.get(pos..len) {
                    Some(record) if record.len() > NAME => record,
                    _ => break,
                };
                let reclen = u16::from_ne_bytes([record[16], record[17]]) as usize;
                let Some(name) = record.get(NAME..reclen) else {
                    break;
                };
                pos += reclen;
                // A number, or "." and "..".
                let mut fd: i32 = 0;
                let mut digits = 0;
                for &byte in name {
                    if byte == 0 {
                        break;
                    }
                    let digit = byte.wrapping_sub(b'0');
                    let next = fd
                        .checked_mul(10)
                        .and_then(|fd| fd.checked_add(digit.into()));
                    match next {
                        Some(next) if digit <= 9 => fd = next,
                        _ => {
                            digits = 0;
                            break;
                        }
                    }
                    digits += 1;
                }
                if digits > 0 && fd >= 3 && fd != dir && !kept.contains(&fd) {
                    // SAFETY: the child's own copy of the descriptor.
                    let _ = unsafe { syscall!(CLOSE, fd) };
                }
            }
            // A record the kernel did not write whole.
            if pos < len {
                break Err(Error::from_raw_os_error(errno::EIO));
            }
        };
        // SAFETY: as above.
        let _ = unsafe { syscall!(CLOSE, dir) };
        result
    }

    /// The calling process's environment for a child to inherit.
    fn inherited_environment(env: &mut CStrings) -> Result<()> {
        // The kernel hands the environment to the process once, on its
        // initial stack, and forgets it. Who keeps it afterwards is the
        // runtime: `std` knows (it asks libc where there is one).
        #[cfg(feature = "std")]
        for (name, value) in std::env::vars_os() {
            env.push(&[name.as_encoded_bytes(), b"=", value.as_encoded_bytes()])?;
        }
        // Without it, what the kernel remembers: the initial environment.
        #[cfg(not(feature = "std"))]
        {
            let path = c"/proc/self/environ";
            // SAFETY: the path is a C string.
            let fd = unsafe { syscall!(OPENAT, AT_FDCWD, path.as_ptr(), O_RDONLY | O_CLOEXEC, 0) }?;
            // SAFETY: the descriptor was just opened.
            let file = unsafe { OwnedHandle::from_raw(fd as i32) };
            let mut data = alloc::vec::Vec::<u8>::new();
            loop {
                data.try_reserve(4096).map_err(|_| ErrorKind::OutOfMemory)?;
                let spare = data.spare_capacity_mut();
                // SAFETY: `spare` is writable for its length.
                let n = unsafe { syscall!(READ, file.as_raw(), spare.as_mut_ptr(), spare.len()) }?;
                if n == 0 {
                    break;
                }
                // SAFETY: the kernel wrote `n` more bytes.
                unsafe { data.set_len(data.len() + n) };
            }
            for variable in data.split(|byte| *byte == 0) {
                if !variable.is_empty() {
                    env.push(&[variable])?;
                }
            }
        }
        Ok(())
    }

    /// A duplicate of `fd` that is not one of the standard descriptors.
    fn duplicate_above_stdio(fd: i32) -> Result<OwnedHandle> {
        // SAFETY: no memory is involved.
        let new = unsafe { fcntl(fd, F_DUPFD_CLOEXEC, 3) }?;
        // SAFETY: the descriptor was just created.
        Ok(unsafe { OwnedHandle::from_raw(new as i32) })
    }

    /// The memory the child runs on, unmapped when dropped.
    struct Stack(*mut u8);

    impl Drop for Stack {
        fn drop(&mut self) {
            // SAFETY: the mapping is ours, and the child no longer uses it:
            // it has called `execve`, or exited, or (emulated as a `fork`)
            // has its own copy.
            let _ = unsafe { mem::unmap(self.0, STACK_SIZE) };
        }
    }

    pub(crate) struct Child {
        pid: u32,
        pidfd: OwnedHandle,
        /// The listener of the filter the child installed, until it is
        /// taken.
        listener: Option<OwnedHandle>,
    }

    /// What it takes to bring the listener of a child's filter back: the
    /// two ends of a socket, and the memory two short-lived processes run
    /// on (see `cred::Relay`).
    struct RelayParts {
        ours: OwnedHandle,
        /// The child's end, until the child has its copy.
        theirs: Option<OwnedHandle>,
        stacks: *mut u8,
    }

    impl RelayParts {
        fn new() -> Result<Self> {
            let (ours, mut theirs) = crate::sys::net::handle_channel()?;
            // The child installs its standard descriptors before it uses
            // this one.
            if theirs.as_raw() < 3 {
                theirs = duplicate_above_stdio(theirs.as_raw())?;
            }
            let stacks =
                crate::mem::map_anonymous(2 * STACK_SIZE, Protection::READ | Protection::WRITE)?;
            Ok(Self {
                ours,
                theirs: Some(theirs),
                stacks,
            })
        }
    }

    impl Drop for RelayParts {
        fn drop(&mut self) {
            // SAFETY: the mapping is ours. The child has a copy of it,
            // not this one: a child with a filter does not share the
            // memory of its parent.
            let _ = unsafe { mem::unmap(self.stacks, 2 * STACK_SIZE) };
        }
    }

    pub(crate) fn spawn(command: &Command<'_>) -> Result<Child> {
        // Everything that allocates or can fail for an ordinary reason
        // happens before the child exists.
        let mut paths = CStrings::new();
        match command.current_dir {
            // The program is relative to the caller's directory, and the
            // child looks for it from its own.
            Some(_) if !command.program.is_empty() && !command.program.starts_with(b"/") => {
                let here = crate::fs::current_dir_vec()?;
                // A directory out of reach of the root has no path
                // ("(unreachable)/...").
                if !here.starts_with(b"/") {
                    return Err(ErrorKind::NotFound.into());
                }
                paths.push(&[&here, b"/", command.program])?;
            }
            _ => paths.push(&[command.program])?,
        }
        if let Some(dir) = command.current_dir {
            paths.push(&[dir])?;
        }
        let group = match command.process_group {
            None => -1,
            Some(group) => i32::try_from(group).map_err(|_| ErrorKind::InvalidInput)?,
        };
        let mut argv = CStrings::new();
        argv.push(&[command.arg0.unwrap_or(command.program)])?;
        for arg in command.args.iter() {
            argv.push(&[arg])?;
        }
        let mut envp = CStrings::new();
        match command.env {
            Some(vars) => {
                for var in vars.iter() {
                    envp.push(&[var])?;
                }
            }
            None => inherited_environment(&mut envp)?,
        }
        let paths = paths.pointers()?;
        let argv = argv.pointers()?;
        let envp = envp.pointers()?;
        let mut limits = alloc::vec::Vec::new();
        let setup = Setup::new(command, &mut limits)?;
        let relay = if command.linux.seccomp_listener {
            Some(RelayParts::new()?)
        } else {
            None
        };
        // The ruleset of Landlock, which the child needs after it has
        // installed its standard descriptors: out of their way, and held
        // until the child has its copy.
        let mut ruleset_moved = None;
        let ruleset = match command.linux.landlock {
            None => -1,
            Some(ruleset) if ruleset.as_raw() < 0 => return Err(ErrorKind::BadHandle.into()),
            Some(ruleset) if ruleset.as_raw() < 3 => ruleset_moved
                .insert(duplicate_above_stdio(ruleset.as_raw())?)
                .as_raw(),
            Some(ruleset) => ruleset.as_raw(),
        };
        let security = ChildSecurity::new(
            &command.linux,
            command.setup.uid.is_some(),
            relay.as_ref().and_then(|relay| {
                let theirs = relay.theirs.as_ref()?;
                Some((theirs.as_raw(), relay.stacks))
            }),
            ruleset,
        )?;
        let own_memory = setup.changes_identity() || security.needs_own_memory();

        // Linux's own (`process::linux`). The maps of a new user namespace
        // are written by this thread while the child waits on a pipe.
        let mut namespaces = contain::clone_flags(command.linux.namespaces);
        let maps = contain::Maps::new(&command.linux)?;
        let sync = match maps {
            Some(_) => Some(crate::sys::io::pipe()?),
            None => None,
        };
        // The offsets of a time namespace can be written until a process
        // is in it. A child that shares this memory enters the namespace
        // it was created for when it runs its program; one that has a copy
        // is in it from the start, too early for that. Such a child is
        // created outside, makes the namespace itself, says so, and
        // enters it with its program like the other.
        let unshare_time = match &maps {
            Some(maps) if own_memory && maps.has_time_offsets() => {
                namespaces &= !contain::CLONE_NEWTIME;
                Some(crate::sys::io::pipe()?)
            }
            _ => None,
        };
        let cgroup = command.linux.cgroup.map(|cgroup| cgroup.as_raw());

        // The descriptors to install. One that sits on another standard
        // descriptor than its own would be overwritten while the child
        // installs them: it is moved out of the way here. These and the
        // null device are held until the child has them.
        let mut held: [Option<OwnedHandle>; 4] = [None, None, None, None];
        let mut held_count = 0;
        let mut null = None;
        let mut stdio = [-1; 3];
        for (target, source) in command.stdio.iter().enumerate() {
            let fd = match source {
                Stdio::Inherit => continue,
                Stdio::Handle(handle) => handle.as_raw(),
                Stdio::Null => match null {
                    Some(fd) => fd,
                    None => {
                        let path = c"/dev/null";
                        // SAFETY: the path is a C string.
                        let fd = unsafe {
                            syscall!(OPENAT, AT_FDCWD, path.as_ptr(), O_RDWR | O_CLOEXEC, 0)
                        }? as i32;
                        // SAFETY: the descriptor was just opened.
                        held[held_count] = Some(unsafe { OwnedHandle::from_raw(fd) });
                        held_count += 1;
                        null = Some(fd);
                        fd
                    }
                },
            };
            if fd < 0 {
                // -1 would mean "inherit" to the child.
                return Err(ErrorKind::BadHandle.into());
            }
            stdio[target] = if fd < 3 && fd != target as i32 {
                let moved = duplicate_above_stdio(fd)?;
                let fd = moved.as_raw();
                held[held_count] = Some(moved);
                held_count += 1;
                fd
            } else {
                fd
            };
        }

        // The pipe the child reports a failure through. Shared memory
        // would do on Linux itself, but not under an emulator that turns
        // this `clone` into a `fork` (qemu-user).
        let (error_read, mut error_write) = crate::sys::io::pipe()?;
        if error_write.as_raw() < 3 {
            error_write = duplicate_above_stdio(error_write.as_raw())?;
        }

        let mut exec = Exec {
            program: paths[0],
            argv: argv.as_ptr(),
            envp: envp.as_ptr(),
            dir: if command.current_dir.is_some() {
                paths[1]
            } else {
                core::ptr::null()
            },
            stdio,
            error: error_write.as_raw(),
            session: command.new_session,
            group,
            sync: match &sync {
                Some((read, write)) => [read.as_raw(), write.as_raw()],
                None => [-1, -1],
            },
            unshare_time: match &unshare_time {
                Some((_, write)) => write.as_raw(),
                None => -1,
            },
            cgroup: -1,
            no_new_privileges: command.linux.no_new_privileges,
            setup,
            security,
        };

        let stack = Stack(crate::mem::map_anonymous(
            STACK_SIZE,
            Protection::READ | Protection::WRITE,
        )?);
        // SAFETY: the end of the mapping.
        let stack_end = unsafe { stack.0.add(STACK_SIZE) };

        // No signal handler may run in the child, which shares this
        // thread's memory: block them all, including those a libc keeps
        // for itself. The child unblocks them once the dispositions are
        // back to their defaults.
        let all: u64 = !0;
        let mut saved: u64 = 0;
        // SAFETY: both sets are valid for the call.
        unsafe {
            syscall!(
                RT_SIGPROCMASK,
                SIG_SETMASK,
                &raw const all,
                &raw mut saved,
                SIGSET_SIZE
            )
        }?;

        // A child that waits for this thread cannot suspend it: without
        // CLONE_VFORK the two run at once, and the stack and `exec` are
        // kept until the pipe below says the child is done with them.
        let suspend = if sync.is_some() { 0 } else { CLONE_VFORK };
        // A child that changes its identity gets a copy of the memory
        // instead of sharing it (see `Setup::changes_identity`). Nothing
        // else differs: it runs the same code on the copy of the stack.
        let memory = if own_memory { 0 } else { CLONE_VM };
        let mut pidfd: i32 = -1;
        let mut cloned = None;
        // `clone` has no argument for a cgroup, and no bit left for the
        // time namespace: its flag is one of the exit signal's.
        let time = namespaces & CSIGNAL;
        if cgroup.is_some() || time != 0 {
            let args = CloneArgs {
                flags: (memory | suspend | CLONE_PIDFD | namespaces) as u64
                    | if cgroup.is_some() {
                        contain::CLONE_INTO_CGROUP
                    } else {
                        0
                    },
                pidfd: (&raw mut pidfd).addr() as u64,
                exit_signal: SIGCHLD as u64,
                stack: stack.0.addr() as u64,
                stack_size: STACK_SIZE as u64,
                cgroup: cgroup.unwrap_or(0) as u64,
                ..CloneArgs::default()
            };
            // SAFETY: as for `clone_vfork` below.
            let result = check(unsafe {
                contain::clone3_vfork(
                    &raw const args,
                    size_of::<CloneArgs>(),
                    child,
                    (&raw mut exec).cast(),
                ) as usize
            });
            match result {
                // No `clone3` (an emulator, a system call filter): the
                // child joins the cgroup by itself.
                Err(error) if error.raw_os_error() == errno::ENOSYS && time == 0 => {
                    pidfd = -1;
                    exec.cgroup = cgroup.unwrap_or(-1);
                }
                result => cloned = Some(result),
            }
        }
        let exec = (&raw mut exec).cast::<c_void>();
        let cloned = match cloned {
            Some(cloned) => cloned,
            None => {
                // The signal the parent receives when the child exits is
                // the low byte of the flags.
                let flags = memory | suspend | namespaces | SIGCHLD as usize;
                // SAFETY: the stack is a fresh mapping; `child` only makes
                // system calls, on what `exec` points to, which outlives
                // it: this thread does not run until the child has called
                // `execve` or exited, or (without CLONE_VFORK) keeps both
                // until the error pipe has said as much.
                let mut cloned = check(unsafe {
                    clone_vfork(flags | CLONE_PIDFD, stack_end, &raw mut pidfd, child, exec)
                        as usize
                });
                if matches!(cloned, Err(error) if error.raw_os_error() == errno::EINVAL) {
                    // An emulator that does not know CLONE_PIDFD: the
                    // pidfd is opened below.
                    pidfd = -1;
                    // SAFETY: as above.
                    cloned = check(unsafe {
                        clone_vfork(flags, stack_end, &raw mut pidfd, child, exec) as usize
                    });
                }
                cloned
            }
        };

        // The child, if there is one, has its own copy of the write end:
        // once ours is closed, reading returns what the child wrote, or
        // nothing when `execve` closed the last copy. Signals are still
        // blocked: nothing interrupts these calls.
        drop(error_write);
        // Whether the child has the time namespace its offsets are for:
        // a byte, or the end of the pipe if it could not and went away,
        // having said why on the other one.
        let prepared = match unshare_time {
            Some((read, write)) if cloned.is_ok() => {
                drop(write);
                let mut byte = 0u8;
                // SAFETY: `byte` is one writable byte.
                let read = unsafe { syscall!(READ, read.as_raw(), &raw mut byte, 1usize) };
                read == Ok(1)
            }
            _ => true,
        };
        // The listener of the child's filter comes from a process that
        // holds the child's end of the socket: ours is closed first, for
        // the wait below to end if nothing is sent.
        let mut relay = relay;
        if let Some(relay) = &mut relay {
            relay.theirs = None;
        }
        let mut listener = None;
        let mut failure = None;
        if let Ok(pid) = cloned {
            // A child that waits: write its maps, then let it go.
            let released = match (&maps, &sync) {
                (Some(maps), Some((_, write))) if prepared => {
                    maps.write(pid as u32).and_then(|()| {
                        // SAFETY: the byte written is readable.
                        unsafe { syscall!(WRITE, write.as_raw(), b"m".as_ptr(), 1usize) }.map(drop)
                    })
                }
                _ => Ok(()),
            };
            let mut code: i32 = 0;
            let read = released.and_then(|()| {
                // SAFETY: `code` is four writable bytes.
                unsafe { syscall!(READ, error_read.as_raw(), &raw mut code, size_of::<i32>()) }
            });
            match read {
                // The program runs, under a filter whose listener is on
                // its way: whoever sends it held the error pipe open
                // until it had.
                Ok(0) if relay.is_some() => {
                    let received = relay.as_ref().map_or(Ok(None), |relay| {
                        crate::sys::net::recv_handle(relay.ours.as_raw())
                    });
                    match received {
                        Ok(Some(handle)) => listener = Some(handle),
                        // A filter with no one to answer for it: the
                        // program would be refused every call it has to
                        // ask about.
                        other => {
                            failure = Some(match other {
                                Err(error) => error,
                                Ok(_) => Error::from_raw_os_error(errno::EIO),
                            });
                            discard(pid, pidfd, true);
                        }
                    }
                }
                // The program runs.
                Ok(0) => {}
                Ok(n) if n == size_of::<i32>() => {
                    failure = Some(Error::from_raw_os_error(code));
                    // The child has exited, or is about to: collect it.
                    discard(pid, pidfd, false);
                }
                // The child was not let go, or (which the kernel gives no
                // reason for) nothing tells what it does: it is not left
                // waiting, nor running on a stack about to be unmapped.
                read if sync.is_some() => {
                    failure = Some(match read {
                        Err(error) => error,
                        Ok(_) => Error::from_raw_os_error(errno::EIO),
                    });
                    discard(pid, pidfd, true);
                }
                // Suspended until the child was done: as if it ran.
                _ => {}
            }
        }
        drop(sync);

        // SAFETY: the set is valid for the call.
        let _ = unsafe {
            syscall!(
                RT_SIGPROCMASK,
                SIG_SETMASK,
                &raw const saved,
                0,
                SIGSET_SIZE
            )
        };
        drop(stack);
        drop(held);
        drop(ruleset_moved);

        // Only of a child that exists: the kernel writes the number as
        // soon as it has reserved it, before the last things that can fail
        // (the cgroup refusing the process, among others), and then frees
        // the descriptor without taking the number back. It names nothing
        // then, or what another thread has opened since.
        let pid = cloned?;
        // SAFETY: when set, the descriptor was just created for us.
        let pidfd = (pidfd >= 0).then(|| unsafe { OwnedHandle::from_raw(pidfd) });
        if let Some(error) = failure {
            return Err(error);
        }
        let pidfd = match pidfd {
            Some(pidfd) => pidfd,
            // An emulator that does not know CLONE_PIDFD. Opened by the
            // number, which may already name another process: see
            // `discard`.
            // SAFETY: no memory is involved.
            None => match unsafe { syscall!(PIDFD_OPEN, pid, 0) } {
                // SAFETY: the descriptor was just created (close-on-exec,
                // as pidfds always are).
                Ok(fd) => unsafe { OwnedHandle::from_raw(fd as i32) },
                Err(error) => {
                    // A child that cannot be tracked cannot be returned.
                    discard(pid, -1, true);
                    return Err(error);
                }
            },
        };
        Ok(Child {
            pid: pid as u32,
            pidfd,
            listener,
        })
    }

    /// Kills a child that is not to be returned, if `kill`, and collects
    /// it: by its pidfd when there is one (`pidfd` is not -1), which names
    /// that process and no other; by its number otherwise.
    ///
    /// The number is the child's as long as no one has collected it. This
    /// code has not, but the kernel does as soon as the child exits when
    /// `SIGCHLD` is ignored (`process::unix::ignore_signal`) or has
    /// `SA_NOCLDWAIT`, and another thread may, with a wait for any child
    /// (`process::linux::wait` with `WaitFor::Any`): the number is then
    /// free, and can be another process's by the time it is signalled.
    /// Only a child without a pidfd is left to that race, under an
    /// emulator that does not know `CLONE_PIDFD`, or where a system call
    /// filter refuses `pidfd_send_signal`; and its collection on Linux 5.2
    /// and 5.3, which have pidfds and no wait for one.
    fn discard(pid: usize, pidfd: i32, kill: bool) {
        if pidfd >= 0 {
            let signalled = if kill {
                contain::pidfd_send_signal(pidfd, SIGKILL as i32)
            } else {
                Ok(())
            };
            if !matches!(
                signalled,
                Err(error) if matches!(error.raw_os_error(), errno::ENOSYS | errno::EPERM)
            ) {
                // SAFETY: no memory is involved (no `siginfo` is asked
                // for).
                let waited = unsafe { syscall!(WAITID, P_PIDFD, pidfd, 0, WEXITED, 0) };
                // `P_PIDFD` is from Linux 5.4, CLONE_PIDFD from 5.2.
                if matches!(waited, Err(error) if error.raw_os_error() == errno::EINVAL) {
                    // SAFETY: as above.
                    let _ = unsafe { syscall!(WAITID, P_PID, pid, 0, WEXITED, 0) };
                }
                return;
            }
        }
        // SAFETY: no memory is involved.
        unsafe {
            if kill {
                let _ = syscall!(KILL, pid, SIGKILL);
            }
            let _ = syscall!(WAITID, P_PID, pid, 0, WEXITED, 0);
        }
    }

    /// `fork`: `None` in the child.
    ///
    /// # Safety
    ///
    /// The child is a copy of the calling thread alone, of which no
    /// runtime was told: see `process::unix::fork`.
    pub(crate) unsafe fn fork() -> Result<Option<Child>> {
        // No stack is given: the child goes on with a copy of this one,
        // and returns from the system call as the parent does. The two
        // last arguments, whose order depends on the architecture, are
        // not used with these flags.
        let flags = SIGCHLD as usize;
        let mut pidfd: i32 = -1;
        // SAFETY: `pidfd` is written by the call, in the parent.
        let mut cloned = unsafe { syscall!(CLONE, flags | CLONE_PIDFD, 0, &raw mut pidfd, 0, 0) };
        if matches!(cloned, Err(error) if error.raw_os_error() == errno::EINVAL) {
            // An emulator that does not know CLONE_PIDFD.
            pidfd = -1;
            // SAFETY: no memory is involved.
            cloned = unsafe { syscall!(CLONE, flags, 0, 0, 0, 0) };
        }
        let pid = cloned?;
        if pid == 0 {
            return Ok(None);
        }
        let pidfd = if pidfd >= 0 {
            // SAFETY: the descriptor was just created for us.
            unsafe { OwnedHandle::from_raw(pidfd) }
        } else {
            // Opened by the number, which may already name another
            // process: see `discard`.
            // SAFETY: no memory is involved.
            match unsafe { syscall!(PIDFD_OPEN, pid, 0) } {
                // SAFETY: the descriptor was just created.
                Ok(fd) => unsafe { OwnedHandle::from_raw(fd as i32) },
                Err(error) => {
                    // A child that cannot be tracked cannot be returned.
                    discard(pid, -1, true);
                    return Err(error);
                }
            }
        };
        Ok(Some(Child {
            pid: pid as u32,
            pidfd,
            listener: None,
        }))
    }

    /// `siginfo_t`: 128 bytes, aligned like a pointer. Three `int`s
    /// (`si_signo`, `si_errno`, `si_code`), then a union that holds
    /// pointers and is aligned accordingly; for a child, `si_pid`,
    /// `si_uid` and `si_status`.
    #[repr(C, align(8))]
    struct SigInfo([i32; 32]);

    const SI_CODE: usize = 2;
    /// The index of the first `int` of the union.
    const SI_FIELDS: usize = if cfg!(target_pointer_width = "64") {
        4
    } else {
        3
    };
    const SI_PID: usize = SI_FIELDS;
    const SI_STATUS: usize = SI_FIELDS + 2;

    impl Child {
        pub(crate) fn id(&self) -> u32 {
            self.pid
        }

        pub(crate) fn handle(&self) -> BorrowedHandle<'_> {
            self.pidfd.as_handle()
        }

        pub(crate) fn take_listener(&mut self) -> Option<OwnedHandle> {
            self.listener.take()
        }

        pub(crate) fn wait(
            &self,
            block: bool,
        ) -> Result<Option<(ExitStatus, Option<ResourceUsage>)>> {
            wait_pidfd(self.pidfd.as_raw(), block)
        }

        pub(crate) fn kill(&self) -> Result<()> {
            match self.send_signal(SIGKILL as i32) {
                // Collected by other code, or by the system because
                // SIGCHLD is ignored: there is nothing left to kill. (A
                // child that has exited and waits to be collected takes
                // the signal without an error.)
                Err(error) if error.raw_os_error() == errno::ESRCH => Ok(()),
                result => result,
            }
        }

        pub(crate) fn send_signal(&self, signal: i32) -> Result<()> {
            contain::pidfd_send_signal(self.pidfd.as_raw(), signal)
        }
    }

    /// `waitid(P_PIDFD)` for a process that has exited: its status and
    /// what it consumed, or `None` if it still runs and `block` is false.
    pub(crate) fn wait_pidfd(
        pidfd: i32,
        block: bool,
    ) -> Result<Option<(ExitStatus, Option<ResourceUsage>)>> {
        let mut info = SigInfo([0; 32]);
        let mut usage: RUsage = [0; 18];
        let options = if block { WEXITED } else { WEXITED | WNOHANG };
        // SAFETY: `info` is a writable `siginfo_t`, `usage` a writable
        // `struct rusage`.
        unsafe {
            syscall!(
                WAITID,
                P_PIDFD,
                pidfd,
                &raw mut info,
                options,
                &raw mut usage
            )
        }?;
        let info = info.0;
        // With WNOHANG and a child still running, nothing is written.
        if info[SI_PID] == 0 {
            return Ok(None);
        }
        let status = info[SI_STATUS];
        let status = match info[SI_CODE] {
            CLD_EXITED => ExitStatus::exited(status),
            CLD_KILLED => ExitStatus::signaled(status, false),
            CLD_DUMPED => ExitStatus::signaled(status, true),
            _ => return Err(ErrorKind::Other.into()),
        };
        Ok(Some((status, Some(usage_from(&usage)))))
    }

    impl core::fmt::Debug for Child {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("Child")
                .field("pid", &self.pid)
                .field("pidfd", &self.pidfd)
                .finish()
        }
    }
}
