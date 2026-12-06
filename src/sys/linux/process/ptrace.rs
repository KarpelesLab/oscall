//! `process::linux::ptrace`, and what goes with tracing: a wait that
//! reports stops, the memory of another process, a descriptor of another
//! process.
//!
//! The requests are those of `include/uapi/linux/ptrace.h`, which every
//! architecture shares; the registers are each architecture's
//! (`arch/*/include/uapi/asm/ptrace.h`, `user.h`).

#[cfg(target_arch = "x86")]
use crate::process::linux::ptrace::FxRegisters;
use crate::process::linux::ptrace::{
    FpRegisters, MAX_FILTER_LEN, Options, Registers, SignalInfo, Stop, SyscallInfo, SyscallStop,
};
#[cfg(target_arch = "aarch64")]
use crate::process::linux::ptrace::{HwDebugRegister, HwDebugState};
use crate::process::linux::seccomp::Instruction;
use crate::process::linux::{WaitEvent, WaitFlags, WaitFor, Waited};
use crate::sys::syscall;
use crate::{BorrowedHandle, ErrorKind, OwnedHandle, Result};

const PTRACE_TRACEME: usize = 0;
const PTRACE_PEEKDATA: usize = 2;
const PTRACE_POKEDATA: usize = 5;
const PTRACE_CONT: usize = 7;
const PTRACE_SINGLESTEP: usize = 9;
const PTRACE_ATTACH: usize = 16;
const PTRACE_DETACH: usize = 17;
const PTRACE_SYSCALL: usize = 24;
const PTRACE_SETOPTIONS: usize = 0x4200;
const PTRACE_GETEVENTMSG: usize = 0x4201;
const PTRACE_GETSIGINFO: usize = 0x4202;
const PTRACE_GETREGSET: usize = 0x4204;
const PTRACE_SETREGSET: usize = 0x4205;
const PTRACE_SEIZE: usize = 0x4206;
const PTRACE_INTERRUPT: usize = 0x4207;
const PTRACE_LISTEN: usize = 0x4208;
const PTRACE_GET_SYSCALL_INFO: usize = 0x420e;

const PTRACE_SYSCALL_INFO_NONE: u8 = 0;
const PTRACE_SYSCALL_INFO_ENTRY: u8 = 1;
const PTRACE_SYSCALL_INFO_EXIT: u8 = 2;
const PTRACE_SYSCALL_INFO_SECCOMP: u8 = 3;

/// `NT_PRSTATUS`: the general registers.
pub(crate) const NT_PRSTATUS: u32 = 1;
/// `NT_PRFPREG`: the floating-point registers.
pub(crate) const NT_PRFPREG: u32 = 2;

const SIGTRAP: i32 = 5;

const P_ALL: usize = 0;
const P_PID: usize = 1;
const P_PGID: usize = 2;
const P_PIDFD: usize = 3;
const WNOHANG: usize = 1;
const WSTOPPED: usize = 2;
const WEXITED: usize = 4;
const WCONTINUED: usize = 8;
const WNOWAIT: usize = 0x0100_0000;
const WNOTHREAD: usize = 0x2000_0000;
const WALL: usize = 0x4000_0000;
const CLD_EXITED: i32 = 1;
const CLD_KILLED: i32 = 2;
const CLD_DUMPED: i32 = 3;
const CLD_TRAPPED: i32 = 4;
const CLD_STOPPED: i32 = 5;
const CLD_CONTINUED: i32 = 6;

/// `siginfo_t`: 128 bytes. Three `int`s (`si_signo`, `si_errno`,
/// `si_code`), then a union that holds pointers and is aligned as they
/// are: its first member is at 16 on a 64-bit architecture, at 12 on a
/// 32-bit one.
#[repr(C, align(8))]
#[derive(Clone, Copy)]
pub(crate) struct RawSigInfo(pub(crate) [i32; 32]);

const _: () = assert!(size_of::<RawSigInfo>() == 128);

/// The index of the first `int` of the union.
pub(crate) const SI_FIELDS: usize = if cfg!(target_pointer_width = "64") {
    4
} else {
    3
};

/// An identifier that names one process: 0 and negative numbers mean
/// other things to these calls.
fn checked_pid(pid: u32) -> Result<u32> {
    if pid == 0 || pid > i32::MAX as u32 {
        return Err(ErrorKind::InvalidInput.into());
    }
    Ok(pid)
}

/// One `ptrace` call.
///
/// # Safety
///
/// `addr` and `data` must be what the request reads and writes.
unsafe fn ptrace(request: usize, pid: u32, addr: usize, data: usize) -> Result<usize> {
    // SAFETY: the caller's contract.
    unsafe { syscall!(PTRACE, request, pid, addr, data) }
}

/// A request that takes numbers alone.
fn request(request: usize, pid: u32, addr: usize, data: usize) -> Result<()> {
    // SAFETY: none of the requests this is used for passes memory.
    unsafe { ptrace(request, pid, addr, data) }.map(drop)
}

/// `PTRACE_TRACEME`. Only a system call: the child of `spawn` makes it.
pub(crate) fn trace_me() -> Result<()> {
    request(PTRACE_TRACEME, 0, 0, 0)
}

pub(crate) fn attach(pid: u32) -> Result<()> {
    request(PTRACE_ATTACH, pid, 0, 0)
}

pub(crate) fn seize(pid: u32, options: Options) -> Result<()> {
    request(PTRACE_SEIZE, pid, 0, options.bits() as usize)
}

pub(crate) fn interrupt(pid: u32) -> Result<()> {
    request(PTRACE_INTERRUPT, pid, 0, 0)
}

pub(crate) fn listen(pid: u32) -> Result<()> {
    request(PTRACE_LISTEN, pid, 0, 0)
}

pub(crate) fn detach(pid: u32, signal: i32) -> Result<()> {
    request(PTRACE_DETACH, pid, 0, signal as usize)
}

pub(crate) fn cont(pid: u32, signal: i32) -> Result<()> {
    request(PTRACE_CONT, pid, 0, signal as usize)
}

pub(crate) fn syscall(pid: u32, signal: i32) -> Result<()> {
    request(PTRACE_SYSCALL, pid, 0, signal as usize)
}

pub(crate) fn single_step(pid: u32, signal: i32) -> Result<()> {
    request(PTRACE_SINGLESTEP, pid, 0, signal as usize)
}

pub(crate) fn set_options(pid: u32, options: Options) -> Result<()> {
    request(PTRACE_SETOPTIONS, pid, 0, options.bits() as usize)
}

pub(crate) fn event_message(pid: u32) -> Result<u64> {
    let mut message: usize = 0;
    // SAFETY: the kernel writes one `unsigned long`.
    unsafe { ptrace(PTRACE_GETEVENTMSG, pid, 0, (&raw mut message).addr()) }?;
    Ok(message as u64)
}

pub(crate) fn peek(pid: u32, address: usize) -> Result<usize> {
    let mut word: usize = 0;
    // The system call, unlike the function of a C library, writes the
    // word where its last argument points.
    // SAFETY: the kernel writes one word.
    unsafe { ptrace(PTRACE_PEEKDATA, pid, address, (&raw mut word).addr()) }?;
    Ok(word)
}

pub(crate) fn poke(pid: u32, address: usize, word: usize) -> Result<()> {
    request(PTRACE_POKEDATA, pid, address, word)
}

/// `struct iovec`.
#[repr(C)]
struct IoVec {
    base: *mut u8,
    len: usize,
}

pub(crate) fn get_regset(pid: u32, kind: u32, buf: &mut [u8]) -> Result<usize> {
    let mut vec = IoVec {
        base: buf.as_mut_ptr(),
        len: buf.len(),
    };
    // SAFETY: the kernel writes at most `len` bytes where `base` points,
    // and the length it wrote in the structure.
    unsafe { ptrace(PTRACE_GETREGSET, pid, kind as usize, (&raw mut vec).addr()) }?;
    Ok(vec.len.min(buf.len()))
}

pub(crate) fn set_regset(pid: u32, kind: u32, data: &[u8]) -> Result<()> {
    let mut vec = IoVec {
        base: data.as_ptr().cast_mut(),
        len: data.len(),
    };
    // SAFETY: the kernel reads `len` bytes from `base`, and writes the
    // length it took in the structure.
    unsafe { ptrace(PTRACE_SETREGSET, pid, kind as usize, (&raw mut vec).addr()) }.map(drop)
}

pub(crate) fn registers(pid: u32) -> Result<Registers> {
    let mut registers = Registers::default();
    let mut vec = IoVec {
        base: (&raw mut registers).cast(),
        len: size_of::<Registers>(),
    };
    // SAFETY: the kernel writes at most `len` bytes of a structure any
    // bytes are a value of.
    unsafe {
        ptrace(
            PTRACE_GETREGSET,
            pid,
            NT_PRSTATUS as usize,
            (&raw mut vec).addr(),
        )
    }?;
    // A tracee of another architecture has other registers.
    if vec.len != size_of::<Registers>() {
        return Err(ErrorKind::Other.into());
    }
    Ok(registers)
}

pub(crate) fn set_registers(pid: u32, registers: &Registers) -> Result<()> {
    let mut vec = IoVec {
        base: core::ptr::from_ref(registers).cast_mut().cast(),
        len: size_of::<Registers>(),
    };
    // SAFETY: the kernel reads `len` bytes from `base`.
    unsafe {
        ptrace(
            PTRACE_SETREGSET,
            pid,
            NT_PRSTATUS as usize,
            (&raw mut vec).addr(),
        )
    }
    .map(drop)
}

pub(crate) fn signal_info(pid: u32) -> Result<SignalInfo> {
    let mut info = RawSigInfo([0; 32]);
    // SAFETY: the kernel writes one `siginfo_t`.
    unsafe { ptrace(PTRACE_GETSIGINFO, pid, 0, (&raw mut info).addr()) }?;
    Ok(SignalInfo::from_raw(info.0))
}

/// `struct ptrace_syscall_info`, with the largest member of its union.
/// Every 64-bit member is at a multiple of eight.
#[repr(C)]
#[derive(Default)]
struct RawSyscallInfo {
    op: u8,
    reserved: u8,
    flags: u16,
    arch: u32,
    instruction_pointer: u64,
    stack_pointer: u64,
    /// `entry.nr`, `seccomp.nr`, or `exit.rval`.
    first: u64,
    /// `entry.args`, `seccomp.args`; the first byte of the first is
    /// `exit.is_error`.
    args: [u64; 6],
    ret_data: u32,
    reserved2: u32,
}

const _: () = assert!(
    size_of::<RawSyscallInfo>() == 88
        && core::mem::offset_of!(RawSyscallInfo, first) == 24
        && core::mem::offset_of!(RawSyscallInfo, ret_data) == 80
);

pub(crate) fn syscall_info(pid: u32) -> Result<SyscallInfo> {
    let mut raw = RawSyscallInfo::default();
    let size = size_of::<RawSyscallInfo>();
    // SAFETY: the kernel writes at most `size` bytes.
    unsafe { ptrace(PTRACE_GET_SYSCALL_INFO, pid, size, (&raw mut raw).addr()) }?;
    let stop = match raw.op {
        PTRACE_SYSCALL_INFO_NONE => SyscallStop::None,
        PTRACE_SYSCALL_INFO_ENTRY => SyscallStop::Entry {
            number: raw.first,
            args: raw.args,
        },
        PTRACE_SYSCALL_INFO_EXIT => SyscallStop::Exit {
            value: raw.first as i64,
            // One byte, the first of the member on a little-endian
            // machine.
            is_error: raw.args[0] as u8 != 0,
        },
        PTRACE_SYSCALL_INFO_SECCOMP => SyscallStop::Seccomp {
            number: raw.first,
            args: raw.args,
            data: raw.ret_data,
        },
        _ => return Err(ErrorKind::Other.into()),
    };
    Ok(SyscallInfo {
        arch: raw.arch,
        instruction_pointer: raw.instruction_pointer,
        stack_pointer: raw.stack_pointer,
        stop,
    })
}

/// What the status of a traced thread that stopped says.
pub(crate) const fn stop_from(status: i32) -> Stop {
    let signal = status & 0x7f;
    match status >> 8 {
        0 if status == SIGTRAP | 0x80 => Stop::Syscall,
        0 => Stop::Signal(status),
        1 if signal == SIGTRAP => Stop::Fork,
        2 if signal == SIGTRAP => Stop::Vfork,
        3 if signal == SIGTRAP => Stop::Clone,
        4 if signal == SIGTRAP => Stop::Exec,
        5 if signal == SIGTRAP => Stop::VforkDone,
        6 if signal == SIGTRAP => Stop::Exit,
        7 if signal == SIGTRAP => Stop::Seccomp,
        128 if signal == SIGTRAP => Stop::Interrupted,
        128 => Stop::GroupStop(signal),
        _ => Stop::Unknown(status),
    }
}

pub(crate) fn wait(who: WaitFor<'_>, flags: WaitFlags) -> Result<Option<Waited>> {
    let (kind, id) = match who {
        WaitFor::Any => (P_ALL, 0),
        WaitFor::Process(pid) => (P_PID, checked_pid(pid)? as usize),
        WaitFor::Group(group) => {
            if group > i32::MAX as u32 {
                return Err(ErrorKind::InvalidInput.into());
            }
            (P_PGID, group as usize)
        }
        WaitFor::PidFd(pidfd) => (P_PIDFD, pidfd.as_raw() as usize),
    };
    let table = [
        (WaitFlags::EXITED, WEXITED),
        (WaitFlags::STOPPED, WSTOPPED),
        (WaitFlags::CONTINUED, WCONTINUED),
        (WaitFlags::NO_HANG, WNOHANG),
        (WaitFlags::NO_WAIT, WNOWAIT),
        (WaitFlags::ALL_CHILDREN, WALL),
        (WaitFlags::NO_THREAD, WNOTHREAD),
    ];
    let mut options = 0;
    for (flag, value) in table {
        if flags.contains(flag) {
            options |= value;
        }
    }
    let mut info = RawSigInfo([0; 32]);
    // SAFETY: `info` is a writable `siginfo_t`, and no `struct rusage` is
    // asked for.
    unsafe { syscall!(WAITID, kind, id, &raw mut info, options, 0usize) }?;
    let info = info.0;
    // With WNOHANG and nothing to report, nothing is written.
    if info[SI_FIELDS] == 0 {
        return Ok(None);
    }
    let status = info[SI_FIELDS + 2];
    let event = match info[2] {
        CLD_EXITED => WaitEvent::Exited(status),
        CLD_KILLED => WaitEvent::Killed {
            signal: status,
            core_dumped: false,
        },
        CLD_DUMPED => WaitEvent::Killed {
            signal: status,
            core_dumped: true,
        },
        CLD_TRAPPED => WaitEvent::Trapped(stop_from(status)),
        CLD_STOPPED => WaitEvent::Stopped(status),
        CLD_CONTINUED => WaitEvent::Continued,
        _ => return Err(ErrorKind::Other.into()),
    };
    Ok(Some(Waited {
        pid: info[SI_FIELDS] as u32,
        uid: info[SI_FIELDS + 1] as u32,
        event,
    }))
}

/// `process_vm_readv` or `process_vm_writev`, on arrays of `struct
/// iovec`.
///
/// # Safety
///
/// `local` must point to `local_count` structures that name memory of
/// the caller valid for the direction of the call, and `remote` to
/// `remote_count` structures.
pub(crate) unsafe fn process_vm(
    write: bool,
    pid: u32,
    local: *const u8,
    local_count: usize,
    remote: *const u8,
    remote_count: usize,
) -> Result<usize> {
    let pid = checked_pid(pid)?;
    // SAFETY: the caller's contract; the kernel checks the addresses of
    // the other process itself.
    unsafe {
        if write {
            syscall!(
                PROCESS_VM_WRITEV,
                pid,
                local,
                local_count,
                remote,
                remote_count,
                0usize
            )
        } else {
            syscall!(
                PROCESS_VM_READV,
                pid,
                local,
                local_count,
                remote,
                remote_count,
                0usize
            )
        }
    }
}

pub(crate) fn pidfd_getfd(pidfd: BorrowedHandle<'_>, fd: u32) -> Result<OwnedHandle> {
    // SAFETY: no memory is involved.
    let fd = unsafe { syscall!(PIDFD_GETFD, pidfd.as_raw(), fd, 0usize) }?;
    // SAFETY: the descriptor was just created (close-on-exec, as the
    // call always makes it).
    Ok(unsafe { OwnedHandle::from_raw(fd as i32) })
}

// Register sets beyond the general ones, hardware breakpoints, changing a
// system call, and the filters of a tracee.

const PTRACE_SECCOMP_GET_FILTER: usize = 0x420c;
const PTRACE_SECCOMP_GET_METADATA: usize = 0x420d;
const PTRACE_SET_SYSCALL_INFO: usize = 0x4212;
/// `SECCOMP_FILTER_FLAG_LOG`, the one flag `seccomp_metadata` reports.
const SECCOMP_FILTER_FLAG_LOG: u64 = 1 << 1;

/// Reads the register set `kind` into `value`, which the kernel must
/// fill to at least `min` bytes.
///
/// # Safety
///
/// Any bytes are a value of `T`.
unsafe fn read_set<T>(pid: u32, kind: u32, min: usize, value: &mut T) -> Result<()> {
    let mut vec = IoVec {
        base: core::ptr::from_mut(value).cast(),
        len: size_of::<T>(),
    };
    // SAFETY: the kernel writes at most `len` bytes of `value`, of which
    // any bytes are a value (the caller's contract).
    unsafe { ptrace(PTRACE_GETREGSET, pid, kind as usize, (&raw mut vec).addr()) }?;
    // A tracee of another architecture, or a processor that has less.
    if vec.len < min {
        return Err(ErrorKind::Other.into());
    }
    Ok(())
}

/// Writes the first `len` bytes of `value` as the register set `kind`.
fn write_set<T>(pid: u32, kind: u32, value: &T, len: usize) -> Result<()> {
    let mut vec = IoVec {
        base: core::ptr::from_ref(value).cast_mut().cast(),
        len: len.min(size_of::<T>()),
    };
    // SAFETY: the kernel reads `len` bytes from `base`, which are in
    // `value`.
    unsafe { ptrace(PTRACE_SETREGSET, pid, kind as usize, (&raw mut vec).addr()) }.map(drop)
}

/// The set the floating-point registers are read from: 32-bit ARM has
/// two, and the one of `NT_PRFPREG` is that of a unit no processor of
/// this century has (FPA).
#[cfg(target_arch = "arm")]
const FP_SET: u32 = NT_ARM_VFP;
#[cfg(not(target_arch = "arm"))]
const FP_SET: u32 = NT_PRFPREG;

/// How many bytes of [`FpRegisters`] the kernel writes: all of them but
/// the padding 32-bit ARM has after `fpscr` (`ARM_VFPREGS_SIZE`).
#[cfg(target_arch = "arm")]
const FP_LEN: usize = 32 * 8 + 4;
#[cfg(not(target_arch = "arm"))]
const FP_LEN: usize = size_of::<FpRegisters>();

/// `NT_ARM_VFP`.
#[cfg(target_arch = "arm")]
pub(crate) const NT_ARM_VFP: u32 = 0x400;

pub(crate) fn fp_registers(pid: u32) -> Result<FpRegisters> {
    let mut registers = FpRegisters::default();
    // SAFETY: the structure is numbers alone.
    unsafe { read_set(pid, FP_SET, FP_LEN, &mut registers) }?;
    Ok(registers)
}

pub(crate) fn set_fp_registers(pid: u32, registers: &FpRegisters) -> Result<()> {
    write_set(pid, FP_SET, registers, FP_LEN)
}

/// `NT_PRXFPREG`: the registers as `fxsave` stores them.
#[cfg(target_arch = "x86")]
pub(crate) const NT_PRXFPREG: u32 = 0x46e6_2b7f;

#[cfg(target_arch = "x86")]
pub(crate) fn fx_registers(pid: u32) -> Result<FxRegisters> {
    let mut registers = FxRegisters::default();
    // SAFETY: the structure is numbers alone.
    unsafe { read_set(pid, NT_PRXFPREG, size_of::<FxRegisters>(), &mut registers) }?;
    Ok(registers)
}

#[cfg(target_arch = "x86")]
pub(crate) fn set_fx_registers(pid: u32, registers: &FxRegisters) -> Result<()> {
    write_set(pid, NT_PRXFPREG, registers, size_of::<FxRegisters>())
}

#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
const PTRACE_PEEKUSR: usize = 3;
#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
const PTRACE_POKEUSR: usize = 6;
/// `offsetof(struct user, u_debugreg)`: after the general registers, the
/// floating-point ones and the rest of a core file's header.
#[cfg(target_arch = "x86_64")]
const U_DEBUGREG: usize = 848;
#[cfg(target_arch = "x86")]
const U_DEBUGREG: usize = 252;

#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
fn debug_offset(index: usize) -> Result<usize> {
    if index >= 8 {
        return Err(ErrorKind::InvalidInput.into());
    }
    Ok(U_DEBUGREG + index * size_of::<usize>())
}

#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
pub(crate) fn debug_register(pid: u32, index: usize) -> Result<usize> {
    let offset = debug_offset(index)?;
    let mut word: usize = 0;
    // SAFETY: the kernel writes one word where the last argument points,
    // as for `PTRACE_PEEKDATA`.
    unsafe { ptrace(PTRACE_PEEKUSR, pid, offset, (&raw mut word).addr()) }?;
    Ok(word)
}

#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
pub(crate) fn set_debug_register(pid: u32, index: usize, value: usize) -> Result<()> {
    request(PTRACE_POKEUSR, pid, debug_offset(index)?, value)
}

/// `NT_ARM_HW_BREAK` and `NT_ARM_HW_WATCH`.
#[cfg(target_arch = "aarch64")]
pub(crate) const NT_ARM_HW_BREAK: u32 = 0x402;
#[cfg(target_arch = "aarch64")]
pub(crate) const NT_ARM_HW_WATCH: u32 = 0x403;

#[cfg(target_arch = "aarch64")]
pub(crate) fn hw_debug(pid: u32, kind: u32) -> Result<HwDebugState> {
    let mut state = HwDebugState::default();
    // SAFETY: the structure is numbers alone; the kernel writes the
    // header and as many registers as there is room for.
    unsafe { read_set(pid, kind, 8, &mut state) }?;
    Ok(state)
}

#[cfg(target_arch = "aarch64")]
pub(crate) fn set_hw_debug(pid: u32, kind: u32, state: &HwDebugState) -> Result<()> {
    // The registers the processor has, and no more: the kernel would try
    // to reserve the others.
    let slots = state.slots().min(state.registers.len());
    let len = 8 + slots * size_of::<HwDebugRegister>();
    write_set(pid, kind, state, len)
}

#[cfg(target_arch = "arm")]
const PTRACE_GETHBPREGS: usize = 29;
#[cfg(target_arch = "arm")]
const PTRACE_SETHBPREGS: usize = 30;

#[cfg(target_arch = "arm")]
pub(crate) fn hw_debug_register(pid: u32, number: i32) -> Result<u32> {
    let mut value: u32 = 0;
    // SAFETY: the kernel writes one `unsigned long`, 32 bits here.
    unsafe {
        ptrace(
            PTRACE_GETHBPREGS,
            pid,
            number as usize,
            (&raw mut value).addr(),
        )
    }?;
    Ok(value)
}

#[cfg(target_arch = "arm")]
pub(crate) fn set_hw_debug_register(pid: u32, number: i32, value: u32) -> Result<()> {
    // SAFETY: the kernel reads one `unsigned long`.
    unsafe {
        ptrace(
            PTRACE_SETHBPREGS,
            pid,
            number as usize,
            (&raw const value).addr(),
        )
    }
    .map(drop)
}

pub(crate) fn set_syscall_info(pid: u32, info: &SyscallInfo) -> Result<()> {
    let mut raw = RawSyscallInfo {
        arch: info.arch,
        instruction_pointer: info.instruction_pointer,
        stack_pointer: info.stack_pointer,
        ..RawSyscallInfo::default()
    };
    match info.stop {
        SyscallStop::Entry { number, args } => {
            raw.op = PTRACE_SYSCALL_INFO_ENTRY;
            (raw.first, raw.args) = (number, args);
        }
        SyscallStop::Exit { value, is_error } => {
            raw.op = PTRACE_SYSCALL_INFO_EXIT;
            raw.first = value as u64;
            // `exit.is_error`: one byte, the first of the member on a
            // little-endian machine.
            raw.args[0] = u64::from(is_error);
        }
        SyscallStop::Seccomp { number, args, data } => {
            raw.op = PTRACE_SYSCALL_INFO_SECCOMP;
            (raw.first, raw.args, raw.ret_data) = (number, args, data);
        }
        SyscallStop::None => return Err(ErrorKind::InvalidInput.into()),
    }
    let size = size_of::<RawSyscallInfo>();
    // SAFETY: the kernel reads `size` bytes.
    unsafe { ptrace(PTRACE_SET_SYSCALL_INFO, pid, size, (&raw const raw).addr()) }.map(drop)
}

pub(crate) fn seccomp_filter_len(pid: u32, index: usize) -> Result<usize> {
    // SAFETY: with no buffer the kernel writes nothing, and returns the
    // length.
    unsafe { ptrace(PTRACE_SECCOMP_GET_FILTER, pid, index, 0) }
}

pub(crate) fn seccomp_filter(
    pid: u32,
    index: usize,
    buf: &mut [Instruction; MAX_FILTER_LEN],
) -> Result<usize> {
    // The kernel is told no length: it writes the whole filter, which is
    // at most `BPF_MAXINSNS` instructions, what the buffer holds.
    // SAFETY: as above; an `Instruction` is a `struct sock_filter`.
    let len = unsafe {
        ptrace(
            PTRACE_SECCOMP_GET_FILTER,
            pid,
            index,
            buf.as_mut_ptr().addr(),
        )
    }?;
    if len > buf.len() {
        return Err(ErrorKind::Other.into());
    }
    Ok(len)
}

/// `struct seccomp_metadata`.
#[repr(C)]
struct SeccompMetadata {
    filter_off: u64,
    flags: u64,
}

pub(crate) fn seccomp_filter_logs(pid: u32, index: usize) -> Result<bool> {
    let mut metadata = SeccompMetadata {
        filter_off: index as u64,
        flags: 0,
    };
    let size = size_of::<SeccompMetadata>();
    // SAFETY: the kernel reads and writes at most `size` bytes.
    unsafe {
        ptrace(
            PTRACE_SECCOMP_GET_METADATA,
            pid,
            size,
            (&raw mut metadata).addr(),
        )
    }?;
    Ok(metadata.flags & SECCOMP_FILTER_FLAG_LOG != 0)
}
