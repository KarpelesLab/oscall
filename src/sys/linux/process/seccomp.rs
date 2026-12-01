//! `process::linux::seccomp`: installing a system call filter.
//!
//! The constants are those of `include/uapi/linux/seccomp.h`, `audit.h`
//! and `elf-em.h`.

use crate::process::linux::seccomp::{FilterFlags, Instruction, Mode};
use crate::sys::syscall;
use crate::{ErrorKind, Result};

const SECCOMP_SET_MODE_STRICT: usize = 0;
const SECCOMP_SET_MODE_FILTER: usize = 1;

const SECCOMP_FILTER_FLAG_TSYNC: usize = 1;
const SECCOMP_FILTER_FLAG_LOG: usize = 1 << 1;
const SECCOMP_FILTER_FLAG_SPEC_ALLOW: usize = 1 << 2;

const PR_GET_SECCOMP: usize = 21;

/// `BPF_MAXINSNS`.
const MAX_INSTRUCTIONS: usize = 4096;

// `AUDIT_ARCH_*`: the ELF machine number, with a bit for 64 bits and a
// bit for little-endian.
const AUDIT_ARCH_64BIT: u32 = 0x8000_0000;
const AUDIT_ARCH_LE: u32 = 0x4000_0000;
pub(crate) const AUDIT_ARCH_X86: u32 = 3 | AUDIT_ARCH_LE;
pub(crate) const AUDIT_ARCH_ARM: u32 = 40 | AUDIT_ARCH_LE;
pub(crate) const AUDIT_ARCH_X86_64: u32 = 62 | AUDIT_ARCH_64BIT | AUDIT_ARCH_LE;
pub(crate) const AUDIT_ARCH_AARCH64: u32 = 183 | AUDIT_ARCH_64BIT | AUDIT_ARCH_LE;
pub(crate) const AUDIT_ARCH_RISCV32: u32 = 243 | AUDIT_ARCH_LE;
pub(crate) const AUDIT_ARCH_RISCV64: u32 = 243 | AUDIT_ARCH_64BIT | AUDIT_ARCH_LE;

/// The one of the target.
#[cfg(target_arch = "x86_64")]
pub(crate) const AUDIT_ARCH: u32 = AUDIT_ARCH_X86_64;
#[cfg(target_arch = "x86")]
pub(crate) const AUDIT_ARCH: u32 = AUDIT_ARCH_X86;
#[cfg(target_arch = "aarch64")]
pub(crate) const AUDIT_ARCH: u32 = AUDIT_ARCH_AARCH64;
#[cfg(target_arch = "arm")]
pub(crate) const AUDIT_ARCH: u32 = AUDIT_ARCH_ARM;
#[cfg(target_arch = "riscv64")]
pub(crate) const AUDIT_ARCH: u32 = AUDIT_ARCH_RISCV64;
#[cfg(target_arch = "riscv32")]
pub(crate) const AUDIT_ARCH: u32 = AUDIT_ARCH_RISCV32;

/// `struct sock_fprog`: the number of instructions, then a pointer to
/// them, aligned as a pointer is.
#[repr(C)]
pub(crate) struct Program {
    len: u16,
    filter: *const Instruction,
}

const _: () = assert!(
    size_of::<Instruction>() == 8
        && align_of::<Instruction>() == 4
        && size_of::<Program>() == 2 * size_of::<usize>()
);

impl Program {
    /// The program the kernel is given for `program`, which it borrows:
    /// the result must not outlive it.
    pub(crate) fn new(program: &[Instruction]) -> Result<Self> {
        // The kernel refuses both with this error.
        if program.is_empty() || program.len() > MAX_INSTRUCTIONS {
            return Err(ErrorKind::InvalidInput.into());
        }
        Ok(Self {
            len: program.len() as u16,
            filter: program.as_ptr(),
        })
    }

    /// `seccomp(SECCOMP_SET_MODE_FILTER)`. Only a system call.
    ///
    /// # Safety
    ///
    /// The instructions the program was made from must still be there.
    pub(crate) unsafe fn install(&self, flags: usize) -> Result<()> {
        // SAFETY: the kernel reads the structure and the instructions it
        // points to, which the caller keeps.
        unsafe { syscall!(SECCOMP, SECCOMP_SET_MODE_FILTER, flags, &raw const *self) }.map(drop)
    }
}

/// The `SECCOMP_FILTER_FLAG_*` of `flags`.
pub(crate) fn filter_flags(flags: FilterFlags) -> usize {
    let table = [
        (FilterFlags::ALL_THREADS, SECCOMP_FILTER_FLAG_TSYNC),
        (FilterFlags::LOG, SECCOMP_FILTER_FLAG_LOG),
        (
            FilterFlags::ALLOW_SPECULATION,
            SECCOMP_FILTER_FLAG_SPEC_ALLOW,
        ),
    ];
    let mut raw = 0;
    for (flag, value) in table {
        if flags.contains(flag) {
            raw |= value;
        }
    }
    raw
}

pub(crate) fn install(program: &[Instruction], flags: FilterFlags) -> Result<()> {
    let program = Program::new(program)?;
    // SAFETY: the instructions are borrowed for the call.
    unsafe { program.install(filter_flags(flags)) }
}

pub(crate) fn set_strict() -> Result<()> {
    // SAFETY: no memory is involved.
    unsafe { syscall!(SECCOMP, SECCOMP_SET_MODE_STRICT, 0, 0) }.map(drop)
}

pub(crate) fn mode() -> Result<Mode> {
    // SAFETY: no memory is involved.
    match unsafe { syscall!(PRCTL, PR_GET_SECCOMP, 0, 0, 0, 0) }? {
        0 => Ok(Mode::Disabled),
        1 => Ok(Mode::Strict),
        2 => Ok(Mode::Filter),
        _ => Err(ErrorKind::Other.into()),
    }
}
