//! What `process::linux` says of the credentials of the calling thread:
//! capabilities, the identifiers of its user and groups, and what the
//! child of `spawn` does about them.
//!
//! The constants are those of `include/uapi/linux/capability.h`,
//! `securebits.h` and `prctl.h`, which every architecture shares.

use crate::sys::{errno, syscall};
use crate::{ErrorKind, Result};

/// `_LINUX_CAPABILITY_VERSION_3`: sets of 64 bits, in two words each.
const CAPABILITY_VERSION_3: u32 = 0x2008_0522;

const PR_GET_KEEPCAPS: usize = 7;
const PR_SET_KEEPCAPS: usize = 8;
const PR_CAPBSET_READ: usize = 23;
const PR_CAPBSET_DROP: usize = 24;
const PR_GET_SECUREBITS: usize = 27;
const PR_SET_SECUREBITS: usize = 28;
const PR_CAP_AMBIENT: usize = 47;
const PR_CAP_AMBIENT_IS_SET: usize = 1;
const PR_CAP_AMBIENT_RAISE: usize = 2;
const PR_CAP_AMBIENT_LOWER: usize = 3;
const PR_CAP_AMBIENT_CLEAR_ALL: usize = 4;

/// `struct __user_cap_header_struct`.
#[repr(C)]
struct CapHeader {
    version: u32,
    /// A thread; 0 is the caller.
    pid: i32,
}

/// `struct __user_cap_data_struct`: the low or the high half of the three
/// sets.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

const _: () = assert!(size_of::<CapHeader>() == 8 && size_of::<[CapData; 2]>() == 24);

/// The three sets of the calling thread: effective, permitted,
/// inheritable.
pub(crate) fn capabilities() -> Result<[u64; 3]> {
    let header = CapHeader {
        version: CAPABILITY_VERSION_3,
        pid: 0,
    };
    let mut data = [CapData::default(); 2];
    // SAFETY: the kernel reads the header and, for this version, writes
    // two structures.
    unsafe { syscall!(CAPGET, &raw const header, &raw mut data) }?;
    let join = |low: u32, high: u32| u64::from(low) | u64::from(high) << 32;
    Ok([
        join(data[0].effective, data[1].effective),
        join(data[0].permitted, data[1].permitted),
        join(data[0].inheritable, data[1].inheritable),
    ])
}

/// `capset` for the calling thread: effective, permitted, inheritable.
/// Only a system call.
pub(crate) fn set_capabilities(sets: [u64; 3]) -> Result<()> {
    let header = CapHeader {
        version: CAPABILITY_VERSION_3,
        pid: 0,
    };
    let half = |shift: u32| CapData {
        effective: (sets[0] >> shift) as u32,
        permitted: (sets[1] >> shift) as u32,
        inheritable: (sets[2] >> shift) as u32,
    };
    let data = [half(0), half(32)];
    // SAFETY: the kernel reads the header and, for this version, two
    // structures.
    unsafe { syscall!(CAPSET, &raw const header, &raw const data) }.map(drop)
}

/// `prctl` with integer arguments.
fn prctl(option: usize, a: usize, b: usize) -> Result<usize> {
    // SAFETY: none of the options used with this passes memory.
    unsafe { syscall!(PRCTL, option, a, b, 0, 0) }
}

pub(crate) fn has_bounding(capability: u32) -> Result<bool> {
    prctl(PR_CAPBSET_READ, capability as usize, 0).map(|value| value != 0)
}

pub(crate) fn drop_bounding(capability: u32) -> Result<()> {
    prctl(PR_CAPBSET_DROP, capability as usize, 0).map(drop)
}

pub(crate) fn has_ambient(capability: u32) -> Result<bool> {
    prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, capability as usize).map(|value| value != 0)
}

pub(crate) fn raise_ambient(capability: u32) -> Result<()> {
    prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, capability as usize).map(drop)
}

pub(crate) fn lower_ambient(capability: u32) -> Result<()> {
    prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_LOWER, capability as usize).map(drop)
}

pub(crate) fn clear_ambient() -> Result<()> {
    prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0).map(drop)
}

/// The capabilities, of the 64 a set can hold, that `has` says are there.
/// The kernel answers `EINVAL` for a number it does not know, and knows
/// every number below the last one it has.
pub(crate) fn probe(has: fn(u32) -> Result<bool>) -> Result<u64> {
    let mut set = 0;
    for capability in 0..64 {
        match has(capability) {
            Ok(true) => set |= 1 << capability,
            Ok(false) => {}
            Err(error) if error.raw_os_error() == errno::EINVAL && capability > 0 => break,
            Err(error) => return Err(error),
        }
    }
    Ok(set)
}

pub(crate) fn keep_capabilities() -> Result<bool> {
    prctl(PR_GET_KEEPCAPS, 0, 0).map(|value| value != 0)
}

pub(crate) fn set_keep_capabilities(keep: bool) -> Result<()> {
    prctl(PR_SET_KEEPCAPS, usize::from(keep), 0).map(drop)
}

pub(crate) fn secure_bits() -> Result<u32> {
    prctl(PR_GET_SECUREBITS, 0, 0).map(|value| value as u32)
}

pub(crate) fn set_secure_bits(bits: u32) -> Result<()> {
    prctl(PR_SET_SECUREBITS, bits as usize, 0).map(drop)
}

// The identity. x86 and arm have two sets of calls: those without a suffix
// take and return 16-bit identifiers, and the `32` ones are those to use.
// The other architectures only have the one set, of 32 bits.

/// The real and effective user, the real and effective group: these calls
/// cannot fail.
pub(crate) fn ids() -> [u32; 4] {
    // SAFETY: no argument.
    unsafe {
        #[cfg(any(target_arch = "x86", target_arch = "arm"))]
        let ids = [
            syscall!(GETUID32),
            syscall!(GETEUID32),
            syscall!(GETGID32),
            syscall!(GETEGID32),
        ];
        #[cfg(not(any(target_arch = "x86", target_arch = "arm")))]
        let ids = [
            syscall!(GETUID),
            syscall!(GETEUID),
            syscall!(GETGID),
            syscall!(GETEGID),
        ];
        ids.map(|id| id.map_or(u32::MAX, |id| id as u32))
    }
}

pub(crate) fn groups(buf: &mut [u32]) -> Result<usize> {
    // The size is an `int`. A size of 0 asks for the number of groups.
    let len = buf.len().min(i32::MAX as usize);
    // SAFETY: the kernel writes at most `len` identifiers of 32 bits.
    unsafe {
        #[cfg(any(target_arch = "x86", target_arch = "arm"))]
        return syscall!(GETGROUPS32, len, buf.as_mut_ptr());
        #[cfg(not(any(target_arch = "x86", target_arch = "arm")))]
        return syscall!(GETGROUPS, len, buf.as_mut_ptr());
    }
}

pub(crate) fn set_groups(groups: &[u32]) -> Result<()> {
    // SAFETY: the kernel reads `groups.len()` identifiers of 32 bits.
    unsafe {
        #[cfg(any(target_arch = "x86", target_arch = "arm"))]
        return syscall!(SETGROUPS32, groups.len(), groups.as_ptr()).map(drop);
        #[cfg(not(any(target_arch = "x86", target_arch = "arm")))]
        return syscall!(SETGROUPS, groups.len(), groups.as_ptr()).map(drop);
    }
}

/// An identifier for `setresuid` and `setresgid`, where -1 means "as it
/// is".
fn id_or_keep(id: Option<u32>) -> Result<u32> {
    match id {
        None => Ok(u32::MAX),
        Some(u32::MAX) => Err(ErrorKind::InvalidInput.into()),
        Some(id) => Ok(id),
    }
}

pub(crate) fn set_user_ids(ids: [Option<u32>; 3]) -> Result<()> {
    let [real, effective, saved] = [
        id_or_keep(ids[0])?,
        id_or_keep(ids[1])?,
        id_or_keep(ids[2])?,
    ];
    // SAFETY: no memory is involved.
    unsafe {
        #[cfg(any(target_arch = "x86", target_arch = "arm"))]
        return syscall!(SETRESUID32, real, effective, saved).map(drop);
        #[cfg(not(any(target_arch = "x86", target_arch = "arm")))]
        return syscall!(SETRESUID, real, effective, saved).map(drop);
    }
}

pub(crate) fn set_group_ids(ids: [Option<u32>; 3]) -> Result<()> {
    let [real, effective, saved] = [
        id_or_keep(ids[0])?,
        id_or_keep(ids[1])?,
        id_or_keep(ids[2])?,
    ];
    // SAFETY: no memory is involved.
    unsafe {
        #[cfg(any(target_arch = "x86", target_arch = "arm"))]
        return syscall!(SETRESGID32, real, effective, saved).map(drop);
        #[cfg(not(any(target_arch = "x86", target_arch = "arm")))]
        return syscall!(SETRESGID, real, effective, saved).map(drop);
    }
}

/// `struct new_utsname`: six strings of 65 bytes.
pub(crate) type UtsName = [[u8; 65]; 6];

pub(crate) fn uname() -> Result<UtsName> {
    let mut name: UtsName = [[0; 65]; 6];
    // SAFETY: the kernel writes one `struct new_utsname` (the call of
    // this name is the one that takes it on every architecture supported:
    // x86 and arm have older ones under other names).
    unsafe { syscall!(UNAME, &raw mut name) }?;
    Ok(name)
}

/// Executes an instruction the processor refuses: the kernel ends the
/// process with `SIGILL`, whose disposition the child of `spawn` has put
/// back to the default, and which is delivered even when blocked.
#[cfg(feature = "alloc")]
fn invalid_instruction() -> ! {
    // SAFETY: the instruction does not return, and touches nothing.
    unsafe {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        core::arch::asm!("ud2", options(noreturn, nomem, nostack));
        #[cfg(any(target_arch = "arm", target_arch = "aarch64"))]
        core::arch::asm!("udf #0", options(noreturn, nomem, nostack));
        #[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
        core::arch::asm!("unimp", options(noreturn, nomem, nostack));
    }
}

/// What the child of `spawn` does about its capabilities and its system
/// call filter. Plain data: the child shares the memory of the parent and
/// only makes system calls.
#[cfg(feature = "alloc")]
pub(crate) struct ChildSecurity {
    /// Whether to keep the permitted capabilities across the change of
    /// user: `PR_SET_KEEPCAPS`.
    keep: bool,
    /// What stays in the bounding set.
    bounding: Option<u64>,
    /// Effective, permitted, inheritable.
    capabilities: Option<[u64; 3]>,
    ambient: Option<u64>,
    /// A `struct sock_fprog` and the flags of `seccomp`.
    filter: Option<(super::seccomp::Program, usize)>,
}

#[cfg(feature = "alloc")]
impl ChildSecurity {
    /// Checks and converts what the command asks for. `changes_user` says
    /// whether the child sets its user.
    pub(crate) fn new(
        options: &crate::process::linux::Options<'_>,
        changes_user: bool,
    ) -> Result<Self> {
        let sets = |capabilities: crate::process::linux::Capabilities| {
            [
                capabilities.effective.bits(),
                capabilities.permitted.bits(),
                capabilities.inheritable.bits(),
            ]
        };
        let ambient = options.ambient.map(|set| set.bits());
        Ok(Self {
            // A change of user away from root clears the permitted set,
            // which what follows is taken from.
            keep: changes_user && (options.capabilities.is_some() || ambient.is_some()),
            bounding: options.bounding.map(|set| set.bits()),
            capabilities: options.capabilities.map(sets),
            ambient,
            filter: match options.seccomp {
                Some((program, flags)) => Some((
                    super::seccomp::Program::new(program)?,
                    super::seccomp::filter_flags(flags),
                )),
                None => None,
            },
        })
    }

    /// Whether the child must have a copy of the memory of its parent
    /// instead of sharing it: when it installs a filter, which may leave
    /// it no way out but the one [`exit`](Self::exit) ends with.
    pub(crate) fn needs_own_memory(&self) -> bool {
        self.filter.is_some()
    }

    /// Ends the child that could not run its program.
    ///
    /// `exit_group` does it, unless the filter the child has just
    /// installed forbids that too, by an error: a list of allowed calls
    /// that has neither `execve` nor `exit_group` is enough. The child
    /// then tries what else ends a process, and at last executes an
    /// instruction that is none: no filter stands between a process and
    /// the signal of its own fault. Spinning instead would leave the
    /// thread that called `spawn` suspended for good.
    ///
    /// That signal is one whose default action writes a core dump, and
    /// before Linux 5.16 a core dump ended every process that shared the
    /// memory of the one that dumped: the parent, for the usual child of
    /// `spawn`. That is why a child with a filter has its own
    /// ([`needs_own_memory`](Self::needs_own_memory)).
    ///
    /// # Safety
    ///
    /// For the child of `spawn`: system calls only.
    pub(crate) unsafe fn exit(&self, code: i32) -> ! {
        const SIGKILL: usize = 9;
        loop {
            // SAFETY: none of these calls takes memory.
            unsafe {
                let _ = syscall!(EXIT_GROUP, code);
                let _ = syscall!(EXIT, code);
                if let Ok(pid) = syscall!(GETPID) {
                    let _ = syscall!(KILL, pid, SIGKILL);
                }
            }
            if self.filter.is_some() {
                invalid_instruction();
            }
        }
    }

    /// What must be done while the child still has the privileges it
    /// starts with: before it changes its user.
    ///
    /// # Safety
    ///
    /// For a child that is about to call `execve`: system calls only.
    pub(crate) unsafe fn before_identity(&self) -> Result<()> {
        if self.keep {
            set_keep_capabilities(true)?;
        }
        if let Some(keep) = self.bounding {
            let mut capability = 0;
            while capability < 64 {
                if keep & (1 << capability) == 0 {
                    match drop_bounding(capability) {
                        Ok(()) => {}
                        // Past the last capability of this kernel.
                        Err(error) if error.raw_os_error() == errno::EINVAL && capability > 0 => {
                            break;
                        }
                        Err(error) => return Err(error),
                    }
                }
                capability += 1;
            }
        }
        Ok(())
    }

    /// The last things before `execve`: the sets, then the filter, after
    /// which few system calls may be left.
    ///
    /// # Safety
    ///
    /// As [`before_identity`](Self::before_identity); the memory the
    /// filter was borrowed from must still be there.
    pub(crate) unsafe fn before_exec(&self) -> Result<()> {
        if let Some(sets) = self.capabilities {
            set_capabilities(sets)?;
        }
        if let Some(ambient) = self.ambient {
            clear_ambient()?;
            let mut capability = 0;
            while capability < 64 {
                if ambient & (1 << capability) != 0 {
                    raise_ambient(capability)?;
                }
                capability += 1;
            }
        }
        if let Some((program, flags)) = &self.filter {
            // SAFETY: the caller's contract.
            unsafe { program.install(*flags) }?;
        }
        Ok(())
    }
}
