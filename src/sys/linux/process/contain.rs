//! What `process::linux` is made of: namespaces, identifier maps, pidfds,
//! `prctl`, and the `clone3` that `spawn` needs for a cgroup or a time
//! namespace.
//!
//! The constants are those of `include/uapi/linux/sched.h` and
//! `include/uapi/linux/prctl.h`, which every architecture shares.

use crate::process::linux::{IdMap, Namespaces, TimeOffsets};
use crate::sys::{errno, syscall};
use crate::{Error, ErrorKind, OwnedHandle, Result};

pub(crate) const CLONE_NEWTIME: usize = 0x80;
const CLONE_NEWNS: usize = 0x0002_0000;
const CLONE_NEWCGROUP: usize = 0x0200_0000;
const CLONE_NEWUTS: usize = 0x0400_0000;
const CLONE_NEWIPC: usize = 0x0800_0000;
const CLONE_NEWUSER: usize = 0x1000_0000;
const CLONE_NEWPID: usize = 0x2000_0000;
const CLONE_NEWNET: usize = 0x4000_0000;

const O_WRONLY: usize = 1;
/// The same on every architecture.
const O_CLOEXEC: usize = 0o2000000;
const AT_FDCWD: i32 = -100;

const PR_GET_DUMPABLE: usize = 3;
const PR_SET_DUMPABLE: usize = 4;
const PR_SET_CHILD_SUBREAPER: usize = 36;
const PR_GET_CHILD_SUBREAPER: usize = 37;
pub(crate) const PR_SET_NO_NEW_PRIVS: usize = 38;
const PR_GET_NO_NEW_PRIVS: usize = 39;

/// The `CLONE_NEW*` flags of `namespaces`.
pub(crate) fn clone_flags(namespaces: Namespaces) -> usize {
    let table = [
        (Namespaces::MOUNT, CLONE_NEWNS),
        (Namespaces::UTS, CLONE_NEWUTS),
        (Namespaces::IPC, CLONE_NEWIPC),
        (Namespaces::USER, CLONE_NEWUSER),
        (Namespaces::PID, CLONE_NEWPID),
        (Namespaces::NETWORK, CLONE_NEWNET),
        (Namespaces::CGROUP, CLONE_NEWCGROUP),
        (Namespaces::TIME, CLONE_NEWTIME),
    ];
    let mut flags = 0;
    for (namespace, flag) in table {
        if namespaces.contains(namespace) {
            flags |= flag;
        }
    }
    flags
}

pub(crate) fn unshare(namespaces: Namespaces) -> Result<()> {
    // SAFETY: no memory is involved.
    unsafe { syscall!(UNSHARE, clone_flags(namespaces)) }.map(drop)
}

pub(crate) fn setns(fd: i32, namespaces: Namespaces) -> Result<()> {
    // SAFETY: no memory is involved.
    unsafe { syscall!(SETNS, fd, clone_flags(namespaces)) }.map(drop)
}

// include/uapi/linux/nsfs.h: `_IOR(NSIO, nr, __u64)`, NSIO being 0xb7.
// The encoding of `_IOR` is the same on the six architectures.
const NS_GET_MNTNS_ID: usize = 0x8008_b705;
const NS_GET_ID: usize = 0x8008_b70d;
// include/uapi/linux/pidfd.h: `_IO(0xff, 3)`.
const PIDFD_GET_MNT_NAMESPACE: usize = 0xff03;

/// `NS_GET_MNTNS_ID`, or `NS_GET_ID` for a namespace of any kind.
pub(crate) fn namespace_id(fd: i32, mount_only: bool) -> Result<u64> {
    let request = if mount_only {
        NS_GET_MNTNS_ID
    } else {
        NS_GET_ID
    };
    let mut id = 0u64;
    // SAFETY: the kernel writes one `__u64`.
    unsafe { syscall!(IOCTL, fd, request, &raw mut id) }?;
    Ok(id)
}

/// `PIDFD_GET_MNT_NAMESPACE`: a handle of the mount namespace of the
/// process of a pidfd.
pub(crate) fn pidfd_mount_namespace(pidfd: i32) -> Result<OwnedHandle> {
    // SAFETY: no memory is involved.
    let fd = unsafe { syscall!(IOCTL, pidfd, PIDFD_GET_MNT_NAMESPACE, 0usize) }?;
    // SAFETY: the descriptor was just created, close-on-exec.
    Ok(unsafe { OwnedHandle::from_raw(fd as i32) })
}

pub(crate) fn set_host_name(name: &[u8]) -> Result<()> {
    // SAFETY: the kernel reads `name.len()` bytes at `name`.
    unsafe { syscall!(SETHOSTNAME, name.as_ptr(), name.len()) }.map(drop)
}

pub(crate) fn pidfd_open(pid: u32) -> Result<OwnedHandle> {
    // SAFETY: no memory is involved.
    let fd = unsafe { syscall!(PIDFD_OPEN, pid, 0) }?;
    // SAFETY: the descriptor was just created (close-on-exec, as pidfds
    // always are).
    Ok(unsafe { OwnedHandle::from_raw(fd as i32) })
}

pub(crate) fn pidfd_send_signal(pidfd: i32, signal: i32) -> Result<()> {
    // SAFETY: no memory is involved (no `siginfo` is given).
    unsafe { syscall!(PIDFD_SEND_SIGNAL, pidfd, signal, 0, 0) }.map(drop)
}

/// `prctl` with one integer argument; the three others must be zero for
/// the options used here.
fn prctl(option: usize, value: usize) -> Result<usize> {
    // SAFETY: none of the options used with this passes memory.
    unsafe { syscall!(PRCTL, option, value, 0, 0, 0) }
}

pub(crate) fn set_no_new_privileges() -> Result<()> {
    prctl(PR_SET_NO_NEW_PRIVS, 1).map(drop)
}

pub(crate) fn no_new_privileges() -> Result<bool> {
    prctl(PR_GET_NO_NEW_PRIVS, 0).map(|value| value != 0)
}

pub(crate) fn set_child_subreaper(on: bool) -> Result<()> {
    prctl(PR_SET_CHILD_SUBREAPER, usize::from(on)).map(drop)
}

pub(crate) fn is_child_subreaper() -> Result<bool> {
    let mut value: i32 = 0;
    // SAFETY: the kernel writes one `int`.
    unsafe { syscall!(PRCTL, PR_GET_CHILD_SUBREAPER, &raw mut value, 0, 0, 0) }?;
    Ok(value != 0)
}

pub(crate) fn set_dumpable(on: bool) -> Result<()> {
    prctl(PR_SET_DUMPABLE, usize::from(on)).map(drop)
}

pub(crate) fn is_dumpable() -> Result<bool> {
    // 2 is "by root only" (`fs.suid_dumpable`): not dumpable, to anyone
    // this process could be hiding from.
    prctl(PR_GET_DUMPABLE, 0).map(|value| value == 1)
}

/// The text of a `uid_map` or `gid_map` file. The kernel wants it whole in
/// one `write` shorter than a page.
pub(crate) struct MapText {
    buf: [u8; 4096],
    len: usize,
}

impl MapText {
    /// A line per range: `inside outside count`.
    pub(crate) fn new(map: &[IdMap]) -> Result<Self> {
        let mut text = Self {
            buf: [0; 4096],
            len: 0,
        };
        // The kernel refuses an empty map with the same error.
        if map.is_empty() {
            return Err(ErrorKind::InvalidInput.into());
        }
        for range in map {
            text.number(range.inside, b' ')?;
            text.number(range.outside, b' ')?;
            text.number(range.count, b'\n')?;
        }
        Ok(text)
    }

    fn number(&mut self, value: u32, end: u8) -> Result<()> {
        let mut digits = [0u8; 10];
        let digits = decimal(value, &mut digits);
        let buf = self
            .buf
            .get_mut(self.len..self.len + digits.len() + 1)
            .ok_or(ErrorKind::InvalidInput)?;
        buf[..digits.len()].copy_from_slice(digits);
        buf[digits.len()] = end;
        self.len += digits.len() + 1;
        Ok(())
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

/// `value` in decimal, at the end of `buf`.
fn decimal(mut value: u32, buf: &mut [u8; 10]) -> &[u8] {
    let mut start = buf.len();
    loop {
        start -= 1;
        buf[start] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    &buf[start..]
}

/// Writes `data`, in one `write`, to the file `name` of `/proc/<pid>`.
/// Only system calls: `spawn` calls this with a child that waits.
pub(crate) fn write_proc(pid: u32, name: &[u8], data: &[u8]) -> Result<()> {
    // "/proc/", ten digits, "/", the name, a NUL.
    let mut path = [0u8; 40];
    let mut digits = [0u8; 10];
    let digits = decimal(pid, &mut digits);
    let mut len = 0;
    for part in [b"/proc/".as_slice(), digits, b"/", name] {
        path.get_mut(len..len + part.len())
            .ok_or(ErrorKind::InvalidInput)?
            .copy_from_slice(part);
        len += part.len();
    }
    if len >= path.len() {
        return Err(ErrorKind::InvalidInput.into());
    }
    // SAFETY: `path` ends with a NUL: it is longer than what was written.
    let fd = unsafe {
        syscall!(
            OPENAT,
            AT_FDCWD,
            path.as_ptr(),
            O_WRONLY | O_CLOEXEC,
            0usize
        )
    }?;
    // SAFETY: the descriptor was just opened.
    let file = unsafe { OwnedHandle::from_raw(fd as i32) };
    // SAFETY: the kernel reads `data.len()` bytes at `data`.
    let written = unsafe { syscall!(WRITE, file.as_raw(), data.as_ptr(), data.len()) }?;
    if written != data.len() {
        return Err(Error::from_raw_os_error(errno::EIO));
    }
    Ok(())
}

pub(crate) fn write_id_map(pid: u32, name: &[u8], map: &[IdMap]) -> Result<()> {
    write_proc(pid, name, MapText::new(map)?.as_bytes())
}

pub(crate) fn allow_setgroups(pid: u32, allow: bool) -> Result<()> {
    let text: &[u8] = if allow { b"allow" } else { b"deny" };
    write_proc(pid, b"setgroups", text)
}

/// The text of a `timens_offsets` file: a line per clock, `name seconds
/// nanoseconds`.
pub(crate) struct OffsetsText {
    /// Two lines of at most 42 bytes: a name of nine letters, a number of
    /// twenty characters with its sign, one of ten digits, two spaces and
    /// the end of the line.
    buf: [u8; 96],
    len: usize,
}

impl OffsetsText {
    pub(crate) fn new(offsets: &TimeOffsets) -> Result<Self> {
        let mut text = Self {
            buf: [0; 96],
            len: 0,
        };
        let clocks = [
            (b"monotonic".as_slice(), offsets.monotonic),
            (b"boottime".as_slice(), offsets.boot_time),
        ];
        for (name, offset) in clocks {
            let Some(offset) = offset else { continue };
            // The kernel refuses it with the same error.
            if offset.nanoseconds >= 1_000_000_000 {
                return Err(ErrorKind::InvalidInput.into());
            }
            text.push(name);
            text.push(b" ");
            if offset.seconds < 0 {
                text.push(b"-");
            }
            let mut digits = [0u8; 20];
            text.push(decimal64(offset.seconds.unsigned_abs(), &mut digits));
            text.push(b" ");
            let mut digits = [0u8; 10];
            text.push(decimal(offset.nanoseconds, &mut digits));
            text.push(b"\n");
        }
        // As the kernel does of a write that names no clock.
        if text.len == 0 {
            return Err(ErrorKind::InvalidInput.into());
        }
        Ok(text)
    }

    /// The buffer holds the longest text there is: see its size.
    fn push(&mut self, part: &[u8]) {
        if let Some(buf) = self.buf.get_mut(self.len..self.len + part.len()) {
            buf.copy_from_slice(part);
            self.len += part.len();
        }
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

/// `value` in decimal, at the end of `buf`.
fn decimal64(mut value: u64, buf: &mut [u8; 20]) -> &[u8] {
    let mut start = buf.len();
    loop {
        start -= 1;
        buf[start] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    &buf[start..]
}

pub(crate) fn write_time_offsets(pid: u32, offsets: &TimeOffsets) -> Result<()> {
    write_proc(
        pid,
        b"timens_offsets",
        OffsetsText::new(offsets)?.as_bytes(),
    )
}

#[cfg(test)]
mod tests {
    use super::{IdMap, MapText};

    #[test]
    fn map_text() {
        let range = |inside, outside, count| IdMap {
            inside,
            outside,
            count,
        };
        let text = |map: &[IdMap]| MapText::new(map).map(|text| text.as_bytes().len());
        let map = [range(0, 1000, 1), range(1, 100_000, 65_535)];
        let written = MapText::new(&map).unwrap();
        assert_eq!(written.as_bytes(), b"0 1000 1\n1 100000 65535\n");
        let widest = MapText::new(&[range(u32::MAX, u32::MAX, u32::MAX)]).unwrap();
        assert_eq!(
            widest.as_bytes(),
            b"4294967295 4294967295 4294967295\n".as_slice()
        );
        assert!(text(&[]).is_err());
        // 33 bytes a line: 124 lines fit in 4096 bytes, 125 do not.
        assert_eq!(text(&[range(u32::MAX, u32::MAX, u32::MAX); 124]), Ok(4092));
        assert!(text(&[range(u32::MAX, u32::MAX, u32::MAX); 125]).is_err());
    }

    #[test]
    fn offsets_text() {
        use super::OffsetsText;
        use crate::process::linux::{ClockOffset, TimeOffsets};
        let text = |monotonic, boot_time| {
            OffsetsText::new(&TimeOffsets {
                monotonic,
                boot_time,
            })
        };
        let written = text(
            Some(ClockOffset::new(-5, 7)),
            Some(ClockOffset::new(86400, 0)),
        )
        .unwrap();
        assert_eq!(written.as_bytes(), b"monotonic -5 7\nboottime 86400 0\n");
        let written = text(None, Some(ClockOffset::new(0, 999_999_999))).unwrap();
        assert_eq!(written.as_bytes(), b"boottime 0 999999999\n");
        // The longest there is fits.
        let far = Some(ClockOffset::new(i64::MIN, 999_999_999));
        let written = text(far, far).unwrap();
        assert_eq!(
            written.as_bytes(),
            b"monotonic -9223372036854775808 999999999\nboottime -9223372036854775808 999999999\n"
                .as_slice()
        );
        assert!(text(None, None).is_err());
        assert!(text(Some(ClockOffset::new(0, 1_000_000_000)), None).is_err());
    }
}

#[cfg(feature = "alloc")]
pub(crate) use spawn::{CLONE_INTO_CGROUP, CloneArgs, Maps, clone3_vfork, join_cgroup};

#[cfg(feature = "alloc")]
mod spawn {
    use core::ffi::c_void;

    use super::{MapText, O_CLOEXEC, O_WRONLY, OffsetsText, allow_setgroups, write_proc};
    use crate::process::linux::{Namespaces, Options};
    use crate::sys::{nr, syscall};
    use crate::{ErrorKind, Result};

    pub(crate) const CLONE_INTO_CGROUP: u64 = 0x2_0000_0000;

    /// `struct clone_args`, as of Linux 5.7 (`CLONE_ARGS_SIZE_VER2`): every
    /// field is an `__aligned_u64`, pointers included.
    #[repr(C, align(8))]
    #[derive(Default)]
    pub(crate) struct CloneArgs {
        pub(crate) flags: u64,
        /// Where the pidfd is written (`CLONE_PIDFD`): a pointer to an
        /// `int`.
        pub(crate) pidfd: u64,
        pub(crate) child_tid: u64,
        pub(crate) parent_tid: u64,
        pub(crate) exit_signal: u64,
        /// The lowest address of the child's stack, and its size: the
        /// child starts at the other end.
        pub(crate) stack: u64,
        pub(crate) stack_size: u64,
        pub(crate) tls: u64,
        pub(crate) set_tid: u64,
        pub(crate) set_tid_size: u64,
        /// The descriptor of a cgroup directory (`CLONE_INTO_CGROUP`).
        pub(crate) cgroup: u64,
    }

    const _: () = assert!(size_of::<CloneArgs>() == 88 && align_of::<CloneArgs>() == 8);

    /// What the parent writes to `/proc/<pid>` for a child created in a new
    /// user namespace or a new time namespace, while the child waits.
    /// Prepared before the child exists.
    pub(crate) struct Maps {
        deny_setgroups: bool,
        uid: Option<MapText>,
        gid: Option<MapText>,
        time: Option<OffsetsText>,
    }

    impl Maps {
        /// `None` when the command asks for nothing of the kind, and the
        /// child need not wait.
        pub(crate) fn new(options: &Options<'_>) -> Result<Option<Self>> {
            let maps =
                options.uid_map.is_some() || options.gid_map.is_some() || options.deny_setgroups;
            if !maps && options.time_offsets.is_none() {
                return Ok(None);
            }
            // They are the files of a user namespace the child owns, and
            // of a time namespace it is the first to enter.
            if (maps && !options.namespaces.contains(Namespaces::USER))
                || (options.time_offsets.is_some()
                    && !options.namespaces.contains(Namespaces::TIME))
            {
                return Err(ErrorKind::InvalidInput.into());
            }
            Ok(Some(Self {
                deny_setgroups: options.deny_setgroups,
                uid: options.uid_map.map(MapText::new).transpose()?,
                gid: options.gid_map.map(MapText::new).transpose()?,
                time: match &options.time_offsets {
                    Some(offsets) => Some(OffsetsText::new(offsets)?),
                    None => None,
                },
            }))
        }

        /// Whether the offsets of a time namespace are among what is
        /// written.
        pub(crate) fn has_time_offsets(&self) -> bool {
            self.time.is_some()
        }

        /// Writes the files of the child `pid`. Only system calls.
        pub(crate) fn write(&self, pid: u32) -> Result<()> {
            // In this order: without privilege, the group map is only
            // accepted once `setgroups` is denied.
            if self.deny_setgroups {
                allow_setgroups(pid, false)?;
            }
            if let Some(gid) = &self.gid {
                write_proc(pid, b"gid_map", gid.as_bytes())?;
            }
            if let Some(uid) = &self.uid {
                write_proc(pid, b"uid_map", uid.as_bytes())?;
            }
            // The child is not in its time namespace yet: it enters it
            // when it runs its program.
            if let Some(time) = &self.time {
                write_proc(pid, b"timens_offsets", time.as_bytes())?;
            }
            Ok(())
        }
    }

    /// Moves the calling process into the cgroup whose directory is
    /// `cgroup`: writes `0` to its `cgroup.procs`. For the child of
    /// `spawn`, where `clone3` could not put it there.
    ///
    /// # Safety
    ///
    /// Makes system calls only, and is meant for a process that may do
    /// nothing else.
    pub(crate) unsafe fn join_cgroup(cgroup: i32) -> Result<()> {
        let name = c"cgroup.procs";
        // SAFETY: the name is a C string, the byte written is readable.
        unsafe {
            let fd = syscall!(OPENAT, cgroup, name.as_ptr(), O_WRONLY | O_CLOEXEC, 0usize)?;
            let written = syscall!(WRITE, fd, b"0".as_ptr(), 1usize);
            let _ = syscall!(CLOSE, fd);
            written.map(drop)
        }
    }

    /// `clone3(args, size)`, for a child that shares the memory of the
    /// caller and runs `f(arg)` on the stack `args` gives it. Returns the
    /// child's process identifier, or a negative error number.
    ///
    /// The child starts with the registers of the caller and its stack
    /// pointer at the end of the stack (`stack + stack_size`, which must be
    /// aligned to 16 bytes): `f` and `arg` travel in registers the system
    /// call preserves.
    ///
    /// # Safety
    ///
    /// `args` must point to `size` bytes of a valid `struct clone_args`
    /// whose flags have `CLONE_VM`, and whose stack is a writable region
    /// large enough for `f`. `f` runs in a copy of the calling thread that
    /// shares its memory and its thread-local storage: it must only make
    /// system calls, and must not allocate, panic, take locks nor touch
    /// thread-local state.
    #[cfg(target_arch = "x86_64")]
    #[unsafe(naked)]
    pub(crate) unsafe extern "C" fn clone3_vfork(
        args: *const CloneArgs,
        size: usize,
        f: unsafe extern "C" fn(*mut c_void) -> !,
        arg: *mut c_void,
    ) -> isize {
        // rdi = args, rsi = size, rdx = f, rcx = arg. The system call
        // clobbers rcx and r11.
        core::arch::naked_asm!(
            "mov r8, rcx",
            "mov eax, {clone3}",
            "syscall",
            "test rax, rax",
            "jz 2f",
            "ret",
            // The child: rsp is the end of the new stack, 16-byte aligned
            // as the ABI wants before a call.
            "2:",
            "xor ebp, ebp",
            "mov rdi, r8",
            "call rdx",
            "ud2",
            clone3 = const nr::CLONE3,
        )
    }

    /// See the x86_64 version.
    #[cfg(target_arch = "x86")]
    #[unsafe(naked)]
    pub(crate) unsafe extern "C" fn clone3_vfork(
        args: *const CloneArgs,
        size: usize,
        f: unsafe extern "C" fn(*mut c_void) -> !,
        arg: *mut c_void,
    ) -> isize {
        // After the pushes: [esp + 16] = args, + 20 = size, + 24 = f,
        // + 28 = arg. `int 0x80` preserves every register but eax.
        core::arch::naked_asm!(
            "push ebx",
            "push esi",
            "push edi",
            "mov ebx, [esp + 16]",
            "mov ecx, [esp + 20]",
            "mov esi, [esp + 24]",
            "mov edi, [esp + 28]",
            "mov eax, {clone3}",
            "int 0x80",
            "test eax, eax",
            "jz 2f",
            "pop edi",
            "pop esi",
            "pop ebx",
            "ret",
            // The child: esp is the end of the new stack. The argument
            // goes on it, and esp is 16-byte aligned at the call.
            "2:",
            "xor ebp, ebp",
            "sub esp, 16",
            "mov [esp], edi",
            "call esi",
            "ud2",
            clone3 = const nr::CLONE3,
        )
    }

    /// See the x86_64 version.
    #[cfg(target_arch = "aarch64")]
    #[unsafe(naked)]
    pub(crate) unsafe extern "C" fn clone3_vfork(
        args: *const CloneArgs,
        size: usize,
        f: unsafe extern "C" fn(*mut c_void) -> !,
        arg: *mut c_void,
    ) -> isize {
        // x0 = args, x1 = size, x2 = f, x3 = arg. `svc` preserves every
        // register but x0.
        core::arch::naked_asm!(
            // `bti c`, a no-op where branch target identification is off.
            "hint #34",
            "mov x8, {clone3}",
            "svc #0",
            "cbz x0, 2f",
            "ret",
            // The child: sp is the end of the new stack, 16-byte aligned.
            "2:",
            "mov x29, #0",
            "mov x30, #0",
            "mov x0, x3",
            "blr x2",
            "brk #1",
            clone3 = const nr::CLONE3,
        )
    }

    /// See the x86_64 version.
    #[cfg(target_arch = "arm")]
    #[unsafe(naked)]
    pub(crate) unsafe extern "C" fn clone3_vfork(
        args: *const CloneArgs,
        size: usize,
        f: unsafe extern "C" fn(*mut c_void) -> !,
        arg: *mut c_void,
    ) -> isize {
        // r0 = args, r1 = size, r2 = f, r3 = arg, the number in r7. `svc`
        // preserves every register but r0. The number does not fit one
        // immediate operand of the ARM instruction set: it is put together
        // from two, which exist in Thumb-2 as well.
        core::arch::naked_asm!(
            "push {{r4, r7}}",
            "mov r7, #{high}",
            "orr r7, r7, #{low}",
            "svc 0",
            "cmp r0, #0",
            "beq 2f",
            "pop {{r4, r7}}",
            "bx lr",
            // The child: sp is the end of the new stack, 8-byte aligned.
            "2:",
            "mov r11, #0",
            "mov lr, #0",
            "mov r0, r3",
            "blx r2",
            "udf #0",
            high = const nr::CLONE3 & !0xf,
            low = const nr::CLONE3 & 0xf,
        )
    }

    /// See the x86_64 version.
    #[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
    #[unsafe(naked)]
    pub(crate) unsafe extern "C" fn clone3_vfork(
        args: *const CloneArgs,
        size: usize,
        f: unsafe extern "C" fn(*mut c_void) -> !,
        arg: *mut c_void,
    ) -> isize {
        // a0 = args, a1 = size, a2 = f, a3 = arg, the number in a7.
        // `ecall` preserves every register but a0.
        core::arch::naked_asm!(
            "li a7, {clone3}",
            "ecall",
            "beqz a0, 2f",
            "ret",
            // The child: sp is the end of the new stack, 16-byte aligned.
            "2:",
            "mv s0, zero",
            "mv ra, zero",
            "mv a0, a3",
            "jalr a2",
            "unimp",
            clone3 = const nr::CLONE3,
        )
    }
}
