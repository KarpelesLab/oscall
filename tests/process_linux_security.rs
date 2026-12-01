//! Tests of the part of `oscall::process::linux` that is about what a
//! thread may do: capabilities, the identity, system call filters
//! (`seccomp`), and the names of the system.
//!
//! Nothing here restricts the test harness: whatever drops a capability or
//! installs a filter does it in a helper process (this binary, run again
//! with `OSCALL_TEST_HELPER` set) or in a child the helper forks.
//!
//! As in `process_linux.rs`, what the environment does not allow is said
//! (`skipped: ...`) and passes, except in a run that exists to cover it
//! (`OSCALL_REQUIRE_PRIVILEGED`), where it fails.
#![cfg(any(target_os = "linux", target_os = "fullrust"))]

mod common;

/// Says what the environment kept a test from doing: see `common::skip`.
macro_rules! skip {
    ($($arg:tt)*) => {
        crate::common::skip(&format!($($arg)*))
    };
}

use common::{status_capabilities, status_field};
use oscall::ErrorKind;
use oscall::process::linux::seccomp::{self, Action, FilterFlags, Instruction};
use oscall::process::linux::{self, Capabilities, Capability, CapabilitySet, SecureBits};
use oscall::raw::linux::nr;

#[cfg(feature = "alloc")]
const EPERM: i32 = 1;
const EINVAL: i32 = 22;
#[cfg(feature = "alloc")]
const ENOSYS: i32 = 38;
/// Error numbers no system call here returns by itself: what the filters
/// of these tests answer with.
const FIRST: u16 = 77;
#[cfg(feature = "alloc")]
const SECOND: u16 = 78;

#[test]
fn capability_sets() {
    // The numbers are the kernel's.
    assert_eq!(Capability::Chown.number(), 0);
    assert_eq!(Capability::SysAdmin.number(), 21);
    assert_eq!(Capability::Setfcap.number(), 31);
    assert_eq!(Capability::MacOverride.number(), 32);
    assert_eq!(Capability::CheckpointRestore.number(), 40);
    for (number, capability) in Capability::ALL.into_iter().enumerate() {
        assert_eq!(capability.number() as usize, number);
        assert_eq!(Capability::from_number(number as u32), Some(capability));
    }
    assert_eq!(Capability::from_number(41), None);
    assert_eq!(Capability::from_number(u32::MAX), None);

    let set = CapabilitySet::of(&[Capability::NetBindService, Capability::Chown]);
    assert_eq!(set.bits(), 1 << 10 | 1);
    assert!(set.contains(Capability::Chown) && !set.contains(Capability::Kill));
    assert!(!set.is_empty() && CapabilitySet::empty().is_empty());
    assert_eq!(CapabilitySet::default(), CapabilitySet::EMPTY);
    assert_eq!(
        set.with(Capability::Kill).without(Capability::Chown).bits(),
        1 << 10 | 1 << 5
    );
    assert_eq!(set | Capability::Bpf, set.with(Capability::Bpf));
    let other = CapabilitySet::from(Capability::Chown) | CapabilitySet::from(Capability::Kill);
    assert_eq!((set & other).bits(), 1);
    assert_eq!((set - other).bits(), 1 << 10);
    assert_eq!(set.union(other).bits(), 1 << 10 | 1 << 5 | 1);
    assert!(set.is_superset(CapabilitySet::from(Capability::Chown)) && !set.is_superset(other));
    let mut changed = set;
    changed.insert(Capability::SysAdmin);
    changed.remove(Capability::Chown);
    assert_eq!(changed.bits(), 1 << 21 | 1 << 10);
    assert_eq!(
        set.iter().collect::<Vec<_>>(),
        [Capability::Chown, Capability::NetBindService]
    );
    assert_eq!(set.iter().collect::<CapabilitySet>(), set);
    // A capability newer than the list is kept, and shown by its number.
    let newer = CapabilitySet::from_bits(1 << 63 | 1 << 40 | 1 << 1);
    assert_eq!(newer.bits(), 1 << 63 | 1 << 40 | 1 << 1);
    assert_eq!(format!("{newer:?}"), "{DacOverride, CheckpointRestore, 63}");
    assert_eq!(format!("{:?}", CapabilitySet::empty()), "{}");

    let three = Capabilities::all_three(set);
    assert_eq!(
        (three.effective, three.permitted, three.inheritable),
        (set, set, set)
    );
    assert_eq!(Capabilities::default().permitted, CapabilitySet::EMPTY);
}

/// The sets of this thread are what `/proc` says. Nothing is changed.
#[test]
fn capabilities_of_the_thread() {
    let capabilities = linux::capabilities().unwrap();
    assert_eq!(capabilities.effective.bits(), status_capabilities("CapEff"));
    assert_eq!(capabilities.permitted.bits(), status_capabilities("CapPrm"));
    assert_eq!(
        capabilities.inheritable.bits(),
        status_capabilities("CapInh")
    );
    assert!(capabilities.permitted.is_superset(capabilities.effective));
    assert_eq!(
        linux::bounding_set().unwrap().bits(),
        status_capabilities("CapBnd")
    );
    assert_eq!(
        linux::ambient_set().unwrap().bits(),
        status_capabilities("CapAmb")
    );

    // The setting of the thread, and the secure bit that is the same.
    let keep = linux::keep_capabilities().unwrap();
    let bits = linux::secure_bits().unwrap();
    assert_eq!(bits.contains(SecureBits::KEEP_CAPS), keep);
    assert!(format!("{bits:?}").starts_with("SecureBits("));
}

/// A field of the status of the process with several numbers.
fn status_numbers(name: &str) -> Vec<u32> {
    (0..)
        .map(|index| status_field(name, index))
        .take_while(|field| !field.is_empty())
        .map(|field| field.parse().unwrap())
        .collect()
}

#[test]
fn identity() {
    // Real, effective, saved, filesystem.
    let users = status_numbers("Uid");
    let groups = status_numbers("Gid");
    assert_eq!(linux::user_id(), users[0]);
    assert_eq!(linux::effective_user_id(), users[1]);
    assert_eq!(linux::group_id(), groups[0]);
    assert_eq!(linux::effective_group_id(), groups[1]);

    let mut expected = status_numbers("Groups");
    expected.sort_unstable();
    let count = linux::groups(&mut []).unwrap();
    assert_eq!(count, expected.len());
    let mut buf = vec![u32::MAX; count + 4];
    let written = linux::groups(&mut buf).unwrap();
    assert_eq!(written, count);
    buf.truncate(written);
    buf.sort_unstable();
    assert_eq!(buf, expected);
    if count > 1 {
        let error = linux::groups(&mut buf[..count - 1]).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput, "{error:?}");
    }
    #[cfg(feature = "alloc")]
    {
        let mut all = linux::groups_vec().unwrap();
        all.sort_unstable();
        assert_eq!(all, expected);
    }

    // What changes nothing, and what oscall refuses: -1 is no identifier.
    linux::set_user_ids(None, None, None).unwrap();
    linux::set_group_ids(None, None, None).unwrap();
    for ids in [
        [Some(u32::MAX), None, None],
        [None, Some(u32::MAX), None],
        [None, None, Some(u32::MAX)],
    ] {
        let error = linux::set_user_ids(ids[0], ids[1], ids[2]).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput, "{error:?}");
        let error = linux::set_group_ids(ids[0], ids[1], ids[2]).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput, "{error:?}");
    }
    // Without the capabilities, nobody else's identity. (With them it
    // would work, and this is the test harness.)
    let effective = linux::capabilities().unwrap().effective;
    if !effective.contains(Capability::Setuid) {
        let other = users[0].wrapping_add(1) % 60000;
        if !users.contains(&other) {
            let error = linux::set_user_ids(Some(other), None, None).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::PermissionDenied, "{error:?}");
        }
    }
    if !effective.contains(Capability::Setgid) {
        let other = groups[0].wrapping_add(1) % 60000;
        if !groups.contains(&other) {
            let error = linux::set_group_ids(None, Some(other), None).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::PermissionDenied, "{error:?}");
        }
        let error = linux::set_groups(&[]).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::PermissionDenied, "{error:?}");
    }
    assert_eq!(status_numbers("Uid"), users);
    assert_eq!(status_numbers("Gid"), groups);
}

#[test]
fn system_name() {
    let read = |name: &str| {
        let text = std::fs::read_to_string(format!("/proc/sys/kernel/{name}")).unwrap();
        text.trim_end_matches('\n').to_owned()
    };
    let name = linux::system_name().unwrap();
    assert_eq!(name.system(), b"Linux");
    assert_eq!(name.host_name(), read("hostname").as_bytes());
    assert_eq!(name.domain_name(), read("domainname").as_bytes());
    assert!(!name.machine().is_empty() && !name.version().is_empty());
    // An emulator answers for the system it emulates.
    if !common::emulated() {
        assert_eq!(name.release(), read("osrelease").as_bytes());
        assert_eq!(name.version(), read("version").as_bytes());
        // 32-bit programs of a 64-bit kernel are told of the kernel's
        // architecture, unless their personality says otherwise.
        let machine = String::from_utf8(name.machine().to_vec()).unwrap();
        let family: &[&str] = match std::env::consts::ARCH {
            "x86_64" => &["x86_64"],
            "x86" => &["x86_64", "i686", "i586", "i486", "i386"],
            "aarch64" => &["aarch64"],
            "arm" => &["aarch64", "armv8l", "armv7l", "armv6l"],
            "riscv64" => &["riscv64"],
            "riscv32" => &["riscv32"],
            other => panic!("unknown architecture {other}"),
        };
        assert!(family.contains(&machine.as_str()), "{machine}");
    }
    let debug = format!("{name:?}");
    assert!(
        debug.starts_with("SystemName { system: \"Linux\", host_name: \""),
        "{debug}"
    );
    assert_eq!(name, linux::system_name().unwrap());
}

/// The programs `seccomp` writes, without installing anything.
#[test]
fn seccomp_programs() {
    assert_eq!(Action::Allow.value(), 0x7fff_0000);
    assert_eq!(Action::Log.value(), 0x7ffc_0000);
    assert_eq!(Action::Errno(38).value(), 0x0005_0026);
    assert_eq!(Action::Trap.value(), 0x0003_0000);
    assert_eq!(Action::KillThread.value(), 0);
    assert_eq!(Action::KillProcess.value(), 0x8000_0000);

    assert_eq!(seccomp::AUDIT_ARCH_X86_64, 0xc000_003e);
    assert_eq!(seccomp::AUDIT_ARCH_X86, 0x4000_0003);
    assert_eq!(seccomp::AUDIT_ARCH_AARCH64, 0xc000_00b7);
    assert_eq!(seccomp::AUDIT_ARCH_ARM, 0x4000_0028);
    assert_eq!(seccomp::AUDIT_ARCH_RISCV64, 0xc000_00f3);
    assert_eq!(seccomp::AUDIT_ARCH_RISCV32, 0x4000_00f3);
    let own = match std::env::consts::ARCH {
        "x86_64" => seccomp::AUDIT_ARCH_X86_64,
        "x86" => seccomp::AUDIT_ARCH_X86,
        "aarch64" => seccomp::AUDIT_ARCH_AARCH64,
        "arm" => seccomp::AUDIT_ARCH_ARM,
        "riscv64" => seccomp::AUDIT_ARCH_RISCV64,
        "riscv32" => seccomp::AUDIT_ARCH_RISCV32,
        other => panic!("unknown architecture {other}"),
    };
    assert_eq!(seccomp::AUDIT_ARCH, own);

    // `struct sock_filter`, and the instructions by their kernel codes.
    assert_eq!(size_of::<Instruction>(), 8);
    assert_eq!(Instruction::load(4), Instruction::new(0x20, 0, 0, 4));
    assert_eq!(
        Instruction::jump_if_equal(9, 1, 2),
        Instruction::new(0x15, 1, 2, 9)
    );
    assert_eq!(
        Instruction::jump_if_at_least(9, 1, 2),
        Instruction::new(0x35, 1, 2, 9)
    );
    assert_eq!(
        Instruction::ret(Action::Errno(5)),
        Instruction::new(0x06, 0, 0, 0x0005_0005)
    );
    assert_eq!(
        (
            seccomp::DATA_NUMBER,
            seccomp::DATA_ARCH,
            seccomp::DATA_INSTRUCTION_POINTER,
            seccomp::DATA_ARGS
        ),
        (0, 4, 8, 16)
    );

    let x32 = cfg!(target_arch = "x86_64");
    let preamble = if x32 { 6 } else { 4 };
    assert_eq!(seccomp::len_for(0), preamble + 1);
    assert_eq!(seccomp::len_for(3), preamble + 7);
    let mut buf = [Instruction::default(); 64];
    let rules = [
        (nr::GETPPID, Action::Errno(FIRST)),
        (nr::GETSID, Action::KillProcess),
    ];
    let program = seccomp::build(&mut buf, &rules, Action::Allow).unwrap();
    assert_eq!(program.len(), seccomp::len_for(2));
    let kill = Instruction::ret(Action::KillProcess);
    assert_eq!(program[0], Instruction::load(seccomp::DATA_ARCH));
    assert_eq!(program[1], Instruction::jump_if_equal(own, 1, 0));
    assert_eq!(program[2], kill);
    assert_eq!(program[3], Instruction::load(seccomp::DATA_NUMBER));
    if x32 {
        assert_eq!(program[4], Instruction::jump_if_at_least(0x4000_0000, 0, 1));
        assert_eq!(program[5], kill);
    }
    let rest = &program[preamble..];
    assert_eq!(
        rest,
        [
            Instruction::jump_if_equal(nr::GETPPID as u32, 0, 1),
            Instruction::ret(Action::Errno(FIRST)),
            Instruction::jump_if_equal(nr::GETSID as u32, 0, 1),
            kill,
            Instruction::ret(Action::Allow),
        ]
    );
    // The two lists are that, with one action.
    let mut other = [Instruction::default(); 64];
    let allow = seccomp::allow_list(&mut other, &[nr::READ, nr::WRITE], Action::Trap).unwrap();
    let mut expected = [Instruction::default(); 64];
    let rules = [(nr::READ, Action::Allow), (nr::WRITE, Action::Allow)];
    assert_eq!(
        allow,
        seccomp::build(&mut expected, &rules, Action::Trap).unwrap()
    );
    let deny = seccomp::deny_list(&mut other, &[nr::READ], Action::Errno(1)).unwrap();
    let rules = [(nr::READ, Action::Errno(1))];
    assert_eq!(
        deny,
        seccomp::build(&mut expected, &rules, Action::Allow).unwrap()
    );

    // A buffer of exactly the size, and one too small.
    let mut exact = [Instruction::default(); seccomp::len_for(1)];
    assert_eq!(
        seccomp::deny_list(&mut exact, &[nr::READ], Action::Trap)
            .unwrap()
            .len(),
        exact.len()
    );
    let error = seccomp::deny_list(&mut exact, &[nr::READ, nr::WRITE], Action::Trap).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::BufferTooSmall, "{error:?}");
    let error = seccomp::build(&mut [], &[], Action::Allow).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::BufferTooSmall, "{error:?}");
    // More than a filter holds, and a number that is none.
    let mut large = vec![Instruction::default(); 5000];
    let many = vec![nr::READ; (4096 - preamble - 1) / 2];
    assert_eq!(
        seccomp::allow_list(&mut large, &many, Action::Trap)
            .unwrap()
            .len(),
        seccomp::len_for(many.len())
    );
    assert!(seccomp::len_for(many.len()) <= 4096);
    let many = vec![nr::READ; many.len() + 1];
    let error = seccomp::allow_list(&mut large, &many, Action::Trap).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidInput, "{error:?}");
    #[cfg(target_pointer_width = "64")]
    {
        let error = seccomp::deny_list(&mut large, &[1 << 32], Action::Trap).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput, "{error:?}");
    }

    // What `install` refuses by itself: nothing is installed.
    let error = seccomp::install(&[], FilterFlags::empty()).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidInput, "{error:?}");
    let error = seccomp::install(&large[..4097], FilterFlags::ALL_THREADS).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidInput, "{error:?}");
    assert_eq!(
        format!("{:?}", FilterFlags::ALL_THREADS | FilterFlags::LOG),
        "FilterFlags(ALL_THREADS | LOG)"
    );
}

/// The mode of this thread, which the tests leave alone, is what `/proc`
/// says: no filter, or the one of a container.
#[test]
fn seccomp_mode() {
    let mode = match linux::seccomp::mode() {
        Ok(mode) => mode,
        Err(error) if common::emulated() && error.raw_os_error() == EINVAL => {
            skip!("qemu-user has no seccomp: {error}");
            return;
        }
        Err(error) => panic!("mode: {error:?}"),
    };
    let expected = match status_field("Seccomp", 0).as_str() {
        "0" => seccomp::Mode::Disabled,
        "2" => seccomp::Mode::Filter,
        other => panic!("Seccomp: {other}"),
    };
    assert_eq!(mode, expected);
}

/// The child half of the tests that run this binary again: does what the
/// `OSCALL_TEST_HELPER` variable says, and nothing in an ordinary run.
#[test]
fn helper_child_process() {
    let Some(mode) = std::env::var_os("OSCALL_TEST_HELPER") else {
        return;
    };
    let mode = mode.into_string().unwrap();
    #[cfg(feature = "alloc")]
    children::helper_main(&mode);
    panic!("unknown helper mode {mode}");
}

#[cfg(feature = "alloc")]
mod children {
    use std::collections::HashMap;
    use std::time::{Duration, Instant};

    use oscall::process::linux::seccomp::{self, Action, FilterFlags, Instruction, Mode};
    use oscall::process::linux::{
        self, Capabilities, Capability, CapabilitySet, CommandExt as _, IdMap, Namespaces,
        SecureBits,
    };
    use oscall::process::unix::{self, CommandExt as _, ExitStatusExt as _, Fork, SIGKILL};
    use oscall::process::{self, Child, Command, ExitStatus, Stdio};
    use oscall::raw::linux::{nr, syscall};
    use oscall::{Error, ErrorKind, io};

    use super::common::{self, status_capabilities, status_field, tmp_dir};
    use super::{EINVAL, ENOSYS, EPERM, FIRST, SECOND};

    const ENOEXEC: i32 = 8;
    const EACCES: i32 = 13;
    const SIGILL: i32 = 4;
    const SIGSYS: i32 = 31;

    /// Waits for the child, for a limited time.
    fn wait(child: &mut Child) -> ExitStatus {
        let start = Instant::now();
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                return status;
            }
            if start.elapsed() > Duration::from_secs(60) {
                child.kill().unwrap();
                panic!("the child did not exit");
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    /// Everything a pipe holds until its last writer is gone.
    fn read_all(pipe: &oscall::OwnedHandle) -> Vec<u8> {
        let mut data = Vec::new();
        let mut buf = [0u8; 64];
        loop {
            match io::read(pipe, &mut buf).unwrap() {
                0 => return data,
                n => data.extend_from_slice(&buf[..n]),
            }
        }
    }

    /// Whether the error is the answer of an emulator that has no
    /// `seccomp`.
    fn no_seccomp(error: &Error) -> bool {
        common::emulated() && matches!(error.raw_os_error(), ENOSYS | EINVAL)
    }

    /// The maps that make the caller root of a namespace.
    fn root_maps() -> ([IdMap; 1], [IdMap; 1]) {
        let map = |outside| {
            [IdMap {
                inside: 0,
                outside,
                count: 1,
            }]
        };
        (
            map(linux::effective_user_id()),
            map(linux::effective_group_id()),
        )
    }

    /// The environment of this process, and what tells the helper its
    /// mode.
    fn helper_env(mode: &str) -> Vec<Vec<u8>> {
        let mut env: Vec<Vec<u8>> = std::env::vars_os()
            .filter(|(name, _)| name != "OSCALL_TEST_HELPER")
            .map(|(name, value)| [name.as_encoded_bytes(), b"=", value.as_encoded_bytes()].concat())
            .collect();
        env.push(format!("OSCALL_TEST_HELPER={mode}").into_bytes());
        env
    }

    /// How a helper is run.
    #[derive(Clone, Copy, PartialEq)]
    enum Place {
        /// As the caller.
        Here,
        /// As root of a new user namespace.
        UserNamespace,
    }

    /// This test binary, to run again as the helper of a mode.
    struct Helper {
        mode: String,
        exe: std::path::PathBuf,
        env: Vec<Vec<u8>>,
        ids: ([IdMap; 1], [IdMap; 1]),
    }

    impl Helper {
        fn new(mode: &str) -> Self {
            Self {
                mode: mode.to_owned(),
                exe: std::env::current_exe().unwrap(),
                env: helper_env(mode),
                ids: root_maps(),
            }
        }

        /// Runs the helper, set up by `configure`. `Err` with the error
        /// of `spawn`; `None`, having said why, where the system cannot
        /// run it at all.
        fn run<'a>(
            &'a self,
            place: Place,
            configure: impl FnOnce(Command<'a>) -> Command<'a>,
        ) -> Option<Result<ExitStatus, Error>> {
            const ARGS: &[&str] = &["--exact", "--nocapture", "helper_child_process"];
            let mut command = Command::new(self.exe.as_os_str().as_encoded_bytes())
                .args(ARGS)
                .env(&self.env)
                .stdin(Stdio::Null)
                .stdout(Stdio::Null);
            if place == Place::UserNamespace {
                command = command
                    .namespaces(Namespaces::USER)
                    .uid_map(&self.ids.0)
                    .gid_map(&self.ids.1)
                    .deny_setgroups();
            }
            match configure(command).spawn() {
                Ok(mut child) => Some(Ok(wait(&mut child))),
                // The binary is for another architecture, and runs here
                // under an emulator the kernel knows nothing about.
                Err(error) if error.raw_os_error() == ENOEXEC => {
                    skip!("the system cannot execute {}", self.exe.display());
                    None
                }
                Err(error) => match common::namespace_refusal(&error) {
                    Some(reason) if place == Place::UserNamespace => {
                        skip!("({}) {reason}: {error}", self.mode);
                        None
                    }
                    _ => Some(Err(error)),
                },
            }
        }

        /// The error of a `spawn` that must fail.
        fn refused<'a>(
            &'a self,
            configure: impl FnOnce(Command<'a>) -> Command<'a>,
        ) -> Option<Error> {
            Some(self.run(Place::Here, configure)?.unwrap_err())
        }
    }

    /// Runs the helper `mode` as the caller, and wants it to succeed.
    fn helper(mode: &str) {
        if let Some(result) = Helper::new(mode).run(Place::Here, |command| command) {
            let status = result.unwrap();
            assert!(status.success(), "{mode}: {status}");
        }
    }

    /// The helper that says what it is.
    struct Report {
        helper: Helper,
        file: std::path::PathBuf,
    }

    impl Report {
        /// `name` is that of a directory for the report.
        fn new(name: &str) -> Self {
            let dir = tmp_dir(name);
            // The helper may be run as another user.
            std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o777))
                .unwrap();
            let file = std::path::absolute(dir.join("report")).unwrap();
            Self {
                helper: Helper::new(&format!("report:{}", file.display())),
                file,
            }
        }

        /// Runs the helper, and returns what it said.
        fn run<'a>(
            &'a self,
            place: Place,
            configure: impl FnOnce(Command<'a>) -> Command<'a>,
        ) -> Option<Result<HashMap<String, String>, Error>> {
            let status = match self.helper.run(place, configure)? {
                Ok(status) => status,
                Err(error) => return Some(Err(error)),
            };
            assert!(status.success(), "{status}");
            let text = std::fs::read_to_string(&self.file).unwrap();
            Some(Ok(text
                .lines()
                .map(|line| {
                    let (name, value) = line.split_once('=').unwrap();
                    (name.to_owned(), value.to_owned())
                })
                .collect()))
        }
    }

    /// A helper whose `spawn` is to fail: its report goes nowhere.
    fn unwanted() -> Helper {
        Helper::new("report:/dev/null")
    }

    /// A set of the report.
    fn set_of(report: &HashMap<String, String>, name: &str) -> CapabilitySet {
        CapabilitySet::from_bits(u64::from_str_radix(&report[name], 16).unwrap())
    }

    pub(super) fn helper_main(mode: &str) {
        if let Some(file) = mode.strip_prefix("report:") {
            let mut report = String::new();
            for name in ["CapEff", "CapPrm", "CapInh", "CapBnd", "CapAmb"] {
                report += &format!("{name}={:x}\n", status_capabilities(name));
            }
            report += &format!(
                "uid={}\ngid={}\nnnp={}\nseccomp={}\nkeep={}\n",
                linux::effective_user_id(),
                linux::effective_group_id(),
                linux::no_new_privileges().unwrap(),
                status_field("Seccomp", 0),
                linux::keep_capabilities().unwrap(),
            );
            std::fs::write(file, report).unwrap();
            process::exit(0);
        }
        match mode {
            "capabilities" => helper_capabilities(),
            "identity" => helper_identity(),
            "filtered" => helper_filtered(),
            "killed" => {
                // The filter of the parent ends the process here.
                let _ = unix::session(process::id());
                process::exit(1)
            }
            "inherited" => {
                let error = unix::session(process::id()).unwrap_err();
                assert_eq!(error.raw_os_error(), i32::from(FIRST), "{error:?}");
            }
            "threads" => helper_threads(),
            "strict" => helper_strict(),
            "allow" => helper_allow(),
            _ => return,
        }
        process::exit(0);
    }

    /// Something another thread is asked to do, and its answer.
    struct Worker<T> {
        ask: std::sync::mpsc::Sender<()>,
        answer: std::sync::mpsc::Receiver<T>,
    }

    impl<T: Send + 'static> Worker<T> {
        /// A thread that exists from now on, and runs `f` each time it is
        /// asked.
        fn new(f: impl Fn() -> T + Send + 'static) -> Self {
            let (ask, asked) = std::sync::mpsc::channel::<()>();
            let (reply, answer) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                // Here before the caller goes on.
                reply.send(f()).unwrap();
                while asked.recv().is_ok() {
                    reply.send(f()).unwrap();
                }
            });
            let worker = Self { ask, answer };
            worker.answer.recv().unwrap();
            worker
        }

        fn ask(&self) -> T {
            self.ask.send(()).unwrap();
            self.answer.recv().unwrap()
        }
    }

    /// The sets of a thread, changed: this process is the helper, and its
    /// threads are the test's.
    fn helper_capabilities() {
        let before = linux::capabilities().unwrap();
        let bounding = linux::bounding_set().unwrap();
        // A security module may deny a process the capabilities its
        // credentials hold, and then also hides them from `capget`, which
        // `/proc` does not go through: what Ubuntu's AppArmor restriction
        // of user namespaces does to their root. The kernel's own checks
        // are then no longer of one mind (the bounding set asks the
        // module, the secure bits look at the credentials), and nothing
        // here can be told from anything else.
        let held = status_capabilities("CapEff");
        if before.effective.bits() != held {
            skip!(
                "(capabilities) capget says {:x} where the credentials hold {held:x}: no use of \
                 capabilities in the user namespace ({})",
                before.effective.bits(),
                common::confinement()
            );
            return;
        }
        // A thread that exists before anything changes.
        let earlier = Worker::new(|| {
            (
                linux::capabilities().unwrap(),
                linux::bounding_set().unwrap(),
                linux::keep_capabilities().unwrap(),
            )
        });
        assert_eq!(earlier.ask(), (before, bounding, false));

        // The setting that keeps capabilities across a change of user.
        assert!(!linux::keep_capabilities().unwrap());
        linux::set_keep_capabilities(true).unwrap();
        assert!(linux::keep_capabilities().unwrap());
        assert!(
            linux::secure_bits()
                .unwrap()
                .contains(SecureBits::KEEP_CAPS)
        );
        // Of this thread alone.
        assert!(!earlier.ask().2);
        linux::set_keep_capabilities(false).unwrap();
        assert!(
            !linux::secure_bits()
                .unwrap()
                .contains(SecureBits::KEEP_CAPS)
        );

        // The ambient set takes what is permitted and inheritable.
        assert_eq!(linux::ambient_set().unwrap(), CapabilitySet::EMPTY);
        linux::lower_ambient(Capability::Chown).unwrap();
        linux::clear_ambient().unwrap();
        if !before.inheritable.contains(Capability::Chown) {
            let error = linux::raise_ambient(Capability::Chown).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::PermissionDenied, "{error:?}");
        }

        let privileged = before.effective.contains(Capability::Setpcap)
            && before.permitted.contains(Capability::Chown)
            && bounding.contains(Capability::AuditWrite);
        if privileged {
            // A capability may be given, and yet not be the process's to
            // use: what Ubuntu's AppArmor restriction of user namespaces
            // does to their root.
            if let Err(error) = linux::drop_bounding(Capability::AuditWrite) {
                assert_eq!(error.kind(), ErrorKind::PermissionDenied, "{error:?}");
                skip!(
                    "(capabilities) no use of capabilities in the user namespace ({})",
                    common::confinement()
                );
                return;
            }
            // Gone from the bounding set of this thread, for good, and
            // still in its other sets.
            let now = linux::bounding_set().unwrap();
            assert_eq!(now, bounding.without(Capability::AuditWrite));
            assert_eq!(now.bits(), status_capabilities("CapBnd"));
            assert_eq!(linux::capabilities().unwrap(), before);
            assert_eq!(earlier.ask().1, bounding);
            // Again is no error.
            linux::drop_bounding(Capability::AuditWrite).unwrap();

            // Inheritable, then ambient.
            let chown = CapabilitySet::from(Capability::Chown);
            let mut wanted = before;
            wanted.inheritable = before.inheritable | chown | Capability::Kill;
            linux::set_capabilities(&wanted).unwrap();
            assert_eq!(linux::capabilities().unwrap(), wanted);
            linux::raise_ambient(Capability::Chown).unwrap();
            linux::raise_ambient(Capability::Kill).unwrap();
            assert_eq!(linux::ambient_set().unwrap(), chown | Capability::Kill);
            assert_eq!(status_capabilities("CapAmb"), 1 << 5 | 1);
            linux::lower_ambient(Capability::Kill).unwrap();
            assert_eq!(linux::ambient_set().unwrap(), chown);
            // What leaves the inheritable set leaves the ambient one.
            wanted.inheritable = before.inheritable;
            linux::set_capabilities(&wanted).unwrap();
            assert_eq!(linux::ambient_set().unwrap(), CapabilitySet::EMPTY);
            wanted.inheritable = before.inheritable | chown;
            linux::set_capabilities(&wanted).unwrap();
            linux::raise_ambient(Capability::Chown).unwrap();
            linux::clear_ambient().unwrap();
            assert_eq!(linux::ambient_set().unwrap(), CapabilitySet::EMPTY);

            // The secure bits: nothing more in the ambient set, and that
            // for good.
            let bits = linux::secure_bits().unwrap();
            let locked = SecureBits::NO_CAP_AMBIENT_RAISE | SecureBits::NO_CAP_AMBIENT_RAISE_LOCKED;
            linux::set_secure_bits(bits | locked).unwrap();
            assert_eq!(linux::secure_bits().unwrap(), bits | locked);
            let error = linux::raise_ambient(Capability::Chown).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::PermissionDenied, "{error:?}");
            let error = linux::set_secure_bits(bits).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::PermissionDenied, "{error:?}");
        } else {
            if !before.effective.contains(Capability::Setpcap) {
                let error = linux::drop_bounding(Capability::AuditWrite).unwrap_err();
                assert_eq!(error.kind(), ErrorKind::PermissionDenied, "{error:?}");
                let bits = linux::secure_bits().unwrap();
                let error = linux::set_secure_bits(bits | SecureBits::NO_ROOT).unwrap_err();
                assert_eq!(error.kind(), ErrorKind::PermissionDenied, "{error:?}");
            }
            skip!("(capabilities) this process has no capability to drop or pass on");
        }

        // Everything given up, which anyone may do: nothing is permitted
        // any more, to this thread.
        let mut less = linux::capabilities().unwrap();
        less.effective = CapabilitySet::EMPTY;
        linux::set_capabilities(&less).unwrap();
        assert_eq!(linux::capabilities().unwrap(), less);
        // The effective set comes back from the permitted one.
        less.effective = less.permitted;
        linux::set_capabilities(&less).unwrap();
        let none = Capabilities::default();
        linux::set_capabilities(&none).unwrap();
        assert_eq!(linux::capabilities().unwrap(), none);
        assert_eq!(status_capabilities("CapEff"), 0);
        assert_eq!(status_capabilities("CapPrm"), 0);
        if !before.permitted.is_empty() {
            let error = linux::set_capabilities(&before).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::PermissionDenied, "{error:?}");
        }
        let error = linux::set_capabilities(&Capabilities::all_three(
            CapabilitySet::EMPTY.with(Capability::SysAdmin),
        ))
        .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::PermissionDenied, "{error:?}");
        // The thread that existed has what it had, and one created now
        // has what its creator has left.
        assert_eq!(earlier.ask().0, before);
        let later = std::thread::spawn(|| linux::capabilities().unwrap());
        assert_eq!(later.join().unwrap(), none);
    }

    #[test]
    fn capabilities() {
        helper("capabilities");
        // The same as root of a user namespace, which has every
        // capability there: what a process without privilege can try.
        if linux::capabilities().unwrap().effective.is_empty()
            && let Some(result) =
                Helper::new("capabilities").run(Place::UserNamespace, |command| command)
        {
            let status = result.unwrap();
            assert!(status.success(), "{status}");
        }
    }

    /// The identity of a thread, changed by who may: root, in a process of
    /// its own.
    fn helper_identity() {
        let ids = || {
            (
                linux::user_id(),
                linux::effective_user_id(),
                linux::group_id(),
                linux::effective_group_id(),
            )
        };
        assert_eq!(ids(), (0, 0, 0, 0));
        let earlier = Worker::new(move || (ids(), linux::groups_vec().unwrap()));
        let before = earlier.ask();

        // The groups, then the group, then the user: each needs what the
        // next gives up.
        linux::set_groups(&[7, 5]).unwrap();
        let mut groups = linux::groups_vec().unwrap();
        groups.sort_unstable();
        assert_eq!(groups, [5, 7]);
        linux::set_groups(&[]).unwrap();
        assert_eq!(linux::groups(&mut []).unwrap(), 0);
        assert_eq!(linux::groups_vec().unwrap(), []);

        // The effective identity alone, and back, which the saved one
        // allows.
        linux::set_group_ids(None, Some(12), None).unwrap();
        assert_eq!((linux::group_id(), linux::effective_group_id()), (0, 12));
        linux::set_user_ids(None, Some(11), None).unwrap();
        assert_eq!((linux::user_id(), linux::effective_user_id()), (0, 11));
        // No longer root, as far as rights go.
        assert_eq!(status_capabilities("CapEff"), 0);
        let error = linux::set_groups(&[1]).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::PermissionDenied, "{error:?}");
        let error = linux::set_user_ids(Some(13), None, None).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::PermissionDenied, "{error:?}");
        linux::set_user_ids(None, Some(0), None).unwrap();
        linux::set_group_ids(None, Some(0), None).unwrap();
        assert_eq!(ids(), (0, 0, 0, 0));

        // All three, for good: the capabilities go with them.
        linux::set_group_ids(Some(22), Some(22), Some(22)).unwrap();
        linux::set_user_ids(Some(21), Some(21), Some(21)).unwrap();
        assert_eq!(ids(), (21, 21, 22, 22));
        assert_eq!(linux::capabilities().unwrap(), Capabilities::default());
        let error = linux::set_user_ids(None, Some(0), None).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::PermissionDenied, "{error:?}");
        // To the values it has is always allowed.
        linux::set_user_ids(Some(21), None, Some(21)).unwrap();

        // The thread that existed is who it was: this is the kernel's
        // call, which a C library would have told every thread of.
        assert_eq!(earlier.ask(), before);
        let later = std::thread::spawn(ids);
        assert_eq!(later.join().unwrap(), (21, 21, 22, 22));
    }

    #[test]
    fn identity_of_a_thread() {
        if linux::effective_user_id() != 0
            || linux::user_id() != 0
            || !linux::capabilities()
                .unwrap()
                .effective
                .is_superset(CapabilitySet::of(&[Capability::Setuid, Capability::Setgid]))
        {
            skip!("only root may change its identity");
            return;
        }
        helper("identity");
    }

    /// What a child is left with: the bounding set.
    #[test]
    fn child_bounding_set() {
        let here = linux::capabilities().unwrap().effective;
        let keep = CapabilitySet::of(&[Capability::Chown, Capability::Kill, Capability::Setuid]);
        if !here.contains(Capability::Setpcap) {
            // Refused to a child without the capability, before its
            // program runs.
            if let Some(error) = unwanted().refused(|command| command.bounding_set(keep)) {
                assert_eq!(error.kind(), ErrorKind::PermissionDenied, "{error:?}");
            }
        }
        // Root, of the system or of a namespace of its own, has it.
        let place = if here.contains(Capability::Setpcap) && linux::effective_user_id() == 0 {
            Place::Here
        } else {
            Place::UserNamespace
        };
        let dumpable = linux::is_dumpable().unwrap();
        let report = Report::new("process_linux_bounding");
        let inside = match report.run(place, |command| command.bounding_set(keep)) {
            None => return,
            Some(Ok(inside)) => inside,
            // Root of its namespace on paper: see `helper_capabilities`.
            Some(Err(error)) if error.raw_os_error() == EPERM && place == Place::UserNamespace => {
                skip!(
                    "no use of capabilities in the user namespace ({})",
                    common::confinement()
                );
                return;
            }
            Some(Err(error)) => panic!("spawn: {error:?}"),
        };
        assert_eq!(inside["uid"], "0");
        assert_eq!(set_of(&inside, "CapBnd"), keep);
        // A program run by root gets what the bounding set leaves, and
        // no more.
        assert_eq!(set_of(&inside, "CapPrm"), keep);
        assert_eq!(set_of(&inside, "CapEff"), keep);
        // The caller is as it was: its sets, and its memory, which the
        // child shared (the kernel marks the memory of a process that
        // gains capabilities, not of one that loses some).
        assert_eq!(linux::capabilities().unwrap().effective, here);
        assert_eq!(linux::is_dumpable().unwrap(), dumpable);

        // Nothing at all.
        let inside = Report::new("process_linux_bounding_none")
            .run(place, |command| command.bounding_set(CapabilitySet::EMPTY))
            .unwrap()
            .unwrap();
        assert_eq!(set_of(&inside, "CapBnd"), CapabilitySet::EMPTY);
        assert_eq!(set_of(&inside, "CapEff"), CapabilitySet::EMPTY);
    }

    /// The sets a child gives itself before its program runs.
    #[test]
    fn child_capabilities() {
        let here = linux::capabilities().unwrap();
        // Giving up everything is anyone's right.
        let inside = Report::new("process_linux_caps_none").run(Place::Here, |command| {
            command.capabilities(Capabilities::default())
        });
        let Some(inside) = inside else { return };
        let inside = inside.unwrap();
        assert_eq!(set_of(&inside, "CapInh"), CapabilitySet::EMPTY);
        if linux::effective_user_id() != 0 {
            assert_eq!(set_of(&inside, "CapEff"), CapabilitySet::EMPTY);
        }
        // Taking what one has not is nobody's.
        if !here.permitted.contains(Capability::SysAdmin) {
            let error = unwanted()
                .refused(|command| {
                    command.capabilities(Capabilities::all_three(Capability::SysAdmin.into()))
                })
                .unwrap();
            assert_eq!(error.kind(), ErrorKind::PermissionDenied, "{error:?}");
            let error = unwanted()
                .refused(|command| command.ambient_capabilities(Capability::SysAdmin.into()))
                .unwrap();
            assert_eq!(error.kind(), ErrorKind::PermissionDenied, "{error:?}");
        }
        assert_eq!(linux::capabilities().unwrap(), here);

        // The inheritable set passes to the program as it is; the others
        // are computed again, and root gets its bounding set back.
        let place = if here.effective.contains(Capability::Setpcap) {
            Place::Here
        } else {
            Place::UserNamespace
        };
        let set = CapabilitySet::of(&[Capability::Chown, Capability::NetBindService]);
        let Some(inside) = Report::new("process_linux_caps").run(place, |command| {
            command.capabilities(Capabilities::all_three(set))
        }) else {
            return;
        };
        let inside = inside.unwrap();
        assert_eq!(set_of(&inside, "CapInh"), set);
        if inside["uid"] == "0" {
            assert_eq!(set_of(&inside, "CapEff"), set_of(&inside, "CapBnd"));
        }
    }

    /// A child of root that becomes someone else, and keeps a capability.
    #[test]
    fn child_ambient_capabilities() {
        let here = linux::capabilities().unwrap().effective;
        let needed =
            CapabilitySet::of(&[Capability::Setuid, Capability::Setgid, Capability::Setpcap]);
        if linux::effective_user_id() != 0 || !here.is_superset(needed) {
            skip!("only root may start a child as another user");
            return;
        }
        let set = CapabilitySet::of(&[Capability::NetBindService, Capability::Kill])
            .intersection(linux::capabilities().unwrap().permitted);
        assert!(!set.is_empty());
        fn someone(command: Command<'_>) -> Command<'_> {
            command.uid(4321).gid(1234).groups(&[])
        }
        // Nothing when the helper cannot be executed (root in a container
        // under qemu-user): it said so.
        let Some(inside) = Report::new("process_linux_ambient").run(Place::Here, |command| {
            someone(command)
                .capabilities(Capabilities::all_three(set))
                .ambient_capabilities(set)
        }) else {
            return;
        };
        let inside = inside.unwrap();
        assert_eq!(
            (inside["uid"].as_str(), inside["gid"].as_str()),
            ("4321", "1234")
        );
        for name in ["CapEff", "CapPrm", "CapInh", "CapAmb"] {
            assert_eq!(set_of(&inside, name), set, "{name}");
        }
        // The setting that kept them across the change of user does not
        // outlive `execve`.
        assert_eq!(inside["keep"], "false");

        // Without the ambient set the program has nothing: it is not
        // root, and its file has no capabilities.
        let inside = Report::new("process_linux_ambient_none")
            .run(Place::Here, |command| {
                someone(command).capabilities(Capabilities::all_three(set))
            })
            .unwrap()
            .unwrap();
        assert_eq!(set_of(&inside, "CapInh"), set);
        assert_eq!(set_of(&inside, "CapEff"), CapabilitySet::EMPTY);
        assert_eq!(set_of(&inside, "CapPrm"), CapabilitySet::EMPTY);
        // And without anything asked, a change of user gives up all.
        let inside = Report::new("process_linux_ambient_plain")
            .run(Place::Here, someone)
            .unwrap()
            .unwrap();
        assert_eq!(set_of(&inside, "CapEff"), CapabilitySet::EMPTY);
        assert_eq!(set_of(&inside, "CapAmb"), CapabilitySet::EMPTY);
        // What is not inheritable cannot be ambient.
        let error = unwanted()
            .refused(|command| someone(command).ambient_capabilities(set))
            .unwrap();
        assert_eq!(error.kind(), ErrorKind::PermissionDenied, "{error:?}");
    }

    /// Run under a filter: two calls fail with errors of the filter's
    /// choosing, and the rest works.
    fn helper_filtered() {
        let me = process::id();
        let error = unix::session(me).unwrap_err();
        assert_eq!(error.raw_os_error(), i32::from(FIRST), "{error:?}");
        let error = unix::process_group(me).unwrap_err();
        assert_eq!(error.raw_os_error(), i32::from(SECOND), "{error:?}");
        assert_ne!(process::parent_id(), 0);
        assert_eq!(linux::seccomp::mode().unwrap(), Mode::Filter);
        assert_eq!(status_field("Seccomp", 0), "2");
        assert!(linux::no_new_privileges().unwrap());
        // What the program starts is under the filter too.
        helper("inherited");
    }

    /// A filter for a child, installed before its program starts.
    #[test]
    fn child_filter() {
        let mut buf = [Instruction::default(); seccomp::len_for(2)];
        let rules = [
            (nr::GETSID, Action::Errno(FIRST)),
            (nr::GETPGID, Action::Errno(SECOND)),
        ];
        let errors = seccomp::build(&mut buf, &rules, Action::Allow).unwrap();
        let flags = FilterFlags::empty();

        let filtered = Helper::new("filtered");
        let Some(result) = filtered.run(Place::Here, |command| {
            command.no_new_privileges().seccomp(errors, flags)
        }) else {
            return;
        };
        let status = match result {
            Ok(status) => status,
            Err(error) if no_seccomp(&error) => {
                skip!("qemu-user has no seccomp: {error}");
                return;
            }
            Err(error) => panic!("spawn: {error:?}"),
        };
        assert!(status.success(), "{status}");
        // The caller has no filter for that.
        unix::session(process::id()).unwrap();

        // Who may gain privileges may not be filtered, unless it has the
        // capability.
        if !linux::capabilities()
            .unwrap()
            .effective
            .contains(Capability::SysAdmin)
            && !linux::no_new_privileges().unwrap()
        {
            let error = filtered
                .refused(|command| command.seccomp(errors, flags))
                .unwrap();
            assert_eq!(error.raw_os_error(), EACCES, "{error:?}");
            assert_eq!(error.kind(), ErrorKind::PermissionDenied);
        }

        // A filter that ends the process.
        let mut buf = [Instruction::default(); seccomp::len_for(1)];
        let kills = seccomp::deny_list(&mut buf, &[nr::GETSID], Action::KillProcess).unwrap();
        let status = Helper::new("killed")
            .run(Place::Here, |command| {
                command
                    .no_new_privileges()
                    .seccomp(kills, FilterFlags::LOG)
                    .stderr(Stdio::Null)
            })
            .unwrap()
            .unwrap();
        assert_eq!(status.signal(), Some(SIGSYS), "{status}");

        // A filter that forbids `execve` leaves no program to run, and
        // `spawn` says what the filter said.
        let mut buf = [Instruction::default(); seccomp::len_for(1)];
        let no_exec = seccomp::deny_list(&mut buf, &[nr::EXECVE], Action::Errno(FIRST)).unwrap();
        let error = filtered
            .refused(|command| command.no_new_privileges().seccomp(no_exec, flags))
            .unwrap();
        assert_eq!(error.raw_os_error(), i32::from(FIRST), "{error:?}");

        // A filter that allows next to nothing, and answers the rest with
        // an error: the child can neither run its program, nor say so,
        // nor exit. It ends all the same, and the caller is not left
        // waiting for it.
        let mut buf = [Instruction::default(); seccomp::len_for(1)];
        let nothing = seccomp::allow_list(&mut buf, &[nr::READ], Action::Errno(FIRST)).unwrap();
        // No core dump for that.
        let no_core = [(
            unix::Resource::CoreSize,
            unix::Limit {
                soft: Some(0),
                hard: Some(0),
            },
        )];
        let status = filtered
            .run(Place::Here, |command| {
                command
                    .limits(&no_core)
                    .no_new_privileges()
                    .seccomp(nothing, flags)
            })
            .unwrap()
            .unwrap();
        assert_eq!(status.signal(), Some(SIGILL), "{status}");

        // What is no program is refused before anything is created.
        let error = filtered
            .refused(|command| command.seccomp(&[], flags))
            .unwrap();
        assert_eq!(error.kind(), ErrorKind::InvalidInput, "{error:?}");
    }

    /// Filters are a thread's, unless every thread is asked for.
    fn helper_threads() {
        let me = process::id();
        let probe = move || {
            let code = |result: oscall::Result<u32>| result.err().map(|error| error.raw_os_error());
            (code(unix::session(me)), code(unix::process_group(me)))
        };
        let earlier = Worker::new(probe);
        assert_eq!(earlier.ask(), (None, None));
        let before = match linux::seccomp::mode() {
            Ok(mode) => mode,
            Err(error) if no_seccomp(&error) => {
                skip!("(threads) qemu-user has no seccomp: {error}");
                return;
            }
            Err(error) => panic!("mode: {error:?}"),
        };

        let mut buf = [Instruction::default(); seccomp::len_for(1)];
        let first = seccomp::deny_list(&mut buf, &[nr::GETSID], Action::Errno(FIRST)).unwrap();
        let privileged = linux::capabilities()
            .unwrap()
            .effective
            .contains(Capability::SysAdmin);
        if !privileged && !linux::no_new_privileges().unwrap() {
            let error = seccomp::install(first, FilterFlags::empty()).unwrap_err();
            assert_eq!(error.raw_os_error(), EACCES, "{error:?}");
            assert_eq!(linux::seccomp::mode().unwrap(), before);
        }
        linux::set_no_new_privileges().unwrap();
        if let Err(error) = seccomp::install(first, FilterFlags::empty()) {
            assert!(no_seccomp(&error), "install: {error:?}");
            skip!("(threads) qemu-user has no seccomp: {error}");
            return;
        }
        assert_eq!(linux::seccomp::mode().unwrap(), Mode::Filter);
        let first = Some(i32::from(FIRST));
        let second = Some(i32::from(SECOND));
        assert_eq!(probe(), (first, None));
        // The thread that existed has no filter; one created now has its
        // creator's.
        assert_eq!(earlier.ask(), (None, None));
        assert_eq!(std::thread::spawn(probe).join().unwrap(), (first, None));

        // Strict mode is not for a thread that has a filter.
        let error = seccomp::set_strict().unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput, "{error:?}");

        // A second filter, for every thread: it adds to the first where
        // there is one. The thread that had none gets both, since it is
        // given the filters of the caller.
        let mut buf = [Instruction::default(); seccomp::len_for(1)];
        let more = seccomp::deny_list(&mut buf, &[nr::GETPGID], Action::Errno(SECOND)).unwrap();
        seccomp::install(more, FilterFlags::ALL_THREADS).unwrap();
        assert_eq!(probe(), (first, second));
        assert_eq!(earlier.ask(), (first, second));
        // Of two filters, the one that is harder on a call decides.
        let mut buf = [Instruction::default(); seccomp::len_for(1)];
        let softer = seccomp::deny_list(&mut buf, &[nr::GETSID], Action::Log).unwrap();
        seccomp::install(softer, FilterFlags::empty()).unwrap();
        assert_eq!(probe(), (first, second));
    }

    #[test]
    fn filter_of_a_thread() {
        helper("threads");
    }

    /// Forks a child that runs `f`, which must only make system calls and
    /// not return, and gives it the write end of a pipe: what it wrote,
    /// and how it ended.
    fn forked(f: impl FnOnce(&oscall::OwnedHandle)) -> (Vec<u8>, ExitStatus) {
        let (read, write) = io::pipe().unwrap();
        // SAFETY: the child makes system calls only, and exits.
        match unsafe { unix::fork() }.unwrap() {
            Fork::Child => {
                f(&write);
                process::exit(100)
            }
            Fork::Parent(mut child) => {
                drop(write);
                let said = read_all(&read);
                (said, wait(&mut child))
            }
        }
    }

    /// Ends the calling thread, which `exit_group` is not allowed to do in
    /// strict mode.
    fn exit_thread(code: i32) -> ! {
        loop {
            // SAFETY: the call does not return.
            let _ = unsafe { syscall!(EXIT, code) };
        }
    }

    /// Says an error to the parent, in a child that may do nothing else.
    fn say_error(pipe: &oscall::OwnedHandle, error: Error) -> ! {
        let _ = io::write(pipe, &error.raw_os_error().to_ne_bytes());
        process::exit(101)
    }

    /// Strict mode, in children that have one thread and nothing to lose.
    fn helper_strict() {
        let filtered = match linux::seccomp::mode() {
            Ok(mode) => mode == Mode::Filter,
            Err(error) if no_seccomp(&error) => {
                skip!("(strict) qemu-user has no seccomp: {error}");
                return;
            }
            Err(error) => panic!("mode: {error:?}"),
        };
        // `read`, `write` and the `exit` of the thread are what is left.
        let (said, status) = forked(|pipe| {
            if let Err(error) = seccomp::set_strict() {
                say_error(pipe, error);
            }
            let _ = io::write(pipe, b"strict");
            exit_thread(7)
        });
        if status.code() == Some(101) {
            let error = Error::from_raw_os_error(i32::from_ne_bytes(said[..4].try_into().unwrap()));
            // A process that has a filter already, as in a container,
            // cannot change to this mode.
            if filtered && error.kind() == ErrorKind::InvalidInput {
                skip!("(strict) the process has a filter already, as in a container: {error}");
                return;
            }
            assert!(no_seccomp(&error), "set_strict: {error:?}");
            skip!("(strict) qemu-user has no seccomp: {error}");
            return;
        }
        assert_eq!(said, b"strict");
        assert_eq!(status.code(), Some(7), "{status}");
        // Anything else is the end, by a signal nothing catches.
        let (said, status) = forked(|pipe| {
            if let Err(error) = seccomp::set_strict() {
                say_error(pipe, error);
            }
            let _ = io::write(pipe, b"strict");
            let _ = process::parent_id();
            let _ = io::write(pipe, b"alive");
            exit_thread(8)
        });
        assert_eq!(said, b"strict");
        assert_eq!(status.signal(), Some(SIGKILL), "{status}");
        // `exit_group`, which is how a process usually ends, included.
        let (_, status) = forked(|pipe| {
            if let Err(error) = seccomp::set_strict() {
                say_error(pipe, error);
            }
            process::exit(9)
        });
        assert_eq!(status.signal(), Some(SIGKILL), "{status}");
    }

    #[test]
    fn strict_mode() {
        helper("strict");
    }

    /// An allow-list, in a child that makes four system calls.
    fn helper_allow() {
        let mut buf = [Instruction::default(); seccomp::len_for(3)];
        let allowed = [nr::WRITE, nr::EXIT_GROUP, nr::GETPPID];
        let program = seccomp::allow_list(&mut buf, &allowed, Action::Errno(FIRST)).unwrap();
        let me = process::id();
        let (said, status) = forked(|pipe| {
            if let Err(error) = linux::set_no_new_privileges() {
                say_error(pipe, error);
            }
            if let Err(error) = seccomp::install(program, FilterFlags::empty()) {
                say_error(pipe, error);
            }
            // Allowed, and not: the error is the filter's.
            let parent = process::parent_id();
            let refused = match unix::session(me) {
                Err(error) => error.raw_os_error(),
                Ok(_) => 0,
            };
            let _ = io::write(pipe, &parent.to_ne_bytes());
            let _ = io::write(pipe, &refused.to_ne_bytes());
            process::exit(9)
        });
        if status.code() == Some(101) {
            let error = Error::from_raw_os_error(i32::from_ne_bytes(said[..4].try_into().unwrap()));
            assert!(no_seccomp(&error), "install: {error:?}");
            skip!("(allow) qemu-user has no seccomp: {error}");
            return;
        }
        assert_eq!(status.code(), Some(9), "{status}");
        assert_eq!(said[..4], me.to_ne_bytes());
        assert_eq!(said[4..], i32::from(FIRST).to_ne_bytes());
    }

    #[test]
    fn allow_list() {
        helper("allow");
    }
}
