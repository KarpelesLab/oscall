//! Tests of `oscall::fs::linux`: mounting, unmounting, and the root
//! directory.
//!
//! Nothing is ever mounted where the tests run: what mounts is a helper
//! process (this binary, run again with `OSCALL_TEST_HELPER` set) in a
//! mount namespace of its own, which it leaves no trace of. That takes
//! `CAP_SYS_ADMIN`, or a user namespace to be root of; where the
//! environment has neither, the test says so (`skipped: ...`) and passes,
//! except in a run that exists to cover it (`OSCALL_REQUIRE_PRIVILEGED`).
#![cfg(any(target_os = "linux", target_os = "fullrust"))]

mod common;

/// Says what the environment kept a test from doing: see `common::skip`.
#[cfg(feature = "alloc")]
macro_rules! skip {
    ($($arg:tt)*) => {
        crate::common::skip(&format!($($arg)*))
    };
}

use oscall::ErrorKind;
use oscall::fs::linux::{self as mounts, MountFlags, Propagation, UnmountFlags};
use oscall::process::linux::{self, Capability};

#[test]
fn flags() {
    let all = [
        MountFlags::READ_ONLY,
        MountFlags::NO_SUID,
        MountFlags::NO_DEV,
        MountFlags::NO_EXEC,
        MountFlags::SYNCHRONOUS,
        MountFlags::DIR_SYNC,
        MountFlags::NO_SYMLINK_FOLLOW,
        MountFlags::NO_ATIME,
        MountFlags::NO_DIR_ATIME,
        MountFlags::REL_ATIME,
        MountFlags::STRICT_ATIME,
        MountFlags::LAZY_TIME,
        MountFlags::SILENT,
    ];
    let mut union = MountFlags::empty();
    for flag in all {
        assert!(!flag.is_empty() && !union.intersects(flag));
        union |= flag;
    }
    assert_eq!(
        format!("{:?}", MountFlags::READ_ONLY | MountFlags::NO_EXEC),
        "MountFlags(READ_ONLY | NO_EXEC)"
    );
    let all = [
        UnmountFlags::FORCE,
        UnmountFlags::DETACH,
        UnmountFlags::EXPIRE,
        UnmountFlags::NO_FOLLOW,
    ];
    let mut union = UnmountFlags::empty();
    for flag in all {
        assert!(!flag.is_empty() && !union.intersects(flag));
        union |= flag;
    }
    assert_eq!(UnmountFlags::default(), UnmountFlags::empty());
    assert_ne!(Propagation::Private, Propagation::Slave);
    assert_eq!(format!("{:?}", Propagation::Unbindable), "Unbindable");
}

/// What oscall refuses, and what the system refuses to who has no
/// privilege. With the privilege these calls would change the system the
/// tests run on: they are not made.
#[test]
fn refused() {
    let dir = common::tmp_dir("fs_linux_refused");
    let dir = dir.to_str().unwrap();
    let none = MountFlags::empty();
    // A type is needed, whoever asks.
    let error = mounts::mount("none", dir, "", none, "").unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidInput, "{error:?}");
    // A NUL is the end of no path.
    let error = mounts::mount("none", "a\0b", "tmpfs", none, "").unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidInput, "{error:?}");
    let error = mounts::chroot("a\0b").unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidInput, "{error:?}");

    let effective = linux::capabilities().unwrap().effective;
    if !effective.contains(Capability::SysAdmin) {
        let results = [
            mounts::mount("none", dir, "tmpfs", none, "size=1m"),
            mounts::bind(dir, dir, false),
            mounts::remount(dir, MountFlags::READ_ONLY, ""),
            mounts::remount_bind(dir, MountFlags::READ_ONLY),
            mounts::set_propagation(dir, Propagation::Private, true),
            mounts::move_mount(dir, dir),
            mounts::unmount(dir, UnmountFlags::empty()),
            mounts::unmount(dir, UnmountFlags::DETACH | UnmountFlags::NO_FOLLOW),
            mounts::pivot_root(dir, dir),
        ];
        for (i, result) in results.into_iter().enumerate() {
            let error = result.unwrap_err();
            assert_eq!(error.kind(), ErrorKind::PermissionDenied, "{i}: {error:?}");
        }
    }
    if !effective.contains(Capability::SysChroot) {
        let error = mounts::chroot(dir).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::PermissionDenied, "{error:?}");
    }
    // Nothing happened.
    assert_eq!(std::fs::read_dir(dir).unwrap().count(), 0);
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
    if let Some(root) = mode.strip_prefix("root:") {
        container::helper_root(std::path::Path::new(root));
        oscall::process::exit(0);
    }
    panic!("unknown helper mode {mode}");
}

#[cfg(feature = "alloc")]
mod container {
    use std::path::Path;
    use std::time::{Duration, Instant};

    use oscall::process::linux::{self, Capability, CommandExt as _, IdMap, Namespaces};
    use oscall::process::{Command, Stdio};
    use oscall::{ErrorKind, fs};

    use super::common;
    use super::{MountFlags, Propagation, UnmountFlags, mounts};

    const ENOEXEC: i32 = 8;
    const ENODEV: i32 = 19;

    /// What `/proc/self/mountinfo` says of the mount point `path`.
    struct MountInfo {
        /// The flags of the mount point: `rw`, `nosuid`...
        options: Vec<String>,
        /// How it propagates: `shared:N`, `master:N`, `unbindable`.
        tags: Vec<String>,
        fstype: String,
        source: String,
        /// The options of the filesystem.
        super_options: Vec<String>,
    }

    fn mount_info(path: &Path) -> Option<MountInfo> {
        let text = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
        let list = |text: &str| text.split(',').map(str::to_owned).collect();
        // The last one is on top.
        text.lines().rev().find_map(|line| {
            let (before, after) = line.split_once(" - ")?;
            let before: Vec<&str> = before.split(' ').collect();
            let after: Vec<&str> = after.split(' ').collect();
            (Path::new(before[4]) == path).then(|| MountInfo {
                options: list(before[5]),
                tags: before[6..].iter().map(|&tag| tag.to_owned()).collect(),
                fstype: after[0].to_owned(),
                source: after[1].to_owned(),
                super_options: list(after.get(2).copied().unwrap_or_default()),
            })
        })
    }

    fn has(list: &[String], option: &str) -> bool {
        list.iter().any(|item| item == option)
    }

    /// The names in a directory, sorted.
    fn names(dir: &str) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    /// Run in new mount and process namespaces, with `CAP_SYS_ADMIN`
    /// there: builds a root under `root`, moves into it, and checks each
    /// step. `root` is an empty directory, next to a file named
    /// `outside`.
    pub(super) fn helper_root(root: &Path) {
        let at = |name: &str| root.join(name);
        let path = |name: &str| at(name).into_os_string().into_string().unwrap();
        let outside = root.parent().unwrap().join("outside");
        assert!(outside.exists());
        let settings = MountFlags::NO_SUID | MountFlags::NO_DEV;
        let none = UnmountFlags::empty();

        // Nothing of what follows leaves this namespace.
        if let Err(error) = mounts::set_propagation("/", Propagation::Private, true) {
            // Root of its namespace on paper, and denied the use of it:
            // what Ubuntu's AppArmor restriction of user namespaces does.
            assert_eq!(error.kind(), ErrorKind::PermissionDenied, "{error:?}");
            skip!(
                "(root) no use of capabilities in the user namespace ({})",
                common::confinement()
            );
            return;
        }

        // The root is to be a mount point.
        assert!(mount_info(root).is_none());
        let here = root.to_str().unwrap();
        mounts::bind(here, here, true).unwrap();
        assert!(mount_info(root).is_some());
        for name in ["proc", "tmp", "dev", "ro", "moved"] {
            std::fs::create_dir(at(name)).unwrap();
        }

        // A filesystem by its type, with its options.
        let tmp = path("tmp");
        mounts::mount("oscall-tmp", &tmp, "tmpfs", settings, "size=1m,mode=750").unwrap();
        let info = mount_info(&at("tmp")).unwrap();
        assert_eq!(
            (info.fstype.as_str(), info.source.as_str()),
            ("tmpfs", "oscall-tmp")
        );
        assert!(has(&info.options, "rw") && has(&info.options, "nosuid"));
        assert!(has(&info.options, "nodev") && !has(&info.options, "noexec"));
        assert!(
            has(&info.super_options, "size=1024k"),
            "{:?}",
            info.super_options
        );
        assert!(
            has(&info.super_options, "mode=750"),
            "{:?}",
            info.super_options
        );
        // What the system refuses.
        let dev = path("dev");
        let error = mounts::mount("none", &dev, "oscall-no-such-type", settings, "").unwrap_err();
        assert_eq!(error.raw_os_error(), ENODEV, "{error:?}");
        let error = mounts::mount("none", &dev, "tmpfs", settings, "oscall-no-option").unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput, "{error:?}");
        let error = mounts::mount("none", &path("missing"), "tmpfs", settings, "").unwrap_err();
        assert_eq!(error.kind(), ErrorKind::NotFound, "{error:?}");
        let error = mounts::mount("none", &outside, "tmpfs", settings, "").unwrap_err();
        assert_eq!(error.kind(), ErrorKind::NotADirectory, "{error:?}");
        assert!(mount_info(&at("dev")).is_none());

        // The processes of this namespace, of which this one is the
        // first.
        let flags = settings | MountFlags::NO_EXEC;
        let proc = match mounts::mount("proc", &path("proc"), "proc", flags, "") {
            Ok(()) => {
                let me = std::fs::read_link(at("proc/self")).unwrap();
                assert_eq!(me, Path::new("1"));
                assert_eq!(oscall::process::id(), 1);
                let info = mount_info(&at("proc")).unwrap();
                assert!(has(&info.options, "noexec"), "{:?}", info.options);
                true
            }
            // A user namespace may mount it only if it could see all of
            // the one it has, which a container hides parts of.
            Err(error) if error.kind() == ErrorKind::PermissionDenied => {
                skip!("(root) proc may not be mounted here: {error}");
                false
            }
            Err(error) => panic!("proc: {error:?}"),
        };
        // Terminals of its own.
        std::fs::create_dir(at("dev/pts")).unwrap();
        let options = "newinstance,ptmxmode=0666,mode=0620";
        match mounts::mount(
            "devpts",
            &path("dev/pts"),
            "devpts",
            MountFlags::NO_SUID,
            options,
        ) {
            Ok(()) => assert!(at("dev/pts/ptmx").exists()),
            Err(error) if error.raw_os_error() == ENODEV => {
                skip!("(root) the kernel has no devpts: {error}");
            }
            Err(error) => panic!("devpts: {error:?}"),
        }

        // A tree shown at a second place, where it cannot be written.
        std::fs::create_dir(at("tmp/data")).unwrap();
        std::fs::write(at("tmp/data/file"), "one").unwrap();
        let (data, ro) = (path("tmp/data"), path("ro"));
        mounts::bind(&data, &ro, false).unwrap();
        assert_eq!(std::fs::read_to_string(at("ro/file")).unwrap(), "one");
        std::fs::write(at("ro/file"), "two").unwrap();
        mounts::remount_bind(&ro, settings | MountFlags::READ_ONLY).unwrap();
        let error = std::fs::write(at("ro/file"), "three").unwrap_err();
        assert_eq!(
            error.kind(),
            std::io::ErrorKind::ReadOnlyFilesystem,
            "{error:?}"
        );
        let error = fs::create_dir(&path("ro/new")).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::ReadOnlyFilesystem, "{error:?}");
        // The filesystem is as it was, through its other mount point.
        std::fs::write(at("tmp/data/file"), "four").unwrap();
        assert_eq!(std::fs::read_to_string(at("ro/file")).unwrap(), "four");
        assert!(has(&mount_info(&at("ro")).unwrap().options, "ro"));
        assert!(has(&mount_info(&at("tmp")).unwrap().options, "rw"));

        // The filesystem itself, read-only and larger, then as before.
        mounts::remount(&tmp, settings | MountFlags::READ_ONLY, "size=2m").unwrap();
        let error = std::fs::write(at("tmp/data/file"), "five").unwrap_err();
        assert_eq!(
            error.kind(),
            std::io::ErrorKind::ReadOnlyFilesystem,
            "{error:?}"
        );
        let info = mount_info(&at("tmp")).unwrap();
        assert!(
            has(&info.super_options, "size=2048k"),
            "{:?}",
            info.super_options
        );
        mounts::remount(&tmp, settings | MountFlags::NO_ATIME, "").unwrap();
        std::fs::write(at("tmp/data/file"), "six").unwrap();
        let info = mount_info(&at("tmp")).unwrap();
        assert!(has(&info.options, "noatime") && has(&info.options, "rw"));

        // How it propagates.
        let shared = |info: &MountInfo| info.tags.iter().any(|tag| tag.starts_with("shared:"));
        assert!(mount_info(&at("tmp")).unwrap().tags.is_empty());
        mounts::set_propagation(&tmp, Propagation::Shared, false).unwrap();
        assert!(shared(&mount_info(&at("tmp")).unwrap()));
        // A copy made now is a peer, and what is mounted in one shows in
        // the other.
        mounts::bind(&tmp, &path("moved"), false).unwrap();
        assert!(shared(&mount_info(&at("moved")).unwrap()));
        std::fs::create_dir(at("tmp/sub")).unwrap();
        mounts::mount("oscall-sub", &path("moved/sub"), "tmpfs", settings, "").unwrap();
        assert_eq!(mount_info(&at("tmp/sub")).unwrap().source, "oscall-sub");
        // A slave receives and does not send.
        mounts::set_propagation(&path("moved"), Propagation::Slave, false).unwrap();
        let info = mount_info(&at("moved")).unwrap();
        assert!(
            info.tags.iter().any(|tag| tag.starts_with("master:")),
            "{:?}",
            info.tags
        );
        mounts::unmount(&path("tmp/sub"), none).unwrap();
        assert!(mount_info(&at("moved/sub")).is_none());
        mounts::mount("oscall-sub", &path("moved/sub"), "tmpfs", settings, "").unwrap();
        assert!(mount_info(&at("tmp/sub")).is_none());
        mounts::unmount(&path("moved/sub"), none).unwrap();
        mounts::unmount(&path("moved"), none).unwrap();
        // Private again, then not even a source.
        mounts::set_propagation(&tmp, Propagation::Private, false).unwrap();
        assert!(mount_info(&at("tmp")).unwrap().tags.is_empty());
        mounts::set_propagation(&tmp, Propagation::Unbindable, false).unwrap();
        assert!(has(&mount_info(&at("tmp")).unwrap().tags, "unbindable"));
        let error = mounts::bind(&tmp, &path("moved"), false).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput, "{error:?}");
        mounts::set_propagation(&tmp, Propagation::Private, false).unwrap();
        // Only a mount point has any.
        let error =
            mounts::set_propagation(&path("moved"), Propagation::Private, false).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput, "{error:?}");

        // A mount point moved.
        mounts::move_mount(&ro, &path("moved")).unwrap();
        assert!(mount_info(&at("ro")).is_none());
        assert!(has(&mount_info(&at("moved")).unwrap().options, "ro"));
        assert_eq!(std::fs::read_to_string(at("moved/file")).unwrap(), "six");
        let error = mounts::move_mount(&ro, &path("moved")).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput, "{error:?}");

        // Unmounting: not while in use, unless it is only detached.
        let held = std::fs::File::open(at("moved/file")).unwrap();
        let error = mounts::unmount(&path("moved"), none).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::ResourceBusy, "{error:?}");
        mounts::unmount(
            &path("moved"),
            UnmountFlags::DETACH | UnmountFlags::NO_FOLLOW,
        )
        .unwrap();
        assert!(mount_info(&at("moved")).is_none());
        assert!(names(&path("moved")).is_empty());
        // What was open stays so.
        let mut text = String::new();
        std::io::Read::read_to_string(&mut &held, &mut text).unwrap();
        assert_eq!(text, "six");
        drop(held);
        let error = mounts::unmount(&path("moved"), none).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput, "{error:?}");
        // Expiry takes two calls with no use in between.
        mounts::bind(&data, &ro, false).unwrap();
        let error = mounts::unmount(&ro, UnmountFlags::EXPIRE).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::WouldBlock, "{error:?}");
        mounts::unmount(&ro, UnmountFlags::EXPIRE).unwrap();
        assert!(mount_info(&at("ro")).is_none());
        // Not through a symbolic link, when told so.
        std::os::unix::fs::symlink("tmp", at("link")).unwrap();
        let error = mounts::unmount(&path("link"), UnmountFlags::NO_FOLLOW).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput, "{error:?}");
        std::fs::remove_file(at("link")).unwrap();

        // Into the new root, and the old one let go.
        let error = mounts::pivot_root(&path("ro"), &path("ro")).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput, "{error:?}");
        fs::set_current_dir(here).unwrap();
        mounts::pivot_root(".", ".").unwrap();
        mounts::unmount(".", UnmountFlags::DETACH).unwrap();
        fs::set_current_dir("/").unwrap();
        assert_eq!(names("/"), ["dev", "moved", "proc", "ro", "tmp"]);
        assert_eq!(std::env::current_dir().unwrap(), Path::new("/"));
        assert!(!outside.exists() && !root.exists());
        assert_eq!(std::fs::read_to_string("/tmp/data/file").unwrap(), "six");
        if proc {
            assert_eq!(std::fs::read_link("/proc/self").unwrap(), Path::new("1"));
            // All that is mounted is what was built.
            let mounted = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
            let mut points: Vec<&str> = mounted
                .lines()
                .map(|line| line.split(' ').nth(4).unwrap())
                .collect();
            points.sort_unstable();
            points.retain(|&point| point != "/dev/pts");
            assert_eq!(points, ["/", "/proc", "/tmp"], "{mounted}");
        }

        // A root that is only a directory.
        std::fs::create_dir("/tmp/jail").unwrap();
        std::fs::write("/tmp/jail/inside", "").unwrap();
        let error = mounts::chroot("/tmp/missing").unwrap_err();
        assert_eq!(error.kind(), ErrorKind::NotFound, "{error:?}");
        mounts::chroot("/tmp/jail").unwrap();
        fs::set_current_dir("/").unwrap();
        assert_eq!(names("/"), ["inside"]);
        assert!(!Path::new("/tmp").exists());
        // From a root that is no mount point there is no pivoting.
        let error = mounts::pivot_root("/", "/").unwrap_err();
        assert!(
            matches!(
                error.kind(),
                ErrorKind::InvalidInput | ErrorKind::ResourceBusy
            ),
            "{error:?}"
        );
    }

    /// A root built and entered, by a child with the capability for it.
    #[test]
    fn container_root() {
        let dir = std::path::absolute(common::tmp_dir("fs_linux_root")).unwrap();
        let dir = dir.canonicalize().unwrap();
        let root = dir.join("root");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(dir.join("outside"), "").unwrap();
        let before = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();

        let exe = std::env::current_exe().unwrap();
        let mut env: Vec<Vec<u8>> = std::env::vars_os()
            .filter(|(name, _)| name != "OSCALL_TEST_HELPER")
            .map(|(name, value)| [name.as_encoded_bytes(), b"=", value.as_encoded_bytes()].concat())
            .collect();
        env.push(format!("OSCALL_TEST_HELPER=root:{}", root.display()).into_bytes());
        let map = |outside| {
            [IdMap {
                inside: 0,
                outside,
                count: 1,
            }]
        };
        let ids = (
            map(linux::effective_user_id()),
            map(linux::effective_group_id()),
        );
        let mut command = Command::new(exe.as_os_str().as_encoded_bytes())
            .args(&["--exact", "--nocapture", "helper_child_process"])
            .env(&env)
            .stdin(Stdio::Null)
            .stdout(Stdio::Null);
        // Root of the system has the capability; anyone else is root of a
        // user namespace made for the occasion.
        let privileged = linux::effective_user_id() == 0
            && linux::capabilities()
                .unwrap()
                .effective
                .contains(Capability::SysAdmin);
        command = if privileged {
            command.namespaces(Namespaces::MOUNT | Namespaces::PID)
        } else {
            command
                .namespaces(Namespaces::USER | Namespaces::MOUNT | Namespaces::PID)
                .uid_map(&ids.0)
                .gid_map(&ids.1)
                .deny_setgroups()
        };
        let mut child = match command.spawn() {
            Ok(child) => child,
            Err(error) if error.raw_os_error() == ENOEXEC => {
                skip!("the system cannot execute {}", exe.display());
                return;
            }
            Err(error) => match common::namespace_refusal(&error) {
                Some(reason) => {
                    skip!("{reason}: {error}");
                    return;
                }
                None => panic!("spawn: {error:?}"),
            },
        };
        let start = Instant::now();
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if start.elapsed() > Duration::from_secs(60) {
                child.kill().unwrap();
                panic!("the helper did not exit");
            }
            std::thread::sleep(Duration::from_millis(2));
        };
        assert!(status.success(), "{status}");

        // Nothing of it shows here: the mounts were the namespace's, and
        // went with it.
        let after = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
        let under = |text: &str| {
            text.lines()
                .filter(|line| line.contains("fs_linux_root"))
                .count()
        };
        assert_eq!(under(&after), under(&before), "{after}");
        assert!(dir.join("outside").exists());
    }
}
