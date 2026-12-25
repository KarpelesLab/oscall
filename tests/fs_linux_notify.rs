//! Tests of `oscall::fs::linux::inotify`, of `oscall::fs::linux::fanotify`
//! as any user has it, and of its permission events, which take root of
//! the system (`scripts/privileged.sh`). The marks of filesystems and
//! mounts, made in a user namespace, are tested by `tests/fs_linux.rs`.
#![cfg(any(target_os = "linux", target_os = "fullrust"))]

mod common;

use std::path::Path;

use oscall::ErrorKind;
use oscall::fs::OpenOptions;
use oscall::fs::linux::fanotify::{self, Access, Events, Info, InitFlags, MarkFlags, Target};
use oscall::fs::linux::inotify::{self, Watch};
use oscall::fs::linux::{FileHandle, file_handle, open_by_handle};

/// Whether the process is root of the system, with every capability: not
/// root of a user namespace.
fn root_of_the_system() -> bool {
    let map = std::fs::read_to_string("/proc/self/uid_map").unwrap_or_default();
    oscall::process::linux::effective_user_id() == 0
        && map.split_whitespace().collect::<Vec<_>>() == ["0", "0", "4294967295"]
}

fn path_str(path: &Path) -> &str {
    path.to_str().unwrap()
}

#[test]
fn inotify_watches() {
    let dir = common::tmp_dir("fs_linux_inotify");
    let instance = match inotify::init(true) {
        Ok(instance) => instance,
        Err(error) if common::emulated() && error.kind() == ErrorKind::Unsupported => {
            common::note(&format!("skipped: the emulator has no inotify: {error}"));
            return;
        }
        Err(error) => panic!("inotify::init: {error:?}"),
    };
    let mut buf = [0u8; inotify::Event::MIN_BUFFER];
    let error = inotify::read(&instance, &mut buf).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::WouldBlock, "{error:?}");

    let events = inotify::Events::CREATE
        | inotify::Events::DELETE
        | inotify::Events::MOVE
        | inotify::Events::CLOSE_WRITE;
    let watch = inotify::add_watch(&instance, path_str(&dir), events).unwrap();
    // The same directory is the same watch.
    assert_eq!(
        inotify::add_watch(&instance, path_str(&dir), events).unwrap(),
        watch
    );

    std::fs::write(dir.join("first"), b"x").unwrap();
    std::fs::create_dir(dir.join("sub")).unwrap();
    std::fs::rename(dir.join("first"), dir.join("second")).unwrap();
    std::fs::remove_file(dir.join("second")).unwrap();
    let seen: Vec<(Watch, inotify::Events, u32, Option<Vec<u8>>)> =
        inotify::read(&instance, &mut buf)
            .unwrap()
            .map(|event| {
                let name = event.name.map(<[u8]>::to_vec);
                (event.watch, event.events, event.cookie, name)
            })
            .collect();
    let kinds: Vec<_> = seen.iter().map(|(_, events, _, _)| *events).collect();
    assert_eq!(
        kinds,
        [
            inotify::Events::CREATE,
            inotify::Events::CLOSE_WRITE,
            inotify::Events::CREATE | inotify::Events::ISDIR,
            inotify::Events::MOVED_FROM,
            inotify::Events::MOVED_TO,
            inotify::Events::DELETE,
        ],
        "{seen:?}"
    );
    let names: Vec<_> = seen.iter().map(|event| event.3.as_deref()).collect();
    assert_eq!(
        names,
        [
            Some(&b"first"[..]),
            Some(b"first"),
            Some(b"sub"),
            Some(b"first"),
            Some(b"second"),
            Some(b"second"),
        ]
    );
    assert!(seen.iter().all(|event| event.0 == watch));
    // A move is told twice, tied by its cookie.
    assert_ne!(seen[3].2, 0);
    assert_eq!(seen[3].2, seen[4].2);
    assert_eq!(seen[0].2, 0);

    // A buffer too small for the next event.
    std::fs::write(dir.join("a-long-name"), b"").unwrap();
    let small = &mut buf[..inotify::Event::HEADER];
    let error = inotify::read(&instance, small).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidInput, "{error:?}");
    assert_eq!(inotify::read(&instance, &mut buf).unwrap().count(), 2);

    // A watch of a file, about itself: no name.
    let file = dir.join("file");
    std::fs::write(&file, b"").unwrap();
    let modify = inotify::Events::MODIFY | inotify::Events::ONESHOT;
    let on_file = inotify::add_watch(&instance, path_str(&file), modify).unwrap();
    assert_ne!(on_file, watch);
    std::fs::write(&file, b"changed").unwrap();
    let mut seen = inotify::read(&instance, &mut buf)
        .unwrap()
        .filter(|event| event.watch == on_file)
        .map(|event| (event.events, event.name.is_none()))
        .collect::<Vec<_>>();
    // `ONESHOT`: told once, then gone.
    seen.dedup();
    assert_eq!(
        seen,
        [
            (inotify::Events::MODIFY, true),
            (inotify::Events::IGNORED, true)
        ]
    );
    let error = inotify::remove_watch(&instance, on_file).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidInput, "{error:?}");

    // Removed: one last event says so.
    inotify::remove_watch(&instance, watch).unwrap();
    let seen: Vec<_> = inotify::read(&instance, &mut buf)
        .unwrap()
        .map(|event| (event.watch, event.events))
        .collect();
    assert_eq!(seen, [(watch, inotify::Events::IGNORED)]);

    // What is refused.
    let error = inotify::add_watch(&instance, path_str(&dir), inotify::Events::ONLYDIR);
    assert_eq!(error.unwrap_err().kind(), ErrorKind::InvalidInput);
    let error = inotify::add_watch(&instance, path_str(&dir.join("none")), events);
    assert_eq!(error.unwrap_err().kind(), ErrorKind::NotFound);
    let only_dir = events | inotify::Events::ONLYDIR;
    let error = inotify::add_watch(&instance, path_str(&file), only_dir);
    assert_eq!(error.unwrap_err().kind(), ErrorKind::NotADirectory);
    let create = events | inotify::Events::MASK_CREATE;
    inotify::add_watch(&instance, path_str(&file), create).unwrap();
    let error = inotify::add_watch(&instance, path_str(&file), create).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::AlreadyExists, "{error:?}");
}

/// What looks like an event but was not written by the kernel is not
/// read: its descriptor would be closed by safe code. A pipe holds the
/// bytes of an event that names a file the test has open, and an inotify
/// handle is on the filesystem of anonymous inodes, as a group is.
#[test]
fn fanotify_read_only_groups() {
    let file = std::fs::File::open(common::tmp_dir("fs_linux_fanotify_not")).unwrap();
    let fd = std::os::fd::AsRawFd::as_raw_fd(&file);
    let mut event = [0u8; 24];
    event[0..4].copy_from_slice(&24u32.to_ne_bytes());
    event[4] = 3; // FANOTIFY_METADATA_VERSION
    event[6..8].copy_from_slice(&24u16.to_ne_bytes());
    event[8..16].copy_from_slice(&0x20u64.to_ne_bytes()); // FAN_OPEN
    event[16..20].copy_from_slice(&fd.to_ne_bytes());
    let (read, write) = oscall::io::pipe().unwrap();
    assert_eq!(oscall::io::write(&write, &event).unwrap(), event.len());
    let mut buf = [0u8; fanotify::MIN_BUFFER];
    let error = fanotify::read(&read, &mut buf).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidInput, "{error:?}");
    // Nothing was read, and the file is still open.
    let mut rest = [0u8; 32];
    assert_eq!(oscall::io::read(&read, &mut rest).unwrap(), event.len());
    oscall::fs::handle_metadata(common::handle_of(&file)).unwrap();

    match inotify::init(true) {
        Ok(inotify) => {
            let error = fanotify::read(&inotify, &mut buf).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidInput, "{error:?}");
        }
        Err(error) => common::note(&format!("skipped: the emulator has no inotify: {error}")),
    }
}

/// A group of the kind any user may make, with marks of files and
/// directories (Linux 5.13).
#[test]
fn fanotify_unprivileged() {
    let dir = common::tmp_dir("fs_linux_fanotify");
    let dir = std::path::absolute(dir).unwrap();
    let group = match fanotify::init(InitFlags::REPORT_DFID_NAME_TARGET, Access::Read, true) {
        Ok(group) => group,
        Err(error) if error.kind() == ErrorKind::Unsupported => {
            common::note(&format!("skipped: no fanotify here: {error}"));
            return;
        }
        Err(error) if error.kind() == ErrorKind::PermissionDenied => {
            common::note(&format!(
                "skipped: no fanotify without privilege before Linux 5.13: {error}"
            ));
            return;
        }
        Err(error) => panic!("fanotify::init: {error:?}"),
    };
    // An answer to be recorded needs a group made for that, whatever it
    // answers.
    let error =
        fanotify::respond_audited(&group, &group, fanotify::Response::Allow, None).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidInput, "{error:?}");
    let events = Events::CREATE | Events::DELETE | Events::RENAME | Events::ONDIR;
    fanotify::mark(
        &group,
        Target::Inode,
        MarkFlags::ONLYDIR,
        events,
        None,
        path_str(&dir),
    )
    .unwrap();
    let mut buf = [0u8; fanotify::MIN_BUFFER];
    let error = fanotify::read(&group, &mut buf).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::WouldBlock, "{error:?}");

    std::fs::write(dir.join("first"), b"x").unwrap();
    let first = match file_handle(None, path_str(&dir.join("first")), false) {
        Ok(handle) => handle,
        // A kernel built without `CONFIG_FHANDLE`.
        Err(error) if error.kind() == ErrorKind::Unsupported => {
            common::note(&format!("skipped: no file handles here: {error}"));
            return;
        }
        Err(error) => panic!("file_handle: {error:?}"),
    };
    std::fs::rename(dir.join("first"), dir.join("second")).unwrap();
    std::fs::remove_file(dir.join("second")).unwrap();
    let directory = file_handle(None, path_str(&dir), true).unwrap();

    struct Seen {
        events: Events,
        info: Vec<(&'static str, FileHandle, Option<Vec<u8>>)>,
    }
    let mut seen = Vec::new();
    for event in fanotify::read(&group, &mut buf).unwrap() {
        assert!(event.file.is_none(), "{event:?}");
        assert!(event.process.is_none(), "{event:?}");
        // The group's own process is told, and no other.
        assert_eq!(event.pid, oscall::process::id() as i32);
        let mut info = Vec::new();
        for record in event.info() {
            let (kind, fid) = match record {
                Info::Fid(fid) => ("fid", fid),
                Info::DirFidName(fid) => ("dir", fid),
                Info::OldDirFidName(fid) => ("old", fid),
                Info::NewDirFidName(fid) => ("new", fid),
                other => panic!("{other:?}"),
            };
            let name = fid.name.map(<[u8]>::to_vec);
            info.push((kind, fid.file_handle().unwrap(), name));
        }
        seen.push(Seen {
            events: event.events,
            info,
        });
    }
    let kinds: Vec<_> = seen.iter().map(|seen| seen.events).collect();
    assert_eq!(
        kinds,
        [Events::CREATE, Events::RENAME, Events::DELETE],
        "{:?}",
        seen.iter().map(|seen| &seen.info).collect::<Vec<_>>()
    );
    let named = |kind, name: &[u8]| (kind, directory, Some(name.to_vec()));
    let file = ("fid", first, None);
    assert_eq!(seen[0].info, [named("dir", b"first"), file.clone()]);
    assert_eq!(
        seen[1].info,
        [
            named("old", b"first"),
            named("new", b"second"),
            file.clone()
        ]
    );
    assert_eq!(seen[2].info, [named("dir", b"second"), file]);

    // What a user may not do.
    for flags in [
        InitFlags::empty(),
        InitFlags::REPORT_FID | InitFlags::REPORT_PIDFD,
        InitFlags::CLASS_CONTENT,
    ] {
        let refused = fanotify::init(flags, Access::Read, true);
        if root_of_the_system() {
            refused.unwrap();
        } else {
            let error = refused.unwrap_err();
            assert_eq!(
                error.kind(),
                ErrorKind::PermissionDenied,
                "{flags:?}: {error:?}"
            );
        }
    }
    let refused = fanotify::mark(
        &group,
        Target::Filesystem,
        MarkFlags::empty(),
        events,
        None,
        path_str(&dir),
    );
    if root_of_the_system() {
        // Taken away again: the files of other tests are on it.
        // What it told meanwhile stays in the queue.
        refused.unwrap();
        fanotify::flush(&group, Target::Filesystem).unwrap();
        // An event on its way when the mark went (another test's files)
        // may come after: until the queue stays empty.
        loop {
            while fanotify::read(&group, &mut buf).is_ok() {}
            std::thread::sleep(std::time::Duration::from_millis(50));
            if fanotify::read(&group, &mut buf).is_err() {
                break;
            }
        }
    } else {
        let error = refused.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::PermissionDenied, "{error:?}");
    }
    // A permission event in a group that only tells.
    let error = fanotify::mark(
        &group,
        Target::Inode,
        MarkFlags::empty(),
        Events::OPEN_PERM,
        None,
        path_str(&dir),
    )
    .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidInput, "{error:?}");
    let error = fanotify::mark(
        &group,
        Target::Inode,
        MarkFlags::ONLYDIR,
        events,
        None,
        path_str(&dir.join("none")),
    )
    .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::NotFound, "{error:?}");

    // Removed: nothing more is told.
    fanotify::unmark(
        &group,
        Target::Inode,
        MarkFlags::empty(),
        events,
        None,
        path_str(&dir),
    )
    .unwrap();
    std::fs::write(dir.join("unseen"), b"").unwrap();
    let error = fanotify::read(&group, &mut buf).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::WouldBlock, "{error:?}");

    // A file is opened by its handle with `CAP_DAC_READ_SEARCH` alone.
    let opened = open_by_handle(
        &common::handle_of(&std::fs::File::open(&dir).unwrap()),
        &file_handle(None, path_str(&dir.join("unseen")), false).unwrap(),
        &OpenOptions::new().read(true),
    );
    if root_of_the_system() {
        opened.unwrap();
    } else {
        assert_eq!(opened.unwrap_err().kind(), ErrorKind::PermissionDenied);
    }
}

#[test]
fn file_handles() {
    let dir = common::tmp_dir("fs_linux_file_handles");
    std::fs::write(dir.join("file"), b"").unwrap();
    std::os::unix::fs::symlink("file", dir.join("link")).unwrap();
    let file = match file_handle(None, path_str(&dir.join("file")), false) {
        Ok(handle) => handle,
        Err(error) if error.kind() == ErrorKind::Unsupported => {
            common::note(&format!("skipped: no file handles here: {error}"));
            return;
        }
        Err(error) => panic!("file_handle: {error:?}"),
    };
    assert!(!file.as_bytes().is_empty() && file.as_bytes().len() <= FileHandle::MAX);
    // Through a link, a handle of the directory, or its own.
    assert_eq!(
        file_handle(None, path_str(&dir.join("link")), true).unwrap(),
        file
    );
    assert_ne!(
        file_handle(None, path_str(&dir.join("link")), false).unwrap(),
        file
    );
    let parent = std::fs::File::open(&dir).unwrap();
    let parent = common::handle_of(&parent);
    assert_eq!(file_handle(Some(parent), "file", false).unwrap(), file);
    let opened = std::fs::File::open(dir.join("file")).unwrap();
    let opened = common::handle_of(&opened);
    assert_eq!(file_handle(Some(opened), "", false).unwrap(), file);
    // Kept, and made again.
    let again = FileHandle::new(file.handle_type(), file.as_bytes()).unwrap();
    assert_eq!(again, file);
    assert!(format!("{again:?}").starts_with("FileHandle"));
    let error = FileHandle::new(1, &[0; FileHandle::MAX + 1]).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
    let error = file_handle(None, path_str(&dir.join("none")), false).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::NotFound);
}

/// Permission events, answered: root of the system alone, with a kernel
/// built with `CONFIG_FANOTIFY_ACCESS_PERMISSIONS`.
#[test]
fn fanotify_permission() {
    if !root_of_the_system() {
        common::skip("fanotify permission events take root of the system");
        return;
    }
    let dir = std::path::absolute(common::tmp_dir("fs_linux_fanotify_perm")).unwrap();
    let file = dir.join("guarded");
    std::fs::write(&file, b"secret").unwrap();
    let flags = InitFlags::CLASS_CONTENT | InitFlags::REPORT_PIDFD;
    let group = match fanotify::init(flags, Access::Read, false) {
        Ok(group) => group,
        Err(error) if error.kind() == ErrorKind::Unsupported => {
            common::skip(&format!("no fanotify here: {error}"));
            return;
        }
        // Root of a container whose system call filter refuses it.
        Err(error) if error.kind() == ErrorKind::PermissionDenied => {
            common::skip(&format!("fanotify is not permitted here: {error}"));
            return;
        }
        Err(error) => panic!("fanotify::init: {error:?}"),
    };
    let marked = fanotify::mark(
        &group,
        Target::Inode,
        MarkFlags::empty(),
        Events::OPEN_PERM,
        None,
        path_str(&file),
    );
    if let Err(error) = marked {
        assert_eq!(error.kind(), ErrorKind::InvalidInput, "{error:?}");
        common::skip(&format!(
            "the kernel has no fanotify permission events: {error}"
        ));
        return;
    }

    let mut buf = [0u8; fanotify::MIN_BUFFER];
    for (response, expected) in [
        (fanotify::Response::Deny, Err(ErrorKind::PermissionDenied)),
        (fanotify::Response::Allow, Ok(())),
    ] {
        let opener = {
            let file = file.clone();
            std::thread::spawn(move || std::fs::File::open(file).map(drop))
        };
        // The open waits for the answer.
        let mut records = fanotify::read(&group, &mut buf).unwrap();
        let event = records.next().unwrap();
        assert!(records.next().is_none());
        assert_eq!(event.events, Events::OPEN_PERM);
        assert_eq!(event.pid, oscall::process::id() as i32);
        assert!(!opener.is_finished());
        let handle = event.file.as_ref().unwrap().as_ref().unwrap();
        // The handle is of the file, and its opening was not an event.
        let mut data = [0u8; 8];
        let count = oscall::io::read(handle, &mut data).unwrap();
        assert_eq!(&data[..count], b"secret");
        let process = event.process.as_ref().unwrap().as_ref().unwrap();
        assert!(oscall::process::linux::pidfd_send_signal(process, 0).is_ok());
        fanotify::respond(&group, handle, response).unwrap();
        // Answered once.
        let error = fanotify::respond(&group, handle, response).unwrap_err();
        assert_eq!(error.raw_os_error(), 2, "{error:?}");
        drop(event);
        let opened = opener.join().unwrap().map_err(|error| error.kind());
        let expected = expected.map_err(|kind| match kind {
            ErrorKind::PermissionDenied => std::io::ErrorKind::PermissionDenied,
            _ => unreachable!(),
        });
        assert_eq!(opened, expected);
    }
    // An error number is for a group of the pre-content class alone.
    let opener = {
        let file = file.clone();
        std::thread::spawn(move || std::fs::File::open(file).map(drop))
    };
    let mut records = fanotify::read(&group, &mut buf).unwrap();
    let event = records.next().unwrap();
    let handle = event.file.as_ref().unwrap().as_ref().unwrap();
    let error = fanotify::respond(&group, handle, fanotify::Response::DenyWith(5)).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidInput, "{error:?}");
    fanotify::respond(&group, handle, fanotify::Response::Allow).unwrap();
    drop((event, records));
    opener.join().unwrap().unwrap();

    // A group closed allows what waits.
    let opener = {
        let file = file.clone();
        std::thread::spawn(move || std::fs::File::open(file).map(drop))
    };
    let records = fanotify::read(&group, &mut buf).unwrap();
    drop(records);
    drop(group);
    opener.join().unwrap().unwrap();
}

/// Permission events answered with a record of the audit subsystem, and
/// the rule of the answer (Linux 6.3): root of the system alone, with a
/// kernel built with `CONFIG_AUDITSYSCALL`. Whether a record is written
/// depends on the rules of the audit subsystem, which the test leaves
/// alone: what it checks is that the kernel takes the answers.
#[test]
fn fanotify_permission_audited() {
    use fanotify::{AuditRule, Response, Trust};

    if !root_of_the_system() {
        common::skip("fanotify permission events take root of the system");
        return;
    }
    let dir = std::path::absolute(common::tmp_dir("fs_linux_fanotify_audit")).unwrap();
    let file = dir.join("guarded");
    std::fs::write(&file, b"secret").unwrap();
    let flags = InitFlags::CLASS_CONTENT | InitFlags::ENABLE_AUDIT;
    let group = match fanotify::init(flags, Access::Read, false) {
        Ok(group) => group,
        Err(error) if error.kind() == ErrorKind::Unsupported => {
            common::skip(&format!("no fanotify here: {error}"));
            return;
        }
        // Root of a container whose system call filter refuses it.
        Err(error) if error.kind() == ErrorKind::PermissionDenied => {
            common::skip(&format!("fanotify is not permitted here: {error}"));
            return;
        }
        // A kernel built without `CONFIG_AUDITSYSCALL` knows no such flag.
        Err(error) if error.kind() == ErrorKind::InvalidInput => {
            common::note(&format!(
                "skipped: the kernel has no audit of system calls: {error}"
            ));
            return;
        }
        Err(error) => panic!("fanotify::init: {error:?}"),
    };
    let marked = fanotify::mark(
        &group,
        Target::Inode,
        MarkFlags::empty(),
        Events::OPEN_PERM,
        None,
        path_str(&file),
    );
    if let Err(error) = marked {
        assert_eq!(error.kind(), ErrorKind::InvalidInput, "{error:?}");
        common::skip(&format!(
            "the kernel has no fanotify permission events: {error}"
        ));
        return;
    }

    // The rule is checked before the event is looked for: a handle of no
    // event says `ENOENT` of a rule the kernel takes, and a kernel before
    // 6.3 refuses the rule (`EINVAL`).
    let rule = AuditRule::new(0x0123_4567, Trust::No, Trust::Yes);
    let other = std::fs::File::open(&dir).unwrap();
    let other = common::handle_of(&other);
    let rules = match fanotify::respond_audited(&group, &other, Response::Allow, Some(rule)) {
        Err(error) if error.raw_os_error() == 2 => true,
        Err(error) if error.kind() == ErrorKind::InvalidInput => {
            common::note(&format!(
                "skipped: no rule in the answer before Linux 6.3: {error}"
            ));
            false
        }
        other => panic!("respond_audited: {other:?}"),
    };
    let error = fanotify::respond_audited(&group, &other, Response::Allow, None).unwrap_err();
    assert_eq!(error.raw_os_error(), 2, "{error:?}");

    let mut answers = vec![(Response::Deny, None, false), (Response::Allow, None, true)];
    if rules {
        answers.push((Response::Deny, Some(rule), false));
        answers.push((Response::Allow, Some(AuditRule::default()), true));
    }
    let mut buf = [0u8; fanotify::MIN_BUFFER];
    for (response, rule, allowed) in answers {
        let opener = {
            let file = file.clone();
            std::thread::spawn(move || std::fs::File::open(file).map(drop))
        };
        let mut records = fanotify::read(&group, &mut buf).unwrap();
        let event = records.next().unwrap();
        assert!(records.next().is_none());
        assert_eq!(event.events, Events::OPEN_PERM);
        let handle = event.file.as_ref().unwrap().as_ref().unwrap();
        fanotify::respond_audited(&group, handle, response, rule).unwrap();
        // Answered once.
        let error = fanotify::respond_audited(&group, handle, response, rule).unwrap_err();
        assert_eq!(error.raw_os_error(), 2, "{error:?}");
        drop(event);
        let opened = opener.join().unwrap();
        match opened {
            Ok(()) => assert!(allowed, "{response:?} {rule:?}"),
            Err(error) => {
                assert!(!allowed, "{response:?} {rule:?}: {error}");
                assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
            }
        }
    }

    // A group that may record answers need not.
    let opener = {
        let file = file.clone();
        std::thread::spawn(move || std::fs::File::open(file).map(drop))
    };
    let mut records = fanotify::read(&group, &mut buf).unwrap();
    let event = records.next().unwrap();
    let handle = event.file.as_ref().unwrap().as_ref().unwrap();
    fanotify::respond(&group, handle, Response::Allow).unwrap();
    drop((event, records));
    opener.join().unwrap().unwrap();
}

/// A group with open handles of the files, on a whole filesystem: root of
/// the system.
#[test]
fn fanotify_open_handles() {
    if !root_of_the_system() {
        common::skip("fanotify with open handles takes root of the system");
        return;
    }
    let dir = std::path::absolute(common::tmp_dir("fs_linux_fanotify_fd")).unwrap();
    let group = match fanotify::init(InitFlags::empty(), Access::Read, true) {
        Ok(group) => group,
        Err(error) if error.kind() == ErrorKind::Unsupported => {
            common::skip(&format!("no fanotify here: {error}"));
            return;
        }
        // Root of a container whose system call filter refuses it.
        Err(error) if error.kind() == ErrorKind::PermissionDenied => {
            common::skip(&format!("fanotify is not permitted here: {error}"));
            return;
        }
        Err(error) => panic!("fanotify::init: {error:?}"),
    };
    let dir_handle = std::fs::File::open(&dir).unwrap();
    fanotify::mark_handle(
        &group,
        Target::Filesystem,
        MarkFlags::empty(),
        Events::CLOSE_WRITE,
        &common::handle_of(&dir_handle),
    )
    .unwrap();
    std::fs::write(dir.join("written"), b"whole").unwrap();
    let written = std::fs::metadata(dir.join("written")).unwrap();
    let mut buf = [0u8; fanotify::MIN_BUFFER];
    let mut found = false;
    // Other tests write to the filesystem too: everything is read.
    loop {
        let records = match fanotify::read(&group, &mut buf) {
            Ok(records) => records,
            Err(error) if error.kind() == ErrorKind::WouldBlock => break,
            Err(error) => panic!("fanotify::read: {error:?}"),
        };
        for event in records {
            assert!(event.events.contains(Events::CLOSE_WRITE), "{event:?}");
            let Some(Ok(handle)) = &event.file else {
                continue;
            };
            let meta = oscall::fs::handle_metadata(handle).unwrap();
            if meta.inode() == std::os::unix::fs::MetadataExt::ino(&written) {
                assert_eq!(event.pid, oscall::process::id() as i32);
                assert_eq!(event.info().count(), 0);
                found = true;
            }
        }
    }
    assert!(found);
    fanotify::flush(&group, Target::Filesystem).unwrap();
}
