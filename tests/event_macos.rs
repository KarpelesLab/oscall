//! Tests of `oscall::event::macos`: files and directories watched by a
//! `Poller`, with kqueue's `EVFILT_VNODE` filter.
#![cfg(all(target_os = "macos", feature = "alloc"))]

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::{Duration, Instant};

use oscall::event::macos::{self, O_EVTONLY, Vnode};
use oscall::event::{Event, Interest, Mode, Poller, Timer, unix};
use oscall::fs::{self, OpenOptions, unix::OpenOptionsExt};
use oscall::{ErrorKind, OwnedHandle};

/// A timeout no test is meant to reach: a wait that lasts this long has
/// lost its event.
const LONG: Duration = Duration::from_secs(60);
/// What a wait that must find nothing is given.
const SHORT: Duration = Duration::from_millis(50);

/// Opens `path`, a file or a directory, for being told of its changes
/// only.
fn watch_handle(path: &Path) -> OwnedHandle {
    let options = OpenOptions::new().read(true).custom_flags(O_EVTONLY);
    let options = if path.is_dir() {
        options.directory(true)
    } else {
        options
    };
    fs::open(path.to_str().unwrap(), &options).unwrap()
}

/// Waits until the events of `token` have told all of `expected`, and
/// returns everything they told.
fn wait_for(poller: &Poller, token: usize, expected: Vnode) -> Vnode {
    let deadline = Instant::now() + LONG;
    let mut told = Vnode::empty();
    let mut events = [Event::EMPTY; 8];
    while !told.contains(expected) {
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(!left.is_zero(), "{expected:?} not told, only {told:?}");
        let count = poller.wait(&mut events, Some(left)).unwrap();
        for event in &events[..count] {
            assert_eq!(event.token(), token, "{event:?}");
            assert!(!event.is_timer() && !event.is_wake(), "{event:?}");
            assert!(event.readiness().is_readable(), "{event:?}");
            let vnode = macos::vnode(event);
            assert!(!vnode.is_empty(), "{event:?}");
            told |= vnode;
        }
    }
    told
}

/// Appends to the file at `path`: a write that changes no attribute but
/// the size and the times.
fn append(path: &Path, data: &[u8]) {
    use std::io::Write;
    let mut writer = std::fs::OpenOptions::new().append(true).open(path).unwrap();
    writer.write_all(data).unwrap();
}

/// Asserts that no event comes within a short while.
fn assert_quiet(poller: &Poller) {
    let mut events = [Event::EMPTY; 8];
    let count = poller.wait(&mut events, Some(SHORT)).unwrap();
    assert_eq!(count, 0, "{:?}", &events[..count]);
}

#[test]
fn flags() {
    let all = Vnode::DELETE
        | Vnode::WRITE
        | Vnode::EXTEND
        | Vnode::ATTRIB
        | Vnode::LINK
        | Vnode::RENAME
        | Vnode::REVOKE
        | Vnode::FUNLOCK;
    assert_eq!(all, Vnode::ALL);
    assert_eq!(
        format!("{:?}", Vnode::WRITE | Vnode::LINK),
        "Vnode(WRITE | LINK)"
    );
    assert_eq!(O_EVTONLY, 0x8000);
}

#[test]
fn registrations() {
    let dir = common::tmp_dir("event_macos_registrations");
    let path = dir.join("file");
    std::fs::write(&path, b"").unwrap();
    let file = watch_handle(&path);
    let poller = Poller::new().unwrap();

    let invalid = |result: oscall::Result<()>| {
        assert_eq!(result.unwrap_err().kind(), ErrorKind::InvalidInput)
    };
    invalid(macos::register_vnode(&poller, &file, 1, Vnode::empty()));
    invalid(macos::register_vnode(
        &poller,
        &file,
        usize::MAX,
        Vnode::WRITE,
    ));
    let not_found =
        |result: oscall::Result<()>| assert_eq!(result.unwrap_err().kind(), ErrorKind::NotFound);
    not_found(macos::modify_vnode(&poller, &file, 1, Vnode::WRITE));
    not_found(macos::deregister_vnode(&poller, &file));

    macos::register_vnode(&poller, &file, 1, Vnode::WRITE).unwrap();
    assert_eq!(
        macos::register_vnode(&poller, &file, 2, Vnode::WRITE)
            .unwrap_err()
            .kind(),
        ErrorKind::AlreadyExists
    );
    // The handle's readiness is a registration of its own.
    unix::register(&poller, &file, 3, Interest::READABLE, Mode::LEVEL).unwrap();
    unix::deregister(&poller, &file).unwrap();
    macos::modify_vnode(&poller, &file, 2, Vnode::ALL).unwrap();
    macos::deregister_vnode(&poller, &file).unwrap();
    not_found(macos::deregister_vnode(&poller, &file));

    // What is no file's is refused, and left unregistered.
    let (reader, _writer) = oscall::io::pipe().unwrap();
    invalid(macos::register_vnode(&poller, &reader, 1, Vnode::ALL));
    not_found(macos::deregister_vnode(&poller, &reader));
}

#[test]
fn other_events_are_no_vnode() {
    let poller = Poller::new().unwrap();
    poller
        .register_timer(1, Timer::after(Duration::ZERO))
        .unwrap();
    poller.wake().unwrap();
    let mut seen = 0;
    let mut events = [Event::EMPTY; 4];
    while seen < 2 {
        let count = poller.wait(&mut events, Some(LONG)).unwrap();
        assert_ne!(count, 0);
        for event in &events[..count] {
            assert!(event.is_timer() || event.is_wake(), "{event:?}");
            assert!(macos::vnode(event).is_empty(), "{event:?}");
            seen += 1;
        }
    }
    assert!(macos::vnode(&Event::EMPTY).is_empty());
}

#[test]
fn file() {
    let dir = common::tmp_dir("event_macos_file");
    let path = dir.join("file");
    std::fs::write(&path, b"").unwrap();
    let file = watch_handle(&path);
    let poller = Poller::new().unwrap();
    macos::register_vnode(&poller, &file, 7, Vnode::ALL).unwrap();
    assert_quiet(&poller);

    // Writes before a wait are one event: nothing is left for the next.
    for _ in 0..3 {
        append(&path, b"data");
    }
    let told = wait_for(&poller, 7, Vnode::WRITE);
    common::note(&format!("event::macos: appending told {told:?}"));
    assert_quiet(&poller);

    let mut permissions = std::fs::metadata(&path).unwrap().permissions();
    permissions.set_mode(0o600);
    std::fs::set_permissions(&path, permissions).unwrap();
    wait_for(&poller, 7, Vnode::ATTRIB);

    let link = dir.join("link");
    std::fs::hard_link(&path, &link).unwrap();
    wait_for(&poller, 7, Vnode::LINK);

    // The registration follows the file, not its name.
    let renamed = dir.join("renamed");
    std::fs::rename(&path, &renamed).unwrap();
    wait_for(&poller, 7, Vnode::RENAME);
    std::fs::write(&renamed, b"again").unwrap();
    wait_for(&poller, 7, Vnode::WRITE);

    // A name of two removed: one link less.
    std::fs::remove_file(&renamed).unwrap();
    wait_for(&poller, 7, Vnode::LINK);
    std::fs::remove_file(&link).unwrap();
    wait_for(&poller, 7, Vnode::DELETE);

    macos::deregister_vnode(&poller, &file).unwrap();
}

#[test]
fn directory() {
    let dir = common::tmp_dir("event_macos_directory");
    let handle = watch_handle(&dir);
    let poller = Poller::new().unwrap();
    macos::register_vnode(&poller, &handle, 3, Vnode::ALL).unwrap();
    assert_quiet(&poller);

    let child = dir.join("child");
    std::fs::write(&child, b"").unwrap();
    wait_for(&poller, 3, Vnode::WRITE);
    assert_quiet(&poller);

    // What happens inside an entry is no event of the directory.
    std::fs::write(&child, b"contents").unwrap();
    let mut permissions = std::fs::metadata(&child).unwrap().permissions();
    permissions.set_mode(0o600);
    std::fs::set_permissions(&child, permissions).unwrap();
    assert_quiet(&poller);

    std::fs::rename(&child, dir.join("moved")).unwrap();
    wait_for(&poller, 3, Vnode::WRITE);

    // A subdirectory changes the count of links.
    let sub = dir.join("sub");
    std::fs::create_dir(&sub).unwrap();
    let told = wait_for(&poller, 3, Vnode::LINK);
    common::note(&format!("event::macos: mkdir told the parent {told:?}"));
    std::fs::remove_dir(&sub).unwrap();
    wait_for(&poller, 3, Vnode::LINK);

    std::fs::remove_file(dir.join("moved")).unwrap();
    wait_for(&poller, 3, Vnode::WRITE);

    macos::deregister_vnode(&poller, &handle).unwrap();
}

#[test]
fn modify() {
    let dir = common::tmp_dir("event_macos_modify");
    let path = dir.join("file");
    std::fs::write(&path, b"").unwrap();
    let file = watch_handle(&path);
    let poller = Poller::new().unwrap();

    // Only what was asked for is told.
    macos::register_vnode(&poller, &file, 1, Vnode::ATTRIB).unwrap();
    append(&path, b"one");
    assert_quiet(&poller);

    macos::modify_vnode(&poller, &file, 2, Vnode::WRITE).unwrap();
    // What came before the change may be told: let it go.
    let mut events = [Event::EMPTY; 8];
    let _ = poller.wait(&mut events, Some(SHORT)).unwrap();
    append(&path, b"two");
    wait_for(&poller, 2, Vnode::WRITE);

    // Deregistered, it tells nothing more.
    macos::deregister_vnode(&poller, &file).unwrap();
    append(&path, b"three");
    assert_quiet(&poller);
}

#[test]
fn unlock() {
    let dir = common::tmp_dir("event_macos_unlock");
    let path = dir.join("file");
    std::fs::write(&path, b"").unwrap();
    let file = watch_handle(&path);
    let poller = Poller::new().unwrap();
    macos::register_vnode(&poller, &file, 5, Vnode::FUNLOCK).unwrap();

    let locker = fs::open(path.to_str().unwrap(), &OpenOptions::new().read(true)).unwrap();
    fs::lock(&locker, fs::LockKind::Exclusive).unwrap();
    fs::unlock(&locker).unwrap();
    wait_for(&poller, 5, Vnode::FUNLOCK);

    macos::deregister_vnode(&poller, &file).unwrap();
}

#[test]
fn debug() {
    let dir = common::tmp_dir("event_macos_debug");
    let path = dir.join("file");
    std::fs::write(&path, b"").unwrap();
    let file = watch_handle(&path);
    let poller = Poller::new().unwrap();
    macos::register_vnode(&poller, &file, 9, Vnode::WRITE).unwrap();
    append(&path, b"data");
    let mut events = [Event::EMPTY; 1];
    assert_eq!(poller.wait(&mut events, Some(LONG)).unwrap(), 1);
    assert_eq!(
        format!("{:?}", events[0]),
        "Event { token: 9, vnode: Vnode(WRITE) }"
    );
    macos::deregister_vnode(&poller, &file).unwrap();
}
