//! `oscall::fs::Watcher`: entries created, removed, renamed and written in
//! a directory, as each system tells them.
//!
//! The assertions are those of the contract, the same on every system: a
//! change is told by its name, or by a `Rescan` that says to list the
//! directory again. macOS tells nothing but `Rescan`; Linux and Windows
//! name every change, and the tests check that they do (they make too few
//! changes for any to be lost).

mod common;

use std::collections::BTreeSet;
use std::path::Path;
use std::time::{Duration, Instant};

use oscall::ErrorKind;
#[cfg(feature = "alloc")]
use oscall::fs::NamedWatcher;
use oscall::fs::{ChangeKind, Watcher};

/// Whether the system names the entries that change.
const NAMES: bool = !cfg!(target_os = "macos");

/// How long a change may take to be told.
const PATIENCE: Duration = Duration::from_secs(5);

fn s(path: &Path) -> &str {
    path.to_str().unwrap()
}

/// A watcher of a fresh directory for the test `name`, or `None` where
/// there is none to have (WebAssembly, where it is `Unsupported`).
fn watched(name: &str) -> Option<(std::path::PathBuf, Watcher)> {
    let dir = common::tmp_dir(name);
    match Watcher::new(s(&dir)) {
        Ok(watcher) => Some((dir, watcher)),
        Err(error) if cfg!(target_family = "wasm") => {
            assert_eq!(error.kind(), ErrorKind::Unsupported);
            None
        }
        Err(error) => panic!("{error}"),
    }
}

type Told = Vec<(ChangeKind, Option<Vec<u8>>)>;

/// What one read tells, waiting at most `timeout`.
fn read(watcher: &Watcher, buf: &mut [u8], timeout: Option<Duration>) -> Told {
    let changes = watcher.read(buf, timeout).unwrap();
    changes
        .map(|change| {
            match change.kind() {
                ChangeKind::Rescan => assert_eq!(change.name(), None),
                _ => assert!(change.name().is_some_and(|name| !name.is_empty())),
            }
            (change.kind(), change.name().map(<[u8]>::to_vec))
        })
        .collect()
}

/// Reads until `done` holds of all that was told, for at most `PATIENCE`.
fn until(watcher: &Watcher, done: impl Fn(&Told) -> bool) -> Told {
    let start = Instant::now();
    let mut buf = vec![0; 8192];
    let mut told = Told::new();
    while !done(&told) {
        let left = PATIENCE.saturating_sub(start.elapsed());
        assert!(!left.is_zero(), "not told in time; told {told:?}");
        told.extend(read(watcher, &mut buf, Some(left)));
    }
    told
}

/// Whether `told` has the change of `kind` to `name`, or a `Rescan` where
/// the system names nothing.
fn has(told: &Told, kind: ChangeKind, name: &str) -> bool {
    if !NAMES {
        return told.iter().any(|(kind, _)| *kind == ChangeKind::Rescan);
    }
    told.contains(&(kind, Some(name.as_bytes().to_vec())))
}

/// Checks that what was told is what it should be: on macOS nothing but
/// `Rescan`, elsewhere no `Rescan` (nothing was lost).
fn check(told: &Told) {
    for (kind, _) in told {
        assert_eq!(*kind == ChangeKind::Rescan, !NAMES, "{told:?}");
    }
}

#[test]
fn created_and_removed() {
    let Some((dir, watcher)) = watched("fs_watch_created") else {
        return;
    };
    // What happens before the first read is kept for it.
    std::fs::write(dir.join("file"), b"").unwrap();
    std::fs::create_dir(dir.join("sub")).unwrap();
    let told = until(&watcher, |told| {
        has(told, ChangeKind::Created, "file") && has(told, ChangeKind::Created, "sub")
    });
    check(&told);

    std::fs::remove_file(dir.join("file")).unwrap();
    std::fs::remove_dir(dir.join("sub")).unwrap();
    let told = until(&watcher, |told| {
        has(told, ChangeKind::Removed, "file") && has(told, ChangeKind::Removed, "sub")
    });
    check(&told);
}

#[test]
fn renamed() {
    let dir = common::tmp_dir("fs_watch_renamed");
    std::fs::write(dir.join("old"), b"").unwrap();
    let watcher = match Watcher::new(s(&dir)) {
        Ok(watcher) => watcher,
        Err(error) if cfg!(target_family = "wasm") => {
            assert_eq!(error.kind(), ErrorKind::Unsupported);
            return;
        }
        Err(error) => panic!("{error}"),
    };
    std::fs::rename(dir.join("old"), dir.join("new")).unwrap();
    let told = until(&watcher, |told| {
        has(told, ChangeKind::RenamedFrom, "old") && has(told, ChangeKind::RenamedTo, "new")
    });
    check(&told);
    if NAMES {
        // The old name comes first.
        let at = |kind| told.iter().position(|(k, _)| *k == kind).unwrap();
        assert!(at(ChangeKind::RenamedFrom) < at(ChangeKind::RenamedTo));
    }
}

#[test]
fn modified() {
    let dir = common::tmp_dir("fs_watch_modified");
    std::fs::write(dir.join("file"), b"").unwrap();
    let watcher = match Watcher::new(s(&dir)) {
        Ok(watcher) => watcher,
        Err(error) if cfg!(target_family = "wasm") => {
            assert_eq!(error.kind(), ErrorKind::Unsupported);
            return;
        }
        Err(error) => panic!("{error}"),
    };
    {
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(dir.join("file"))
            .unwrap();
        file.write_all(b"more").unwrap();
    }
    let mut buf = vec![0; 8192];
    if NAMES {
        let told = until(&watcher, |told| has(told, ChangeKind::Modified, "file"));
        check(&told);
    } else {
        // macOS is told nothing of what happens inside a file: whatever
        // comes is a `Rescan`.
        let told = read(&watcher, &mut buf, Some(Duration::from_millis(200)));
        check(&told);
    }
}

#[test]
fn names_that_are_not_ascii() {
    let Some((dir, watcher)) = watched("fs_watch_unicode") else {
        return;
    };
    let name = "é-中文-😀";
    std::fs::write(dir.join(name), b"").unwrap();
    let told = until(&watcher, |told| has(told, ChangeKind::Created, name));
    check(&told);
}

#[test]
fn timeouts() {
    let Some((_dir, watcher)) = watched("fs_watch_timeouts") else {
        return;
    };
    let mut buf = vec![0; Watcher::MIN_BUFFER];
    // Nothing changed: a read that does not wait, and one that waits a
    // little, are told nothing.
    assert!(
        watcher
            .read(&mut buf, Some(Duration::ZERO))
            .unwrap()
            .is_empty()
    );
    let start = Instant::now();
    let timeout = Duration::from_millis(100);
    assert!(watcher.read(&mut buf, Some(timeout)).unwrap().is_empty());
    // Clocks count in ticks: give a few milliseconds.
    assert!(start.elapsed() >= timeout - Duration::from_millis(20));
    // A buffer that is too small is refused, the same everywhere.
    let error = watcher
        .read(&mut buf[..Watcher::MIN_BUFFER - 1], Some(Duration::ZERO))
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
}

#[test]
fn not_a_directory() {
    let dir = common::tmp_dir("fs_watch_not_a_directory");
    std::fs::write(dir.join("file"), b"").unwrap();
    let kind = |path: &Path| Watcher::new(s(path)).unwrap_err().kind();
    if cfg!(target_family = "wasm") {
        assert_eq!(kind(&dir), ErrorKind::Unsupported);
        return;
    }
    assert_eq!(kind(&dir.join("file")), ErrorKind::NotADirectory);
    assert_eq!(kind(&dir.join("missing")), ErrorKind::NotFound);
}

/// A program that applies the named changes, and lists the directory
/// again when told to, knows what it holds: also after more changes than
/// the buffer or the system holds at once.
#[test]
fn followed() {
    let Some((dir, watcher)) = watched("fs_watch_followed") else {
        return;
    };
    let list = || -> BTreeSet<Vec<u8>> {
        std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| {
                entry
                    .unwrap()
                    .file_name()
                    .into_string()
                    .unwrap()
                    .into_bytes()
            })
            .collect()
    };
    let mut known = BTreeSet::new();
    for i in 0..300 {
        std::fs::write(dir.join(format!("file-{i:03}")), b"").unwrap();
    }
    for i in (0..300).step_by(3) {
        std::fs::remove_file(dir.join(format!("file-{i:03}"))).unwrap();
    }
    for i in (1..300).step_by(3) {
        std::fs::rename(
            dir.join(format!("file-{i:03}")),
            dir.join(format!("renamed-{i:03}")),
        )
        .unwrap();
    }
    // The smallest buffer: what does not fit waits for the next read, or
    // was lost and is a `Rescan`.
    let mut buf = vec![0; Watcher::MIN_BUFFER];
    let expected = list();
    let start = Instant::now();
    loop {
        let told = read(&watcher, &mut buf, Some(Duration::from_millis(500)));
        if told.is_empty() {
            if known == expected {
                break;
            }
            assert!(start.elapsed() < PATIENCE, "known {known:?}");
            continue;
        }
        for (kind, name) in told {
            match (kind, name) {
                (ChangeKind::Created | ChangeKind::RenamedTo, Some(name)) => {
                    known.insert(name);
                }
                (ChangeKind::Removed | ChangeKind::RenamedFrom, Some(name)) => {
                    known.remove(&name);
                }
                (ChangeKind::Rescan, None) => known = list(),
                _ => {}
            }
        }
    }
    assert_eq!(known, expected);
}

/// The handle is readable when changes wait, where a handle can be polled.
#[cfg(any(target_os = "linux", target_os = "fullrust", target_os = "macos"))]
#[test]
fn polled() {
    use oscall::event::{self, Interest};

    let (dir, watcher) = watched("fs_watch_polled").unwrap();
    let mut entries = [event::unix::poll_entry(&watcher, Interest::READABLE)];
    assert_eq!(event::poll(&mut entries, Some(Duration::ZERO)).unwrap(), 0);
    std::fs::write(dir.join("file"), b"").unwrap();
    assert_eq!(event::poll(&mut entries, Some(PATIENCE)).unwrap(), 1);
    let mut buf = vec![0; 8192];
    let told = read(&watcher, &mut buf, Some(Duration::ZERO));
    assert!(has(&told, ChangeKind::Created, "file"), "{told:?}");
}

#[cfg(feature = "alloc")]
/// A `NamedWatcher` of a fresh directory that already holds `before`.
fn named(name: &str, before: &[&str]) -> Option<(std::path::PathBuf, NamedWatcher)> {
    let dir = common::tmp_dir(name);
    for entry in before {
        std::fs::write(dir.join(entry), b"").unwrap();
    }
    match NamedWatcher::new(s(&dir)) {
        Ok(watcher) => Some((dir, watcher)),
        Err(error) if cfg!(target_family = "wasm") => {
            assert_eq!(error.kind(), ErrorKind::Unsupported);
            None
        }
        Err(error) => panic!("{error}"),
    }
}

#[cfg(feature = "alloc")]
/// What a named watcher tells until `done` holds of it, never a `Rescan`.
fn named_until(watcher: &mut NamedWatcher, done: impl Fn(&Told) -> bool) -> Told {
    let start = Instant::now();
    let mut buf = vec![0; Watcher::MIN_BUFFER];
    let mut told = Told::new();
    while !done(&told) {
        let left = PATIENCE.saturating_sub(start.elapsed());
        assert!(!left.is_zero(), "not told in time; told {told:?}");
        for change in watcher.read(&mut buf, Some(left)).unwrap() {
            assert_ne!(change.kind(), ChangeKind::Rescan);
            assert!(change.name().is_some_and(|name| !name.is_empty()));
            told.push((change.kind(), change.name().map(<[u8]>::to_vec)));
        }
    }
    told
}

#[cfg(feature = "alloc")]
fn named_has(told: &Told, kinds: &[ChangeKind], name: &str) -> bool {
    told.iter()
        .any(|(kind, told)| kinds.contains(kind) && told.as_deref() == Some(name.as_bytes()))
}

#[cfg(feature = "alloc")]
#[test]
fn named_on_every_system() {
    let Some((dir, mut watcher)) = named("fs_watch_named", &["old", "kept"]) else {
        return;
    };
    let listed = |watcher: &NamedWatcher| -> BTreeSet<Vec<u8>> {
        watcher.entries().map(<[u8]>::to_vec).collect()
    };
    assert_eq!(
        listed(&watcher),
        BTreeSet::from([b"old".to_vec(), b"kept".to_vec()])
    );
    assert!(watcher.read(&mut [0; 10], Some(Duration::ZERO)).is_err());

    std::fs::write(dir.join("new"), b"x").unwrap();
    std::fs::remove_file(dir.join("old")).unwrap();
    std::fs::rename(dir.join("kept"), dir.join("moved")).unwrap();
    const ADDED: &[ChangeKind] = &[ChangeKind::Created, ChangeKind::RenamedTo];
    const GONE: &[ChangeKind] = &[ChangeKind::Removed, ChangeKind::RenamedFrom];
    let told = named_until(&mut watcher, |told| {
        named_has(told, ADDED, "new")
            && named_has(told, GONE, "old")
            && named_has(told, GONE, "kept")
            && named_has(told, ADDED, "moved")
    });
    assert!(!named_has(&told, GONE, "new"), "{told:?}");
    assert_eq!(
        listed(&watcher),
        BTreeSet::from([b"new".to_vec(), b"moved".to_vec()])
    );
    // Nothing more: a read that times out tells nothing.
    let mut buf = vec![0; Watcher::MIN_BUFFER];
    loop {
        let changes = watcher.read(&mut buf, Some(Duration::from_millis(200)));
        if changes.unwrap().is_empty() {
            break;
        }
    }

    // Many changes, through the smallest buffer: whatever the system lost
    // or never named, what is told brings the listing to what is there.
    for i in 0..300 {
        std::fs::write(dir.join(format!("file-{i:03}")), b"").unwrap();
    }
    for i in (0..300).step_by(2) {
        std::fs::remove_file(dir.join(format!("file-{i:03}"))).unwrap();
    }
    let expected: BTreeSet<Vec<u8>> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|entry| {
            entry
                .unwrap()
                .file_name()
                .into_string()
                .unwrap()
                .into_bytes()
        })
        .collect();
    let known = listed(&watcher);
    named_until(&mut watcher, |told| {
        let mut now = known.clone();
        for (kind, name) in told {
            let name = name.clone().unwrap();
            match kind {
                ChangeKind::Created | ChangeKind::RenamedTo => {
                    now.insert(name);
                }
                ChangeKind::Removed | ChangeKind::RenamedFrom => {
                    now.remove(&name);
                }
                _ => {}
            }
        }
        now == expected
    });
    assert_eq!(listed(&watcher), expected);
}
