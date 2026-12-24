//! Watching the entries of one directory: [`Watcher`].
//!
//! The backends write the changes they are told of into the caller's
//! buffer, one after the other, in the form this module reads: a byte for
//! the kind, the length of the name in two bytes of the machine's order,
//! and the name (WTF-8 on Windows, where the system's is UTF-16). A
//! [`ChangeKind::Rescan`] has no name. WebAssembly writes nothing.

use core::fmt;
use core::time::Duration;

use crate::{AsHandle, AsPath, BorrowedHandle, ErrorKind, Result, sys};

/// What happened to an entry of a watched directory: see [`Change`].
///
/// Which kinds a system tells is in the documentation of [`Watcher`]; a
/// program that is told [`Rescan`](Self::Rescan) lists the directory again,
/// and needs nothing else to know where it stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ChangeKind {
    /// An entry was created (`IN_CREATE`, `FILE_ACTION_ADDED`). On Windows
    /// also an entry moved in from another directory.
    Created,
    /// An entry was removed (`IN_DELETE`, `FILE_ACTION_REMOVED`). On
    /// Windows also an entry moved out to another directory.
    Removed,
    /// An entry was renamed, or moved out of the directory, and this was
    /// its name (`IN_MOVED_FROM`, `FILE_ACTION_RENAMED_OLD_NAME`). Treat it
    /// as [`Removed`](Self::Removed) unless a
    /// [`RenamedTo`](Self::RenamedTo) follows.
    RenamedFrom,
    /// An entry was renamed, or moved into the directory, and this is its
    /// new name (`IN_MOVED_TO`, `FILE_ACTION_RENAMED_NEW_NAME`). Treat it
    /// as [`Created`](Self::Created) unless a
    /// [`RenamedFrom`](Self::RenamedFrom) came before it.
    RenamedTo,
    /// What an entry holds was written (`IN_MODIFY`,
    /// `FILE_ACTION_MODIFIED`). Never told on macOS; told several times for
    /// one write on Windows, where the time of the last write and the size
    /// are two changes, and where a subdirectory whose entries changed is
    /// modified too.
    Modified,
    /// The directory changed in a way that is not told entry by entry: list
    /// it again. Every change on macOS, which has no names to tell; changes
    /// that were lost on Linux and Windows, because more happened than the
    /// system keeps (`IN_Q_OVERFLOW`, a watch that completes with nothing,
    /// `STATUS_NOTIFY_ENUM_DIR`); and, on Linux and macOS, the directory
    /// itself removed, renamed or unmounted (listing it then fails, or
    /// lists another directory).
    Rescan,
}

impl ChangeKind {
    /// The byte this module writes for the kind.
    #[cfg_attr(target_family = "wasm", allow(dead_code))]
    const fn code(self) -> u8 {
        match self {
            Self::Created => 1,
            Self::Removed => 2,
            Self::RenamedFrom => 3,
            Self::RenamedTo => 4,
            Self::Modified => 5,
            Self::Rescan => 6,
        }
    }

    const fn from_code(code: u8) -> Option<Self> {
        Some(match code {
            1 => Self::Created,
            2 => Self::Removed,
            3 => Self::RenamedFrom,
            4 => Self::RenamedTo,
            5 => Self::Modified,
            6 => Self::Rescan,
            _ => return None,
        })
    }
}

/// The bytes of a change before its name.
#[cfg_attr(target_family = "wasm", allow(dead_code))]
pub(crate) const HEADER: usize = 3;

/// Writes the header of a change at `at`: the name, `len` bytes, is the
/// caller's to write after it. `false`, and nothing written, if there is
/// no room for both.
#[cfg_attr(target_family = "wasm", allow(dead_code))]
pub(crate) fn put_header(buf: &mut [u8], at: usize, kind: ChangeKind, len: usize) -> bool {
    let Ok(len16) = u16::try_from(len) else {
        return false;
    };
    let Some(header) = at
        .checked_add(HEADER + len)
        .filter(|&end| end <= buf.len())
        .map(|_| &mut buf[at..at + HEADER])
    else {
        return false;
    };
    header[0] = kind.code();
    header[1..].copy_from_slice(&len16.to_ne_bytes());
    true
}

/// Writes a [`ChangeKind::Rescan`] at `at`, if there is room: the length
/// of what is written then.
#[cfg_attr(target_family = "wasm", allow(dead_code))]
pub(crate) fn put_rescan(buf: &mut [u8], at: usize) -> usize {
    if put_header(buf, at, ChangeKind::Rescan, 0) {
        HEADER
    } else {
        0
    }
}

/// A change of a watched directory, as [`Watcher::read`] gives it.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Change<'a> {
    kind: ChangeKind,
    name: Option<&'a [u8]>,
}

impl<'a> Change<'a> {
    /// What happened.
    #[inline]
    pub const fn kind(&self) -> ChangeKind {
        self.kind
    }

    /// The name of the entry it happened to: one path component, WTF-8 on
    /// Windows. `None` for a [`ChangeKind::Rescan`], which is about the
    /// whole directory, and for nothing else.
    #[inline]
    pub const fn name(&self) -> Option<&'a [u8]> {
        self.name
    }
}

impl fmt::Debug for Change<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut s = f.debug_struct("Change");
        s.field("kind", &self.kind);
        match self.name.map(core::str::from_utf8) {
            Some(Ok(name)) => s.field("name", &name),
            Some(Err(_)) => s.field("name", &self.name),
            None => s.field("name", &None::<&str>),
        };
        s.finish()
    }
}

/// The changes of one [`Watcher::read`], in the order they happened: an
/// iterator over them, which borrows the buffer they were read into.
#[derive(Clone)]
pub struct Changes<'a> {
    data: &'a [u8],
}

impl<'a> Changes<'a> {
    /// The changes a backend wrote in `data`.
    pub(crate) const fn of(data: &'a [u8]) -> Self {
        Self { data }
    }

    /// Whether there is no change: the timeout of the read passed first.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.clone().next().is_none()
    }
}

impl<'a> Iterator for Changes<'a> {
    type Item = Change<'a>;

    fn next(&mut self) -> Option<Change<'a>> {
        let (&code, rest) = self.data.split_first()?;
        let len = u16::from_ne_bytes(rest.get(..2)?.try_into().ok()?) as usize;
        let name = rest.get(2..2 + len)?;
        self.data = &rest[2 + len..];
        let kind = ChangeKind::from_code(code)?;
        let name = (kind != ChangeKind::Rescan).then_some(name);
        Some(Change { kind, name })
    }
}

impl fmt::Debug for Changes<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.clone()).finish()
    }
}

/// A watch of the entries of one directory: what is created in it, removed
/// from it, renamed, and on Linux and Windows written to, read with
/// [`read`](Self::read).
///
/// ```no_run
/// # fn main() -> oscall::Result<()> {
/// use oscall::fs::{ChangeKind, Watcher};
///
/// let watcher = Watcher::new("/tmp")?;
/// let mut buf = [0u8; 8192];
/// for change in watcher.read(&mut buf, None)? {
///     match (change.kind(), change.name()) {
///         (ChangeKind::Rescan, _) => { /* list the directory again */ }
///         (kind, Some(name)) => println!("{kind:?} {}", String::from_utf8_lossy(name)),
///         (_, None) => unreachable!(),
///     }
/// }
/// # Ok(())
/// # }
/// ```
///
/// What every system tells, and what it does not:
///
/// - **One directory, not a tree.** What happens in a subdirectory is not
///   told (on Windows the subdirectory is [`Modified`](ChangeKind::Modified)
///   as its own entries change).
/// - **A change carries the name of the entry where the system tells it,
///   and a [`Rescan`](ChangeKind::Rescan) otherwise**, which means "list the
///   directory again". macOS never tells names: each read there is one
///   `Rescan`, for any number of changes since the last. On Linux and
///   Windows a `Rescan` says changes were lost, for want of room in what
///   the system keeps between reads. A program that lists the directory
///   when it is told `Rescan`, and applies the named changes otherwise,
///   knows what the directory holds on all three.
/// - **What changes after [`new`](Self::new) is kept until it is read**, as
///   much of it as the system keeps: the queue of the inotify instance
///   (`/proc/sys/fs/inotify/max_queued_events`), the 4 KiB Windows notes
///   between reads, and on macOS that something happened at all.
/// - One thing a program does can be several changes, and a change done
///   and undone between two reads is still told, on Linux and Windows: a
///   file written into the directory is `Created`, then `Modified`, once
///   or several times. A rename within the directory is
///   [`RenamedFrom`](ChangeKind::RenamedFrom) then
///   [`RenamedTo`](ChangeKind::RenamedTo); a move from or to another
///   directory is one of the two on Linux, and `Created` or `Removed` on
///   Windows.
/// - [`Modified`](ChangeKind::Modified) is never told on macOS, where the
///   directory is told of nothing that happens inside its files.
/// - The directory itself: removed, renamed or unmounted, it is a `Rescan`
///   on Linux and macOS, after which nothing more comes; on Windows
///   neither is told as a change (a rename is not told at all, and a
///   removal is expected to fail the watch, `STATUS_DELETE_PENDING`: not
///   measured yet).
///
/// The handle ([`AsHandle`]) is, on Linux and macOS, readable when changes
/// are waiting: an inotify instance, or a kqueue. Wait for it with
/// [`event::unix`](crate::event) (`poll_entry`, or a poller's
/// registration of a handle), then read with a zero timeout. On Windows it
/// is the directory, which nothing waits for: the wait is in `read`, with
/// its timeout. A program that wants completions on a port watches the
/// directory with `io::windows::Operation::watch` instead.
///
/// Linux and fullrust: `inotify_init1` and `inotify_add_watch` of the
/// directory. macOS: `kqueue`, and `EVFILT_VNODE` on the directory opened
/// with `O_EVTONLY`. Windows: `NtNotifyChangeDirectoryFile`, what
/// `ReadDirectoryChangesW` is made of, on the directory opened for
/// overlapped operation.
pub struct Watcher(sys::fs::watch::Watcher);

impl Watcher {
    /// The smallest buffer [`read`](Self::read) takes, on every system: it
    /// holds any one change. Changes come in bursts; a few kilobytes take
    /// one whole.
    pub const MIN_BUFFER: usize = 1024;

    /// Starts watching the directory `path`: what changes from now on is
    /// told by [`read`](Self::read).
    ///
    /// The directory is held open, and on Windows open to everyone for
    /// reading, writing and removal (as every handle oscall opens): it can
    /// still be renamed or removed.
    ///
    /// # Errors
    ///
    /// [`NotADirectory`](ErrorKind::NotADirectory) for a path that is not
    /// a directory; [`NotFound`](ErrorKind::NotFound) and
    /// [`PermissionDenied`](ErrorKind::PermissionDenied) as for an open;
    /// on Linux `EMFILE` past the instances a user may have
    /// (`/proc/sys/fs/inotify/max_user_instances`) and `ENOSPC` past the
    /// watches (`max_user_watches`). [`Unsupported`](ErrorKind::Unsupported)
    /// on WebAssembly, which has no such call.
    pub fn new<P: AsPath + ?Sized>(path: &P) -> Result<Self> {
        sys::fs::watch::Watcher::new(path.as_path_bytes()).map(Self)
    }

    /// Reads the changes the system has for the directory, as many as fit
    /// in `buf`, waiting for one at most `timeout` (`None`: for as long as
    /// it takes). A zero timeout does not wait.
    ///
    /// When the timeout passes first the changes are empty
    /// ([`Changes::is_empty`]); on Linux, rarely, also when what the
    /// system told is nothing a [`Change`] is (the end of the watch, after
    /// the directory went away). What does not fit in `buf` is kept for the
    /// next read on Linux; on Windows it is lost, and told as a
    /// [`Rescan`](ChangeKind::Rescan); macOS has only ever one change to
    /// tell.
    ///
    /// Linux: `ppoll` (but with a zero timeout), and `read` of the inotify
    /// instance. macOS: `kevent`. Windows: `NtNotifyChangeDirectoryFile`
    /// into the buffer (two thirds of it: the names are UTF-16 and become
    /// WTF-8 in place), a wait for its event, and `CancelIoEx` when the
    /// timeout passes first.
    ///
    /// # Errors
    ///
    /// [`InvalidInput`](ErrorKind::InvalidInput) for a buffer shorter than
    /// [`MIN_BUFFER`](Self::MIN_BUFFER);
    /// [`Interrupted`](ErrorKind::Interrupted) when a signal interrupts the
    /// wait on Linux and macOS; on Windows the error of the watch, as when
    /// the directory was removed; [`Other`](ErrorKind::Other) for records
    /// that are not what the system is known to write.
    pub fn read<'b>(&self, buf: &'b mut [u8], timeout: Option<Duration>) -> Result<Changes<'b>> {
        if buf.len() < Self::MIN_BUFFER {
            return Err(ErrorKind::InvalidInput.into());
        }
        let len = self.0.read(buf, timeout)?;
        let data = buf.get(..len).ok_or(ErrorKind::Other)?;
        Ok(Changes::of(data))
    }
}

impl AsHandle for Watcher {
    #[inline]
    fn as_handle(&self) -> BorrowedHandle<'_> {
        self.0.handle()
    }
}

impl fmt::Debug for Watcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Watcher").field(&self.0.handle()).finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records() {
        let mut buf = [0u8; 32];
        assert!(put_header(&mut buf, 0, ChangeKind::Created, 3));
        buf[HEADER..HEADER + 3].copy_from_slice(b"abc");
        let at = HEADER + 3;
        assert_eq!(put_rescan(&mut buf, at), HEADER);
        let end = at + HEADER;
        // No room for a name that does not fit.
        assert!(!put_header(&mut buf, end, ChangeKind::Removed, 32));
        let changes = Changes::of(&buf[..end]);
        let mut all = changes.clone();
        let change = all.next().unwrap();
        assert_eq!(
            (change.kind(), change.name()),
            (ChangeKind::Created, Some(&b"abc"[..]))
        );
        let change = all.next().unwrap();
        assert_eq!((change.kind(), change.name()), (ChangeKind::Rescan, None));
        assert!(all.next().is_none());
        assert_eq!(changes.count(), 2);
        assert!(Changes::of(&[]).is_empty());
        // Cut short.
        assert_eq!(Changes::of(&buf[..4]).count(), 0);
    }
}
