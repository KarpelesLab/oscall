//! Being told what happens to files and directories: `inotify` (Linux
//! 2.6.13), which any user has for what it may read.
//!
//! An instance ([`init`]) is a handle the kernel queues events on, for the
//! files and directories it was given a watch of ([`add_watch`]); a
//! watch of a directory tells of what happens to the entries in it too,
//! by their names. The handle is read ([`read`]) for the events, and is
//! readable for [`event`](crate::event) when some wait.
//!
//! ```no_run
//! # fn main() -> oscall::Result<()> {
//! use oscall::fs::linux::inotify::{self, Events};
//!
//! let instance = inotify::init(false)?;
//! let watch = inotify::add_watch(&instance, "/etc", Events::CREATE | Events::DELETE)?;
//! let mut buf = [0u8; 4096];
//! for event in inotify::read(&instance, &mut buf)? {
//!     assert_eq!(event.watch, watch);
//!     let name = event.name.unwrap_or_default();
//!     # drop(name);
//! }
//! # Ok(())
//! # }
//! ```
//!
//! What it is, and what [`fanotify`](super::fanotify) is besides:
//!
//! - **A watch is of an inode**, by the path it had when it was added, and
//!   not of a path: a file that is renamed is watched under its new name,
//!   and one that is replaced (written to another name, then renamed over
//!   this one) is not. Nothing is recursive: a tree is watched directory by
//!   directory, and one created between a look and a watch is missed.
//! - **The events of the instance's own process are told as well**; who
//!   did what is not.
//! - **The queue is bounded** (`/proc/sys/fs/inotify/max_queued_events`):
//!   past it, the events are lost and one [`Events::OVERFLOW`] says so.
//! - Each user has a number of instances and of watches
//!   (`max_user_instances`, `max_user_watches` there), and past it
//!   [`add_watch`] fails.

use crate::{AsHandle, AsPath, ErrorKind, OwnedHandle, Result, sys};

crate::macros::flags! {
    /// What a watch tells of, and what an [`Event`] is: the `IN_*` bits,
    /// with the values of the kernel. The first ones are events, which a
    /// watch asks for and an event has; then come the options of
    /// [`add_watch`], and what only an event has.
    pub struct Events: u32 {
        /// A file was read (`IN_ACCESS`).
        const ACCESS = 0x0000_0001;
        /// A file was written (`IN_MODIFY`).
        const MODIFY = 0x0000_0002;
        /// Permissions, owners, times, links or extended attributes
        /// changed (`IN_ATTRIB`).
        const ATTRIB = 0x0000_0004;
        /// A file open for writing was closed (`IN_CLOSE_WRITE`).
        const CLOSE_WRITE = 0x0000_0008;
        /// A file not open for writing was closed (`IN_CLOSE_NOWRITE`).
        const CLOSE_NOWRITE = 0x0000_0010;
        /// A file was opened (`IN_OPEN`).
        const OPEN = 0x0000_0020;
        /// An entry was moved out of the directory (`IN_MOVED_FROM`).
        const MOVED_FROM = 0x0000_0040;
        /// An entry was moved into the directory (`IN_MOVED_TO`): with the
        /// same [`cookie`](Event::cookie) as its `MOVED_FROM`, for a move
        /// within what is watched.
        const MOVED_TO = 0x0000_0080;
        /// An entry was created in the directory (`IN_CREATE`).
        const CREATE = 0x0000_0100;
        /// An entry was removed from the directory (`IN_DELETE`).
        const DELETE = 0x0000_0200;
        /// What is watched was removed (`IN_DELETE_SELF`): the watch goes
        /// with it, and [`IGNORED`](Self::IGNORED) follows.
        const DELETE_SELF = 0x0000_0400;
        /// What is watched was moved (`IN_MOVE_SELF`).
        const MOVE_SELF = 0x0000_0800;

        /// The filesystem of what is watched was unmounted
        /// (`IN_UNMOUNT`): the watch goes with it. An event only.
        const UNMOUNT = 0x0000_2000;
        /// Events were lost: the queue was full (`IN_Q_OVERFLOW`). An
        /// event only, of no watch.
        const OVERFLOW = 0x0000_4000;
        /// The watch is gone: removed by [`remove_watch`], or with what it
        /// watched (`IN_IGNORED`). An event only.
        const IGNORED = 0x0000_8000;

        /// Watch `path` only if it is a directory (`IN_ONLYDIR`). An
        /// option of [`add_watch`].
        const ONLYDIR = 0x0100_0000;
        /// Watch a symbolic link itself, not its target
        /// (`IN_DONT_FOLLOW`). An option of [`add_watch`].
        const DONT_FOLLOW = 0x0200_0000;
        /// Nothing of an entry once it is unlinked from the directory
        /// (`IN_EXCL_UNLINK`). An option of [`add_watch`].
        const EXCL_UNLINK = 0x0400_0000;
        /// Fail if `path` is watched already
        /// ([`AlreadyExists`](crate::ErrorKind::AlreadyExists);
        /// `IN_MASK_CREATE`, Linux 4.18). An option of [`add_watch`].
        const MASK_CREATE = 0x1000_0000;
        /// Add these events to those of a watch `path` has already,
        /// rather than replace them (`IN_MASK_ADD`). An option of
        /// [`add_watch`].
        const MASK_ADD = 0x2000_0000;
        /// The event is about a directory (`IN_ISDIR`). An event only.
        const ISDIR = 0x4000_0000;
        /// Tell one event, then remove the watch (`IN_ONESHOT`). An
        /// option of [`add_watch`].
        const ONESHOT = 0x8000_0000;
    }
}

impl Events {
    /// Every event a watch can ask for (`IN_ALL_EVENTS`).
    pub const ALL: Self = Self(0x0000_0fff);
    /// A file was closed (`IN_CLOSE`).
    pub const CLOSE: Self = Self(0x0000_0018);
    /// An entry moved (`IN_MOVE`).
    pub const MOVE: Self = Self(0x0000_00c0);
}

/// A watch of an instance, as [`add_watch`] returns it and an [`Event`]
/// names it: the watch descriptor of the kernel, which is a number of the
/// instance and not a handle.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Watch(pub i32);

/// Makes an instance: `inotify_init1`, close-on-exec. With `nonblocking`,
/// a [`read`] that finds no event fails with
/// [`WouldBlock`](crate::ErrorKind::WouldBlock) rather than wait.
///
/// # Errors
///
/// `EMFILE` past the instances a user may have
/// (`/proc/sys/fs/inotify/max_user_instances`);
/// [`Unsupported`](crate::ErrorKind::Unsupported) for a kernel built
/// without inotify.
pub fn init(nonblocking: bool) -> Result<OwnedHandle> {
    sys::fs::notify::inotify_init(nonblocking)
}

/// Watches `path` for `events`, with the options among them: what it is
/// is told by events of the returned [`Watch`]. `path` that is watched by
/// the instance already has the same watch, whose events are replaced
/// (added to, with [`Events::MASK_ADD`]).
///
/// The caller needs to be allowed to read `path`. `inotify_add_watch`.
///
/// # Errors
///
/// [`InvalidInput`](crate::ErrorKind::InvalidInput) for no event;
/// [`NotFound`](crate::ErrorKind::NotFound),
/// [`PermissionDenied`](crate::ErrorKind::PermissionDenied) as for an
/// open; [`NotADirectory`](crate::ErrorKind::NotADirectory) with
/// [`Events::ONLYDIR`]; `ENOSPC` past the watches a user may have
/// (`/proc/sys/fs/inotify/max_user_watches`).
pub fn add_watch<H: AsHandle + ?Sized, P: AsPath + ?Sized>(
    instance: &H,
    path: &P,
    events: Events,
) -> Result<Watch> {
    if !events.intersects(Events::ALL) {
        return Err(ErrorKind::InvalidInput.into());
    }
    let wd = sys::fs::notify::inotify_add_watch(
        instance.as_handle(),
        path.as_path_bytes(),
        events.bits(),
    )?;
    Ok(Watch(wd))
}

/// Removes a watch: an [`Events::IGNORED`] event of it follows.
/// `inotify_rm_watch`.
///
/// # Errors
///
/// [`InvalidInput`](crate::ErrorKind::InvalidInput) for a watch the
/// instance does not have (one that went with what it watched, for one).
pub fn remove_watch<H: AsHandle + ?Sized>(instance: &H, watch: Watch) -> Result<()> {
    sys::fs::notify::inotify_rm_watch(instance.as_handle(), watch.0)
}

/// One event, as [`read`] gives it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Event<'a> {
    /// The watch it is about; `Watch(-1)` for an
    /// [`OVERFLOW`](Events::OVERFLOW).
    pub watch: Watch,
    /// What happened, and [`ISDIR`](Events::ISDIR) for a directory.
    pub events: Events,
    /// What ties a [`MOVED_FROM`](Events::MOVED_FROM) to its
    /// [`MOVED_TO`](Events::MOVED_TO); 0 for any other event.
    pub cookie: u32,
    /// For an event of a watched directory about an entry in it, the name
    /// of the entry; `None` for an event about the watched file or
    /// directory itself.
    pub name: Option<&'a [u8]>,
}

impl Event<'_> {
    /// The size of an event without a name (`struct inotify_event`): what
    /// a read needs at the least, and with a name `NAME_MAX` (255) bytes and
    /// one more for its end. A buffer smaller than the next event is refused
    /// by the kernel ([`InvalidInput`](crate::ErrorKind::InvalidInput)).
    pub const HEADER: usize = 16;
    /// A buffer that holds any one event: [`HEADER`](Self::HEADER) and
    /// the longest name.
    pub const MIN_BUFFER: usize = Self::HEADER + 256;
}

/// The events of one [`read`]: an iterator over them.
#[derive(Clone, Debug)]
pub struct Records<'a> {
    data: &'a [u8],
}

/// The first event of `data` and its length, or `None` if `data` does not
/// start with a whole one.
fn parse(data: &[u8]) -> Option<(Event<'_>, usize)> {
    let word = |at: usize| -> Option<[u8; 4]> { data.get(at..at + 4)?.try_into().ok() };
    let watch = i32::from_ne_bytes(word(0)?);
    let mask = u32::from_ne_bytes(word(4)?);
    let cookie = u32::from_ne_bytes(word(8)?);
    let len = u32::from_ne_bytes(word(12)?) as usize;
    let end = Event::HEADER.checked_add(len)?;
    let name = data.get(Event::HEADER..end)?;
    // The name ends with at least one NUL, which pads it.
    let name = match len {
        0 => None,
        _ => Some(&name[..name.iter().position(|&b| b == 0)?]),
    };
    let event = Event {
        watch: Watch(watch),
        events: Events(mask),
        cookie,
        name,
    };
    Some((event, end))
}

impl<'a> Iterator for Records<'a> {
    type Item = Event<'a>;

    fn next(&mut self) -> Option<Event<'a>> {
        // Every record was checked when the buffer was read.
        let (event, len) = parse(self.data)?;
        self.data = &self.data[len..];
        Some(event)
    }
}

/// Reads the events the instance has, as many as fit whole in `buf`:
/// `read`, and the records the kernel wrote, checked one by one. Waits for
/// one if there is none, unless the instance was made `nonblocking`.
///
/// # Errors
///
/// Those of [`io::read`](crate::io::read):
/// [`WouldBlock`](crate::ErrorKind::WouldBlock) with nothing to read on an
/// instance that does not wait, and
/// [`InvalidInput`](crate::ErrorKind::InvalidInput) for a buffer too small
/// for the next event ([`Event::MIN_BUFFER`] never is);
/// [`Other`](crate::ErrorKind::Other) for records that are not what the
/// kernel is known to write.
pub fn read<'b, H: AsHandle + ?Sized>(instance: &H, buf: &'b mut [u8]) -> Result<Records<'b>> {
    let read = crate::io::read(instance.as_handle(), buf)?;
    let data = buf.get(..read).ok_or(ErrorKind::Other)?;
    let mut rest = data;
    while !rest.is_empty() {
        let (_, len) = parse(rest).ok_or(ErrorKind::Other)?;
        rest = &rest[len..];
    }
    Ok(Records { data })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records() {
        let mut data = [0u8; 16 + 16 + 16];
        data[0..4].copy_from_slice(&3i32.to_ne_bytes());
        data[4..8].copy_from_slice(&0x4000_0100u32.to_ne_bytes());
        data[12..16].copy_from_slice(&16u32.to_ne_bytes());
        data[16..19].copy_from_slice(b"dir");
        data[32..36].copy_from_slice(&(-1i32).to_ne_bytes());
        data[36..40].copy_from_slice(&0x4000u32.to_ne_bytes());
        let (event, len) = parse(&data).unwrap();
        assert_eq!(len, 32);
        assert_eq!(event.watch, Watch(3));
        assert_eq!(event.events, Events::CREATE | Events::ISDIR);
        assert_eq!(event.name, Some(&b"dir"[..]));
        let (event, len) = parse(&data[32..]).unwrap();
        assert_eq!(
            (len, event.name, event.events),
            (16, None, Events::OVERFLOW)
        );
        // Cut short, or a name with no end.
        assert!(parse(&data[..31]).is_none());
        data[16..32].fill(b'x');
        assert!(parse(&data).is_none());
    }
}
