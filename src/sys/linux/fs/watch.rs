//! `fs::Watcher` on Linux and fullrust: an inotify instance with one watch,
//! of the directory. The records the kernel writes are rewritten in place
//! into those of `fs::watch`, which are never longer.

use core::time::Duration;

use super::notify::{inotify_add_watch, inotify_init};
use crate::event::Interest;
use crate::fs::ChangeKind;
use crate::fs::watch::{HEADER, put_header, put_rescan};
use crate::sys::event::{PollFd, poll};
use crate::{AsHandle, BorrowedHandle, ErrorKind, OwnedHandle, Result};

// <linux/inotify.h>
const IN_MODIFY: u32 = 0x0000_0002;
const IN_MOVED_FROM: u32 = 0x0000_0040;
const IN_MOVED_TO: u32 = 0x0000_0080;
const IN_CREATE: u32 = 0x0000_0100;
const IN_DELETE: u32 = 0x0000_0200;
const IN_DELETE_SELF: u32 = 0x0000_0400;
const IN_MOVE_SELF: u32 = 0x0000_0800;
const IN_UNMOUNT: u32 = 0x0000_2000;
const IN_Q_OVERFLOW: u32 = 0x0000_4000;
const IN_ONLYDIR: u32 = 0x0100_0000;
const IN_EXCL_UNLINK: u32 = 0x0400_0000;

/// What the watch asks for: the entries, and the directory itself.
const MASK: u32 = IN_MODIFY
    | IN_MOVED_FROM
    | IN_MOVED_TO
    | IN_CREATE
    | IN_DELETE
    | IN_DELETE_SELF
    | IN_MOVE_SELF
    | IN_ONLYDIR
    | IN_EXCL_UNLINK;

/// `struct inotify_event` without its name.
const EVENT_HEADER: usize = 16;

pub(crate) struct Watcher {
    instance: OwnedHandle,
}

impl Watcher {
    pub(crate) fn new(path: &[u8]) -> Result<Self> {
        let instance = inotify_init(true)?;
        inotify_add_watch(instance.as_handle(), path, MASK)?;
        Ok(Self { instance })
    }

    pub(crate) fn handle(&self) -> BorrowedHandle<'_> {
        self.instance.as_handle()
    }

    pub(crate) fn read(&self, buf: &mut [u8], timeout: Option<Duration>) -> Result<usize> {
        if timeout != Some(Duration::ZERO) {
            let mut fds = [PollFd::new(self.instance.as_raw(), Interest::READABLE)];
            if poll(&mut fds, timeout)? == 0 {
                return Ok(0);
            }
        }
        let len = match crate::io::read(self.instance.as_handle(), buf) {
            Ok(len) => len.min(buf.len()),
            Err(error) if error.kind() == ErrorKind::WouldBlock => return Ok(0),
            Err(error) => return Err(error),
        };
        rewrite(buf, len)
    }
}

/// Rewrites the `len` bytes of inotify records at the start of `buf` into
/// changes, in place: the length of the changes.
fn rewrite(buf: &mut [u8], len: usize) -> Result<usize> {
    let (mut from, mut to) = (0, 0);
    while from < len {
        let word = |at: usize| -> Result<u32> {
            let bytes = buf.get(from + at..from + at + 4).ok_or(ErrorKind::Other)?;
            Ok(u32::from_ne_bytes(
                bytes.try_into().map_err(|_| ErrorKind::Other)?,
            ))
        };
        let mask = word(4)?;
        let name_len = word(12)? as usize;
        let name_start = from + EVENT_HEADER;
        let end = name_start
            .checked_add(name_len)
            .filter(|&end| end <= len)
            .ok_or(ErrorKind::Other)?;
        // The name ends with at least one NUL, which pads it.
        let name = match name_len {
            0 => 0,
            _ => buf[name_start..end]
                .iter()
                .position(|&b| b == 0)
                .ok_or(ErrorKind::Other)?,
        };
        let kind = if mask & (IN_Q_OVERFLOW | IN_DELETE_SELF | IN_MOVE_SELF | IN_UNMOUNT) != 0 {
            Some(ChangeKind::Rescan)
        } else if mask & IN_CREATE != 0 {
            Some(ChangeKind::Created)
        } else if mask & IN_DELETE != 0 {
            Some(ChangeKind::Removed)
        } else if mask & IN_MOVED_FROM != 0 {
            Some(ChangeKind::RenamedFrom)
        } else if mask & IN_MOVED_TO != 0 {
            Some(ChangeKind::RenamedTo)
        } else if mask & IN_MODIFY != 0 {
            Some(ChangeKind::Modified)
        } else {
            // `IN_IGNORED`, which follows the end of the directory.
            None
        };
        match kind {
            // An entry has a name; one without is not what the kernel
            // writes, and is taken as a change of the whole directory.
            Some(kind) if kind != ChangeKind::Rescan && name > 0 => {
                // A change is at least 13 bytes shorter than its record:
                // it fits where the record was.
                if !put_header(buf, to, kind, name) {
                    return Err(ErrorKind::Other.into());
                }
                buf.copy_within(name_start..name_start + name, to + HEADER);
                to += HEADER + name;
            }
            Some(_) => to += put_rescan(buf, to),
            None => {}
        }
        from = end;
    }
    Ok(to)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::Changes;

    fn record(buf: &mut [u8], at: usize, mask: u32, name: &[u8]) -> usize {
        let len = if name.is_empty() {
            0
        } else {
            (name.len() + 16) & !15
        };
        buf[at..at + 4].copy_from_slice(&1i32.to_ne_bytes());
        buf[at + 4..at + 8].copy_from_slice(&mask.to_ne_bytes());
        buf[at + 12..at + 16].copy_from_slice(&(len as u32).to_ne_bytes());
        buf[at + 16..at + 16 + len].fill(0);
        buf[at + 16..at + 16 + name.len()].copy_from_slice(name);
        at + 16 + len
    }

    #[test]
    fn rewritten() {
        let mut buf = [0u8; 256];
        let mut at = record(&mut buf, 0, IN_CREATE | 0x4000_0000, b"dir");
        at = record(&mut buf, at, IN_MOVED_FROM, b"a-longer-name.txt");
        at = record(&mut buf, at, 0x8000, b"");
        at = record(&mut buf, at, IN_Q_OVERFLOW, b"");
        let len = rewrite(&mut buf, at).unwrap();
        let mut changes = Changes::of(&buf[..len]);
        let change = changes.next().unwrap();
        assert_eq!(
            (change.kind(), change.name()),
            (ChangeKind::Created, Some(&b"dir"[..]))
        );
        let change = changes.next().unwrap();
        assert_eq!(
            (change.kind(), change.name()),
            (ChangeKind::RenamedFrom, Some(&b"a-longer-name.txt"[..]))
        );
        let change = changes.next().unwrap();
        assert_eq!((change.kind(), change.name()), (ChangeKind::Rescan, None));
        assert!(changes.next().is_none());
        // Cut short.
        let at = record(&mut buf, 0, IN_CREATE, b"name");
        assert!(rewrite(&mut buf, at - 1).is_err());
    }
}
