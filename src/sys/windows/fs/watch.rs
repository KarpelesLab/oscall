//! `fs::Watcher` on Windows: `NtNotifyChangeDirectoryFile` on the
//! directory opened for overlapped operation, and an event of its own.
//!
//! Each read starts one watch into the caller's buffer and does not return
//! before it is complete: cancelled when the timeout passes first, and
//! waited for until the system says so. The memory is the caller's, so
//! nothing is pending between reads; the system notes the changes of the
//! directory meanwhile, from the first watch of the handle on, in a buffer
//! of that watch's size. The first is started and cancelled when the
//! watcher is made, so that changes are noted from then on.
//!
//! The records (`FILE_NOTIFY_INFORMATION`) have names of UTF-16, which
//! become WTF-8 in the same buffer: the system is given the last two
//! thirds of it, and the changes are written from the start. A record is
//! twelve bytes and two for each unit of its name, and its change three
//! and at most three for each unit: what is written never reaches the
//! record after the one being read.

use core::ptr;
use core::time::Duration;

use crate::fs::OpenOptions;
use crate::fs::watch::{ChangeKind, HEADER, put_header, put_rescan};
use crate::path::wide_to_wtf8;
use crate::sys::io::{Overlapped, STATUS_PENDING};
use crate::sys::overlapped::{
    cancel, event_new, failed_to_start, status_error, wait_status, watch,
};
use crate::{AsHandle, BorrowedHandle, ErrorKind, OwnedHandle, Result};

const FILE_NOTIFY_CHANGE_FILE_NAME: u32 = 0x01;
const FILE_NOTIFY_CHANGE_DIR_NAME: u32 = 0x02;
const FILE_NOTIFY_CHANGE_SIZE: u32 = 0x08;
const FILE_NOTIFY_CHANGE_LAST_WRITE: u32 = 0x10;

/// What a watch is told of: names created, removed and renamed, and
/// what is written.
const FILTER: u32 = FILE_NOTIFY_CHANGE_FILE_NAME
    | FILE_NOTIFY_CHANGE_DIR_NAME
    | FILE_NOTIFY_CHANGE_SIZE
    | FILE_NOTIFY_CHANGE_LAST_WRITE;

const STATUS_CANCELLED: i32 = 0xC000_0120u32 as i32;

/// The size of the first watch, which is that of what the system notes
/// between two reads.
const NOTED: usize = 4096;

/// The fixed part of `FILE_NOTIFY_INFORMATION`: the offset of the next
/// record, the action and the length of the name in bytes.
const NOTIFY_HEADER: usize = 12;

/// The longest name of an entry, in UTF-16 units.
const NAME_MAX: usize = 255;

pub(crate) struct Watcher {
    dir: OwnedHandle,
    event: OwnedHandle,
}

impl Watcher {
    pub(crate) fn new(path: &[u8]) -> Result<Self> {
        const OPTIONS: OpenOptions = OpenOptions::new().read(true).directory(true);
        let dir = super::open_with(path, &OPTIONS, super::FILE_FLAG_OVERLAPPED)?;
        let watcher = Self {
            dir,
            event: event_new()?,
        };
        let mut records = [0u32; NOTED / 4];
        // SAFETY: the buffer is aligned as `u32`s and writable for its
        // size, and outlives the watch, which is over when this returns.
        unsafe { watcher.watch(records.as_mut_ptr(), NOTED as u32, Some(Duration::ZERO)) }?;
        Ok(watcher)
    }

    pub(crate) fn handle(&self) -> BorrowedHandle<'_> {
        self.dir.as_handle()
    }

    /// Starts a watch into the `len` bytes at `records` and waits for it at
    /// most `timeout`, then cancels it if it is still in flight: the count
    /// of bytes it wrote, or `None` if it was cancelled. Returns once the
    /// system is done with the buffer.
    ///
    /// # Safety
    ///
    /// `records` must be aligned as a `u32`, writable for `len` bytes and
    /// not otherwise used until this returns.
    unsafe fn watch(
        &self,
        records: *mut u32,
        len: u32,
        timeout: Option<Duration>,
    ) -> Result<Option<usize>> {
        let (dir, event) = (self.dir.as_raw(), self.event.as_raw());
        let mut overlapped = Overlapped::at(0);
        overlapped.internal = STATUS_PENDING as usize;
        overlapped.event = event;
        let overlapped = &raw mut overlapped;
        // SAFETY: the structure and the buffer live until the operation is
        // complete, which is waited for below whatever happens; the event
        // is a manual-reset event, which the call resets.
        let status = unsafe { watch(dir, overlapped, records, len, FILTER, false) };
        if failed_to_start(status) {
            return Err(status_error(status));
        }
        // SAFETY: the structure lives until this returns.
        let block = unsafe { &raw const (*overlapped).internal };
        // SAFETY: as above; the status was pending before the start.
        let status = match unsafe { wait_status(event, block, timeout) } {
            Some(status) => status,
            None => {
                // An error leaves the operation to complete by itself,
                // which is waited for all the same.
                // SAFETY: the handle is open; the pointer is only compared.
                let _ = unsafe { cancel(dir, overlapped) };
                // SAFETY: as above.
                unsafe { wait_status(event, block, None) }.unwrap_or(STATUS_CANCELLED)
            }
        };
        if status == STATUS_CANCELLED {
            return Ok(None);
        }
        if failed_to_start(status) {
            return Err(status_error(status));
        }
        // SAFETY: the operation is complete: the system wrote the count.
        let count = unsafe { ptr::read_volatile(&raw const (*overlapped).internal_high) };
        Ok(Some(count.min(len as usize)))
    }

    pub(crate) fn read(&self, buf: &mut [u8], timeout: Option<Duration>) -> Result<usize> {
        let len = buf.len();
        // The last two thirds, from an address aligned as a `u32`.
        let mut start = len - len / 3 * 2;
        start += buf.as_ptr().wrapping_add(start).align_offset(4);
        let room = (len.saturating_sub(start) & !3).min(u32::MAX as usize & !3);
        if room < NOTIFY_HEADER + 2 * NAME_MAX {
            return Err(ErrorKind::InvalidInput.into());
        }
        // SAFETY: `start` is within the buffer and aligned, `room` bytes
        // follow it, and `buf` is borrowed for the whole call.
        let count = unsafe {
            self.watch(
                buf.as_mut_ptr().add(start).cast::<u32>(),
                room as u32,
                timeout,
            )
        }?;
        match count {
            None => Ok(0),
            // More happened than the system noted.
            Some(0) => Ok(put_rescan(buf, 0)),
            Some(count) => rewrite(buf, start, start + count),
        }
    }
}

/// The `u32` at `at` of `buf`.
fn word(buf: &[u8], at: usize) -> Result<u32> {
    let bytes = buf.get(at..at.wrapping_add(4)).ok_or(ErrorKind::Other)?;
    Ok(u32::from_ne_bytes(
        bytes.try_into().map_err(|_| ErrorKind::Other)?,
    ))
}

/// Rewrites the records between `from` and `end` of `buf` into changes at
/// its start: the length of the changes.
fn rewrite(buf: &mut [u8], mut from: usize, end: usize) -> Result<usize> {
    let mut to = 0;
    let mut name = [0u16; NAME_MAX];
    loop {
        let next = word(buf, from)? as usize;
        let action = word(buf, from + 4)?;
        let bytes = word(buf, from + 8)? as usize;
        let name_start = from + NOTIFY_HEADER;
        let units = bytes / 2;
        if !bytes.is_multiple_of(2) || units > NAME_MAX || name_start + bytes > end {
            return Err(ErrorKind::Other.into());
        }
        let after = match next {
            0 => end,
            next => from
                .checked_add(next)
                .filter(|&after| after <= end)
                .ok_or(ErrorKind::Other)?,
        };
        for (unit, pair) in name
            .iter_mut()
            .zip(buf[name_start..name_start + bytes].as_chunks::<2>().0)
        {
            *unit = u16::from_ne_bytes(*pair);
        }
        let kind = match action {
            1 => Some(ChangeKind::Created),
            2 => Some(ChangeKind::Removed),
            3 => Some(ChangeKind::Modified),
            4 => Some(ChangeKind::RenamedFrom),
            5 => Some(ChangeKind::RenamedTo),
            // What this version does not know of is passed over.
            _ => None,
        };
        if let Some(kind) = kind {
            // The name is copied out: the change may be written over its
            // own record, and never over the next one.
            let out = buf
                .get_mut(to + HEADER..after.max(to + HEADER))
                .ok_or(ErrorKind::Other)?;
            let written = wide_to_wtf8(&name[..units], out).ok_or(ErrorKind::Other)?;
            if written == 0 || !put_header(buf, to, kind, written) {
                return Err(ErrorKind::Other.into());
            }
            to += HEADER + written;
        }
        if next == 0 {
            return Ok(to);
        }
        from = after;
    }
}

#[cfg(all(test, feature = "alloc"))]
mod tests {
    use super::*;
    use crate::fs::Changes;

    fn record(buf: &mut [u8], at: usize, action: u32, name: &str, last: bool) -> usize {
        let units: alloc::vec::Vec<u16> = name.encode_utf16().collect();
        let len = (NOTIFY_HEADER + units.len() * 2).next_multiple_of(4);
        let next = if last { 0 } else { len as u32 };
        buf[at..at + 4].copy_from_slice(&next.to_ne_bytes());
        buf[at + 4..at + 8].copy_from_slice(&action.to_ne_bytes());
        buf[at + 8..at + 12].copy_from_slice(&((units.len() * 2) as u32).to_ne_bytes());
        for (i, unit) in units.iter().enumerate() {
            let at = at + NOTIFY_HEADER + 2 * i;
            buf[at..at + 2].copy_from_slice(&unit.to_ne_bytes());
        }
        at + len
    }

    #[test]
    fn rewritten() {
        // Names that grow by half as WTF-8, as tight as they come.
        let mut buf = [0u8; 1200];
        let start = 400;
        let wide = "\u{4e2d}".repeat(100);
        let mut at = record(&mut buf, start, 4, &wide, false);
        at = record(&mut buf, at, 5, "b", false);
        at = record(&mut buf, at, 9, "unknown", false);
        at = record(&mut buf, at, 1, &wide, true);
        let len = rewrite(&mut buf, start, at).unwrap();
        let changes: alloc::vec::Vec<_> = Changes::of(&buf[..len])
            .map(|change| (change.kind(), change.name().unwrap().to_vec()))
            .collect();
        assert_eq!(
            changes,
            [
                (ChangeKind::RenamedFrom, wide.as_bytes().to_vec()),
                (ChangeKind::RenamedTo, b"b".to_vec()),
                (ChangeKind::Created, wide.as_bytes().to_vec()),
            ]
        );
    }
}
