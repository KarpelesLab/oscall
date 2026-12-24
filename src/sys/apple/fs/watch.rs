//! `fs::Watcher` on macOS: a kqueue of its own, with one `EVFILT_VNODE`
//! filter, on the directory opened with `O_EVTONLY` (which does not keep
//! its volume from being unmounted).
//!
//! The constants and `struct kevent` are those of `<sys/event.h>`, as in
//! `sys::event`, declared again here so that the two stay apart.

use core::ffi::{c_int, c_long};
use core::ptr;
use core::time::Duration;

use crate::fs::OpenOptions;
use crate::fs::watch::put_rescan;
use crate::sys::io::fcntl;
use crate::sys::{cvt, last_error};
use crate::{AsHandle, BorrowedHandle, Error, OwnedHandle, Result};

/// `O_EVTONLY`: the descriptor is for events only.
const O_EVTONLY: i32 = 0x8000;

const EVFILT_VNODE: i16 = -4;
const EV_ADD: u16 = 0x0001;
const EV_CLEAR: u16 = 0x0020;
const EV_ERROR: u16 = 0x4000;

const NOTE_DELETE: u32 = 0x0000_0001;
const NOTE_WRITE: u32 = 0x0000_0002;
const NOTE_EXTEND: u32 = 0x0000_0004;
const NOTE_LINK: u32 = 0x0000_0010;
const NOTE_RENAME: u32 = 0x0000_0020;
const NOTE_REVOKE: u32 = 0x0000_0040;

/// What the filter is told of: entries added, removed or renamed
/// (`NOTE_WRITE`, and `NOTE_LINK` for a subdirectory), and the directory
/// itself removed, renamed or unmounted.
const FFLAGS: u32 = NOTE_DELETE | NOTE_WRITE | NOTE_EXTEND | NOTE_LINK | NOTE_RENAME | NOTE_REVOKE;

const F_SETFD: c_int = 2;
const FD_CLOEXEC: c_int = 1;

/// The longest timeout given to the kernel: a longer one is no timeout.
const MAX_WAIT_SECS: u64 = u32::MAX as u64;

/// `struct kevent`.
#[repr(C)]
#[derive(Clone, Copy)]
struct RawEvent {
    ident: usize,
    filter: i16,
    flags: u16,
    fflags: u32,
    data: isize,
    udata: usize,
}

const _: () = assert!(size_of::<RawEvent>() == 32);

/// `struct timespec`.
#[repr(C)]
struct Timespec {
    sec: i64,
    nsec: c_long,
}

unsafe extern "C" {
    fn kqueue() -> c_int;
    fn kevent(
        kq: c_int,
        changes: *const RawEvent,
        change_count: c_int,
        events: *mut RawEvent,
        event_count: c_int,
        timeout: *const Timespec,
    ) -> c_int;
}

const EMPTY: RawEvent = RawEvent {
    ident: 0,
    filter: 0,
    flags: 0,
    fflags: 0,
    data: 0,
    udata: 0,
};

pub(crate) struct Watcher {
    queue: OwnedHandle,
    /// Held open for the filter, which is removed when it is closed.
    _dir: OwnedHandle,
}

impl Watcher {
    pub(crate) fn new(path: &[u8]) -> Result<Self> {
        let mut options = OpenOptions::new().read(true).directory(true);
        options.custom_flags = O_EVTONLY;
        let dir = super::open(path, &options)?;
        // SAFETY: no memory is involved.
        let queue = cvt(unsafe { kqueue() })?;
        // SAFETY: the descriptor was just created, for us.
        let queue = unsafe { OwnedHandle::from_raw(queue) };
        // A kqueue is not inherited by a child that is forked, but would be
        // by a program that is executed.
        // SAFETY: no memory is involved; the argument is an `int`.
        cvt(unsafe { fcntl(queue.as_raw(), F_SETFD, FD_CLOEXEC) })?;
        let change = RawEvent {
            ident: dir.as_raw() as usize,
            filter: EVFILT_VNODE,
            flags: EV_ADD | EV_CLEAR,
            fflags: FFLAGS,
            ..EMPTY
        };
        // SAFETY: one change is read; no event is written, and a failed
        // change fails the call.
        cvt(unsafe { kevent(queue.as_raw(), &change, 1, ptr::null_mut(), 0, ptr::null()) })?;
        Ok(Self { queue, _dir: dir })
    }

    pub(crate) fn handle(&self) -> BorrowedHandle<'_> {
        self.queue.as_handle()
    }

    pub(crate) fn read(&self, buf: &mut [u8], timeout: Option<Duration>) -> Result<usize> {
        let timeout = timeout
            .filter(|timeout| timeout.as_secs() <= MAX_WAIT_SECS)
            .map(|timeout| Timespec {
                sec: timeout.as_secs() as i64,
                nsec: timeout.subsec_nanos() as c_long,
            });
        let timeout = timeout.as_ref().map_or(ptr::null(), ptr::from_ref);
        // The one filter has one event, which `EV_CLEAR` empties as it is
        // taken: two are room for an error besides.
        let mut events = [EMPTY; 2];
        // SAFETY: the kernel writes at most two events, and reads the
        // timeout if there is one.
        let count = unsafe {
            kevent(
                self.queue.as_raw(),
                ptr::null(),
                0,
                events.as_mut_ptr(),
                events.len() as c_int,
                timeout,
            )
        };
        if count < 0 {
            return Err(last_error());
        }
        let mut len = 0;
        for event in events.iter().take(count as usize) {
            if event.flags & EV_ERROR != 0 {
                return Err(Error::from_raw_os_error(event.data as i32));
            }
            if event.filter == EVFILT_VNODE && event.fflags != 0 && len == 0 {
                len = put_rescan(buf, 0);
            }
        }
        Ok(len)
    }
}
