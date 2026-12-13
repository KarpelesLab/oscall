//! User and group lookup through libSystem's reentrant interfaces.

use core::ffi::{CStr, c_char, c_int};
use core::ptr;

use crate::path::with_cstr;
use crate::process::unix::accounts::{Group, Key, User};
use crate::{Error, ErrorKind, Result};

use super::cvt;

// Darwin <pwd.h> and <grp.h>. Both supported ABIs have 64-bit time_t.
#[repr(C)]
#[derive(Default)]
struct Passwd {
    name: *mut c_char,
    passwd: *mut c_char,
    uid: u32,
    gid: u32,
    change: i64,
    class: *mut c_char,
    gecos: *mut c_char,
    dir: *mut c_char,
    shell: *mut c_char,
    expire: i64,
}

#[repr(C)]
#[derive(Default)]
struct GroupEntry {
    name: *mut c_char,
    passwd: *mut c_char,
    gid: u32,
    mem: *mut *mut c_char,
}

const _: () = {
    assert!(size_of::<Passwd>() == 72);
    assert!(core::mem::offset_of!(Passwd, gecos) == 40);
    assert!(size_of::<GroupEntry>() == 32);
    assert!(core::mem::offset_of!(GroupEntry, mem) == 24);
};

unsafe extern "C" {
    fn getuid() -> u32;
    fn geteuid() -> u32;
    fn getgid() -> u32;
    fn getegid() -> u32;
    fn getgroups(n: c_int, ids: *mut u32) -> c_int;
    fn getgrouplist(name: *const c_char, primary: c_int, ids: *mut c_int, n: *mut c_int) -> c_int;
    fn getpwnam_r(
        name: *const c_char,
        entry: *mut Passwd,
        buf: *mut c_char,
        len: usize,
        result: *mut *mut Passwd,
    ) -> c_int;
    fn getpwuid_r(
        uid: u32,
        entry: *mut Passwd,
        buf: *mut c_char,
        len: usize,
        result: *mut *mut Passwd,
    ) -> c_int;
    fn getgrnam_r(
        name: *const c_char,
        entry: *mut GroupEntry,
        buf: *mut c_char,
        len: usize,
        result: *mut *mut GroupEntry,
    ) -> c_int;
    fn getgrgid_r(
        gid: u32,
        entry: *mut GroupEntry,
        buf: *mut c_char,
        len: usize,
        result: *mut *mut GroupEntry,
    ) -> c_int;
}

/// Real user ID of the caller (`getuid`).
pub fn user_id() -> u32 {
    // SAFETY: no arguments or preconditions.
    unsafe { getuid() }
}

/// Effective user ID of the caller (`geteuid`).
pub fn effective_user_id() -> u32 {
    // SAFETY: no arguments or preconditions.
    unsafe { geteuid() }
}

/// Real group ID of the caller (`getgid`).
pub fn group_id() -> u32 {
    // SAFETY: no arguments or preconditions.
    unsafe { getgid() }
}

/// Effective group ID of the caller (`getegid`).
pub fn effective_group_id() -> u32 {
    // SAFETY: no arguments or preconditions.
    unsafe { getegid() }
}

/// Writes the caller's supplementary group IDs and returns their count
/// (`getgroups`). An empty buffer queries the count. A nonempty buffer
/// that cannot fit the list gives [`ErrorKind::InvalidInput`].
pub fn groups(ids: &mut [u32]) -> Result<usize> {
    let n = ids.len().min(c_int::MAX as usize) as c_int;
    // SAFETY: room for n gid_t values. A count query writes nothing.
    cvt(unsafe { getgroups(n, ids.as_mut_ptr()) }).map(|n| n as usize)
}

pub(crate) fn groups_for(name: &[u8], primary: u32, ids: &mut [u32]) -> Result<usize> {
    with_cstr(name, |name| {
        // libSystem asks the directory service for up to n + 1 IDs.
        let capacity = ids.len().min((c_int::MAX - 1) as usize) as c_int;
        let mut n = capacity;
        // SAFETY: a terminated name and space for n 32-bit group IDs.
        // Darwin's getgrouplist uses int for each gid_t.
        let rc = unsafe {
            getgrouplist(
                name.as_ptr(),
                primary as c_int,
                ids.as_mut_ptr().cast(),
                &raw mut n,
            )
        };
        // getgrouplist_internal starts with primary and appends distinct
        // GIDs only. Its sole error is a full array, with n set to the
        // number written. Do not retry an unexpected failure.
        match rc {
            0 if (1..=capacity).contains(&n) => Ok(n as usize),
            -1 if n == capacity && capacity < c_int::MAX - 1 => {
                Err(ErrorKind::BufferTooSmall.into())
            }
            _ => Err(ErrorKind::Other.into()),
        }
    })
}

// The _r functions return an errno directly and set a null result on a miss.
fn check<T>(status: c_int, result: *mut T) -> Result<()> {
    if status != 0 {
        return Err(Error::from_raw_os_error(status));
    }
    if result.is_null() {
        return Err(ErrorKind::NotFound.into());
    }
    Ok(())
}

// Recover borrowed strings from the supplied storage, never following
// a pointer beyond that storage or assuming the contents are UTF-8.
fn field(buf: &[u8], addr: usize) -> Result<&[u8]> {
    if addr == 0 {
        return Ok(&[]);
    }
    let start = addr
        .checked_sub(buf.as_ptr().addr())
        .ok_or(ErrorKind::Other)?;
    let bytes = buf.get(start..).ok_or(ErrorKind::Other)?;
    CStr::from_bytes_until_nul(bytes)
        .map(CStr::to_bytes)
        .map_err(|_| ErrorKind::Other.into())
}

fn clear_password(buf: &mut [u8], passwd: *mut c_char) -> Result<()> {
    if !passwd.is_null() {
        let len = field(buf, passwd.addr())?.len();
        let start = passwd.addr() - buf.as_ptr().addr();
        buf[start..start + len].fill(0);
    }
    Ok(())
}

pub(crate) fn user<'a>(key: Key<'_>, buf: &'a mut [u8]) -> Result<User<'a>> {
    let mut pw = Passwd::default();
    let mut result = ptr::null_mut();
    let bytes = buf.as_mut_ptr().cast();
    let len = buf.len();
    let status = match key {
        Key::Name(name) => with_cstr(name, |name| {
            // SAFETY: terminated name, valid out pointers, len writable bytes.
            Ok(unsafe { getpwnam_r(name.as_ptr(), &raw mut pw, bytes, len, &raw mut result) })
        })?,
        // SAFETY: valid out pointers and len writable bytes.
        Key::Id(uid) => unsafe { getpwuid_r(uid, &raw mut pw, bytes, len, &raw mut result) },
    };
    check(status, result)?;
    clear_password(buf, pw.passwd)?;
    Ok(User {
        name: field(buf, pw.name.addr())?,
        uid: pw.uid,
        gid: pw.gid,
        gecos: field(buf, pw.gecos.addr())?,
        home: field(buf, pw.dir.addr())?,
        shell: field(buf, pw.shell.addr())?,
    })
}

// Darwin's copy_group_r packs consecutive strings after a possibly
// unaligned, null-terminated pointer table. Read addresses as bytes
// and verify that the strings are adjacent before borrowing them.
fn members(buf: &[u8], mem: *mut *mut c_char) -> Result<&[u8]> {
    if mem.is_null() {
        return Ok(&[]);
    }
    let base = buf.as_ptr().addr();
    let offset = mem.addr().checked_sub(base).ok_or(ErrorKind::Other)?;
    let mut table = buf.get(offset..).ok_or(ErrorKind::Other)?;
    let mut first = None;
    let mut after = 0;
    loop {
        let (word, rest) = table.split_first_chunk().ok_or(ErrorKind::Other)?;
        let addr = usize::from_ne_bytes(*word);
        if addr == 0 {
            break;
        }
        let start = addr.checked_sub(base).ok_or(ErrorKind::Other)?;
        if first.is_some() && start != after {
            return Err(ErrorKind::Other.into());
        }
        first.get_or_insert(start);
        after = start + field(buf, addr)?.len() + 1;
        table = rest;
    }
    Ok(first.map_or(&[][..], |start| &buf[start..after - 1]))
}

pub(crate) fn group<'a>(key: Key<'_>, buf: &'a mut [u8]) -> Result<Group<'a>> {
    let mut gr = GroupEntry::default();
    let mut result = ptr::null_mut();
    let bytes = buf.as_mut_ptr().cast();
    let len = buf.len();
    let status = match key {
        Key::Name(name) => with_cstr(name, |name| {
            // SAFETY: terminated name, valid out pointers, len writable bytes.
            Ok(unsafe { getgrnam_r(name.as_ptr(), &raw mut gr, bytes, len, &raw mut result) })
        })?,
        // SAFETY: valid out pointers and len writable bytes.
        Key::Id(gid) => unsafe { getgrgid_r(gid, &raw mut gr, bytes, len, &raw mut result) },
    };
    check(status, result)?;
    clear_password(buf, gr.passwd)?;
    Ok(Group {
        name: field(buf, gr.name.addr())?,
        gid: gr.gid,
        names: members(buf, gr.mem)?,
    })
}
