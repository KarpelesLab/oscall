//! Unix user and group databases.
//!
//! [`user_by_name`] and [`user_by_id`] look up users. [`group_by_name`]
//! and [`group_by_id`] do the same for groups. The returned records
//! borrow the caller's buffer. Retry with more room on
//! [`BufferTooSmall`](ErrorKind::BufferTooSmall). Names and paths are
//! byte strings in the system's encoding.
//!
//! Linux and fullrust read `/etc/passwd` and `/etc/group` directly.
//! They do not load libc's NSS modules. macOS uses the system's reentrant
//! `getpw*_r` and `getgr*_r` calls. For system users, macOS may consult
//! local files first for a UID lookup and directory services for a name
//! lookup. Fields such as the login shell can differ for the same UID.
//! Without `alloc`, macOS accepts names of up to 511 bytes.
//! [`Users`] and [`Groups`] always enumerate local files, including
//! on macOS. The records expose no password fields.
//!
//! A process can have an ID with no database entry. Its current group
//! membership ([`groups`]) can differ from the groups listed for a
//! login ([`groups_for`]).
//!
//! ```no_run
//! # fn main() -> oscall::Result<()> {
//! use oscall::process::unix::accounts;
//!
//! let mut buf = [0; 4096];
//! let user = accounts::user_by_id(accounts::effective_user_id(), &mut buf)?;
//! let mut ids = [0; 128];
//! let count = accounts::groups_for(user.name, user.gid, &mut ids)?;
//! assert_eq!(ids[..count].first(), Some(&user.gid));
//! # Ok(())
//! # }
//! ```

mod local;

use crate::{ErrorKind, Result};

pub use local::{Groups, Users};

#[cfg(not(target_os = "macos"))]
pub use crate::process::linux::{effective_group_id, effective_user_id, group_id, groups, user_id};
#[cfg(target_os = "macos")]
pub use crate::sys::accounts::{effective_group_id, effective_user_id, group_id, groups, user_id};

#[cfg(target_os = "macos")]
use crate::sys::accounts as database;
#[cfg(not(target_os = "macos"))]
use local as database;

/// A user record. All byte strings exclude any terminating NUL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct User<'a> {
    /// Login name.
    pub name: &'a [u8],
    /// User ID.
    pub uid: u32,
    /// Primary group ID.
    pub gid: u32,
    /// The GECOS field, often the full name and contact information.
    pub gecos: &'a [u8],
    /// Home directory.
    pub home: &'a [u8],
    /// Login shell, possibly empty.
    pub shell: &'a [u8],
}

/// A group record. See [`members`](Self::members) for the user names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Group<'a> {
    /// Group name.
    pub name: &'a [u8],
    /// Group ID.
    pub gid: u32,
    /// Names separated by NUL, without a final NUL.
    pub(crate) names: &'a [u8],
}

impl<'a> Group<'a> {
    /// The login names explicitly listed in the group. A user whose
    /// primary group this is need not appear here.
    pub fn members(&self) -> impl Iterator<Item = &'a [u8]> + Clone + use<'a> {
        self.names.split(|&b| b == 0).filter(|s| !s.is_empty())
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Key<'a> {
    Id(u32),
    Name(&'a [u8]),
}

fn check_name(name: &[u8]) -> Result<()> {
    if name.is_empty() || name.iter().any(|b| matches!(b, 0 | b':' | b'\n' | b'\r')) {
        return Err(ErrorKind::InvalidInput.into());
    }
    Ok(())
}

/// Looks up a login name (`getpwnam_r`). An empty name or one containing
/// NUL, a colon or a line break fails with [`ErrorKind::InvalidInput`].
/// A missing user gives [`ErrorKind::NotFound`].
pub fn user_by_name(name: impl AsRef<[u8]>, buf: &mut [u8]) -> Result<User<'_>> {
    let name = name.as_ref();
    check_name(name)?;
    database::user(Key::Name(name), buf)
}

/// Looks up a user by ID (`getpwuid_r`). A missing user gives
/// [`ErrorKind::NotFound`].
pub fn user_by_id(uid: u32, buf: &mut [u8]) -> Result<User<'_>> {
    database::user(Key::Id(uid), buf)
}

/// Looks up a group name (`getgrnam_r`). The same name restrictions as
/// for [`user_by_name`] apply. A missing group gives [`ErrorKind::NotFound`].
pub fn group_by_name(name: impl AsRef<[u8]>, buf: &mut [u8]) -> Result<Group<'_>> {
    let name = name.as_ref();
    check_name(name)?;
    database::group(Key::Name(name), buf)
}

/// Looks up a group by ID (`getgrgid_r`). A missing group gives
/// [`ErrorKind::NotFound`].
pub fn group_by_id(gid: u32, buf: &mut [u8]) -> Result<Group<'_>> {
    database::group(Key::Id(gid), buf)
}

/// Writes the group IDs for a login name and returns their count
/// (`getgrouplist`). The first entry is always `primary`, typically
/// [`User::gid`], even if the user has no database entry. Repeated IDs
/// are omitted. Linux and fullrust check explicit membership in
/// `/etc/group`. macOS uses the directory service.
///
/// Fails with [`ErrorKind::BufferTooSmall`] if `ids` cannot hold the
/// whole list, including when it is empty.
pub fn groups_for(name: impl AsRef<[u8]>, primary: u32, ids: &mut [u32]) -> Result<usize> {
    let name = name.as_ref();
    check_name(name)?;
    if ids.is_empty() {
        return Err(ErrorKind::BufferTooSmall.into());
    }
    database::groups_for(name, primary, ids)
}

#[cfg(all(feature = "alloc", not(target_os = "macos")))]
pub use crate::process::linux::groups_vec;

/// The supplementary group IDs of the caller, as returned by [`groups`].
#[cfg(all(feature = "alloc", target_os = "macos"))]
pub fn groups_vec() -> Result<alloc::vec::Vec<u32>> {
    let mut ids = alloc::vec::Vec::new();
    loop {
        let count = groups(&mut [])?;
        if count == 0 {
            return Ok(alloc::vec::Vec::new());
        }
        ids.clear();
        ids.try_reserve_exact(count)
            .map_err(|_| ErrorKind::OutOfMemory)?;
        ids.resize(count, 0);
        match groups(&mut ids) {
            Ok(n) => {
                ids.truncate(n);
                return Ok(ids);
            }
            Err(e) if e.kind() == ErrorKind::InvalidInput && groups(&mut [])? > count => {}
            Err(e) => return Err(e),
        }
    }
}

/// As [`groups_for`], with a vector large enough for the whole list.
#[cfg(feature = "alloc")]
pub fn groups_for_vec(name: impl AsRef<[u8]>, primary: u32) -> Result<alloc::vec::Vec<u32>> {
    let name = name.as_ref();
    check_name(name)?;
    let mut ids = alloc::vec::Vec::new();
    let mut count = 16usize;
    loop {
        ids.try_reserve_exact(count - ids.len())
            .map_err(|_| ErrorKind::OutOfMemory)?;
        ids.resize(count, 0);
        match database::groups_for(name, primary, &mut ids) {
            Ok(n) => {
                ids.truncate(n);
                return Ok(ids);
            }
            Err(error) if error.kind() == ErrorKind::BufferTooSmall => {
                count = count.checked_mul(2).ok_or(ErrorKind::OutOfMemory)?;
            }
            Err(error) => return Err(error),
        }
    }
}
