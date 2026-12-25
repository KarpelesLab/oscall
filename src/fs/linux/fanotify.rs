//! Being told what happens to files, to whole mounts and filesystems, and
//! deciding whether it may: `fanotify` (Linux 2.6.37, most of it later).
//!
//! A *group* ([`init`]) is a handle the kernel queues events on, for what
//! it was given a *mark* of ([`mark`]): a file or a directory (and the
//! entries in it), a mount, a whole filesystem, or a mount namespace
//! (which [`watch_mounts`](super::watch_mounts) does). The handle is read
//! ([`read`]) for the events, and is readable for
//! [`event`](crate::event) when some wait. What each event says depends
//! on how the group was made ([`InitFlags`]):
//!
//! - **By default, an open handle of the file**, the event's
//!   [`file`](Event::file). That takes `CAP_SYS_ADMIN`.
//! - **With [`REPORT_FID`](InitFlags::REPORT_FID) and its kin, a
//!   [`FileHandle`]** of the file, of its directory,
//!   and the name of the entry ([`Info`]), and no open handle: what an
//!   unprivileged group must have (Linux 5.13), with marks of files and
//!   directories alone, and the process of an event hidden but for the
//!   group's own. [`open_by_handle`](super::open_by_handle) opens such a
//!   file, with `CAP_DAC_READ_SEARCH`.
//! - **A permission event** ([`InitFlags::CLASS_CONTENT`],
//!   [`Events::OPEN_PERM`]...) holds the process that opens or reads a
//!   file until the group answers ([`respond`]) whether it may. That takes
//!   `CAP_SYS_ADMIN` in the initial user namespace, and a kernel built
//!   with `CONFIG_FANOTIFY_ACCESS_PERMISSIONS`. A group made with
//!   [`InitFlags::ENABLE_AUDIT`] may have the audit subsystem record an
//!   answer, and the rule it was decided by ([`respond_audited`]).
//!
//! Marks of a mount or a filesystem take `CAP_SYS_ADMIN` in the user
//! namespace of the group and in the one the filesystem (or the mount
//! namespace) belongs to: root of a user namespace marks a `tmpfs` it
//! mounted there.
//!
//! ```no_run
//! # fn main() -> oscall::Result<()> {
//! use oscall::fs::linux::fanotify::{self, Events, Info, InitFlags, MarkFlags, Target};
//!
//! let group = fanotify::init(InitFlags::REPORT_DFID_NAME, fanotify::Access::Read, false)?;
//! let events = Events::CREATE | Events::DELETE | Events::ONDIR;
//! fanotify::mark(&group, Target::Inode, MarkFlags::empty(), events, None, "/tmp")?;
//! let mut buf = [0u8; 4096];
//! for event in fanotify::read(&group, &mut buf)? {
//!     for info in event.info() {
//!         if let Info::DirFidName(fid) = info {
//!             let name = fid.name.unwrap_or_default();
//!             # drop(name);
//!         }
//!     }
//! }
//! # Ok(())
//! # }
//! ```
//!
//! [`inotify`](super::inotify) is the older, smaller way, for files and
//! directories, which any user has.

use core::fmt;

use super::FileHandle;
use crate::{AsHandle, AsPath, BorrowedHandle, Error, ErrorKind, OwnedHandle, Result, sys};

crate::macros::flags! {
    /// How a group is made: the flags of `fanotify_init`, with the values
    /// of the kernel. A group is always close-on-exec.
    pub struct InitFlags: u32 {
        /// A group that is told of the content of files before it is
        /// read, and may answer permission events (`FAN_CLASS_CONTENT`).
        /// The default is a group that is told, and answers nothing
        /// (`FAN_CLASS_NOTIF`).
        const CLASS_CONTENT = 0x0000_0004;
        /// A group that is told before the content of files is there, to
        /// provide it, and may answer permission events
        /// (`FAN_CLASS_PRE_CONTENT`).
        const CLASS_PRE_CONTENT = 0x0000_0008;
        /// No limit on the queue of events (`FAN_UNLIMITED_QUEUE`).
        const UNLIMITED_QUEUE = 0x0000_0010;
        /// No limit on the number of marks (`FAN_UNLIMITED_MARKS`).
        const UNLIMITED_MARKS = 0x0000_0020;
        /// A handle of the process of each event,
        /// [`Event::process`] (`FAN_REPORT_PIDFD`, Linux 5.15).
        const REPORT_PIDFD = 0x0000_0080;
        /// The answers to permission events may have the audit subsystem
        /// record them ([`respond_audited`]) (`FAN_ENABLE_AUDIT`, Linux
        /// 4.15). It takes `CAP_AUDIT_WRITE`, and a kernel built with
        /// `CONFIG_AUDITSYSCALL`.
        const ENABLE_AUDIT = 0x0000_0040;
        /// [`Event::pid`] is the thread that caused the event, and not its
        /// process (`FAN_REPORT_TID`).
        const REPORT_TID = 0x0000_0100;
        /// The handle of the file, [`Info::Fid`], in the place of an open
        /// handle (`FAN_REPORT_FID`, Linux 5.1).
        const REPORT_FID = 0x0000_0200;
        /// The handle of the directory, [`Info::DirFid`]
        /// (`FAN_REPORT_DIR_FID`, Linux 5.9).
        const REPORT_DIR_FID = 0x0000_0400;
        /// With [`REPORT_DIR_FID`](Self::REPORT_DIR_FID), the name of the
        /// entry as well, [`Info::DirFidName`] (`FAN_REPORT_NAME`, Linux
        /// 5.9).
        const REPORT_NAME = 0x0000_0800;
        /// The handle of the entry an event of a directory is about, as
        /// well as the directory's (`FAN_REPORT_TARGET_FID`, Linux 5.17).
        const REPORT_TARGET_FID = 0x0000_1000;
        /// An event whose file could not be opened says why, in
        /// [`Event::file`], rather than nothing (`FAN_REPORT_FD_ERROR`,
        /// Linux 6.13).
        const REPORT_FD_ERROR = 0x0000_2000;
        /// Events of mounts, alone (`FAN_REPORT_MNT`, Linux 6.15): what
        /// [`watch_mounts`](super::watch_mounts) makes.
        const REPORT_MNT = 0x0000_4000;
    }
}

impl InitFlags {
    /// The directory and the name of the entry (`FAN_REPORT_DFID_NAME`).
    pub const REPORT_DFID_NAME: Self = Self(0x0000_0c00);
    /// The directory, the name and the entry
    /// (`FAN_REPORT_DFID_NAME_TARGET`).
    pub const REPORT_DFID_NAME_TARGET: Self = Self(0x0000_1e00);
}

crate::macros::flags! {
    /// What a mark tells of, and what an [`Event`] is: the `FAN_*` bits of
    /// events, with the values of the kernel.
    pub struct Events: u64 {
        /// A file was read (`FAN_ACCESS`).
        const ACCESS = 0x0000_0001;
        /// A file was written (`FAN_MODIFY`).
        const MODIFY = 0x0000_0002;
        /// The metadata of a file changed (`FAN_ATTRIB`, Linux 5.1, with a
        /// file handle).
        const ATTRIB = 0x0000_0004;
        /// A file open for writing was closed (`FAN_CLOSE_WRITE`).
        const CLOSE_WRITE = 0x0000_0008;
        /// A file not open for writing was closed (`FAN_CLOSE_NOWRITE`).
        const CLOSE_NOWRITE = 0x0000_0010;
        /// A file was opened (`FAN_OPEN`).
        const OPEN = 0x0000_0020;
        /// An entry was moved out of a directory (`FAN_MOVED_FROM`, with a
        /// file handle).
        const MOVED_FROM = 0x0000_0040;
        /// An entry was moved into a directory (`FAN_MOVED_TO`, with a
        /// file handle).
        const MOVED_TO = 0x0000_0080;
        /// An entry was created in a directory (`FAN_CREATE`, with a file
        /// handle).
        const CREATE = 0x0000_0100;
        /// An entry was removed from a directory (`FAN_DELETE`, with a
        /// file handle).
        const DELETE = 0x0000_0200;
        /// What is marked was removed (`FAN_DELETE_SELF`, with a file
        /// handle).
        const DELETE_SELF = 0x0000_0400;
        /// What is marked was moved (`FAN_MOVE_SELF`, with a file handle).
        const MOVE_SELF = 0x0000_0800;
        /// A file was opened to be executed (`FAN_OPEN_EXEC`, Linux 5.0).
        const OPEN_EXEC = 0x0000_1000;
        /// Events were lost: the queue was full (`FAN_Q_OVERFLOW`). Never
        /// asked for.
        const OVERFLOW = 0x0000_4000;
        /// The filesystem met an error, [`Info::Error`] (`FAN_FS_ERROR`,
        /// Linux 5.16, a mark of a filesystem).
        const FS_ERROR = 0x0000_8000;
        /// A file is being opened, and waits for an answer
        /// (`FAN_OPEN_PERM`).
        const OPEN_PERM = 0x0001_0000;
        /// A file is being read, and waits for an answer
        /// (`FAN_ACCESS_PERM`).
        const ACCESS_PERM = 0x0002_0000;
        /// A file is being opened to be executed, and waits for an answer
        /// (`FAN_OPEN_EXEC_PERM`, Linux 5.0).
        const OPEN_EXEC_PERM = 0x0004_0000;
        /// The content of a file is about to be accessed, and waits for
        /// the group to provide it, with [`Info::Range`]
        /// (`FAN_PRE_ACCESS`, Linux 6.14,
        /// [`InitFlags::CLASS_PRE_CONTENT`]).
        const PRE_ACCESS = 0x0010_0000;
        /// A mount was attached (`FAN_MNT_ATTACH`, Linux 6.15).
        const MNT_ATTACH = 0x0100_0000;
        /// A mount was detached (`FAN_MNT_DETACH`, Linux 6.15).
        const MNT_DETACH = 0x0200_0000;
        /// The events of the entries of a marked directory as well
        /// (`FAN_EVENT_ON_CHILD`). Asked for only.
        const EVENT_ON_CHILD = 0x0800_0000;
        /// An entry was renamed, with [`Info::OldDirFidName`] and
        /// [`Info::NewDirFidName`] (`FAN_RENAME`, Linux 5.17,
        /// [`InitFlags::REPORT_NAME`]).
        const RENAME = 0x1000_0000;
        /// The events of directories as well (`FAN_ONDIR`); in an event,
        /// that it is about one.
        const ONDIR = 0x4000_0000;
    }
}

impl Events {
    /// A file was closed (`FAN_CLOSE`).
    pub const CLOSE: Self = Self(0x0000_0018);
    /// An entry moved (`FAN_MOVE`).
    pub const MOVE: Self = Self(0x0000_00c0);
}

crate::macros::flags! {
    /// The options of a [`mark`]: the `FAN_MARK_*` flags that are not what
    /// is marked nor what is done, with the values of the kernel.
    pub struct MarkFlags: u32 {
        /// Mark a symbolic link itself, not its target
        /// (`FAN_MARK_DONT_FOLLOW`).
        const DONT_FOLLOW = 0x0000_0004;
        /// Fail if the path is no directory (`FAN_MARK_ONLYDIR`).
        const ONLYDIR = 0x0000_0008;
        /// The events are those to ignore, not to tell
        /// (`FAN_MARK_IGNORED_MASK`): the older form of
        /// [`IGNORE`](Self::IGNORE).
        const IGNORED_MASK = 0x0000_0020;
        /// What is ignored stays ignored after the file is written to
        /// (`FAN_MARK_IGNORED_SURV_MODIFY`).
        const IGNORED_SURV_MODIFY = 0x0000_0040;
        /// The kernel may drop the mark of a file it evicts from its
        /// cache (`FAN_MARK_EVICTABLE`, Linux 5.19, marks of files).
        const EVICTABLE = 0x0000_0200;
        /// The events are those to ignore, for directories too as
        /// [`Events::ONDIR`] and [`Events::EVENT_ON_CHILD`] say
        /// (`FAN_MARK_IGNORE`, Linux 6.0).
        const IGNORE = 0x0000_0400;
    }
}

/// What a mark is of: the `FAN_MARK_*` flags of the kind of object.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Target {
    /// The file or directory itself (`FAN_MARK_INODE`).
    Inode,
    /// The mount the path is on, everything under it
    /// (`FAN_MARK_MOUNT`): events with a file handle are refused.
    Mount,
    /// The filesystem the path is on, all of it, wherever it is mounted
    /// (`FAN_MARK_FILESYSTEM`, Linux 4.20).
    Filesystem,
    /// The mount namespace the path is a handle of
    /// (`FAN_MARK_MNTNS`, Linux 6.15): for [`InitFlags::REPORT_MNT`].
    MountNamespace,
}

impl Target {
    fn bits(self) -> u32 {
        match self {
            Self::Inode => 0,
            Self::Mount => 0x0000_0010,
            Self::Filesystem => 0x0000_0100,
            Self::MountNamespace => 0x0000_0110,
        }
    }
}

/// How the handle of an [`Event::file`] is opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Access {
    /// For reading (`O_RDONLY`).
    Read,
    /// For writing (`O_WRONLY`).
    Write,
    /// For both (`O_RDWR`).
    ReadWrite,
}

/// Makes a group: `fanotify_init`, close-on-exec, its events' handles
/// opened with `access` (and close-on-exec as well). With `nonblocking`,
/// a [`read`] that finds no event fails with
/// [`WouldBlock`](ErrorKind::WouldBlock) rather than wait.
///
/// # Errors
///
/// [`PermissionDenied`](ErrorKind::PermissionDenied) without
/// `CAP_SYS_ADMIN` (in the initial user namespace) for a group that
/// reports no file handle, for a permission class, and for
/// [`UNLIMITED_QUEUE`](InitFlags::UNLIMITED_QUEUE),
/// [`UNLIMITED_MARKS`](InitFlags::UNLIMITED_MARKS),
/// [`REPORT_PIDFD`](InitFlags::REPORT_PIDFD),
/// [`REPORT_TID`](InitFlags::REPORT_TID) and
/// [`REPORT_FD_ERROR`](InitFlags::REPORT_FD_ERROR);
/// [`InvalidInput`](ErrorKind::InvalidInput) for what the kernel does not
/// know or does not combine;
/// [`Unsupported`](ErrorKind::Unsupported) for a kernel built without
/// fanotify.
pub fn init(flags: InitFlags, access: Access, nonblocking: bool) -> Result<OwnedHandle> {
    let (read, write) = match access {
        Access::Read => (true, false),
        Access::Write => (false, true),
        Access::ReadWrite => (true, true),
    };
    let event_flags = sys::fs::notify::event_access(read, write);
    sys::fs::notify::fanotify_init(flags.bits(), nonblocking, event_flags)
}

const FAN_MARK_ADD: u32 = 0x0000_0001;
const FAN_MARK_REMOVE: u32 = 0x0000_0002;
const FAN_MARK_FLUSH: u32 = 0x0000_0080;

/// Marks what `path` names, relative to `dir` (the current directory for
/// `None`), or what it is on (`target`), for `events`: added to those of
/// a mark it has already. `fanotify_mark` with `FAN_MARK_ADD`.
///
/// # Errors
///
/// [`PermissionDenied`](ErrorKind::PermissionDenied) for a mark of a
/// mount or a filesystem without `CAP_SYS_ADMIN` in the user namespace of
/// the group and in the one of the filesystem; for a file the caller may
/// not read;
/// [`InvalidInput`](ErrorKind::InvalidInput) for events the group cannot
/// report (those of directories without a file handle, permission events
/// in a group of the default class, events with a file handle on a mount);
/// `EXDEV` for a file handle group on a filesystem with no identifier, or
/// a subvolume; `ENODEV` for a filesystem that cannot make handles;
/// [`NotFound`](ErrorKind::NotFound) and the others of a lookup.
pub fn mark<H: AsHandle + ?Sized, P: AsPath + ?Sized>(
    group: &H,
    target: Target,
    flags: MarkFlags,
    events: Events,
    dir: Option<BorrowedHandle<'_>>,
    path: &P,
) -> Result<()> {
    let flags = FAN_MARK_ADD | target.bits() | flags.bits();
    let group = group.as_handle();
    sys::fs::notify::fanotify_mark(group, flags, events.bits(), dir, Some(path.as_path_bytes()))
}

/// [`mark`] of what `object` is a handle of, rather than of a path.
pub fn mark_handle<H: AsHandle + ?Sized, O: AsHandle + ?Sized>(
    group: &H,
    target: Target,
    flags: MarkFlags,
    events: Events,
    object: &O,
) -> Result<()> {
    let flags = FAN_MARK_ADD | target.bits() | flags.bits();
    let object = Some(object.as_handle());
    sys::fs::notify::fanotify_mark(group.as_handle(), flags, events.bits(), object, None)
}

/// Takes `events` out of the mark of what `path` names (or is on), which
/// goes when none are left. `fanotify_mark` with `FAN_MARK_REMOVE`.
///
/// # Errors
///
/// `ENOENT` for a mark the group does not have; those of [`mark`].
pub fn unmark<H: AsHandle + ?Sized, P: AsPath + ?Sized>(
    group: &H,
    target: Target,
    flags: MarkFlags,
    events: Events,
    dir: Option<BorrowedHandle<'_>>,
    path: &P,
) -> Result<()> {
    let flags = FAN_MARK_REMOVE | target.bits() | flags.bits();
    let group = group.as_handle();
    sys::fs::notify::fanotify_mark(group, flags, events.bits(), dir, Some(path.as_path_bytes()))
}

/// Removes every mark of the group of the kind `target`.
/// `fanotify_mark` with `FAN_MARK_FLUSH`.
pub fn flush<H: AsHandle + ?Sized>(group: &H, target: Target) -> Result<()> {
    let flags = FAN_MARK_FLUSH | target.bits();
    sys::fs::notify::fanotify_mark(group.as_handle(), flags, 0, None, None)
}

/// The answer to a permission event: what [`respond`] writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Response {
    /// The access may go on (`FAN_ALLOW`).
    Allow,
    /// The access fails, with `EPERM` (`FAN_DENY`).
    Deny,
    /// The access fails, with this error number (`FAN_DENY_ERRNO`, Linux
    /// 6.14): for a group of [`InitFlags::CLASS_PRE_CONTENT`] alone, and
    /// one of `EPERM`, `EIO`, `EBUSY`, `ETXTBSY`, `EAGAIN`, `ENOSPC`,
    /// `EDQUOT`.
    DenyWith(i32),
}

/// Answers the permission event of the file `file`, the
/// [`Event::file`] of the event: the process that waits for it goes on, or
/// fails. A `write` of `struct fanotify_response`.
///
/// The handle is the event's and is closed by whoever owns it, once the
/// answer is written; an event that is never answered holds its process
/// until the group is closed, which allows the rest.
///
/// # Errors
///
/// `ENOENT` for a handle the group has no event of waiting (one answered
/// already); [`InvalidInput`](ErrorKind::InvalidInput) for an error number
/// the kernel does not take, and for a kernel built without
/// `CONFIG_FANOTIFY_ACCESS_PERMISSIONS`.
pub fn respond<H: AsHandle + ?Sized, F: AsHandle + ?Sized>(
    group: &H,
    file: &F,
    response: Response,
) -> Result<()> {
    write_response(group.as_handle(), file.as_handle(), response, None)
}

/// How far the program that answers trusts the process of an event (the
/// subject) or its file (the object), for the record of an answer: the
/// `subj_trust` and `obj_trust` of
/// `struct fanotify_response_info_audit_rule`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Trust {
    /// Not trusted (0).
    No,
    /// Trusted (1).
    Yes,
    /// Not said (2): what the record of an answer without a rule has.
    #[default]
    Unknown,
}

impl Trust {
    const fn bits(self) -> u32 {
        match self {
            Self::No => 0,
            Self::Yes => 1,
            Self::Unknown => 2,
        }
    }
}

/// The rule of the program that answers by which it decided, which the
/// record of the answer holds (`struct fanotify_response_info_audit_rule`,
/// Linux 6.3).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AuditRule {
    /// The number of the rule, the program's own (`fan_info`).
    pub rule: u32,
    /// How far the process of the event is trusted.
    pub subject: Trust,
    /// How far the file of the event is trusted.
    pub object: Trust,
}

impl AuditRule {
    /// A rule from its three parts.
    pub const fn new(rule: u32, subject: Trust, object: Trust) -> Self {
        Self {
            rule,
            subject,
            object,
        }
    }
}

/// As [`respond`], and the audit subsystem records the answer
/// (`FAN_AUDIT`), with the rule it was decided by when there is one
/// (`FAN_INFO`, Linux 6.3). The group must have been made with
/// [`InitFlags::ENABLE_AUDIT`].
///
/// The record is an `AUDIT_FANOTIFY` one of the system call of the process
/// that waited: `resp=` the answer, `fan_type=` 1 with a rule and 0
/// without, `fan_info=` the number of the rule in hexadecimal,
/// `subj_trust=` and `obj_trust=`. It is written when the audit subsystem
/// keeps a context for that call; with audit off, or no rule of the
/// audit subsystem that wants one, the answer is given and nothing is
/// recorded, without an error.
///
/// # Errors
///
/// As [`respond`], and [`InvalidInput`](ErrorKind::InvalidInput) for a
/// group made without [`InitFlags::ENABLE_AUDIT`], and for a rule on a
/// kernel older than 6.3.
pub fn respond_audited<H: AsHandle + ?Sized, F: AsHandle + ?Sized>(
    group: &H,
    file: &F,
    response: Response,
    rule: Option<AuditRule>,
) -> Result<()> {
    write_response(group.as_handle(), file.as_handle(), response, Some(rule))
}

/// The `write` of [`respond`] and [`respond_audited`]: `audit` is `None`
/// for no record, `Some(None)` for one without a rule.
fn write_response(
    group: BorrowedHandle<'_>,
    file: BorrowedHandle<'_>,
    response: Response,
    audit: Option<Option<AuditRule>>,
) -> Result<()> {
    const FAN_ALLOW: u32 = 0x01;
    const FAN_DENY: u32 = 0x02;
    const FAN_AUDIT: u32 = 0x10;
    const FAN_INFO: u32 = 0x20;
    /// `FAN_RESPONSE_INFO_AUDIT_RULE`.
    const INFO_AUDIT_RULE: u8 = 1;
    /// `struct fanotify_response`.
    const RESPONSE_LEN: usize = 8;
    /// `struct fanotify_response_info_audit_rule`, which follows it.
    const RULE_LEN: usize = 16;

    let mut response = match response {
        Response::Allow => FAN_ALLOW,
        Response::Deny => FAN_DENY,
        Response::DenyWith(errno) => {
            let errno = u8::try_from(errno).map_err(|_| ErrorKind::InvalidInput)?;
            FAN_DENY | u32::from(errno) << 24
        }
    };
    let mut record = [0u8; RESPONSE_LEN + RULE_LEN];
    let mut len = RESPONSE_LEN;
    if let Some(rule) = audit {
        response |= FAN_AUDIT;
        if let Some(rule) = rule {
            response |= FAN_INFO;
            let info = &mut record[RESPONSE_LEN..];
            // The header: a type, a pad, and the length of the whole.
            info[0] = INFO_AUDIT_RULE;
            info[2..4].copy_from_slice(&(RULE_LEN as u16).to_ne_bytes());
            info[4..8].copy_from_slice(&rule.rule.to_ne_bytes());
            info[8..12].copy_from_slice(&rule.subject.bits().to_ne_bytes());
            info[12..16].copy_from_slice(&rule.object.bits().to_ne_bytes());
            len += RULE_LEN;
        }
    }
    record[..4].copy_from_slice(&file.as_raw().to_ne_bytes());
    record[4..8].copy_from_slice(&response.to_ne_bytes());
    // The kernel says how much it took: the response, and the rule.
    if crate::io::write(group, &record[..len])? == len {
        Ok(())
    } else {
        Err(ErrorKind::Other.into())
    }
}

/// The size of `struct fanotify_event_metadata`, which starts every
/// event.
const METADATA_LEN: usize = 24;
/// `FANOTIFY_METADATA_VERSION`.
const METADATA_VERSION: u8 = 3;
/// `FAN_NOFD`, `FAN_NOPIDFD`.
const NOFD: i32 = -1;

/// The file handle of an information record, as an event has it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Fid<'a> {
    /// The identifier of the filesystem (`__kernel_fsid_t`), as
    /// `statfs` has it in `f_fsid`.
    pub fsid: [i32; 2],
    /// The type of the handle: how the filesystem encoded it.
    pub handle_type: i32,
    /// The bytes of the handle.
    pub handle: &'a [u8],
    /// The name of the entry, for the records that have one.
    pub name: Option<&'a [u8]>,
}

impl Fid<'_> {
    /// The handle, to keep, or to open with
    /// [`open_by_handle`](super::open_by_handle). Fails with
    /// [`InvalidInput`](ErrorKind::InvalidInput) for a handle longer than
    /// [`FileHandle::MAX`], which no kernel writes.
    pub fn file_handle(&self) -> Result<FileHandle> {
        FileHandle::new(self.handle_type, self.handle)
    }
}

/// A record of information that follows an event: what the group was
/// made to report ([`InitFlags`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Info<'a> {
    /// The file the event is about (`FAN_EVENT_INFO_TYPE_FID`).
    Fid(Fid<'a>),
    /// The directory of the entry the event is about, and the entry's
    /// name (`FAN_EVENT_INFO_TYPE_DFID_NAME`).
    DirFidName(Fid<'a>),
    /// The directory of the entry the event is about
    /// (`FAN_EVENT_INFO_TYPE_DFID`).
    DirFid(Fid<'a>),
    /// An error of a filesystem, [`Events::FS_ERROR`]
    /// (`FAN_EVENT_INFO_TYPE_ERROR`): the error number of the first one,
    /// and how many there were since the event was read last.
    Error {
        /// The error number.
        error: i32,
        /// How many errors.
        count: u32,
    },
    /// What part of the file is accessed, [`Events::PRE_ACCESS`]
    /// (`FAN_EVENT_INFO_TYPE_RANGE`).
    Range {
        /// Where it starts, in bytes.
        offset: u64,
        /// How many bytes.
        count: u64,
    },
    /// The mount an event of mounts is about
    /// (`FAN_EVENT_INFO_TYPE_MNT`).
    Mount(u64),
    /// The directory and the name an entry was renamed from,
    /// [`Events::RENAME`] (`FAN_EVENT_INFO_TYPE_OLD_DFID_NAME`).
    OldDirFidName(Fid<'a>),
    /// The directory and the name an entry was renamed to
    /// (`FAN_EVENT_INFO_TYPE_NEW_DFID_NAME`).
    NewDirFidName(Fid<'a>),
    /// A record of a type oscall does not know, with its header.
    Other {
        /// The type (`info_type`).
        kind: u8,
        /// The whole record.
        data: &'a [u8],
    },
}

/// The records of information of one event: an iterator over them.
#[derive(Clone, Debug)]
pub struct InfoRecords<'a> {
    data: &'a [u8],
}

const INFO_FID: u8 = 1;
const INFO_DFID_NAME: u8 = 2;
const INFO_DFID: u8 = 3;
const INFO_PIDFD: u8 = 4;
const INFO_ERROR: u8 = 5;
const INFO_RANGE: u8 = 6;
const INFO_MNT: u8 = 7;
const INFO_OLD_DFID_NAME: u8 = 10;
const INFO_NEW_DFID_NAME: u8 = 12;

fn word(data: &[u8], at: usize) -> Option<[u8; 4]> {
    data.get(at..at.checked_add(4)?)?.try_into().ok()
}

fn quad(data: &[u8], at: usize) -> Option<u64> {
    let bytes = data.get(at..at.checked_add(8)?)?;
    Some(u64::from_ne_bytes(bytes.try_into().ok()?))
}

/// The first record of `data` and its length, or `None` if `data` does not
/// start with a whole one.
fn info_record(data: &[u8]) -> Option<(u8, &[u8])> {
    let kind = *data.first()?;
    let len = usize::from(u16::from_ne_bytes([*data.get(2)?, *data.get(3)?]));
    if len < 4 {
        return None;
    }
    Some((kind, data.get(..len)?))
}

/// `struct fanotify_event_info_fid`: the header, `fsid` at 4, and `struct
/// file_handle` at 12, then the name if `named`, ended by a NUL and padded
/// to 4 bytes.
fn fid(record: &[u8], named: bool) -> Option<Fid<'_>> {
    let fsid = [
        i32::from_ne_bytes(word(record, 4)?),
        i32::from_ne_bytes(word(record, 8)?),
    ];
    let bytes = u32::from_ne_bytes(word(record, 12)?) as usize;
    let handle_type = i32::from_ne_bytes(word(record, 16)?);
    let end = 20usize.checked_add(bytes)?;
    let handle = record.get(20..end)?;
    let name = if named {
        let rest = record.get(end..)?;
        Some(&rest[..rest.iter().position(|&b| b == 0)?])
    } else {
        None
    };
    Some(Fid {
        fsid,
        handle_type,
        handle,
        name,
    })
}

/// What a record says, or `None` for one that is not what the kernel is
/// known to write. A pidfd is the event's and is not here.
fn info_of(kind: u8, record: &[u8]) -> Option<Info<'_>> {
    Some(match kind {
        INFO_FID => Info::Fid(fid(record, false)?),
        INFO_DFID => Info::DirFid(fid(record, false)?),
        INFO_DFID_NAME => Info::DirFidName(fid(record, true)?),
        INFO_OLD_DFID_NAME => Info::OldDirFidName(fid(record, true)?),
        INFO_NEW_DFID_NAME => Info::NewDirFidName(fid(record, true)?),
        INFO_ERROR => Info::Error {
            error: i32::from_ne_bytes(word(record, 4)?),
            count: u32::from_ne_bytes(word(record, 8)?),
        },
        // A header, 4 bytes of padding, then two `__u64`s: the padding
        // is explicit, and the layout one on every architecture.
        INFO_RANGE => Info::Range {
            offset: quad(record, 8)?,
            count: quad(record, 16)?,
        },
        // A header and a `__u64`, at 8 where it is aligned to 8 and at 4
        // for a kernel of 32-bit x86: the last 8 bytes of the record.
        INFO_MNT => Info::Mount(quad(record, record.len().checked_sub(8)?.max(4))?),
        kind => Info::Other { kind, data: record },
    })
}

impl<'a> Iterator for InfoRecords<'a> {
    type Item = Info<'a>;

    fn next(&mut self) -> Option<Info<'a>> {
        loop {
            // Every record was checked when the buffer was read.
            let (kind, record) = info_record(self.data)?;
            self.data = &self.data[record.len()..];
            if kind != INFO_PIDFD {
                return info_of(kind, record);
            }
        }
    }
}

/// What the kernel wrote of one event: the fixed part of
/// `fanotify_event_metadata` and where its records are.
struct Raw<'a> {
    mask: u64,
    fd: i32,
    pid: i32,
    /// The descriptor of the process (`FAN_EVENT_INFO_TYPE_PIDFD`), if the
    /// event has the record.
    pidfd: Option<i32>,
    info: &'a [u8],
    len: usize,
}

/// The first event of `data`, checked whole, or `None` if `data` does not
/// start with one the kernel is known to write.
fn raw_event(data: &[u8]) -> Option<Raw<'_>> {
    let len = u32::from_ne_bytes(word(data, 0)?) as usize;
    let version = *data.get(4)?;
    let start = usize::from(u16::from_ne_bytes([*data.get(6)?, *data.get(7)?]));
    if version != METADATA_VERSION || start < METADATA_LEN || len < start || len > data.len() {
        return None;
    }
    let mask = quad(data, 8)?;
    let fd = i32::from_ne_bytes(word(data, 16)?);
    let pid = i32::from_ne_bytes(word(data, 20)?);
    let info = &data[start..len];
    let mut pidfd = None;
    let mut rest = info;
    while !rest.is_empty() {
        let (kind, record) = info_record(rest)?;
        if kind == INFO_PIDFD {
            pidfd = Some(i32::from_ne_bytes(word(record, 4)?));
        } else {
            info_of(kind, record)?;
        }
        rest = &rest[record.len()..];
    }
    Some(Raw {
        mask,
        fd,
        pid,
        pidfd,
        info,
        len,
    })
}

/// A descriptor the kernel put in an event, as the event's to own: `None`
/// for none (`FAN_NOFD`), an error for what the kernel says instead.
fn owned(fd: i32) -> Option<Result<OwnedHandle>> {
    match fd {
        NOFD => None,
        // SAFETY: the kernel made the descriptor for this read, which
        // `read` made of a group alone (`is_group`), and it is owned once:
        // the records of a read are given out once, and those that are not
        // are closed.
        0.. => Some(Ok(unsafe { OwnedHandle::from_raw(fd) })),
        // `FAN_EPIDFD` (-2) for a process whose handle could not be made;
        // the negated error number with `FAN_REPORT_FD_ERROR`.
        _ => Some(Err(Error::from_raw_os_error(fd.wrapping_neg()))),
    }
}

/// One event, as [`read`] gives it. It owns the handles the kernel opened
/// for it, which are closed when it is dropped.
#[non_exhaustive]
pub struct Event<'a> {
    /// What happened, and [`ONDIR`](Events::ONDIR) for a directory.
    pub events: Events,
    /// An open handle of the file, for a group that reports no file
    /// handle (`fd`): opened as [`init`] said, and not counted as an access
    /// by the group's marks. `None` for a group that reports file handles,
    /// for an overflow, and for a file that could not be opened; with
    /// [`InitFlags::REPORT_FD_ERROR`], the error for that (but for
    /// `EPERM`, which reads as `FAN_NOFD`, `None`).
    ///
    /// A permission event is answered on this handle ([`respond`]) before
    /// it is closed.
    pub file: Option<Result<OwnedHandle>>,
    /// The process that caused the event (`pid`), in the process
    /// namespace of the reader; its thread with
    /// [`InitFlags::REPORT_TID`]. 0 for a process in no namespace of the
    /// reader's, and for any but the group's own in an unprivileged group.
    pub pid: i32,
    /// A handle of the process, with [`InitFlags::REPORT_PIDFD`]
    /// (`FAN_EVENT_INFO_TYPE_PIDFD`): `None` for a process that is gone
    /// (`FAN_NOPIDFD`), an error when it could not be made (`FAN_EPIDFD`
    /// reads as error number 2).
    pub process: Option<Result<OwnedHandle>>,
    info: InfoRecords<'a>,
}

impl<'a> Event<'a> {
    /// The records of information of the event, but for the handle of the
    /// process, which is [`process`](Self::process).
    pub fn info(&self) -> InfoRecords<'a> {
        self.info.clone()
    }
}

impl fmt::Debug for Event<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Event")
            .field("events", &self.events)
            .field("file", &self.file)
            .field("pid", &self.pid)
            .field("process", &self.process)
            .field("info", &self.info)
            .finish()
    }
}

/// The events of one [`read`]: an iterator over them, which gives each
/// once. Dropped, it closes the handles of the events it did not give.
#[derive(Debug)]
pub struct Records<'a> {
    data: &'a [u8],
}

impl<'a> Iterator for Records<'a> {
    type Item = Event<'a>;

    fn next(&mut self) -> Option<Event<'a>> {
        // Every event was checked when the buffer was read.
        let raw = raw_event(self.data)?;
        self.data = &self.data[raw.len..];
        Some(Event {
            events: Events(raw.mask),
            file: owned(raw.fd),
            pid: raw.pid,
            process: raw.pidfd.and_then(owned),
            info: InfoRecords { data: raw.info },
        })
    }
}

impl Drop for Records<'_> {
    fn drop(&mut self) {
        for event in self.by_ref() {
            drop(event);
        }
    }
}

/// `ANON_INODE_FS_MAGIC`: the filesystem of anonymous inodes, which a
/// group is on, with eventfd, signalfd, inotify and their kin.
const ANON_INODE_FS_MAGIC: u64 = 0x0904_1934;

/// Whether `handle` is a fanotify group, whose reads the kernel writes,
/// and whose records' descriptors may therefore be owned.
///
/// `fanotify_mark` checks that its first argument is a group, `EINVAL`
/// for any other handle, after the arguments it takes alone and before
/// anything of the group's: a removal of `FAN_MODIFY` with no path and
/// no directory then goes on to look for the object, which is no
/// descriptor, `EBADF`. It changes no mark. A group of mount events
/// (`FAN_REPORT_MNT`) refuses an inode mark as `EINVAL`, and is asked
/// for a mark of a mount namespace instead, which kernels before 6.15
/// refuse as `EINVAL` whatever the handle: they have no such group. So
/// the sources of Linux 6.6 and 7.2 have it.
///
/// The filesystem is checked first, so that a filter of system calls
/// that answers `EBADF` for `fanotify_mark` cannot make an ordinary file
/// or a pipe pass: of what is on it, inotify and signalfd are the
/// handles whose reads a program shapes, and they do not answer the
/// call.
fn is_group(handle: BorrowedHandle<'_>) -> bool {
    if sys::fs::handle_fs_type(handle).ok() != Some(ANON_INODE_FS_MAGIC) {
        return false;
    }
    let answers = |flags: u32, mask: u64| {
        let result = sys::fs::notify::fanotify_mark(handle, flags, mask, None, None);
        matches!(result, Err(error) if error.raw_os_error() == sys::errno::EBADF)
    };
    answers(
        FAN_MARK_REMOVE | Target::Inode.bits(),
        Events::MODIFY.bits(),
    ) || answers(
        FAN_MARK_REMOVE | Target::MountNamespace.bits(),
        Events::MNT_ATTACH.bits(),
    )
}

/// The least a [`read`] takes for a buffer, with room for any one event:
/// `fanotify_event_metadata`, three records of a file handle of
/// the longest and a name of the longest (a rename has as many), and one of the
/// process. The kernel refuses a read that has no room for the next
/// event ([`InvalidInput`](ErrorKind::InvalidInput)).
pub const MIN_BUFFER: usize = METADATA_LEN + 3 * (20 + FileHandle::MAX + 256) + 8;

/// Reads the events the group has, as many as fit whole in `buf`: `read`,
/// and the records the kernel wrote, checked one by one. Waits for one if
/// there is none, unless the group was made `nonblocking`.
///
/// The handles the kernel opened for the events are each owned by one
/// [`Event`], and those of events that are not taken from the iterator
/// are closed with it. Records that are not what the kernel is known to
/// write fail the read, and their handles, if they had any, stay open.
///
/// Since the numbers of those handles are read from what the handle
/// gives, `group` is first checked to be a group, which nothing else
/// that can be read is: on the filesystem of anonymous inodes
/// (`fstatfs`), and taken by `fanotify_mark` as one (removing from a mark
/// of no object, which the kernel refuses as `EBADF` for a group and as
/// `EINVAL` for any other handle, before it looks for the object). Two
/// more system calls a read.
///
/// # Errors
///
/// [`InvalidInput`](ErrorKind::InvalidInput) for a handle that is not a
/// fanotify group (and for one where `fanotify_mark` is refused, by a
/// filter of system calls or by an emulator that lacks it, as nothing then
/// tells a group from bytes written to look like events);
/// those of [`io::read`](crate::io::read):
/// [`WouldBlock`](ErrorKind::WouldBlock) with nothing to read on a group
/// that does not wait, and [`InvalidInput`](ErrorKind::InvalidInput) for a
/// buffer too small for the next event ([`MIN_BUFFER`] never is);
/// [`Other`](ErrorKind::Other) for records that are not what the kernel
/// is known to write.
pub fn read<'b, H: AsHandle + ?Sized>(group: &H, buf: &'b mut [u8]) -> Result<Records<'b>> {
    let group = group.as_handle();
    if !is_group(group) {
        return Err(ErrorKind::InvalidInput.into());
    }
    let read = crate::io::read(group, buf)?;
    let data = buf.get(..read).ok_or(ErrorKind::Other)?;
    let mut rest = data;
    while !rest.is_empty() {
        let raw = raw_event(rest).ok_or(ErrorKind::Other)?;
        rest = &rest[raw.len..];
    }
    Ok(Records { data })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(buf: &mut [u8], len: usize, mask: u64, fd: i32, pid: i32) {
        buf[0..4].copy_from_slice(&(len as u32).to_ne_bytes());
        buf[4] = METADATA_VERSION;
        buf[6..8].copy_from_slice(&(METADATA_LEN as u16).to_ne_bytes());
        buf[8..16].copy_from_slice(&mask.to_ne_bytes());
        buf[16..20].copy_from_slice(&fd.to_ne_bytes());
        buf[20..24].copy_from_slice(&pid.to_ne_bytes());
    }

    #[test]
    fn records() {
        // An event with a directory, a name and an error.
        let mut buf = [0u8; 24 + 32 + 12];
        let len = buf.len();
        header(&mut buf, len, 0x100, NOFD, 7);
        let fid = &mut buf[24..56];
        fid[0] = INFO_DFID_NAME;
        fid[2..4].copy_from_slice(&32u16.to_ne_bytes());
        fid[4..8].copy_from_slice(&1i32.to_ne_bytes());
        fid[12..16].copy_from_slice(&8u32.to_ne_bytes());
        fid[16..20].copy_from_slice(&1i32.to_ne_bytes());
        fid[20..28].copy_from_slice(b"handle!!");
        fid[28..30].copy_from_slice(b"ab");
        let error = &mut buf[56..68];
        error[0] = INFO_ERROR;
        error[2..4].copy_from_slice(&12u16.to_ne_bytes());
        error[4..8].copy_from_slice(&5i32.to_ne_bytes());
        error[8..12].copy_from_slice(&2u32.to_ne_bytes());
        let mut records = Records { data: &buf };
        let event = records.next().unwrap();
        assert!(records.next().is_none());
        drop(records);
        assert_eq!(event.events, Events::CREATE);
        assert!(event.file.is_none() && event.process.is_none());
        assert_eq!(event.pid, 7);
        let infos: [Option<Info<'_>>; 3] = {
            let mut info = event.info();
            [info.next(), info.next(), info.next()]
        };
        let Some(Info::DirFidName(fid)) = infos[0] else {
            panic!("{infos:?}");
        };
        assert_eq!(fid.fsid, [1, 0]);
        assert_eq!((fid.handle_type, fid.handle), (1, &b"handle!!"[..]));
        assert_eq!(fid.name, Some(&b"ab"[..]));
        assert_eq!(fid.file_handle().unwrap().as_bytes(), b"handle!!");
        assert_eq!(infos[1], Some(Info::Error { error: 5, count: 2 }));
        assert_eq!(infos[2], None);
        drop(event);

        // Cut short anywhere, or with a handle past its record, it is
        // refused.
        for len in 1..buf.len() {
            assert!(raw_event(&buf[..len]).is_none(), "{len}");
        }
        buf[24 + 12..24 + 16].copy_from_slice(&13u32.to_ne_bytes());
        assert!(raw_event(&buf).is_none());
        // A name with no end.
        buf[24 + 12..24 + 16].copy_from_slice(&8u32.to_ne_bytes());
        buf[24 + 28..24 + 32].copy_from_slice(b"abcd");
        assert!(raw_event(&buf).is_none());
    }

    #[test]
    fn mount_and_range() {
        let mut buf = [0u8; 24 + 16 + 24];
        let len = buf.len();
        header(&mut buf, len, 0x0100_0000, NOFD, 0);
        buf[24] = INFO_MNT;
        buf[26..28].copy_from_slice(&16u16.to_ne_bytes());
        buf[32..40].copy_from_slice(&42u64.to_ne_bytes());
        buf[40] = INFO_RANGE;
        buf[42..44].copy_from_slice(&24u16.to_ne_bytes());
        buf[48..56].copy_from_slice(&3u64.to_ne_bytes());
        buf[56..64].copy_from_slice(&9u64.to_ne_bytes());
        let raw = raw_event(&buf).unwrap();
        let mut info = InfoRecords { data: raw.info };
        assert_eq!(info.next(), Some(Info::Mount(42)));
        assert_eq!(
            info.next(),
            Some(Info::Range {
                offset: 3,
                count: 9
            })
        );
        assert_eq!(info.next(), None);
    }
}
