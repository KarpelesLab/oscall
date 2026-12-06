//! What only Linux has: mounting filesystems, and changing the root
//! directory. With the namespaces of
//! [`process::linux`](crate::process::linux), this is what the root of a
//! container is built from. And handles of a path alone, and files without
//! a name ([`OpenOptionsExt`]).
//!
//! # Mounts
//!
//! A mount attaches a filesystem, or a directory tree that is already
//! attached somewhere, to a directory: the *mount point*. The functions
//! here are the uses of the one `mount` system call:
//!
//! - [`mount`] attaches a filesystem by the name of its type: `proc`,
//!   `sysfs`, `tmpfs`, `devpts`, `cgroup2`, or one that is on a device
//!   (`ext4`...).
//! - [`bind`] attaches a tree that is already visible at another place.
//! - [`remount`] changes the flags and options of a mounted filesystem,
//!   [`remount_bind`] those of one mount point: read-only, for one.
//! - [`set_propagation`] says whether what is mounted under a mount point
//!   later shows in its copies in other namespaces, and the reverse.
//! - [`move_mount`] moves a mount point.
//!
//! [`unmount`] detaches, [`pivot_root`] and [`chroot`] change what `/` is.
//!
//! # Mounts as handles
//!
//! Linux 5.2 has a second set of calls, which do the same in steps, on
//! handles instead of paths, and a few things the first set cannot:
//!
//! - [`fsopen`] starts the configuration of a filesystem of a type,
//!   [`fsconfig`] gives it its options one at a time and then creates it,
//!   and [`fsmount`] makes a mount of it that is attached nowhere yet.
//!   Each option is refused or accepted by itself, and the handle can be
//!   read for what the filesystem had to say about one it refused.
//! - [`open_tree`] opens a mount point as a handle, or, with
//!   [`OpenTreeFlags::CLONE`], makes a detached copy of the tree there:
//!   what [`bind`] does, without attaching it.
//! - [`move_mount_at`] attaches a detached mount to a directory, or moves
//!   an attached one.
//! - [`mount_setattr`] (Linux 5.12) changes the settings of a mount point,
//!   and of every mount point under it in one call that changes all or
//!   none: a tree made read-only *recursively*, which [`remount_bind`]
//!   cannot do. It also gives a detached mount a map of identifiers
//!   ([`MountSetAttr::id_map`]): the files of the tree then show, through
//!   that mount alone, as owned by other users.
//! - [`fspick`] opens the filesystem mounted somewhere for
//!   reconfiguration: what [`remount`] does, one option at a time.
//!
//! A detached mount is a handle like another: the files under it are
//! reached with the functions of [`fs`](crate::fs) that take a directory
//! handle ([`open_at`](crate::fs::open_at)...), before it shows anywhere,
//! and it goes away with its last handle if it was never attached.
//!
//! These calls need the same capability as the others. An emulator may
//! lack them, or some of them
//! ([`Unsupported`](crate::ErrorKind::Unsupported): measured with
//! qemu-user, of which one version opens a tree and configures nothing),
//! as does a kernel older than the call.
//!
//! All of it needs `CAP_SYS_ADMIN` in the user namespace that owns the
//! mount namespace of the caller ([`chroot`]: `CAP_SYS_CHROOT`). A process
//! has that without being root of the system once it is root of a user
//! namespace and in a mount namespace created there
//! ([`Namespaces::USER`](crate::process::linux::Namespaces::USER) with
//! [`MOUNT`](crate::process::linux::Namespaces::MOUNT)); the kernel then
//! lets it bind, and mount the few types that are safe for that (`tmpfs`,
//! `proc`, `sysfs`, `devpts`, `cgroup2`...), and keeps it from removing
//! the restrictions (read-only, no set-user-ID...) of the mounts it
//! inherited. Without the capability everything fails with
//! [`PermissionDenied`](crate::ErrorKind::PermissionDenied), as it does
//! under the default system call filter of a container runtime.
//!
//! **The mount namespace is shared by default.** What a process mounts
//! shows for every process of its mount namespace: the whole system, for
//! one that has not left the initial namespace. A program that builds a
//! root for something does it in a mount namespace of its own.
//!
//! # A root for a child
//!
//! oscall has no option of [`Command`](crate::process::Command) for this:
//! a root is built by a sequence of calls, which depends on what is being
//! built and can fail half-way, and the child of a `spawn` can only make a
//! fixed list of system calls before it runs its program. The pattern is a
//! program that sets itself up, then runs what it contains: spawn a helper
//! in new namespaces
//! ([`CommandExt::namespaces`](crate::process::linux::CommandExt::namespaces)),
//! which does, in order:
//!
//! 1. `set_propagation("/", Propagation::Private, true)`: nothing done
//!    from here on reaches the namespace it came from. (A new mount
//!    namespace is a copy, and on most systems its mount points still
//!    propagate to their origin.)
//! 2. `bind(root, root, true)`: the new root must be a mount point.
//! 3. [`mount`] and [`bind`] what the root needs, under it: `proc` (in a
//!    new process namespace, for the processes it shows to be those of
//!    the namespace), `tmpfs` on `/tmp` and `/dev`, the devices...
//! 4. [`set_current_dir`](crate::fs::set_current_dir) to the new root,
//!    `pivot_root(".", ".")`, `unmount(".", UnmountFlags::DETACH)` for
//!    the old root, and `set_current_dir("/")`. What the old root held
//!    can no longer be reached, which [`chroot`] alone does not promise.
//! 5. Drop what is no longer needed
//!    ([`process::linux`](crate::process::linux): capabilities, a system
//!    call filter), and run the program.
//!
//! # What is mounted
//!
//! Linux 6.8 answers that without a file to read: [`mounts`] and
//! [`listmount`] list the mounts of the mount namespace of the caller by
//! their identifiers, [`statmount`] says of one what a line of
//! `/proc/self/mountinfo` says, and [`mount_id`] is the identifier of the
//! mount a path is on. They need no privilege for what the caller can
//! reach. On an older kernel they fail with
//! [`Unsupported`](crate::ErrorKind::Unsupported), and the file is what
//! there is: [`fs`](crate::fs) reads it.
//!
//! The mounts of *another* mount namespace, that of a container, are read
//! the same way from outside it: [`statmount_in`], [`listmount_in`] and
//! [`mounts_in`] take the namespace by its identifier (Linux 6.11:
//! [`process::linux::mount_namespace_id`](crate::process::linux::mount_namespace_id)
//! of a handle of it) or by a handle (Linux 6.18), with `CAP_SYS_ADMIN`
//! over it, which the creator of a user namespace has over the mount
//! namespaces made there.
//!
//! # Being told when mounts change
//!
//! [`watch_mounts`] (Linux 6.15, `fanotify`) gives a handle that reports
//! each mount attached to a mount namespace or detached from it, by its
//! identifier: [`read_mount_events`]. It needs `CAP_SYS_ADMIN` over the
//! namespace. On every kernel and without privilege, [`wait_mountinfo`]
//! waits on an open `/proc/self/mountinfo` until something in the
//! namespace changed, without saying what.
//!
//! # Handles of a path
//!
//! [`OpenOptionsExt::path_only`] opens a handle that names a place in the
//! tree and gives no access to what is there (`O_PATH`): opening one needs
//! no permission on the file, only on the directories leading to it, and
//! with [`OpenOptions::no_follow`](crate::fs::OpenOptions::no_follow) it
//! is the handle of a symbolic link itself. What works with one, as
//! measured on Linux 6.18:
//!
//! - [`handle_metadata`](crate::fs::handle_metadata) (`statx` with
//!   `AT_EMPTY_PATH`), [`handle_space`](crate::fs::handle_space)
//!   (`fstatfs`) and [`unix::fchown`](crate::fs::unix::fchown) (`fchownat`
//!   with `AT_EMPTY_PATH`).
//! - [`set_handle_permissions`](crate::fs::set_handle_permissions) and
//!   [`set_handle_times`](crate::fs::set_handle_times), whose calls
//!   (`fchmod`, `utimensat` without a path) refuse the handle: oscall
//!   makes `fchmodat2` (Linux 6.6) and `utimensat` (Linux 5.8) with
//!   `AT_EMPTY_PATH` instead, and on older kernels the same calls on
//!   `/proc/self/fd/<handle>`. A symbolic link has no permissions to
//!   change ([`Unsupported`](crate::ErrorKind::Unsupported)), and has
//!   times of its own, which are those changed.
//! - The handle of a directory as the current directory
//!   ([`unix::fchdir`](crate::fs::unix::fchdir)).
//! - The handle of a directory as the directory of every `_at` function of
//!   [`fs`](crate::fs): [`open_at`](crate::fs::open_at),
//!   [`metadata_at`](crate::fs::metadata_at),
//!   [`create_dir_at`](crate::fs::create_dir_at),
//!   [`rename_at`](crate::fs::rename_at),
//!   [`hard_link_at`](crate::fs::hard_link_at),
//!   [`set_times_at`](crate::fs::set_times_at)... A path is looked up from
//!   it as from any directory handle.
//! - [`read_link_handle`] (`readlinkat` with an empty path), for the
//!   handle of a link.
//! - [`link_handle`] (`linkat` with `AT_EMPTY_PATH`), which gives the
//!   file another name.
//! - Mounting calls that take a handle and `EMPTY_PATH`
//!   ([`open_tree`], [`move_mount_at`], [`mount_setattr`]...), and passing
//!   the handle to another process.
//!
//! What reads, writes, or changes the file through the handle itself
//! fails with [`BadHandle`](crate::ErrorKind::BadHandle) (`EBADF`):
//! [`io::read`](crate::io::read) and [`io::write`](crate::io::write),
//! [`set_len`](crate::fs::set_len), [`sync_all`](crate::fs::sync_all),
//! the locks, [`unix::fget_xattr`](crate::fs::unix::fget_xattr) and the
//! other calls on the attributes of a handle, and listing a directory
//! ([`Dir::from_handle`](crate::fs::Dir::from_handle)). The file is
//! opened again for those: [`open_at`](crate::fs::open_at) through the
//! directory it is in, or `/proc/self/fd/<handle>`, which opens what the
//! handle names.
//!
//! [`OpenOptionsExt::tmpfile`] creates a regular file that has no name
//! (`O_TMPFILE`): it is filled through its handle, and [`link_handle`]
//! puts it in the tree complete, where nothing saw it before; it goes away
//! with its handle otherwise, without anything to clean up.
//! [`OpenOptionsExt::tmpfile_no_link`] creates one that can never be given
//! a name (`O_TMPFILE` with `O_EXCL`).
//!
//! # Being told what happens to files
//!
//! - [`inotify`]: watches of files and directories, by any user, of what
//!   it may read.
//! - [`fanotify`]: marks of files, directories, mounts and whole
//!   filesystems, events with an open handle of the file or with a
//!   [`FileHandle`] of it, and permission events, which hold an access to
//!   a file until they are answered. [`watch_mounts`] is the part of it
//!   that tells of mounts.
//!
//! A [`FileHandle`] is what a filesystem knows a file by, whatever its
//! names: [`file_handle`] asks for one, and [`open_by_handle`] opens the
//! file it stands for (`name_to_handle_at`, `open_by_handle_at`).
//!
//! # Extended attributes under a directory
//!
//! [`get_xattr_at`], [`set_xattr_at`], [`list_xattr_at`] and
//! [`remove_xattr_at`] are the extended attributes of
//! [`fs::unix`](crate::fs::unix) with a path looked up from a directory
//! handle (Linux 6.13): of what cannot be opened to be read through its
//! handle, a symbolic link's own among them, without a path from the
//! current directory. An older kernel answers
//! [`Unsupported`](crate::ErrorKind::Unsupported), with nothing to fall
//! back on that keeps the lookup under the directory.
//!
//! # Not covered
//!
//! `statmount` of a mount by a handle of it (`STATMOUNT_BY_FD`, after
//! Linux 6.18): [`raw::linux`](crate::raw::linux) makes that call.

pub mod fanotify;
mod handle;
pub mod inotify;
mod list;

pub use handle::*;
pub use list::*;

use crate::{AsHandle, AsPath, BorrowedHandle, OwnedHandle, Result, sys};

crate::macros::flags! {
    /// How a filesystem is mounted, or what a mount point allows: the
    /// `MS_*` flags that are settings.
    pub struct MountFlags: u32 {
        /// Nothing may be written (`MS_RDONLY`).
        const READ_ONLY = 1;
        /// Set-user-ID and set-group-ID bits and file capabilities are
        /// ignored when a program is run from it (`MS_NOSUID`).
        const NO_SUID = 1 << 1;
        /// Device files are not devices there (`MS_NODEV`).
        const NO_DEV = 1 << 2;
        /// No program may be run from it (`MS_NOEXEC`).
        const NO_EXEC = 1 << 3;
        /// Every write is synchronous, as if each file were opened so
        /// (`MS_SYNCHRONOUS`).
        const SYNCHRONOUS = 1 << 4;
        /// Changes to directories are synchronous (`MS_DIRSYNC`).
        const DIR_SYNC = 1 << 5;
        /// Symbolic links are not followed (`MS_NOSYMFOLLOW`, Linux 5.10).
        const NO_SYMLINK_FOLLOW = 1 << 6;
        /// Reading a file does not update its access time (`MS_NOATIME`).
        const NO_ATIME = 1 << 7;
        /// Reading a directory does not update its access time
        /// (`MS_NODIRATIME`).
        const NO_DIR_ATIME = 1 << 8;
        /// The access time is updated when it is older than the
        /// modification time, or than a day (`MS_RELATIME`): what the
        /// kernel does when nothing is said.
        const REL_ATIME = 1 << 9;
        /// The access time is updated at every access (`MS_STRICTATIME`).
        const STRICT_ATIME = 1 << 10;
        /// Times are only kept in memory until something else of the file
        /// is written (`MS_LAZYTIME`).
        const LAZY_TIME = 1 << 11;
        /// The kernel logs less of what goes wrong with the mount
        /// (`MS_SILENT`).
        const SILENT = 1 << 12;
    }
}

crate::macros::flags! {
    /// How to unmount: the flags of `umount2`.
    pub struct UnmountFlags: u32 {
        /// Abandons the requests in progress, for the filesystems that can
        /// (network ones): `MNT_FORCE`. Data may be lost.
        const FORCE = 1;
        /// Detaches the mount point at once, for no new access, and
        /// unmounts when the last use of it ends: `MNT_DETACH`. This is
        /// how a busy tree, the old root after [`pivot_root`] among them,
        /// is let go.
        const DETACH = 1 << 1;
        /// Marks the mount point as expired if it is not in use, and
        /// unmounts it if it was marked already and was not used since:
        /// `MNT_EXPIRE`. The first call fails with
        /// [`WouldBlock`](crate::ErrorKind::WouldBlock) (`EAGAIN`). Not
        /// with `FORCE` or `DETACH`.
        const EXPIRE = 1 << 2;
        /// Fails if the target is a symbolic link, instead of following
        /// it: `UMOUNT_NOFOLLOW`.
        const NO_FOLLOW = 1 << 3;
    }
}

/// How mount and unmount events travel between a mount point and its
/// copies (its *peers*, in the same namespace or in others): what
/// [`set_propagation`] sets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Propagation {
    /// Nothing is received and nothing is sent (`MS_PRIVATE`).
    Private,
    /// What happens in the peers it was copied from is received; nothing
    /// is sent back (`MS_SLAVE`).
    Slave,
    /// Events go both ways within the peer group (`MS_SHARED`).
    Shared,
    /// Private, and it cannot be the source of a bind mount
    /// (`MS_UNBINDABLE`).
    Unbindable,
}

/// Mounts a filesystem of the type `fstype` on the directory `target`:
/// `mount`.
///
/// `source` is what the type makes of it: a block device for the
/// filesystems that live on one, and a name of no consequence, which
/// shows in `/proc/self/mounts`, for those that do not (`proc`, `tmpfs`,
/// `sysfs`, `devpts`...). `data` is the type's own options, as text
/// separated by commas (`"size=16m,mode=755"` for `tmpfs`,
/// `"newinstance,ptmxmode=0666"` for `devpts`), or empty. An empty
/// `source` or `data` is not passed at all (a null pointer).
///
/// The types the running kernel knows are listed in `/proc/filesystems`.
///
/// # Errors
///
/// [`PermissionDenied`](crate::ErrorKind::PermissionDenied) without the
/// capability (see the [module documentation](self#mounts)), and for a
/// type that may not be mounted from a user namespace; `ENODEV` for a type
/// the kernel does not have; [`InvalidInput`](crate::ErrorKind::InvalidInput)
/// for an empty type, and for options the type refuses;
/// [`NotFound`](crate::ErrorKind::NotFound) or
/// [`NotADirectory`](crate::ErrorKind::NotADirectory) for the target.
pub fn mount<S, T>(
    source: &S,
    target: &T,
    fstype: &str,
    flags: MountFlags,
    data: &str,
) -> Result<()>
where
    S: AsPath + ?Sized,
    T: AsPath + ?Sized,
{
    sys::fs::mount::mount(
        source.as_path_bytes(),
        target.as_path_bytes(),
        fstype.as_bytes(),
        flags,
        data.as_bytes(),
    )
}

/// Makes the tree at `source` visible at `target` as well: a bind mount
/// (`MS_BIND`). Both are directories, or both are files.
///
/// Only the mount `source` is in is bound; with `recursive`, so is every
/// mount point under it (`MS_REC`). The new mount point has the flags of
/// the one it copies: [`remount_bind`] changes them, which is how a bind
/// mount is made read-only. Binding a directory to itself turns it into a
/// mount point, which [`pivot_root`] wants of the new root.
pub fn bind<S, T>(source: &S, target: &T, recursive: bool) -> Result<()>
where
    S: AsPath + ?Sized,
    T: AsPath + ?Sized,
{
    sys::fs::mount::bind(source.as_path_bytes(), target.as_path_bytes(), recursive)
}

/// Changes the flags and the options of the filesystem mounted at
/// `target`, for every place it is mounted at: `MS_REMOUNT`.
///
/// `flags` and `data` replace those the filesystem was mounted with: give
/// the ones to keep along with the ones to change.
pub fn remount<T: AsPath + ?Sized>(target: &T, flags: MountFlags, data: &str) -> Result<()> {
    sys::fs::mount::remount(target.as_path_bytes(), flags, data.as_bytes())
}

/// Changes the flags of the mount point `target` alone, leaving the
/// filesystem and its other mount points as they are:
/// `MS_REMOUNT | MS_BIND`. With [`MountFlags::READ_ONLY`], a tree that can
/// be read through this mount point and still be written through another.
///
/// `flags` replaces the flags of the mount point. In a user namespace, the
/// restrictions a mount point came with (`READ_ONLY`, `NO_SUID`, `NO_DEV`,
/// `NO_EXEC`, the access time setting) cannot be removed: leaving one out
/// fails with [`PermissionDenied`](crate::ErrorKind::PermissionDenied).
///
/// It applies to one mount point: those under it are not changed
/// ([`mount_setattr`] is the recursive form).
pub fn remount_bind<T: AsPath + ?Sized>(target: &T, flags: MountFlags) -> Result<()> {
    sys::fs::mount::remount_bind(target.as_path_bytes(), flags)
}

/// Sets how mount events propagate to and from the mount point `target`,
/// and with `recursive` every mount point under it: `MS_PRIVATE`,
/// `MS_SLAVE`, `MS_SHARED` or `MS_UNBINDABLE`, with `MS_REC`.
///
/// `set_propagation("/", Propagation::Private, true)` is the first thing
/// to do in a new mount namespace that is to be changed without the
/// changes showing outside of it: see the
/// [module documentation](self#a-root-for-a-child).
///
/// # Errors
///
/// [`InvalidInput`](crate::ErrorKind::InvalidInput) if `target` is not a
/// mount point.
pub fn set_propagation<T: AsPath + ?Sized>(
    target: &T,
    propagation: Propagation,
    recursive: bool,
) -> Result<()> {
    sys::fs::mount::set_propagation(target.as_path_bytes(), propagation, recursive)
}

/// Moves the mount point `from`, with what is mounted under it, to the
/// directory `to`: `mount` with `MS_MOVE`.
///
/// [`move_mount_at`] is the system call of that name, which also attaches
/// a mount that is attached nowhere; this one is in every kernel and
/// under every emulator.
///
/// # Errors
///
/// [`InvalidInput`](crate::ErrorKind::InvalidInput) if `from` is not a
/// mount point, or is under a mount point that is shared
/// ([`Propagation::Shared`]).
pub fn move_mount<S, T>(from: &S, to: &T) -> Result<()>
where
    S: AsPath + ?Sized,
    T: AsPath + ?Sized,
{
    sys::fs::mount::move_mount(from.as_path_bytes(), to.as_path_bytes())
}

crate::macros::flags! {
    /// What a mount point allows, as the calls on handles say it: the
    /// `MOUNT_ATTR_*` flags of [`fsmount`] and [`mount_setattr`]. They are
    /// the settings of a mount point among [`MountFlags`], without those
    /// that belong to the filesystem.
    pub struct MountAttributes: u32 {
        /// Nothing may be written through it (`MOUNT_ATTR_RDONLY`).
        const READ_ONLY = 1;
        /// Set-user-ID and set-group-ID bits and file capabilities are
        /// ignored when a program is run from it (`MOUNT_ATTR_NOSUID`).
        const NO_SUID = 1 << 1;
        /// Device files are not devices there (`MOUNT_ATTR_NODEV`).
        const NO_DEV = 1 << 2;
        /// No program may be run from it (`MOUNT_ATTR_NOEXEC`).
        const NO_EXEC = 1 << 3;
        /// Reading a file does not update its access time
        /// (`MOUNT_ATTR_NOATIME`).
        const NO_ATIME = 1 << 4;
        /// The access time is updated at every access
        /// (`MOUNT_ATTR_STRICTATIME`).
        const STRICT_ATIME = 1 << 5;
        /// The access time is updated when it is older than the
        /// modification time, or than a day (`MOUNT_ATTR_RELATIME`): what
        /// a mount point does when neither of the two above is said.
        /// The three are one setting; give one of them at most.
        const REL_ATIME = 1 << 6;
        /// Reading a directory does not update its access time
        /// (`MOUNT_ATTR_NODIRATIME`).
        const NO_DIR_ATIME = 1 << 7;
        /// Symbolic links are not followed (`MOUNT_ATTR_NOSYMFOLLOW`,
        /// Linux 5.14 for these calls).
        const NO_SYMLINK_FOLLOW = 1 << 8;
    }
}

/// One step of the configuration of a filesystem: what [`fsconfig`] does.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub enum FsConfig<'a> {
    /// Sets the option of this name, which has no value: `ro`,
    /// `noswap`... (`FSCONFIG_SET_FLAG`).
    SetFlag(&'a str),
    /// Sets the option named first to the text given second: `size` to
    /// `16m`, `source` to the device or the name the filesystem is
    /// mounted from (`FSCONFIG_SET_STRING`).
    SetString(&'a str, &'a str),
    /// Sets the option named first to bytes that are no text
    /// (`FSCONFIG_SET_BINARY`).
    SetBinary(&'a str, &'a [u8]),
    /// Sets the option named first to an open file
    /// (`FSCONFIG_SET_FD`): for the filesystems that take one, as
    /// `fuse` does of its device.
    SetHandle(&'a str, BorrowedHandle<'a>),
    /// Creates the filesystem from what was set, or finds the one that
    /// exists already for the same source (`FSCONFIG_CMD_CREATE`). After
    /// it, [`fsmount`].
    Create,
    /// Applies what was set to the filesystem [`fspick`] opened
    /// (`FSCONFIG_CMD_RECONFIGURE`).
    Reconfigure,
    /// Sets the option named first to the file a path names
    /// (`FSCONFIG_SET_PATH`): the path, last, is looked up by the kernel,
    /// relative to the directory handle or to the current directory
    /// without one, for the filesystems whose option is a file or a
    /// device rather than its name. Few have one: a filesystem that does
    /// not refuses with [`InvalidInput`](crate::ErrorKind::InvalidInput),
    /// `source` included, which is text
    /// ([`SetString`](Self::SetString)).
    SetPath(&'a str, Option<BorrowedHandle<'a>>, &'a [u8]),
    /// Sets the option named first to the file a handle is open on, as a
    /// path would name it (`FSCONFIG_SET_PATH_EMPTY`): what
    /// [`SetPath`](Self::SetPath) does with an empty path and the handle
    /// for directory.
    SetPathEmpty(&'a str, BorrowedHandle<'a>),
    /// Creates the filesystem as [`Create`](Self::Create) does, and fails
    /// with [`ResourceBusy`](crate::ErrorKind::ResourceBusy) where
    /// `Create` would have found one that exists already
    /// (`FSCONFIG_CMD_CREATE_EXCL`, Linux 6.6): the options set were then
    /// those of a filesystem of one's own, and not ignored in favour of
    /// those of whoever mounted it first. A configuration that was
    /// refused so is over, and takes no other step: [`fsopen`] starts
    /// another.
    CreateExclusive,
}

/// Starts the configuration of a new filesystem of the type `fstype`
/// (`tmpfs`, `proc`, `ext4`...): `fsopen` (Linux 5.2).
///
/// The handle is for [`fsconfig`], then [`fsmount`]. Nothing exists until
/// [`FsConfig::Create`]. When the filesystem refuses a step, it may leave
/// a line saying why, which [`io::read`](crate::io::read) on the handle
/// returns: `e`, `w` or `i` (error, warning, information), a space, and
/// the message. Reading fails with `ENODATA` when there is none.
///
/// # Errors
///
/// [`PermissionDenied`](crate::ErrorKind::PermissionDenied) without
/// `CAP_SYS_ADMIN` (see the [module documentation](self#mounts)); `ENODEV`
/// for a type the kernel does not have;
/// [`Unsupported`](crate::ErrorKind::Unsupported) under an emulator that
/// lacks the call.
pub fn fsopen(fstype: &str) -> Result<OwnedHandle> {
    sys::fs::mount::fsopen(fstype.as_bytes())
}

/// Does one step of the configuration `fs`, a handle of [`fsopen`] or
/// [`fspick`]: `fsconfig`.
///
/// The options are those the type takes in the text of [`mount`], one per
/// call, and those every type has: `source`, and the flags `ro`, `rw`,
/// `sync`, `dirsync`, `lazytime`...
///
/// # Errors
///
/// [`InvalidInput`](crate::ErrorKind::InvalidInput) for an option the
/// filesystem does not have, a value it refuses, and a handle that is no
/// configuration ([`BadHandle`](crate::ErrorKind::BadHandle) for a mount
/// or a tree, which are handles of a path alone); [`ResourceBusy`](crate::ErrorKind::ResourceBusy) for a
/// step that comes at the wrong time (an option, or a second
/// [`Create`](FsConfig::Create), after the filesystem was created);
/// [`BadHandle`](crate::ErrorKind::BadHandle) for a handle given as a
/// value that is not open.
pub fn fsconfig<H: AsHandle + ?Sized>(fs: &H, command: FsConfig<'_>) -> Result<()> {
    sys::fs::mount::fsconfig(fs.as_handle(), &command)
}

/// Makes a mount of the filesystem the configuration `fs` created, with
/// the settings `attributes`: `fsmount`. The mount is attached nowhere:
/// [`move_mount_at`] attaches it, and it can be used through its handle
/// before that (see the [module documentation](self#mounts-as-handles)).
///
/// # Errors
///
/// [`InvalidInput`](crate::ErrorKind::InvalidInput) for a configuration
/// that has not created its filesystem;
/// [`ResourceBusy`](crate::ErrorKind::ResourceBusy) for one that was
/// mounted already.
pub fn fsmount<H: AsHandle + ?Sized>(fs: &H, attributes: MountAttributes) -> Result<OwnedHandle> {
    sys::fs::mount::fsmount(fs.as_handle(), attributes)
}

crate::macros::flags! {
    /// How [`fspick`] looks its path up.
    pub struct FsPickFlags: u32 {
        /// Does not follow a symbolic link in the last component
        /// (`FSPICK_SYMLINK_NOFOLLOW`).
        const NO_FOLLOW = 1;
        /// Does not trigger an automount (`FSPICK_NO_AUTOMOUNT`).
        const NO_AUTOMOUNT = 1 << 1;
        /// An empty path names the handle itself (`FSPICK_EMPTY_PATH`).
        const EMPTY_PATH = 1 << 2;
    }
}

/// Opens the filesystem mounted at `path` for reconfiguration: `fspick`.
/// `path` is relative to the directory `dir`, or to the current directory
/// without one, and must name a mount point (the root of a mount):
/// [`InvalidInput`](crate::ErrorKind::InvalidInput) for a directory under
/// one.
///
/// The handle is for [`fsconfig`]: options, then
/// [`FsConfig::Reconfigure`], which changes the filesystem for every
/// place it is mounted at, as [`remount`] does.
pub fn fspick<P: AsPath + ?Sized>(
    dir: Option<BorrowedHandle<'_>>,
    path: &P,
    flags: FsPickFlags,
) -> Result<OwnedHandle> {
    sys::fs::mount::fspick(dir, path.as_path_bytes(), flags)
}

crate::macros::flags! {
    /// What [`open_tree`] opens, and how it looks its path up.
    pub struct OpenTreeFlags: u32 {
        /// Makes a copy of the mount, attached nowhere, instead of
        /// opening the one that is there (`OPEN_TREE_CLONE`): a bind
        /// mount without a place yet. It takes `CAP_SYS_ADMIN`.
        const CLONE = 1;
        /// With [`CLONE`](Self::CLONE), copies every mount under it as
        /// well (`AT_RECURSIVE`).
        const RECURSIVE = 1 << 1;
        /// An empty path names the handle itself (`AT_EMPTY_PATH`).
        const EMPTY_PATH = 1 << 2;
        /// Does not follow a symbolic link in the last component
        /// (`AT_SYMLINK_NOFOLLOW`).
        const NO_FOLLOW = 1 << 3;
        /// Does not trigger an automount (`AT_NO_AUTOMOUNT`).
        const NO_AUTOMOUNT = 1 << 4;
    }
}

/// Opens what is at `path` as a handle to give [`move_mount_at`] or
/// [`mount_setattr`]: `open_tree` (Linux 5.2). `path` is relative to the
/// directory `dir`, or to the current directory without one.
///
/// Without [`OpenTreeFlags::CLONE`] the handle names the place itself, as
/// one opened with `O_PATH` does, and anyone may have it. With it, the
/// handle is a copy of the tree there (of the mount, or of the directory
/// and what is under it in its mount), which is attached nowhere, and
/// which goes away with the handle unless it is attached.
///
/// # Errors
///
/// [`PermissionDenied`](crate::ErrorKind::PermissionDenied) for a copy
/// without `CAP_SYS_ADMIN`;
/// [`InvalidInput`](crate::ErrorKind::InvalidInput) for
/// [`RECURSIVE`](OpenTreeFlags::RECURSIVE) without
/// [`CLONE`](OpenTreeFlags::CLONE), and for a copy of a tree that may not
/// be bound ([`Propagation::Unbindable`]).
pub fn open_tree<P: AsPath + ?Sized>(
    dir: Option<BorrowedHandle<'_>>,
    path: &P,
    flags: OpenTreeFlags,
) -> Result<OwnedHandle> {
    sys::fs::mount::open_tree(dir, path.as_path_bytes(), flags)
}

crate::macros::flags! {
    /// How [`move_mount_at`] looks its two paths up, and what it does:
    /// the `MOVE_MOUNT_*` flags.
    pub struct MoveMountFlags: u32 {
        /// Follows a symbolic link at the end of the source path
        /// (`MOVE_MOUNT_F_SYMLINKS`): it is not followed otherwise.
        const FROM_SYMLINKS = 1;
        /// Triggers an automount at the source
        /// (`MOVE_MOUNT_F_AUTOMOUNTS`).
        const FROM_AUTOMOUNTS = 1 << 1;
        /// An empty source path names the source handle itself
        /// (`MOVE_MOUNT_F_EMPTY_PATH`): the way to give a mount that
        /// [`fsmount`] or [`open_tree`] returned.
        const FROM_EMPTY_PATH = 1 << 2;
        /// Follows a symbolic link at the end of the target path
        /// (`MOVE_MOUNT_T_SYMLINKS`).
        const TO_SYMLINKS = 1 << 3;
        /// Triggers an automount at the target
        /// (`MOVE_MOUNT_T_AUTOMOUNTS`).
        const TO_AUTOMOUNTS = 1 << 4;
        /// An empty target path names the target handle itself
        /// (`MOVE_MOUNT_T_EMPTY_PATH`).
        const TO_EMPTY_PATH = 1 << 5;
        /// Moves nothing: makes the target mount a peer of the source
        /// one, in its propagation group (`MOVE_MOUNT_SET_GROUP`, Linux
        /// 5.15).
        const SET_GROUP = 1 << 6;
        /// Attaches the mount under the one that is on top at the
        /// target, instead of over it (`MOVE_MOUNT_BENEATH`, Linux 6.5).
        const BENEATH = 1 << 7;
    }
}

/// Attaches the mount `from` names to the directory `to` names, or moves
/// it there if it was attached: `move_mount` (Linux 5.2). Each path is
/// relative to its directory handle, or to the current directory without
/// one.
///
/// A mount [`fsmount`] or [`open_tree`] made is given as the source
/// handle, with an empty path and [`MoveMountFlags::FROM_EMPTY_PATH`]:
///
/// ```no_run
/// # #[cfg(any(target_os = "linux", target_os = "fullrust"))] {
/// use oscall::AsHandle;
/// use oscall::fs::linux::{self, FsConfig, MountAttributes, MoveMountFlags};
///
/// let fs = linux::fsopen("tmpfs")?;
/// linux::fsconfig(&fs, FsConfig::SetString("size", "16m"))?;
/// linux::fsconfig(&fs, FsConfig::Create)?;
/// let mount = linux::fsmount(&fs, MountAttributes::NO_SUID | MountAttributes::NO_DEV)?;
/// let from = Some(mount.as_handle());
/// linux::move_mount_at(from, "", None, "/mnt", MoveMountFlags::FROM_EMPTY_PATH)?;
/// # }
/// # Ok::<(), oscall::Error>(())
/// ```
///
/// [`move_mount`] is the same for two paths and an attached mount, by the
/// older call.
///
/// # Errors
///
/// [`InvalidInput`](crate::ErrorKind::InvalidInput) if the source is not
/// a mount point or a detached mount, or is under a mount point that is
/// shared ([`Propagation::Shared`]);
/// [`NotFound`](crate::ErrorKind::NotFound) for an empty path without the
/// flag that allows it.
pub fn move_mount_at<S, T>(
    from_dir: Option<BorrowedHandle<'_>>,
    from: &S,
    to_dir: Option<BorrowedHandle<'_>>,
    to: &T,
    flags: MoveMountFlags,
) -> Result<()>
where
    S: AsPath + ?Sized,
    T: AsPath + ?Sized,
{
    sys::fs::mount::move_mount_at(
        from_dir,
        from.as_path_bytes(),
        to_dir,
        to.as_path_bytes(),
        flags,
    )
}

crate::macros::flags! {
    /// What [`mount_setattr`] changes, and how it looks its path up.
    pub struct MountSetAttrFlags: u32 {
        /// Changes every mount under the one named as well
        /// (`AT_RECURSIVE`): all of them, or none if one refuses.
        const RECURSIVE = 1;
        /// An empty path names the handle itself (`AT_EMPTY_PATH`).
        const EMPTY_PATH = 1 << 1;
        /// Does not follow a symbolic link in the last component
        /// (`AT_SYMLINK_NOFOLLOW`).
        const NO_FOLLOW = 1 << 2;
        /// Does not trigger an automount (`AT_NO_AUTOMOUNT`).
        const NO_AUTOMOUNT = 1 << 3;
    }
}

/// A change to the settings of a mount point: what [`mount_setattr`]
/// applies (`struct mount_attr`). It starts empty, and changes nothing.
///
/// ```
/// # #[cfg(any(target_os = "linux", target_os = "fullrust"))] {
/// use oscall::fs::linux::{MountAttributes, MountSetAttr, Propagation};
///
/// // Read-only, programs allowed again, and nothing propagated.
/// let change = MountSetAttr::new()
///     .set(MountAttributes::READ_ONLY)
///     .clear(MountAttributes::NO_EXEC)
///     .propagation(Propagation::Private);
/// # let _ = change;
/// # }
/// ```
#[derive(Clone, Copy, Debug, Default)]
pub struct MountSetAttr<'a> {
    pub(crate) set: MountAttributes,
    pub(crate) clear: MountAttributes,
    pub(crate) propagation: Option<Propagation>,
    pub(crate) id_map: Option<BorrowedHandle<'a>>,
}

impl<'a> MountSetAttr<'a> {
    /// A change of nothing.
    pub const fn new() -> Self {
        Self {
            set: MountAttributes::empty(),
            clear: MountAttributes::empty(),
            propagation: None,
            id_map: None,
        }
    }

    /// Switches these settings on. How access times are kept is one
    /// setting of three values ([`NO_ATIME`](MountAttributes::NO_ATIME),
    /// [`STRICT_ATIME`](MountAttributes::STRICT_ATIME),
    /// [`REL_ATIME`](MountAttributes::REL_ATIME)): setting one replaces
    /// the one there was.
    pub const fn set(mut self, attributes: MountAttributes) -> Self {
        self.set = attributes;
        self
    }

    /// Switches these settings off. Clearing a value of the access time
    /// setting puts it back to [`REL_ATIME`](MountAttributes::REL_ATIME).
    pub const fn clear(mut self, attributes: MountAttributes) -> Self {
        self.clear = attributes;
        self
    }

    /// Sets how mount events propagate, as [`set_propagation`] does.
    pub const fn propagation(mut self, propagation: Propagation) -> Self {
        self.propagation = Some(propagation);
        self
    }

    /// Maps the owners of the files, through this mount alone, by the
    /// maps of the user namespace `user_namespace`
    /// (`MOUNT_ATTR_IDMAP`): an open `/proc/<pid>/ns/user` of a process
    /// in a user namespace whose maps were written
    /// ([`write_uid_map`](crate::process::linux::write_uid_map)). The
    /// namespace is only a way to say a map; nothing has to stay in it.
    ///
    /// A file the filesystem has as owned by the user `inside` of a range
    /// of that map shows through the mount as owned by the matching
    /// `outside` user, and a file created through the mount by that
    /// `outside` user is stored as owned by `inside`. Users the map does
    /// not have show as the overflow user (`nobody`), and may create
    /// nothing. This is how one tree of files serves containers whose
    /// users are different ranges of the system's.
    ///
    /// The mount must be a detached one that was never attached
    /// ([`open_tree`] with [`OpenTreeFlags::CLONE`], [`fsmount`]), of a
    /// filesystem that supports it (ext4, xfs, btrfs; `tmpfs` since
    /// Linux 6.3), and the caller needs `CAP_SYS_ADMIN` in the user
    /// namespace the filesystem was mounted in: the initial one for
    /// those on disks. The namespace may be neither that one nor the
    /// initial one.
    pub const fn id_map(mut self, user_namespace: BorrowedHandle<'a>) -> Self {
        self.id_map = Some(user_namespace);
        self
    }
}

/// Changes the settings of the mount `path` is on, and with
/// [`MountSetAttrFlags::RECURSIVE`] of every mount under it:
/// `mount_setattr` (Linux 5.12). `path` is relative to the directory
/// `dir`, or to the current directory without one; a mount that is
/// attached nowhere is given as `dir`, with an empty path and
/// [`MountSetAttrFlags::EMPTY_PATH`].
///
/// Unlike [`remount_bind`], which replaces every setting of one mount
/// point, this changes the settings named and leaves the others, and does
/// it to a whole tree or not at all.
///
/// # Errors
///
/// [`InvalidInput`](crate::ErrorKind::InvalidInput) if `path` is not a
/// mount point, for two values of the access time setting at once, and
/// for a map of identifiers on a mount that cannot have one (see
/// [`MountSetAttr::id_map`]);
/// [`PermissionDenied`](crate::ErrorKind::PermissionDenied) without the
/// capability, and to remove a restriction a mount point of a user
/// namespace came with; [`Unsupported`](crate::ErrorKind::Unsupported)
/// before Linux 5.12.
pub fn mount_setattr<P: AsPath + ?Sized>(
    dir: Option<BorrowedHandle<'_>>,
    path: &P,
    flags: MountSetAttrFlags,
    change: &MountSetAttr<'_>,
) -> Result<()> {
    sys::fs::mount::mount_setattr(dir, path.as_path_bytes(), flags, change)
}

/// Opens what is at `path` as [`open_tree`] does, and applies `change` to
/// the mount the handle is of, in the same call: `open_tree_attr` (Linux
/// 6.15). With [`OpenTreeFlags::CLONE`] this is a copy of a tree that is
/// read-only, or maps the owners of its files
/// ([`MountSetAttr::id_map`]), from the moment it exists; and a copy can
/// be given a map of identifiers when the tree it is made from has one
/// already, which [`mount_setattr`] refuses.
///
/// With [`OpenTreeFlags::RECURSIVE`] the change is applied to every mount
/// of the copy. Without [`OpenTreeFlags::CLONE`] nothing is copied: the
/// change is made to the mount that is at `path`, as [`mount_setattr`]
/// makes it, and the handle is of the place (measured on Linux 6.18). A
/// change of nothing makes this [`open_tree`].
///
/// # Errors
///
/// As [`open_tree`] and [`mount_setattr`];
/// [`Unsupported`](crate::ErrorKind::Unsupported) before Linux 6.15.
pub fn open_tree_attr<P: AsPath + ?Sized>(
    dir: Option<BorrowedHandle<'_>>,
    path: &P,
    flags: OpenTreeFlags,
    change: &MountSetAttr<'_>,
) -> Result<OwnedHandle> {
    sys::fs::mount::open_tree_attr(dir, path.as_path_bytes(), flags, change)
}

/// Detaches what is mounted at `target`, the topmost mount if several are
/// stacked there: `umount2`.
///
/// # Errors
///
/// [`ResourceBusy`](crate::ErrorKind::ResourceBusy) while something is in
/// use under the mount point (an open file, a current directory, another
/// mount), unless [`UnmountFlags::DETACH`] is given;
/// [`InvalidInput`](crate::ErrorKind::InvalidInput) if `target` is not a
/// mount point, or is one the caller's namespace holds locked (inherited
/// from a namespace with more privilege).
pub fn unmount<T: AsPath + ?Sized>(target: &T, flags: UnmountFlags) -> Result<()> {
    sys::fs::mount::unmount(target.as_path_bytes(), flags)
}

/// Makes `new_root` the root of the mount namespace of the caller, and
/// moves the old root to `put_old`, which must be `new_root` or a
/// directory under it: `pivot_root`.
///
/// Every process of the mount namespace whose root or current directory
/// was the old root has it changed to the new one; the caller should
/// still `set_current_dir("/")` afterwards. With `put_old` equal to
/// `new_root` (`pivot_root(".", ".")` with the new root as the current
/// directory), the old root ends up mounted over the new one, at the same
/// place: `unmount(".", UnmountFlags::DETACH)` then lets the old one go,
/// without any directory needed for it (the current directory is in the
/// new root, and what is unmounted is what is stacked on it).
///
/// # Errors
///
/// [`InvalidInput`](crate::ErrorKind::InvalidInput) if `new_root` is not a
/// mount point, if `put_old` is not at or under it, if the current root
/// is not a mount point (a process in a [`chroot`]) or is the initial
/// file system of the kernel (the one an initramfs is unpacked into,
/// which nothing can be moved away from), or if either the current
/// root's parent mount or `new_root` is shared ([`Propagation::Shared`]);
/// [`ResourceBusy`](crate::ErrorKind::ResourceBusy) if `new_root` or
/// `put_old` is the current root.
pub fn pivot_root<N, O>(new_root: &N, put_old: &O) -> Result<()>
where
    N: AsPath + ?Sized,
    O: AsPath + ?Sized,
{
    sys::fs::mount::pivot_root(new_root.as_path_bytes(), put_old.as_path_bytes())
}

/// Makes the directory `path` the root directory of the calling process:
/// `chroot`. Paths that start with `/` are looked up from there, by this
/// process and by those it creates afterwards.
///
/// The current directory is not changed: follow with
/// `set_current_dir("/")`, or the process keeps a way out through it.
/// This is not a confinement by itself: a process that keeps
/// `CAP_SYS_CHROOT`, or an open directory outside, leaves. [`pivot_root`]
/// in a mount namespace is what removes the rest of the system from
/// view.
///
/// The root directory belongs to the whole process, every thread of it
/// (unless a thread was created without sharing it, which neither `std`
/// nor a libc does).
///
/// # Errors
///
/// [`PermissionDenied`](crate::ErrorKind::PermissionDenied) without
/// `CAP_SYS_CHROOT` in the user namespace of the caller.
pub fn chroot<P: AsPath + ?Sized>(path: &P) -> Result<()> {
    sys::fs::mount::chroot(path.as_path_bytes())
}

mod sealed {
    pub trait Sealed {}
    impl Sealed for crate::fs::OpenOptions {}
}

/// The options of [`open`](crate::fs::open) and
/// [`open_at`](crate::fs::open_at) that only Linux has: a handle of a path
/// alone, and a file without a name (see the
/// [module documentation](self#handles-of-a-path)).
///
/// It is implemented for [`OpenOptions`](crate::fs::OpenOptions) and for
/// nothing else: methods may be added to it.
///
/// ```no_run
/// # #[cfg(any(target_os = "linux", target_os = "fullrust"))] {
/// use oscall::fs::{self, OpenOptions};
/// use oscall::fs::linux::{self, OpenOptionsExt};
///
/// // The link itself, not what it points to.
/// const LINK: OpenOptions = OpenOptions::new().no_follow(true);
/// let link = fs::open("/proc/self/exe", &LINK.path_only(true))?;
/// let mut target = [0; 4096];
/// let len = linux::read_link_handle(&link, &mut target)?;
/// # let _ = len;
/// # }
/// # Ok::<(), oscall::Error>(())
/// ```
pub trait OpenOptionsExt: sealed::Sealed + Sized {
    /// Opens a handle of the path alone, not of the file for reading or
    /// writing: `O_PATH`. It names a place in the tree as a directory
    /// handle does, and needs no permission on the file itself (only to
    /// search the directories on the way).
    ///
    /// Read, write, append, create and truncate may not be asked for
    /// with it ([`InvalidInput`](crate::ErrorKind::InvalidInput)); read
    /// is ignored. [`OpenOptions::directory`](crate::fs::OpenOptions::directory)
    /// still fails for anything else than a directory, and
    /// [`OpenOptions::no_follow`](crate::fs::OpenOptions::no_follow)
    /// changes meaning: a symbolic link in the last component is opened
    /// itself, instead of being refused. A handle of a link is how to
    /// read it ([`read_link_handle`]) or ask what it is
    /// ([`handle_metadata`](crate::fs::handle_metadata)) without its name
    /// being looked up again.
    ///
    /// What the handle is good for is in the
    /// [module documentation](self#handles-of-a-path); what reads,
    /// writes, or changes the file through it fails with
    /// [`BadHandle`](crate::ErrorKind::BadHandle) (`EBADF`).
    fn path_only(self, path_only: bool) -> Self;

    /// Creates a regular file without a name in the directory the path
    /// names: `O_TMPFILE` (Linux 3.11, and a filesystem that has it:
    /// ext4, xfs, btrfs, tmpfs...). It is written and read as any file,
    /// goes away with its last handle, and can be given a name later
    /// with [`link_handle`], which nothing else sees before.
    ///
    /// Write access must be asked for; create, create-new and truncate
    /// may not ([`InvalidInput`](crate::ErrorKind::InvalidInput)), nor
    /// [`OpenOptions::directory`](crate::fs::OpenOptions::directory). The
    /// file has the permissions of
    /// [`OpenOptions::mode`](crate::fs::OpenOptions::mode), which a
    /// [`link_handle`] keeps.
    ///
    /// # Errors
    ///
    /// [`Unsupported`](crate::ErrorKind::Unsupported) (`EOPNOTSUPP`) for
    /// a filesystem without it; [`NotADirectory`](crate::ErrorKind::NotADirectory)
    /// for a path that names no directory; `EISDIR` on a kernel older
    /// than 3.11, which takes the flag for `O_DIRECTORY` alone.
    fn tmpfile(self, tmpfile: bool) -> Self;

    /// As [`tmpfile`](Self::tmpfile), of a file that can never be given a
    /// name: `O_TMPFILE` with `O_EXCL`. [`link_handle`] fails on it with
    /// [`NotFound`](crate::ErrorKind::NotFound), through `/proc` as well,
    /// for whoever asks: what is written to it is never seen anywhere
    /// else than through its handles.
    ///
    /// It implies [`tmpfile`](Self::tmpfile), which `tmpfile(false)` does
    /// not undo: `tmpfile_no_link(false)` does. The rules and errors are
    /// those of [`tmpfile`](Self::tmpfile).
    fn tmpfile_no_link(self, no_link: bool) -> Self;

    /// Opens a block device only if nothing else has it: `O_EXCL`
    /// without `O_CREAT`. The open fails with
    /// [`ResourceBusy`](crate::ErrorKind::ResourceBusy) (`EBUSY`) while
    /// the device is mounted, is part of a RAID array, a device-mapper
    /// target or a swap area, or is open by another such exclusive
    /// open. While the handle is open, mounting the device, and other
    /// exclusive opens of it, fail in turn. This is how `mkfs` and
    /// `fsck` keep from writing to a filesystem in use; an open that
    /// does not ask for it still succeeds.
    ///
    /// Read, write or both may be asked for; create, create-new,
    /// truncate, [`path_only`](Self::path_only) and
    /// [`tmpfile`](Self::tmpfile) may not
    /// ([`InvalidInput`](crate::ErrorKind::InvalidInput)), as `O_EXCL`
    /// means something else with them.
    ///
    /// For anything else than a block device, Linux leaves the flag's
    /// meaning undefined; the filesystems in the kernel ignore it. Check
    /// what was opened with [`handle_metadata`](crate::fs::handle_metadata)
    /// when it matters.
    ///
    /// ```no_run
    /// use oscall::fs::{self, OpenOptions};
    /// use oscall::fs::linux::OpenOptionsExt;
    ///
    /// let options = OpenOptions::new().read(true).write(true).exclusive(true);
    /// match fs::open("/dev/sdb1", &options) {
    ///     Ok(_device) => { /* nothing has it mounted, nor will */ }
    ///     Err(e) if e.kind() == oscall::ErrorKind::ResourceBusy => { /* in use */ }
    ///     Err(e) => return Err(e),
    /// }
    /// # Ok::<(), oscall::Error>(())
    /// ```
    fn exclusive(self, exclusive: bool) -> Self;
}

impl OpenOptionsExt for crate::fs::OpenOptions {
    #[inline]
    fn path_only(mut self, path_only: bool) -> Self {
        self.path_only = path_only;
        self
    }

    #[inline]
    fn tmpfile(mut self, tmpfile: bool) -> Self {
        self.tmpfile = tmpfile;
        self
    }

    #[inline]
    fn tmpfile_no_link(mut self, no_link: bool) -> Self {
        self.tmpfile_no_link = no_link;
        self
    }

    #[inline]
    fn exclusive(mut self, exclusive: bool) -> Self {
        self.exclusive = exclusive;
        self
    }
}

/// The checks of [`OpenOptions`](crate::fs::OpenOptions) with one of the
/// options of [`OpenOptionsExt`] set.
pub(crate) fn check(options: &crate::fs::OpenOptions) -> Result<()> {
    let writes = options.write || options.append;
    let valid = if options.exclusive {
        !options.path_only
            && !options.tmpfile
            && !options.tmpfile_no_link
            && !options.create
            && !options.create_new
            && !options.truncate
            && !options.directory
            && (options.read || writes)
    } else if options.path_only {
        !options.tmpfile
            && !options.tmpfile_no_link
            && !writes
            && !options.create
            && !options.create_new
            && !options.truncate
    } else {
        writes && !options.create && !options.create_new && !options.truncate && !options.directory
    };
    if valid {
        Ok(())
    } else {
        Err(crate::ErrorKind::InvalidInput.into())
    }
}

/// Writes the target of the symbolic link `handle` is open on into `buf`,
/// and returns its length: `readlinkat` with an empty path (Linux
/// 2.6.39). The handle is one opened with [`OpenOptionsExt::path_only`]
/// and [`OpenOptions::no_follow`](crate::fs::OpenOptions::no_follow).
///
/// # Errors
///
/// [`NotFound`](crate::ErrorKind::NotFound) for a handle of anything else
/// than a link, where [`read_link`](crate::fs::read_link) says
/// [`InvalidInput`](crate::ErrorKind::InvalidInput): the kernel looks the
/// empty path up as a name that is not there.
/// [`BufferTooSmall`](crate::ErrorKind::BufferTooSmall) as
/// [`read_link`](crate::fs::read_link).
#[inline]
pub fn read_link_handle(handle: impl AsHandle, buf: &mut [u8]) -> Result<usize> {
    sys::fs::read_link_handle(handle.as_handle(), buf)
}

/// As [`read_link_handle`], returning the target in a `Vec`.
#[cfg(feature = "alloc")]
pub fn read_link_handle_vec(handle: impl AsHandle) -> Result<alloc::vec::Vec<u8>> {
    let handle = handle.as_handle();
    crate::fs::to_vec(|buf| read_link_handle(handle, buf))
}

/// Gives the file `handle` is open on one more name, `link`, relative to
/// the open directory `dir` (see
/// [`fs`](crate::fs#working-under-a-directory) for what the path may be):
/// what [`hard_link_at`](crate::fs::hard_link_at) does, for a file named
/// by its handle instead of a path. This is how a file opened with
/// [`OpenOptionsExt::tmpfile`] gets its first name, once it is complete,
/// and how a file is given a name again through its handle (one of
/// [`OpenOptionsExt::path_only`] included), whatever was renamed since,
/// while it has one left: a file whose last name was removed is not
/// linked again.
///
/// `linkat` with `AT_EMPTY_PATH`. The kernel refuses that (`ENOENT`)
/// without `CAP_DAC_READ_SEARCH`, unless, since Linux 6.10, the handle
/// was opened by the same credentials as the caller's (a thread whose
/// credentials changed since is refused, if only by a `capset` that
/// changed nothing); then `linkat` with `AT_SYMLINK_FOLLOW` on
/// `/proc/self/fd/<handle>`, which needs no privilege, and needs `/proc`.
/// The handle of a symbolic link links the link, not its target, either
/// way.
///
/// # Errors
///
/// [`NotFound`](crate::ErrorKind::NotFound) for a file that has no name
/// left and was not created by [`OpenOptionsExt::tmpfile`] (one of
/// [`OpenOptionsExt::tmpfile_no_link`] included), for an empty
/// `link`, and when the call needs `/proc` and it is not mounted; [`AlreadyExists`](crate::ErrorKind::AlreadyExists)
/// if `link` exists; `EXDEV` for a directory of another filesystem;
/// [`PermissionDenied`](crate::ErrorKind::PermissionDenied) for a
/// directory handle, which is never linked.
pub fn link_handle<P: AsPath + ?Sized>(
    handle: impl AsHandle,
    dir: impl AsHandle,
    link: &P,
) -> Result<()> {
    let link = crate::fs::relative(link.as_path_bytes())?;
    sys::fs::link_handle(handle.as_handle(), dir.as_handle(), link)
}

crate::macros::flags! {
    /// How the extended attributes under a directory
    /// ([`get_xattr_at`]...) look their path up.
    pub struct XattrAtFlags: u32 {
        /// Does not follow a symbolic link in the last component of the
        /// path: the attributes are the link's own (`AT_SYMLINK_NOFOLLOW`).
        const NO_FOLLOW = 1;
        /// An empty path names the handle `dir` itself, which may then be
        /// of any file opened for reading or writing (`AT_EMPTY_PATH`):
        /// what [`unix::fget_xattr`](crate::fs::unix::fget_xattr) and its
        /// kin do.
        const EMPTY_PATH = 1 << 1;
    }
}

/// The path of an extended attribute under a directory: relative, or empty
/// with [`XattrAtFlags::EMPTY_PATH`].
fn xattr_path(path: &[u8], flags: XattrAtFlags) -> Result<&[u8]> {
    if path.is_empty() && flags.contains(XattrAtFlags::EMPTY_PATH) {
        return Ok(path);
    }
    crate::fs::relative(path)
}

/// As [`unix::get_xattr`](crate::fs::unix::get_xattr), with `path`
/// relative to the open directory `dir` (see
/// [`fs`](crate::fs#working-under-a-directory) for what the path may be,
/// `..` included): reads the extended attribute `name` of what is there
/// into `buf`, and returns the length of the value, or `None` if there is
/// no such attribute. An empty `buf` asks for the length.
///
/// `getxattrat` (Linux 6.13), which is all the kernel has to look the
/// path up from a directory: an older kernel fails with
/// [`Unsupported`](crate::ErrorKind::Unsupported) (`ENOSYS`). A regular
/// file or a directory can be opened with
/// [`open_at`](crate::fs::open_at) and read with
/// [`unix::fget_xattr`](crate::fs::unix::fget_xattr) there.
///
/// # Errors
///
/// As [`unix::get_xattr`](crate::fs::unix::get_xattr), and
/// [`InvalidInput`](crate::ErrorKind::InvalidInput) for a path that may
/// not be given there, an absolute one first of all.
pub fn get_xattr_at<P: AsPath + ?Sized>(
    dir: impl AsHandle,
    path: &P,
    name: &str,
    buf: &mut [u8],
    flags: XattrAtFlags,
) -> Result<Option<usize>> {
    let path = xattr_path(path.as_path_bytes(), flags)?;
    sys::fs::xattr::get_at(dir.as_handle(), path, flags, name.as_bytes(), buf)
}

/// As [`unix::set_xattr`](crate::fs::unix::set_xattr), with `path`
/// relative to the open directory `dir`: sets the extended attribute
/// `name` of what is there to `value`, which may be empty.
///
/// `setxattrat` (Linux 6.13): see [`get_xattr_at`].
///
/// # Errors
///
/// As [`unix::set_xattr`](crate::fs::unix::set_xattr) and
/// [`get_xattr_at`].
pub fn set_xattr_at<P: AsPath + ?Sized>(
    dir: impl AsHandle,
    path: &P,
    name: &str,
    value: &[u8],
    mode: crate::fs::unix::XattrMode,
    flags: XattrAtFlags,
) -> Result<()> {
    let path = xattr_path(path.as_path_bytes(), flags)?;
    sys::fs::xattr::set_at(dir.as_handle(), path, flags, name.as_bytes(), value, mode)
}

/// As [`unix::remove_xattr`](crate::fs::unix::remove_xattr), with `path`
/// relative to the open directory `dir`.
///
/// `removexattrat` (Linux 6.13): see [`get_xattr_at`].
///
/// # Errors
///
/// `ENODATA` when there is no such attribute; as [`get_xattr_at`]
/// otherwise.
pub fn remove_xattr_at<P: AsPath + ?Sized>(
    dir: impl AsHandle,
    path: &P,
    name: &str,
    flags: XattrAtFlags,
) -> Result<()> {
    let path = xattr_path(path.as_path_bytes(), flags)?;
    sys::fs::xattr::remove_at(dir.as_handle(), path, flags, name.as_bytes())
}

/// As [`unix::list_xattr`](crate::fs::unix::list_xattr), with `path`
/// relative to the open directory `dir`: writes into `buf` the names of
/// the extended attributes of what is there, each followed by a NUL byte,
/// and returns the number of bytes written. An empty `buf` asks for the
/// length.
///
/// `listxattrat` (Linux 6.13): see [`get_xattr_at`].
///
/// # Errors
///
/// As [`unix::list_xattr`](crate::fs::unix::list_xattr) and
/// [`get_xattr_at`].
pub fn list_xattr_at<P: AsPath + ?Sized>(
    dir: impl AsHandle,
    path: &P,
    buf: &mut [u8],
    flags: XattrAtFlags,
) -> Result<usize> {
    let path = xattr_path(path.as_path_bytes(), flags)?;
    sys::fs::xattr::list_at(dir.as_handle(), path, flags, buf)
}
