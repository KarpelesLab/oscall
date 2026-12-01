//! What only Linux has: mounting filesystems, and changing the root
//! directory. With the namespaces of
//! [`process::linux`](crate::process::linux), this is what the root of a
//! container is built from.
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
//! # Not covered
//!
//! The mount API of Linux 5.2 (`fsopen`, `fsconfig`, `fsmount`,
//! `move_mount`, `open_tree`, `mount_setattr`), which does the same with
//! file descriptors, and listing what is mounted (`/proc/self/mountinfo`,
//! `statmount`): [`raw::linux`](crate::raw::linux) makes those calls.

use crate::{AsPath, Result, sys};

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
/// It applies to one mount point: those under it are not changed (the
/// recursive form is `mount_setattr`, not covered).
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
/// directory `to`: `MS_MOVE`.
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
