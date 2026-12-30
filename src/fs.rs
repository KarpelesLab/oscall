//! Files, directories and their metadata.
//!
//! [`open`] returns an [`OwnedHandle`], which the functions of
//! [`io`](crate::io) read, write and seek, and which is closed when dropped.
//! The functions here cover what is specific to files: metadata, size,
//! durability, locks, and the directory tree.
//!
//! Paths are byte strings ([`AsPath`]): see that trait for their encoding.
//! A relative path is relative to the current directory of the process. The
//! functions that return a path write it into a buffer the caller provides,
//! and fail with [`ErrorKind::BufferTooSmall`] when it does not fit; with
//! the `alloc` feature, a `_vec` variant returns a `Vec<u8>` of the right
//! size instead.
//!
//! # Long paths on Windows
//!
//! Win32 refuses a path of 260 UTF-16 units or more (248 for a directory),
//! unless it is written in the extended form: absolute, with `\` alone as
//! its separator, no `.` or `..`, and `\\?\` in front. oscall does what
//! `std` does: a path that is too long once made absolute is passed to the
//! system in that form (`GetFullPathNameW`), so that long paths work as
//! they do elsewhere, and a path that is already in that form is left
//! alone. This holds for every function of this module that takes a path,
//! except [`set_current_dir`], as the current directory itself cannot be
//! that long, and the target of [`symlink`], which is stored as given.
//! Paths longer than 511 bytes (511 UTF-16 units on Windows) may need the
//! `alloc` feature.
//!
//! # Working under a directory
//!
//! The functions whose name ends in `_at` ([`open_at`], [`metadata_at`],
//! [`rename_at`]...) take an open directory and a path relative to it,
//! instead of a path relative to the current directory. The directory is
//! any handle open on one: a [`Dir`], or what [`open`] returns with
//! [`OpenOptions::directory`]. A handle keeps naming the same directory
//! whatever is renamed or replaced above it, so a tree can be walked, filled
//! or removed without ever looking a whole path up again: that is what
//! makes these functions free of the races paths have.
//!
//! The path must be relative: [`ErrorKind::InvalidInput`] otherwise, on
//! every system. `.` alone names the directory itself, and `..` its parent,
//! as anywhere in a path: `..` after a symbolic link is the parent of what
//! the link points to. Nothing **confines** the lookup to the directory:
//! `..` climbs above it, and a symbolic link found on the way is followed
//! wherever it leads, except in the last component where the function
//! says so. [`open_beneath`] is the open that stays under the directory.
//!
//! `openat`, `statx`, `mkdirat`, `unlinkat`... on Linux, the same family on
//! macOS, and the native model of WASI. A WASI host confines every
//! directory handle: a path that climbs above the directory, by `..` or by
//! a link, fails there with [`ErrorKind::PermissionDenied`]
//! (`ENOTCAPABLE`), whereas `sub/..` is fine. On Windows, `NtCreateFile` with a root directory, which takes
//! the path as the kernel does: oscall turns `/` into `\` and drops the
//! `.` components, and a path that starts with a drive (`C:`) is refused
//! like an absolute one. The kernel takes `..` for a name, and has no call
//! that opens the parent of a handle: for the part of the path up to its
//! last `..`, oscall opens one directory at a time, and for `..` the
//! directory that the path of the current one (`GetFinalPathNameByHandleW`)
//! names without its last component. That path is looked up again: if
//! the directory is moved in between, `..` is what is then where its
//! parent was, and may fail with [`ErrorKind::NotFound`]. `..` at the
//! root of a volume is the root itself, as `/..` is `/` elsewhere.
//!
//! # Watching a directory
//!
//! A [`Watcher`] is told what is created in a directory, removed from it,
//! renamed and written to: inotify on Linux, a kqueue on macOS,
//! `NtNotifyChangeDirectoryFile` on Windows. Where the system does not
//! name the entry (macOS, and changes that were lost) the change is a
//! [`ChangeKind::Rescan`]: list the directory again.
//!
//! # WebAssembly
//!
//! On WASI, a path is resolved against the directories the host preopened
//! for the program, the way `wasi-libc` does: the preopened directory whose
//! name is the longest prefix of the path is used, and a relative path is
//! looked up in the one named `.`. WASI has no permissions, no file locks
//! and no current directory: the functions that need them fail with
//! [`ErrorKind::Unsupported`], as said in each. Without WASI, every
//! function fails with that error.

use core::fmt;

use crate::time::Timestamp;
use crate::{AsHandle, AsPath, BorrowedHandle, ErrorKind, OwnedHandle, Result, sys};

pub(crate) mod watch;
#[cfg(feature = "alloc")]
pub use watch::NamedWatcher;
pub use watch::{Change, ChangeKind, Changes, Watcher};

/// How to open a file: see [`open`].
///
/// ```
/// use oscall::fs::OpenOptions;
///
/// // What `std::fs::File::create` does.
/// const CREATE: OpenOptions = OpenOptions::new().write(true).create(true).truncate(true);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct OpenOptions {
    pub(crate) read: bool,
    pub(crate) write: bool,
    pub(crate) append: bool,
    pub(crate) create: bool,
    pub(crate) create_new: bool,
    pub(crate) truncate: bool,
    pub(crate) no_follow: bool,
    pub(crate) directory: bool,
    pub(crate) mode: u32,
    /// Set by `windows::OpenOptionsExt`.
    #[cfg(windows)]
    pub(crate) execute: bool,
    /// Set by `linux::OpenOptionsExt`.
    #[cfg(any(target_os = "linux", target_os = "fullrust"))]
    pub(crate) path_only: bool,
    /// Set by `linux::OpenOptionsExt`.
    #[cfg(any(target_os = "linux", target_os = "fullrust"))]
    pub(crate) tmpfile: bool,
    /// Set by `linux::OpenOptionsExt`.
    #[cfg(any(target_os = "linux", target_os = "fullrust"))]
    pub(crate) tmpfile_no_link: bool,
    /// Set by `linux::OpenOptionsExt`.
    #[cfg(any(target_os = "linux", target_os = "fullrust"))]
    pub(crate) exclusive: bool,
    /// Set by `unix::OpenOptionsExt`: the system's own flags, added to
    /// those the other options make, the access mode left out.
    #[cfg(any(target_os = "linux", target_os = "fullrust", target_os = "macos"))]
    pub(crate) custom_flags: i32,
    /// Set by `unix::OpenOptionsExt`.
    #[cfg(any(target_os = "linux", target_os = "fullrust", target_os = "macos"))]
    pub(crate) nonblocking: bool,
}

impl OpenOptions {
    /// Options that open nothing yet: at least one of [`read`](Self::read),
    /// [`write`](Self::write) and [`append`](Self::append) must be set.
    #[inline]
    pub const fn new() -> Self {
        Self {
            read: false,
            write: false,
            append: false,
            create: false,
            create_new: false,
            truncate: false,
            no_follow: false,
            directory: false,
            mode: 0o666,
            #[cfg(windows)]
            execute: false,
            #[cfg(any(target_os = "linux", target_os = "fullrust"))]
            path_only: false,
            #[cfg(any(target_os = "linux", target_os = "fullrust"))]
            tmpfile: false,
            #[cfg(any(target_os = "linux", target_os = "fullrust"))]
            tmpfile_no_link: false,
            #[cfg(any(target_os = "linux", target_os = "fullrust"))]
            exclusive: false,
            #[cfg(any(target_os = "linux", target_os = "fullrust", target_os = "macos"))]
            custom_flags: 0,
            #[cfg(any(target_os = "linux", target_os = "fullrust", target_os = "macos"))]
            nonblocking: false,
        }
    }

    /// Opens the file for reading.
    #[inline]
    pub const fn read(mut self, read: bool) -> Self {
        self.read = read;
        self
    }

    /// Opens the file for writing.
    #[inline]
    pub const fn write(mut self, write: bool) -> Self {
        self.write = write;
        self
    }

    /// Opens the file for appending: every write goes to the end of the
    /// file, atomically, wherever the handle's position is. Implies write
    /// access, and cannot be combined with [`truncate`](Self::truncate).
    #[inline]
    pub const fn append(mut self, append: bool) -> Self {
        self.append = append;
        self
    }

    /// Creates the file if it does not exist. Needs write or append access.
    #[inline]
    pub const fn create(mut self, create: bool) -> Self {
        self.create = create;
        self
    }

    /// Creates the file, and fails with [`ErrorKind::AlreadyExists`] if
    /// anything has that name already, a symbolic link included. The check
    /// and the creation are one atomic step. Needs write or append access;
    /// [`create`](Self::create) and [`truncate`](Self::truncate) are then
    /// ignored.
    #[inline]
    pub const fn create_new(mut self, create_new: bool) -> Self {
        self.create_new = create_new;
        self
    }

    /// Empties the file if it exists. Needs write access.
    #[inline]
    pub const fn truncate(mut self, truncate: bool) -> Self {
        self.truncate = truncate;
        self
    }

    /// Fails with [`ErrorKind::FilesystemLoop`] if the last component of the
    /// path is a symbolic link, instead of opening what it points to. Links
    /// in the directories leading to it are still followed.
    ///
    /// `O_NOFOLLOW` on Linux and macOS. On Windows the link itself is opened
    /// (`FILE_FLAG_OPEN_REPARSE_POINT`), recognised and refused. On WASI the
    /// path is looked at before it is opened, as not every host refuses a
    /// link by itself: the check and the open are two steps there.
    #[inline]
    pub const fn no_follow(mut self, no_follow: bool) -> Self {
        self.no_follow = no_follow;
        self
    }

    /// Opens a directory, and fails with [`ErrorKind::NotADirectory`] if the
    /// path names anything else. Only read access may be asked for.
    ///
    /// The handle can be listed ([`Dir::from_handle`]), described
    /// ([`handle_metadata`]) and synchronised, not read or written.
    /// `O_DIRECTORY` on Linux, macOS and WASI, `FILE_FLAG_BACKUP_SEMANTICS`
    /// on Windows.
    ///
    /// Without this option a directory is opened for reading by Linux,
    /// macOS and WASI all the same, and refused by Windows
    /// ([`ErrorKind::IsADirectory`]). Opening one for writing fails with
    /// [`ErrorKind::IsADirectory`] everywhere.
    #[inline]
    pub const fn directory(mut self, directory: bool) -> Self {
        self.directory = directory;
        self
    }

    /// The Unix permission bits a file is created with, if it is created;
    /// `0o666` by default. The process's `umask` is applied to them.
    ///
    /// Windows and WASI have no such permissions and ignore it.
    #[inline]
    pub const fn mode(mut self, mode: u32) -> Self {
        self.mode = mode;
        self
    }

    /// The checks that are the same on every platform.
    pub(crate) fn check(&self) -> Result<()> {
        let writes = self.write || self.append;
        let truncate = self.truncate && !self.create_new;
        #[cfg(any(target_os = "linux", target_os = "fullrust"))]
        if self.path_only || self.tmpfile || self.tmpfile_no_link || self.exclusive {
            return linux::check(self);
        }
        let valid = if self.directory {
            self.read && !writes && !self.create && !self.create_new && !self.truncate
        } else {
            (self.read || writes)
                && (writes || !(self.create || self.create_new || self.truncate))
                && !(truncate && (self.append || !self.write))
        };
        if valid {
            Ok(())
        } else {
            Err(ErrorKind::InvalidInput.into())
        }
    }
}

impl Default for OpenOptions {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

/// Opens a file, or a directory, and returns a handle to it.
///
/// The handle is private to the process (close-on-exec, not inheritable).
/// On Windows the file is opened with every sharing mode, like `std` does:
/// it can be opened again, renamed and deleted while the handle is open.
///
/// `openat` on Linux, `open` on macOS, `CreateFileW` on Windows,
/// `path_open` on WASI.
///
/// # Errors
///
/// [`ErrorKind::InvalidInput`] if the options make no sense together: no
/// access at all, creating or truncating without write access, truncating
/// when appending, or more than read access to a directory. Otherwise what
/// the system reports, [`ErrorKind::NotFound`], [`ErrorKind::AlreadyExists`]
/// and [`ErrorKind::PermissionDenied`] being the common ones.
#[inline]
pub fn open<P: AsPath + ?Sized>(path: &P, options: &OpenOptions) -> Result<OwnedHandle> {
    options.check()?;
    sys::fs::open(path.as_path_bytes(), options)
}

/// Checks the path given to one of the `_at` functions: not empty, and
/// relative.
fn relative(path: &[u8]) -> Result<&[u8]> {
    // As everywhere else: the empty path names nothing.
    let Some(&first) = path.first() else {
        return Err(ErrorKind::NotFound.into());
    };
    if path.contains(&0) || sys::fs::is_separator(first) {
        return Err(ErrorKind::InvalidInput.into());
    }
    Ok(path)
}

/// As [`open`], with `path` relative to the open directory `dir`: see
/// [the module's documentation](self#working-under-a-directory) for what
/// the path may be.
///
/// With [`OpenOptions::no_follow`], or a name `dir` was just listed to
/// have, what is opened is what `dir` holds: this is how a tree is walked
/// without following a link out of it.
///
/// `openat` on Linux and macOS, `path_open` on WASI, `NtCreateFile` on
/// Windows.
///
/// # Errors
///
/// As [`open`], and [`ErrorKind::InvalidInput`] for a path that is
/// absolute.
#[inline]
pub fn open_at<P: AsPath + ?Sized>(
    dir: impl AsHandle,
    path: &P,
    options: &OpenOptions,
) -> Result<OwnedHandle> {
    options.check()?;
    sys::fs::open_at(dir.as_handle(), relative(path.as_path_bytes())?, options)
}

/// As [`open_at`], with the lookup confined to `dir`: nothing in `path`
/// leads out of it, neither `..` nor a symbolic link, on the way or in the
/// last component. A path that would leave fails with
/// [`ErrorKind::CrossesDevices`], which is what Linux answers (`EXDEV`).
///
/// - `..` is the parent as long as it stays under `dir`: `sub/../file` is
///   `file`, and `..` from `dir` itself leaves.
/// - An absolute path leaves, and so does a link whose target is absolute,
///   even one that leads back under `dir`. On Windows a junction is such a
///   link, and so is a path or a target that starts with a drive.
/// - A link whose target is relative is followed, its target looked up
///   from where the link is, under the same rules; at most 40 of them, as
///   Linux does ([`ErrorKind::FilesystemLoop`] after). The last component
///   is followed too, unless [`OpenOptions::no_follow`] says otherwise; a
///   file created through a link that points to nothing is created where
///   it points, if that is under `dir`. With
///   [`OpenOptions::create_new`] it is not followed: a link is an entry
///   that exists ([`ErrorKind::AlreadyExists`]), as Linux has it.
/// - The mount points under `dir` are crossed.
///
/// This is the semantics of Linux's `RESOLVE_BENEATH`. Its sibling
/// `RESOLVE_IN_ROOT`, which would read `/` and the `..` of `dir` as `dir`
/// itself, as `chroot` does, is not offered: it gives the absolute targets
/// of links a meaning, and on Windows these name a drive, a server or a
/// volume as well as a path, which have no meaning under a directory. Here
/// the answer is the same on every system.
///
/// `openat2` with `RESOLVE_BENEATH` on Linux 5.6 and later, in one step.
/// Where the kernel does not have it or a filter refuses it (`ENOSYS`, as
/// under some `seccomp` filters and qemu-user, or `EPERM`), and on macOS,
/// Windows and WASI, oscall walks the path itself: one component at a
/// time, each directory opened without following a link
/// ([`OpenOptions::no_follow`]), a link read ([`read_link_at`]) and its
/// target put in its place, and `..` by opening again from `dir` the
/// directories that lead to the parent. Each step looks one name up in a
/// directory that is under `dir`, so no rename made meanwhile can lead
/// the walk out; one can make it fail, where a directory it went through
/// is replaced by a link. The path and each target must then be shorter
/// than 4096 bytes ([`ErrorKind::InvalidFilename`]). macOS declares an
/// `O_RESOLVE_BENEATH` (`0x1000`, the value of `FMARK` for older kernels),
/// but documents neither which kernels honour it nor how, and a kernel
/// that ignored it would open whatever the path leads to: it is not used.
/// WASI hosts confine every lookup to the directory by themselves.
///
/// # Errors
///
/// As [`open_at`], [`ErrorKind::CrossesDevices`] for a path that would
/// leave `dir`, and [`ErrorKind::FilesystemLoop`] for too many links.
pub fn open_beneath<P: AsPath + ?Sized>(
    dir: impl AsHandle,
    path: &P,
    options: &OpenOptions,
) -> Result<OwnedHandle> {
    options.check()?;
    let path = path.as_path_bytes();
    if path.is_empty() {
        return Err(ErrorKind::NotFound.into());
    }
    if path.contains(&0) {
        return Err(ErrorKind::InvalidInput.into());
    }
    let dir = dir.as_handle();
    #[cfg(any(target_os = "linux", target_os = "fullrust"))]
    if let Some(result) = sys::fs::open_beneath(dir, path, options) {
        return result;
    }
    beneath::open(dir, path, options)
}

/// [`open_beneath`] where the system does not resolve paths beneath a
/// directory: the path walked one component at a time.
mod beneath {
    use super::{OpenOptions, read_link_at};
    use crate::{AsHandle, BorrowedHandle, Error, ErrorKind, OwnedHandle, Result, sys};

    /// The longest path, and link target, that is walked, as Linux's
    /// `PATH_MAX`.
    const MAX: usize = 4096;
    /// How many links are followed, as on Linux.
    const LINKS: usize = 40;
    /// How a directory on the way is opened: without following a link,
    /// to read the link instead.
    const DIRECTORY: OpenOptions = OpenOptions::new()
        .read(true)
        .directory(true)
        .no_follow(true);

    fn is_separator(c: u8) -> bool {
        sys::fs::is_separator(c)
    }

    /// Whether `path` starts at a root, or on Windows at a drive.
    fn is_absolute(path: &[u8]) -> bool {
        path.first().is_some_and(|&c| is_separator(c))
            || (cfg!(windows) && path.get(1) == Some(&b':'))
    }

    /// Whether the handle is of a path alone, which only Linux opens.
    fn path_only(options: &OpenOptions) -> bool {
        #[cfg(any(target_os = "linux", target_os = "fullrust"))]
        return options.path_only;
        #[cfg(not(any(target_os = "linux", target_os = "fullrust")))]
        {
            let _ = options;
            false
        }
    }

    fn escape() -> Error {
        ErrorKind::CrossesDevices.into()
    }

    fn too_long() -> Error {
        ErrorKind::InvalidFilename.into()
    }

    /// Opens the directory `names` (separated by `/`) names under `root`,
    /// one at a time and following no link; `None` for `root` itself.
    fn reopen(root: BorrowedHandle<'_>, names: &[u8]) -> Result<Option<OwnedHandle>> {
        let mut current: Option<OwnedHandle> = None;
        for name in names.split(|&c| c == b'/').filter(|name| !name.is_empty()) {
            let here = current.as_ref().map_or(root, |handle| handle.as_handle());
            current = Some(super::open_at(here, name, &DIRECTORY)?);
        }
        Ok(current)
    }

    pub(super) fn open(
        root: BorrowedHandle<'_>,
        path: &[u8],
        options: &OpenOptions,
    ) -> Result<OwnedHandle> {
        if is_absolute(path) {
            return Err(escape());
        }
        // What remains to be looked up is `stack[p..]`, at its end: the
        // target of a link takes the place of the link's name in front of
        // what follows it.
        let mut stack = [0u8; MAX];
        let mut p = MAX.checked_sub(path.len()).ok_or_else(too_long)?;
        stack[p..].copy_from_slice(path);
        // The names of the directories from `root` to `current`, with a `/`
        // in front of each: what `..` goes back along.
        let mut names = [0u8; MAX];
        let mut q = 0;
        let mut current: Option<OwnedHandle> = None;
        let mut target = [0u8; MAX];
        let mut links = 0;

        loop {
            while p < MAX && is_separator(stack[p]) {
                p += 1;
            }
            if p == MAX {
                // The path ends with a directory: `.`, `..` or a separator.
                let here = current.as_ref().map_or(root, |handle| handle.as_handle());
                return super::open_at(here, ".", options);
            }
            let start = p;
            p += stack[p..]
                .iter()
                .position(|&c| is_separator(c))
                .unwrap_or(MAX - p);
            // The last component, that a separator does not follow.
            let last = p == MAX;
            let name = &stack[start..p];
            if name == b"." {
                continue;
            }
            if name == b".." {
                if q == 0 {
                    return Err(escape());
                }
                q = names[..q].iter().rposition(|&c| c == b'/').unwrap_or(0);
                current = reopen(root, &names[..q])?;
                continue;
            }

            let here = current.as_ref().map_or(root, |handle| handle.as_handle());
            // A file created new is never created through a link: the link
            // is there, and the open fails (`O_EXCL`, which `openat2` has
            // the same way).
            let follow = !last || !(options.no_follow || options.create_new);
            // On Windows a link opened as one can be changed by the
            // options (emptied, overwritten): it is looked for first.
            let link = if cfg!(windows) && last && follow {
                read_link_at(here, name, &mut target).ok()
            } else {
                None
            };
            let len = match link {
                Some(len) => len,
                None => {
                    let opened = if last {
                        super::open_at(here, name, &options.no_follow(true))
                    } else {
                        super::open_at(here, name, &DIRECTORY)
                    };
                    let error = match opened {
                        // A handle of a path alone is opened on a link
                        // itself, which `O_NOFOLLOW` does not refuse with
                        // `O_PATH`: the link is read instead, when it is to
                        // be followed.
                        Ok(handle)
                            if last
                                && follow
                                && path_only(options)
                                && super::handle_metadata(&handle)?.file_type()
                                    == super::FileType::Symlink =>
                        {
                            None
                        }
                        Ok(handle) if last => return Ok(handle),
                        Ok(handle) => {
                            let room = names.get_mut(q..q + 1 + name.len()).ok_or_else(too_long)?;
                            room[0] = b'/';
                            room[1..].copy_from_slice(name);
                            q += room.len();
                            current = Some(handle);
                            continue;
                        }
                        Err(error) => Some(error),
                    };
                    // Refused: because it is a link, or for a reason of its
                    // own, which is then the answer.
                    match error {
                        Some(error) if !follow => return Err(error),
                        Some(error) => match read_link_at(here, name, &mut target) {
                            Ok(len) => len,
                            Err(_) => return Err(error),
                        },
                        None => read_link_at(here, name, &mut target)?,
                    }
                }
            };

            links += 1;
            if links > LINKS {
                return Err(ErrorKind::FilesystemLoop.into());
            }
            let target = &target[..len];
            if target.is_empty() {
                return Err(ErrorKind::NotFound.into());
            }
            if is_absolute(target) {
                return Err(escape());
            }
            // In place of the name, in front of the separator that follows
            // it if any.
            p = p.checked_sub(len).ok_or_else(too_long)?;
            stack[p..p + len].copy_from_slice(target);
        }
    }
}

/// What kind of object a path or a handle names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FileType {
    /// A regular file.
    File,
    /// A directory.
    Directory,
    /// A symbolic link. On Windows, a junction is one too.
    Symlink,
    /// A block device.
    BlockDevice,
    /// A character device: a terminal, `/dev/null`, a Windows console.
    CharDevice,
    /// A pipe or a FIFO.
    Fifo,
    /// A socket.
    Socket,
    /// Something else, or something the system did not identify.
    Unknown,
}

/// The permissions of a file, as Unix permission bits.
///
/// Linux and macOS store these twelve bits (`rwxrwxrwx`, and set-user-ID,
/// set-group-ID and sticky above them) with each file. Windows only has a
/// read-only attribute: a file's permissions read as `0o666`, or `0o444`
/// when it is read-only (`0o777` and `0o555` for a directory), and setting
/// permissions makes the file read-only when no write bit is set. WASI has
/// no permissions at all: they read as `0o666` or `0o777`, and cannot be
/// set.
///
/// [`readonly`](Self::readonly) is the part every system agrees on.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Permissions(u32);

impl Permissions {
    /// Permissions from Unix permission bits; other bits are dropped.
    #[inline]
    pub const fn from_mode(mode: u32) -> Self {
        Self(mode & 0o7777)
    }

    /// The Unix permission bits.
    #[inline]
    pub const fn mode(self) -> u32 {
        self.0
    }

    /// Whether nobody is allowed to write: no write bit is set.
    ///
    /// The system may still let this process write (the superuser on Unix),
    /// or stop it for other reasons.
    #[inline]
    pub const fn readonly(self) -> bool {
        self.0 & 0o222 == 0
    }

    /// Removes every write bit (`true`), or gives the owner the right to
    /// write (`false`). The other bits are kept.
    #[inline]
    pub const fn set_readonly(&mut self, readonly: bool) {
        if readonly {
            self.0 &= !0o222;
        } else {
            self.0 |= 0o200;
        }
    }
}

impl fmt::Debug for Permissions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Permissions({:#o})", self.0)
    }
}

/// What the system knows about a file: see [`metadata`],
/// [`symlink_metadata`] and [`handle_metadata`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Metadata {
    pub(crate) file_type: FileType,
    pub(crate) len: u64,
    pub(crate) mode: u32,
    pub(crate) modified: Timestamp,
    pub(crate) accessed: Timestamp,
    pub(crate) created: Option<Timestamp>,
    pub(crate) links: u64,
    pub(crate) device: u64,
    pub(crate) inode: u64,
    /// What the system has that is not portable: the whole `st_mode` on
    /// Linux and macOS, the file attributes on Windows.
    pub(crate) raw: u32,
    /// What only Linux and macOS have: see `unix::MetadataExt`. Zero
    /// elsewhere.
    pub(crate) unix: UnixMetadata,
}

/// The part of the metadata that only Linux and macOS have.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub(crate) struct UnixMetadata {
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) rdev: u64,
    pub(crate) blocks: u64,
    pub(crate) block_size: u32,
}

impl Metadata {
    /// The kind of object.
    #[inline]
    pub const fn file_type(&self) -> FileType {
        self.file_type
    }

    /// Whether it is a regular file.
    #[inline]
    pub const fn is_file(&self) -> bool {
        matches!(self.file_type, FileType::File)
    }

    /// Whether it is a directory.
    #[inline]
    pub const fn is_dir(&self) -> bool {
        matches!(self.file_type, FileType::Directory)
    }

    /// Whether it is a symbolic link, which only [`symlink_metadata`]
    /// reports.
    #[inline]
    pub const fn is_symlink(&self) -> bool {
        matches!(self.file_type, FileType::Symlink)
    }

    /// The size of a file in bytes. For anything else the value is the
    /// system's own and means little.
    #[inline]
    #[allow(clippy::len_without_is_empty)]
    pub const fn len(&self) -> u64 {
        self.len
    }

    /// The permissions.
    #[inline]
    pub const fn permissions(&self) -> Permissions {
        Permissions(self.mode)
    }

    /// When the content was last modified.
    #[inline]
    pub const fn modified(&self) -> Timestamp {
        self.modified
    }

    /// When the content was last read. Most systems update it lazily, or
    /// not at all.
    #[inline]
    pub const fn accessed(&self) -> Timestamp {
        self.accessed
    }

    /// When the file was created, if the system and the filesystem record
    /// it: always on Windows and macOS, on most filesystems on Linux, never
    /// on WASI.
    #[inline]
    pub const fn created(&self) -> Option<Timestamp> {
        self.created
    }

    /// The number of hard links to the file: of names it has.
    #[inline]
    pub const fn links(&self) -> u64 {
        self.links
    }

    /// The identifier of the filesystem or volume the file is on: `st_dev`
    /// on Linux and macOS (as `std` reports it), the volume serial number
    /// on Windows.
    #[inline]
    pub const fn device(&self) -> u64 {
        self.device
    }

    /// The identifier of the file within its [`device`](Self::device): the
    /// inode number on Linux, macOS and WASI, the file index on Windows.
    /// Two paths or handles with the same device and inode are the same
    /// file.
    #[inline]
    pub const fn inode(&self) -> u64 {
        self.inode
    }
}

/// The metadata of what `path` names, following symbolic links.
///
/// `statx` on Linux, `stat` on macOS, `path_filestat_get` on WASI. On
/// Windows the file is opened to be queried (`GetFileInformationByHandle`).
#[inline]
pub fn metadata<P: AsPath + ?Sized>(path: &P) -> Result<Metadata> {
    sys::fs::metadata(path.as_path_bytes(), true)
}

/// The metadata of what `path` names, without following a symbolic link in
/// its last component: a link is described itself.
#[inline]
pub fn symlink_metadata<P: AsPath + ?Sized>(path: &P) -> Result<Metadata> {
    sys::fs::metadata(path.as_path_bytes(), false)
}

/// As [`metadata`], with `path` relative to the open directory `dir`: see
/// [the module's documentation](self#working-under-a-directory).
///
/// `statx` on Linux, `fstatat` on macOS, `path_filestat_get` on WASI. On
/// Windows the file is opened (`NtCreateFile`) to be queried.
#[inline]
pub fn metadata_at<P: AsPath + ?Sized>(dir: impl AsHandle, path: &P) -> Result<Metadata> {
    sys::fs::metadata_at(dir.as_handle(), relative(path.as_path_bytes())?, true)
}

/// As [`symlink_metadata`], with `path` relative to the open directory
/// `dir`: see [the module's documentation](self#working-under-a-directory).
#[inline]
pub fn symlink_metadata_at<P: AsPath + ?Sized>(dir: impl AsHandle, path: &P) -> Result<Metadata> {
    sys::fs::metadata_at(dir.as_handle(), relative(path.as_path_bytes())?, false)
}

/// The metadata of an open file or directory.
///
/// A pipe or a terminal is described too, as far as its type goes.
#[inline]
pub fn handle_metadata(handle: impl AsHandle) -> Result<Metadata> {
    sys::fs::handle_metadata(handle.as_handle())
}

/// Sets the size of an open file: it is cut, or extended with zeroes. The
/// handle must be open for writing; its position does not move.
///
/// `ftruncate` on Linux and macOS, `SetFileInformationByHandle` on Windows,
/// `fd_filestat_set_size` on WASI.
#[inline]
pub fn set_len(handle: impl AsHandle, len: u64) -> Result<()> {
    if len > i64::MAX as u64 {
        return Err(ErrorKind::InvalidInput.into());
    }
    sys::fs::set_len(handle.as_handle(), len)
}

/// Waits until the content and the metadata of an open file are on the
/// storage device.
///
/// `fsync` on Linux, `FlushFileBuffers` on Windows, `fd_sync` on WASI. On
/// macOS, `fcntl(F_FULLFSYNC)`, as `fsync` there does not ask the device to
/// flush its cache; `fsync` is the fallback for the filesystems that lack
/// it.
#[inline]
pub fn sync_all(handle: impl AsHandle) -> Result<()> {
    sys::fs::sync(handle.as_handle(), false)
}

/// As [`sync_all`], but metadata that is not needed to read the content
/// back (the timestamps) may be left for later, which can save a write.
///
/// `fdatasync` on Linux, `fd_datasync` on WASI. The same as [`sync_all`] on
/// macOS and Windows.
#[inline]
pub fn sync_data(handle: impl AsHandle) -> Result<()> {
    sys::fs::sync(handle.as_handle(), true)
}

/// Reserves storage for an open file and extends it to at least `len`
/// bytes. The reservation lets the caller write those bytes later without
/// running out of space, subject to the filesystem limits below.
///
/// The file keeps its contents and any bytes added read as zeroes. A file
/// already at least `len` bytes long keeps its length. The handle must be
/// open for writing and its position does not move.
///
/// On macOS and Windows, keep other threads and processes from changing
/// the length of the file during this call. Checking the length, reserving
/// space and extending the file are separate operations. A concurrent
/// append can otherwise be cut off.
///
/// [`set_len`] can leave a hole where the filesystem supports one.
/// Reserving storage fails with [`ErrorKind::StorageFull`] when there
/// is too little space.
///
/// - Linux: `fallocate`. A filesystem that cannot reserve space fails with
///   [`ErrorKind::Unsupported`] (ZFS, NFS before 4.2, some FUSE ones).
/// - macOS: `fcntl(F_PREALLOCATE)` for what the file lacks beyond the
///   space it already has, then `ftruncate`. Holes that are already inside
///   the file stay holes.
/// - Windows: `SetFileInformationByHandle` (`FileAllocationInfo`, then
///   `FileEndOfFileInfo`). A sparse file may keep its holes.
/// - WASI: `fd_allocate`, which hosts implement as they can: one may fail
///   with [`ErrorKind::Unsupported`], another only make the file longer
///   without reserving anything.
#[inline]
pub fn allocate(handle: impl AsHandle, len: u64) -> Result<()> {
    if len > i64::MAX as u64 {
        return Err(ErrorKind::InvalidInput.into());
    }
    let handle = handle.as_handle();
    if len == 0 {
        // Nothing to reserve, which some systems refuse to be asked: only
        // the handle is checked.
        return sys::fs::handle_metadata(handle).map(drop);
    }
    sys::fs::allocate(handle, len)
}

/// macOS and Windows reserve space and extend the file in separate
/// calls. Recheck the length after the reservation to preserve any growth
/// in the meantime. The final check and resize still need coordination.
#[cfg(any(target_os = "macos", windows, test))]
pub(crate) fn allocate_in_steps(
    len: u64,
    sizes: impl Fn() -> Result<(u64, u64)>,
    reserve: impl FnOnce(u64) -> Result<()>,
    extend: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let (size, allocated) = sizes()?;
    // Even setting the allocation can truncate a longer file on Windows.
    if size >= len {
        return Ok(());
    }
    if allocated < len {
        reserve(len - allocated)?;
        let (size, _) = sizes()?;
        if size >= len {
            return Ok(());
        }
    }
    extend()
}

/// Punches a hole in an open file: the `len` bytes from `offset` read as
/// zeroes afterwards, and the filesystem frees the storage they took.
///
/// The file keeps its size. A range entirely past its end does nothing,
/// and a range across the end leaves any storage reserved beyond it alone.
/// This call reads the size before punching the hole. Avoid concurrent
/// changes to the length, especially on macOS where zeroes written at the
/// edges of a hole could extend a file another writer has shortened.
/// The handle must be open for writing and its position does not move.
///
/// A filesystem frees whole blocks only. Where the range starts or ends
/// inside a block, the system or, on macOS, oscall writes zeroes over
/// the part of that block in the range.
#[cfg_attr(
    any(target_os = "linux", target_os = "fullrust", target_os = "macos"),
    doc = "[`seek_hole`](crate::io::unix::seek_hole) can find the holes afterwards."
)]
///
/// - Linux: `fallocate` with `FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE`.
///   A filesystem that cannot punch holes fails with
///   [`ErrorKind::Unsupported`] (ext3 without extents, older NFS, some FUSE
///   ones).
/// - macOS: `fcntl(F_PUNCHHOLE)` for the whole blocks of the range, of the
///   size `fstatfs` gives, and `pwrite` of zeroes for the partial blocks at
///   its edges. A range within a single block is only written with zeroes;
///   otherwise a filesystem that cannot punch holes (HFS+) fails with
///   [`ErrorKind::Unsupported`].
/// - Windows: the file is made sparse (`FSCTL_SET_SPARSE`), which it stays,
///   then `FSCTL_SET_ZERO_DATA`. A filesystem without sparse files (FAT)
///   fails with [`ErrorKind::Unsupported`].
/// - WASI has no such call: fails with [`ErrorKind::Unsupported`].
///
/// # Errors
///
/// [`ErrorKind::InvalidInput`] when `offset + len` is beyond `i64::MAX`;
/// otherwise what the system reports.
#[inline]
pub fn punch_hole(handle: impl AsHandle, offset: u64, len: u64) -> Result<()> {
    match offset.checked_add(len) {
        Some(end) if end <= i64::MAX as u64 => {}
        _ => return Err(ErrorKind::InvalidInput.into()),
    }
    let handle = handle.as_handle();
    if len == 0 {
        // Nothing to punch, which some systems refuse to be asked: only the
        // handle is checked.
        return sys::fs::handle_metadata(handle).map(drop);
    }
    sys::fs::punch_hole(handle, offset, len)
}

/// Sets the permissions of what `path` names, following symbolic links.
///
/// `fchmodat` on Linux, `chmod` on macOS. On Windows only the read-only
/// attribute is changed: see [`Permissions`].
///
/// WASI has no permissions: fails with [`ErrorKind::Unsupported`].
#[inline]
pub fn set_permissions<P: AsPath + ?Sized>(path: &P, permissions: Permissions) -> Result<()> {
    sys::fs::set_permissions(path.as_path_bytes(), permissions.0)
}

/// As [`set_permissions`], with `path` relative to the open directory
/// `dir`: see [the module's documentation](self#working-under-a-directory).
///
/// `fchmodat` on Linux and macOS. On Windows the file is opened
/// (`NtCreateFile`) to have its read-only attribute changed.
///
/// WASI has no permissions: fails with [`ErrorKind::Unsupported`].
#[inline]
pub fn set_permissions_at<P: AsPath + ?Sized>(
    dir: impl AsHandle,
    path: &P,
    permissions: Permissions,
) -> Result<()> {
    sys::fs::set_permissions_at(
        dir.as_handle(),
        relative(path.as_path_bytes())?,
        permissions.0,
    )
}

/// Sets the permissions of an open file.
///
/// `fchmod` on Linux and macOS. On Linux the handle may be one of a path
/// alone (`linux::OpenOptionsExt::path_only`), which `fchmod` refuses:
/// `fchmodat2` with `AT_EMPTY_PATH` is then made (Linux 6.6), and before
/// that `fchmodat` on `/proc/self/fd/<handle>`; a symbolic link has no
/// permissions to change ([`ErrorKind::Unsupported`]). On Windows only the
/// read-only attribute is changed (see [`Permissions`]), and the handle
/// must be open for writing.
///
/// WASI has no permissions: fails with [`ErrorKind::Unsupported`].
#[inline]
pub fn set_handle_permissions(handle: impl AsHandle, permissions: Permissions) -> Result<()> {
    sys::fs::set_handle_permissions(handle.as_handle(), permissions.0)
}

/// The timestamps to give a file: see [`set_times`]. Those that are not
/// set are left as they are.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FileTimes {
    pub(crate) accessed: Option<Timestamp>,
    pub(crate) modified: Option<Timestamp>,
    /// Set by `unix::FileTimesExt`: the time of the system when the call
    /// is made, in place of `accessed`.
    #[cfg(any(target_os = "linux", target_os = "fullrust", target_os = "macos"))]
    pub(crate) accessed_now: bool,
    /// As `accessed_now`, for `modified`.
    #[cfg(any(target_os = "linux", target_os = "fullrust", target_os = "macos"))]
    pub(crate) modified_now: bool,
}

impl FileTimes {
    /// No timestamp to change.
    #[inline]
    pub const fn new() -> Self {
        Self {
            accessed: None,
            modified: None,
            #[cfg(any(target_os = "linux", target_os = "fullrust", target_os = "macos"))]
            accessed_now: false,
            #[cfg(any(target_os = "linux", target_os = "fullrust", target_os = "macos"))]
            modified_now: false,
        }
    }

    /// Sets the time of last access.
    #[inline]
    pub const fn accessed(mut self, time: Timestamp) -> Self {
        self.accessed = Some(time);
        #[cfg(any(target_os = "linux", target_os = "fullrust", target_os = "macos"))]
        {
            self.accessed_now = false;
        }
        self
    }

    /// Sets the time of last modification.
    #[inline]
    pub const fn modified(mut self, time: Timestamp) -> Self {
        self.modified = Some(time);
        #[cfg(any(target_os = "linux", target_os = "fullrust", target_os = "macos"))]
        {
            self.modified_now = false;
        }
        self
    }

    fn check(&self) -> Result<()> {
        for time in [self.accessed, self.modified].into_iter().flatten() {
            if time.nanos >= 1_000_000_000 {
                return Err(ErrorKind::InvalidInput.into());
            }
        }
        Ok(())
    }
}

/// Sets the access and modification times of what `path` names, following
/// symbolic links.
///
/// The filesystem keeps what precision it has: 100 ns on NTFS, one
/// nanosecond on most others, two seconds on FAT. A time the system cannot
/// represent (before 1601 on Windows, before 1970 on WASI) fails with
/// [`ErrorKind::InvalidInput`], as does a [`Timestamp`] whose nanoseconds
/// are not below one second.
///
/// `utimensat` on Linux and macOS, `SetFileTime` on Windows,
/// `path_filestat_set_times` on WASI.
#[inline]
pub fn set_times<P: AsPath + ?Sized>(path: &P, times: FileTimes) -> Result<()> {
    times.check()?;
    sys::fs::set_times(path.as_path_bytes(), &times)
}

/// As [`set_times`], with `path` relative to the open directory `dir`: see
/// [the module's documentation](self#working-under-a-directory).
#[inline]
pub fn set_times_at<P: AsPath + ?Sized>(
    dir: impl AsHandle,
    path: &P,
    times: FileTimes,
) -> Result<()> {
    times.check()?;
    sys::fs::set_times_at(dir.as_handle(), relative(path.as_path_bytes())?, &times)
}

/// Sets the access and modification times of an open file: see
/// [`set_times`]. On Windows the handle must be open for writing.
///
/// `utimensat` without a path on Linux, `futimens` on macOS,
/// `SetFileTime` on Windows, `fd_filestat_set_times` on WASI. On Linux the
/// handle may be one of a path alone
/// (`linux::OpenOptionsExt::path_only`), which that call refuses:
/// `utimensat` with `AT_EMPTY_PATH` is then made (Linux 5.8), and before
/// that `utimensat` on `/proc/self/fd/<handle>`. The handle of a symbolic
/// link changes the times of the link.
#[inline]
pub fn set_handle_times(handle: impl AsHandle, times: FileTimes) -> Result<()> {
    times.check()?;
    sys::fs::set_handle_times(handle.as_handle(), &times)
}

/// The kind of a file lock: see [`lock`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LockKind {
    /// A lock any number of holders can share, as long as nobody holds an
    /// exclusive one.
    Shared,
    /// A lock only one holder can have, and only when nobody holds a shared
    /// one.
    Exclusive,
}

/// Locks an open file as a whole, waiting for as long as other holders
/// are in the way.
///
/// The lock belongs to the open file: to this handle and to its
/// [duplicates](crate::io::duplicate). It conflicts with the locks taken
/// through any other open of the same file, in this process or in another,
/// and is released by [`unlock`] or when the last of those handles is
/// closed.
///
/// `flock` on Linux and macOS, `LockFileEx` on Windows. They differ in
/// what could not be hidden:
///
/// - On Linux and macOS the lock is advisory: it only stops other lockers,
///   and reads and writes ignore it. On Windows it is mandatory: reading or
///   writing the file through another handle fails with
///   [`ErrorKind::ResourceBusy`] while it is locked (writing only, under a
///   shared lock).
/// - On Linux and macOS, locking a handle that holds a lock already
///   converts the lock to the kind asked. On Windows a second lock is
///   stacked on the first, or waits for it forever if they conflict: unlock
///   before locking again.
/// - On Linux this lock and those of [`lock_range`] do not see each other.
///   On macOS and Windows it is a lock on every byte of the file, which
///   conflicts with them: do not use both on one file.
///
/// WASI has no file locks: fails with [`ErrorKind::Unsupported`].
#[inline]
pub fn lock(handle: impl AsHandle, kind: LockKind) -> Result<()> {
    sys::fs::lock(handle.as_handle(), kind, true).map(drop)
}

/// As [`lock`], without waiting: returns `false` when the lock is held by
/// someone else in a way that conflicts, and `true` once the lock is taken.
#[inline]
pub fn try_lock(handle: impl AsHandle, kind: LockKind) -> Result<bool> {
    sys::fs::lock(handle.as_handle(), kind, false)
}

/// Releases the lock taken on an open file with [`lock`] or [`try_lock`].
/// Unlocking a file that is not locked does nothing.
///
/// WASI has no file locks: fails with [`ErrorKind::Unsupported`].
#[inline]
pub fn unlock(handle: impl AsHandle) -> Result<()> {
    sys::fs::unlock(handle.as_handle())
}

/// Checks the range of a lock, the same on every platform: at least one
/// byte, and an end that fits the signed 64-bit offset of a file.
fn check_range(offset: u64, length: u64) -> Result<()> {
    match offset.checked_add(length) {
        Some(end) if length != 0 && end <= i64::MAX as u64 => Ok(()),
        _ => Err(ErrorKind::InvalidInput.into()),
    }
}

/// Locks the `length` bytes at `offset` of an open file, waiting for as
/// long as other holders are in the way.
///
/// As [`lock`], for a part of the file: the lock belongs to the open file
/// (to this handle and to its [duplicates](crate::io::duplicate)), it
/// conflicts with the locks that other opens of the same file, in this
/// process or in another, hold on any byte of the range, and it is released
/// by [`unlock_range`] or when the last of those handles is closed. Locks
/// on ranges that share no byte never meet. A [`LockKind::Shared`] lock
/// wants a handle open for reading, a [`LockKind::Exclusive`] one a handle
/// open for writing.
///
/// The range need not exist: bytes past the end of the file can be locked,
/// and the lock holds as the file grows over them. `length` must not be
/// zero and `offset + length` must not exceed `i64::MAX`, or the call fails
/// with [`ErrorKind::InvalidInput`], before the system is asked (the
/// systems disagree on both: an empty range is the rest of the file to
/// Linux and macOS, and no byte at all to Windows). Everything from
/// `offset` on, however the file grows, is `i64::MAX as u64 - offset`
/// bytes.
///
/// `fcntl` with `F_OFD_SETLKW` on Linux and macOS (open file description
/// locks, not the record locks of POSIX, which belong to the process and
/// which closing any handle of the file releases), `LockFileEx` on Windows.
/// They differ in what could not be hidden, and a portable program relies
/// on what they share:
///
/// - On Linux and macOS the lock is advisory: it only stops other lockers,
///   and reads and writes ignore it. On Windows it is mandatory: reading or
///   writing the locked bytes through another handle fails with
///   [`ErrorKind::ResourceBusy`] (writing only, under a shared lock, which
///   stops the writes of its holder too).
/// - On Linux and macOS, a range locked through a handle that holds locks
///   on some of its bytes already replaces them there, converting their
///   kind, and adjacent ranges of one kind become one. On Windows each
///   lock is a thing of its own: a second lock is stacked on the first, or
///   waits for it forever if they conflict. Unlock a range before locking
///   any byte of it again through the same open file.
/// - Linux and macOS unlock any range, splitting the locks it cuts through.
///   Windows only unlocks a range that was locked, start and length alike:
///   see [`unlock_range`].
/// - On Linux these locks and the whole-file lock of [`lock`] do not see
///   each other. On macOS and Windows they are the same locks, and [`lock`]
///   is a lock on every byte: do not use both on one file.
/// - On Windows the handle may be open for reading or writing, whatever
///   the kind. Linux and macOS fail with [`ErrorKind::BadHandle`] when the
///   handle lacks the access the kind wants.
///
/// WASI has no file locks: fails with [`ErrorKind::Unsupported`].
#[inline]
pub fn lock_range(handle: impl AsHandle, offset: u64, length: u64, kind: LockKind) -> Result<()> {
    check_range(offset, length)?;
    sys::fs::lock_range(handle.as_handle(), offset, length, kind, true).map(drop)
}

/// As [`lock_range`], without waiting: returns `false` when a byte of the
/// range is locked by someone else in a way that conflicts, and `true`
/// once the lock is taken.
///
/// `F_OFD_SETLK` on Linux and macOS, `LockFileEx` with
/// `LOCKFILE_FAIL_IMMEDIATELY` on Windows.
#[inline]
pub fn try_lock_range(
    handle: impl AsHandle,
    offset: u64,
    length: u64,
    kind: LockKind,
) -> Result<bool> {
    check_range(offset, length)?;
    sys::fs::lock_range(handle.as_handle(), offset, length, kind, false)
}

/// Releases the lock taken on a range of an open file with [`lock_range`]
/// or [`try_lock_range`]. The range must be one that was locked, with the
/// same `offset` and `length`; unlocking one that is not locked does
/// nothing.
///
/// `fcntl` with `F_OFD_SETLK` and `F_UNLCK` on Linux and macOS,
/// `UnlockFile` on Windows. Given any other range, Linux and macOS release
/// what the handle holds of it (a part of a lock, several locks), and
/// Windows releases nothing, without an error. The range is checked as
/// [`lock_range`] checks it.
///
/// WASI has no file locks: fails with [`ErrorKind::Unsupported`].
#[inline]
pub fn unlock_range(handle: impl AsHandle, offset: u64, length: u64) -> Result<()> {
    check_range(offset, length)?;
    sys::fs::unlock_range(handle.as_handle(), offset, length)
}

/// Creates a directory. Its parent must exist; fails with
/// [`ErrorKind::AlreadyExists`] if anything has that name already.
///
/// On Linux and macOS the directory gets the permissions `0o777` less the
/// process's `umask`: see [`create_dir_with_mode`].
#[inline]
pub fn create_dir<P: AsPath + ?Sized>(path: &P) -> Result<()> {
    sys::fs::create_dir(path.as_path_bytes(), 0o777)
}

/// As [`create_dir`], with the Unix permission bits of the new directory
/// (the process's `umask` is applied to them): `0o700` makes it private to
/// its owner from the start.
///
/// Windows and WASI have no such permissions and ignore `mode`.
#[inline]
pub fn create_dir_with_mode<P: AsPath + ?Sized>(path: &P, mode: u32) -> Result<()> {
    sys::fs::create_dir(path.as_path_bytes(), mode)
}

/// As [`create_dir`], with `path` relative to the open directory `dir`: see
/// [the module's documentation](self#working-under-a-directory).
///
/// `mkdirat` on Linux and macOS, `path_create_directory` on WASI,
/// `NtCreateFile` on Windows.
#[inline]
pub fn create_dir_at<P: AsPath + ?Sized>(dir: impl AsHandle, path: &P) -> Result<()> {
    sys::fs::create_dir_at(dir.as_handle(), relative(path.as_path_bytes())?, 0o777)
}

/// As [`create_dir_at`], with the Unix permission bits of the new
/// directory: see [`create_dir_with_mode`].
#[inline]
pub fn create_dir_at_with_mode<P: AsPath + ?Sized>(
    dir: impl AsHandle,
    path: &P,
    mode: u32,
) -> Result<()> {
    sys::fs::create_dir_at(dir.as_handle(), relative(path.as_path_bytes())?, mode)
}

/// Removes an empty directory.
///
/// Fails with [`ErrorKind::DirectoryNotEmpty`] if it has entries, and with
/// [`ErrorKind::NotADirectory`] if the path names something else. On
/// Windows, a symbolic link to a directory is removed with this function,
/// not with [`remove_file`].
#[inline]
pub fn remove_dir<P: AsPath + ?Sized>(path: &P) -> Result<()> {
    sys::fs::remove_dir(path.as_path_bytes())
}

/// As [`remove_dir`], with `path` relative to the open directory `dir`: see
/// [the module's documentation](self#working-under-a-directory).
///
/// `unlinkat` on Linux and macOS, `path_remove_directory` on WASI. On
/// Windows the directory is opened (`NtCreateFile`) and marked for deletion.
#[inline]
pub fn remove_dir_at<P: AsPath + ?Sized>(dir: impl AsHandle, path: &P) -> Result<()> {
    sys::fs::remove_dir_at(dir.as_handle(), relative(path.as_path_bytes())?)
}

/// Removes a file: the name, and the file itself once it has no other name
/// and nothing has it open. A symbolic link is removed itself, not what it
/// points to.
///
/// Fails with [`ErrorKind::IsADirectory`] if the path names a directory.
///
/// On Windows a file with the read-only attribute cannot be removed
/// ([`ErrorKind::PermissionDenied`]), while Linux and macOS only look at
/// the permissions of the directory.
#[inline]
pub fn remove_file<P: AsPath + ?Sized>(path: &P) -> Result<()> {
    sys::fs::remove_file(path.as_path_bytes())
}

/// As [`remove_file`], with `path` relative to the open directory `dir`:
/// see [the module's documentation](self#working-under-a-directory).
///
/// `unlinkat` on Linux and macOS, `path_unlink_file` on WASI. On Windows
/// the file is opened (`NtCreateFile`) and marked for deletion.
#[inline]
pub fn remove_file_at<P: AsPath + ?Sized>(dir: impl AsHandle, path: &P) -> Result<()> {
    sys::fs::remove_file_at(dir.as_handle(), relative(path.as_path_bytes())?)
}

/// Renames a file or a directory, moving it between directories of the same
/// filesystem if need be.
///
/// If `to` exists and is a file, it is replaced, atomically: at every
/// moment `to` names either the old file or the new one. On Linux and macOS
/// an empty directory can be replaced by a directory in the same way;
/// Windows refuses to replace a directory.
///
/// Fails with [`ErrorKind::CrossesDevices`] if the two paths are not on the
/// same filesystem.
///
/// `renameat2` on Linux, `rename` on macOS, `MoveFileExW` with
/// `MOVEFILE_REPLACE_EXISTING` on Windows, `path_rename` on WASI.
#[inline]
pub fn rename<P: AsPath + ?Sized, Q: AsPath + ?Sized>(from: &P, to: &Q) -> Result<()> {
    sys::fs::rename(from.as_path_bytes(), to.as_path_bytes())
}

/// As [`rename`], with `from` relative to the open directory `from_dir` and
/// `to` to the open directory `to_dir`, which may be the same: see
/// [the module's documentation](self#working-under-a-directory).
///
/// `renameat2` on Linux, `renameat` on macOS, `path_rename` on WASI. On
/// Windows, `from` is opened (`NtCreateFile`) and renamed with
/// `NtSetInformationFile` (`FileRenameInformation`), which is what
/// `MoveFileExW` does.
#[inline]
pub fn rename_at<P: AsPath + ?Sized, Q: AsPath + ?Sized>(
    from_dir: impl AsHandle,
    from: &P,
    to_dir: impl AsHandle,
    to: &Q,
) -> Result<()> {
    sys::fs::rename_at(
        from_dir.as_handle(),
        relative(from.as_path_bytes())?,
        to_dir.as_handle(),
        relative(to.as_path_bytes())?,
    )
}

/// Copies the content of the file `from` to the file `to`, which is created
/// if it does not exist and overwritten if it does, and returns the number
/// of bytes copied. Symbolic links are followed, in both paths. A file
/// that exists is written in place: it stays the same file, and its other
/// names see the new content.
///
/// The permissions of `from` are given to `to`. What else comes along
/// depends on the system: nothing on Linux and WASI; on macOS and Windows
/// also the modification time and the extended attributes or alternate
/// streams.
///
/// This is one of the few functions of oscall that is not one system call:
/// it is here because the system can copy a file in ways a program cannot
/// with reads and writes of its own. Blocks are shared instead of copied
/// where the filesystem can (Btrfs, XFS, APFS, ReFS), and a network
/// filesystem copies on the server.
///
/// - Linux: `copy_file_range` until the end of the file, and reads and
///   writes where it does not apply (across filesystems on old kernels, on
///   special files).
/// - macOS: `fclonefileat` when `to` does not exist, `fcopyfile` otherwise
///   or where a file cannot be cloned.
/// - Windows: `CopyFileExW`.
/// - WASI: reads and writes.
///
/// Since it loops, a call interrupted by a signal is resumed, not reported.
/// If it fails half way, `to` is left with what was copied so far.
///
/// # Errors
///
/// [`ErrorKind::IsADirectory`] if `from` is a directory, and
/// [`ErrorKind::InvalidInput`] if `from` and `to` are the same file, which
/// is left as it is.
///
/// On WASI, a host that supplies no inode numbers still allows copying to
/// a new file. Identical paths give [`ErrorKind::InvalidInput`]. If `to`
/// exists under a different name and the host cannot tell the files apart,
/// the copy fails with [`ErrorKind::Unsupported`] before overwriting it.
#[inline]
pub fn copy<P: AsPath + ?Sized, Q: AsPath + ?Sized>(from: &P, to: &Q) -> Result<u64> {
    sys::fs::copy(from.as_path_bytes(), to.as_path_bytes())
}

/// Copies what remains to be read from `from` to `to`, with reads and
/// writes: what the backends without a call for it use, or fall back to.
#[allow(dead_code)]
pub(crate) fn copy_loop(from: BorrowedHandle<'_>, to: BorrowedHandle<'_>) -> Result<u64> {
    let interrupted = |error: &crate::Error| error.kind() == ErrorKind::Interrupted;
    let mut buf = [0u8; 16 * 1024];
    let mut total = 0u64;
    loop {
        let len = match sys::io::read(from, &mut buf) {
            Ok(0) => return Ok(total),
            Ok(len) => len,
            Err(error) if interrupted(&error) => continue,
            Err(error) => return Err(error),
        };
        let mut data = &buf[..len];
        while !data.is_empty() {
            match sys::io::write(to, data) {
                // A destination that takes nothing more, and does not say
                // why.
                Ok(0) => return Err(ErrorKind::StorageFull.into()),
                Ok(written) => data = &data[written.min(data.len())..],
                Err(error) if interrupted(&error) => {}
                Err(error) => return Err(error),
            }
        }
        total += len as u64;
    }
}

/// How much room a filesystem has: see [`space`] and [`handle_space`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Space {
    pub(crate) total: u64,
    pub(crate) free: u64,
    pub(crate) available: u64,
    /// For `unix::SpaceExt`: `f_files`.
    #[cfg(any(target_os = "linux", target_os = "fullrust", target_os = "macos"))]
    pub(crate) files: u64,
    /// For `unix::SpaceExt`: `f_ffree`.
    #[cfg(any(target_os = "linux", target_os = "fullrust", target_os = "macos"))]
    pub(crate) files_free: u64,
}

impl Space {
    /// The size of the filesystem, in bytes.
    #[inline]
    pub const fn total(&self) -> u64 {
        self.total
    }

    /// The bytes nothing uses. Not all of them may be for this process to
    /// use: see [`available`](Self::available).
    #[inline]
    pub const fn free(&self) -> u64 {
        self.free
    }

    /// The bytes this process may still use: the free ones less those kept
    /// for the superuser (Linux, macOS), or what the quota of the user
    /// leaves (Windows).
    #[inline]
    pub const fn available(&self) -> u64 {
        self.available
    }
}

/// The room on the filesystem that holds what `path` names: a file or a
/// directory, anywhere on it.
///
/// `statfs` on Linux and macOS. On Windows the path is opened to be asked
/// (`NtQueryVolumeInformationFile`), as `GetDiskFreeSpaceExW` only takes a
/// directory.
///
/// WASI cannot tell: fails with [`ErrorKind::Unsupported`].
#[inline]
pub fn space<P: AsPath + ?Sized>(path: &P) -> Result<Space> {
    sys::fs::space(path.as_path_bytes())
}

/// The room on the filesystem an open file or directory is on: see
/// [`space`].
///
/// `fstatfs` on Linux and macOS, `NtQueryVolumeInformationFile` on Windows.
///
/// WASI cannot tell: fails with [`ErrorKind::Unsupported`].
#[inline]
pub fn handle_space(handle: impl AsHandle) -> Result<Space> {
    sys::fs::handle_space(handle.as_handle())
}

/// Gives the file `original` a second name, `link`, on the same filesystem.
/// The two names are then equals: the file lives until both are removed.
///
/// A symbolic link is not followed on Linux, macOS and WASI: the new name
/// is another name for the link itself.
#[inline]
pub fn hard_link<P: AsPath + ?Sized, Q: AsPath + ?Sized>(original: &P, link: &Q) -> Result<()> {
    sys::fs::hard_link(original.as_path_bytes(), link.as_path_bytes())
}

/// As [`hard_link`], with `original` relative to the open directory
/// `original_dir` and `link` to the open directory `link_dir`, which may be
/// the same: see [the module's documentation](self#working-under-a-directory).
///
/// `linkat` on Linux and macOS, `path_link` on WASI. On Windows, `original`
/// is opened (`NtCreateFile`) and named again with `NtSetInformationFile`
/// (`FileLinkInformation`).
#[inline]
pub fn hard_link_at<P: AsPath + ?Sized, Q: AsPath + ?Sized>(
    original_dir: impl AsHandle,
    original: &P,
    link_dir: impl AsHandle,
    link: &Q,
) -> Result<()> {
    sys::fs::hard_link_at(
        original_dir.as_handle(),
        relative(original.as_path_bytes())?,
        link_dir.as_handle(),
        relative(link.as_path_bytes())?,
    )
}

/// Creates the symbolic link `link`, which points to `target`.
///
/// `target` is stored as it is given and need not exist; a relative one is
/// relative to the directory `link` is in.
///
/// Windows has two kinds of symbolic links, for files and for directories,
/// and a link of the wrong kind does not work. The kind is chosen by
/// looking at `target` when the link is created: a directory link if it is
/// a directory at that moment, a file link otherwise (so also when it does
/// not exist yet). Creating a link there also needs a privilege, or the
/// developer mode of Windows: without it the call fails with
/// [`ErrorKind::PermissionDenied`]. And `target` should use `\` as its
/// separator: Windows does not translate `/` in what a link holds.
///
/// On WASI, hosts refuse absolute targets, and some of them any target
/// that goes up to a parent directory.
#[inline]
pub fn symlink<P: AsPath + ?Sized, Q: AsPath + ?Sized>(target: &P, link: &Q) -> Result<()> {
    sys::fs::symlink(target.as_path_bytes(), link.as_path_bytes())
}

/// As [`symlink`], with `link` relative to the open directory `dir`: see
/// [the module's documentation](self#working-under-a-directory). `target`
/// is stored as it is given, whatever it is: only `link` is checked.
///
/// `symlinkat` on Linux and macOS, `path_symlink` on WASI. Windows has no
/// call for this: the link is created as an empty file or directory
/// (`NtCreateFile`), then made a link (`FSCTL_SET_REPARSE_POINT`), and
/// removed again if that fails. What [`symlink`] says of Windows holds
/// here too: the kind of the link is chosen by looking at `target`, and a
/// privilege or the developer mode is needed.
#[inline]
pub fn symlink_at<P: AsPath + ?Sized, Q: AsPath + ?Sized>(
    target: &P,
    dir: impl AsHandle,
    link: &Q,
) -> Result<()> {
    sys::fs::symlink_at(
        target.as_path_bytes(),
        dir.as_handle(),
        relative(link.as_path_bytes())?,
    )
}

/// Reads what the symbolic link `path` points to into `buf`, and returns
/// its length.
///
/// The target is returned as the link stores it. On Windows it is WTF-8,
/// a junction is read like a link, and an absolute target, which is
/// stored in the form of the object manager (`\??\`), is given as `std`
/// gives it: `C:\dir` for a drive, `\\server\share` for a share
/// (`\??\UNC\`), and a verbatim `\\?\` path for the rest, a volume
/// (`\\?\Volume{...}\dir`) among them.
///
/// # Errors
///
/// [`ErrorKind::InvalidInput`] if `path` is not a symbolic link, and
/// [`ErrorKind::BufferTooSmall`] if the target does not fit in `buf`, which
/// on Linux, macOS and WASI needs one byte more than the target is long.
#[inline]
pub fn read_link<P: AsPath + ?Sized>(path: &P, buf: &mut [u8]) -> Result<usize> {
    sys::fs::read_link(path.as_path_bytes(), buf)
}

/// As [`read_link`], with `path` relative to the open directory `dir`: see
/// [the module's documentation](self#working-under-a-directory).
///
/// `readlinkat` on Linux and macOS, `path_readlink` on WASI. On Windows the
/// link is opened (`NtCreateFile`) to be read.
#[inline]
pub fn read_link_at<P: AsPath + ?Sized>(
    dir: impl AsHandle,
    path: &P,
    buf: &mut [u8],
) -> Result<usize> {
    sys::fs::read_link_at(dir.as_handle(), relative(path.as_path_bytes())?, buf)
}

/// Writes the absolute path of what `path` names into `buf`, with every
/// symbolic link resolved and no `.` or `..` left, and returns its length.
/// The path must exist.
///
/// On Windows the result is WTF-8 and in the extended form
/// (`\\?\C:\dir\file`), as with `std`: `GetFinalPathNameByHandleW`. macOS
/// uses `realpath`. Linux has no system call for this: the path is walked
/// with `readlinkat`, one component at a time, and may be up to 4095 bytes
/// long.
///
/// WASI has no absolute paths: fails with [`ErrorKind::Unsupported`].
///
/// # Errors
///
/// [`ErrorKind::BufferTooSmall`] if the result does not fit in `buf`.
#[inline]
pub fn canonicalize<P: AsPath + ?Sized>(path: &P, buf: &mut [u8]) -> Result<usize> {
    sys::fs::canonicalize(path.as_path_bytes(), buf)
}

/// Writes the current directory of the process into `buf`, as an absolute
/// path, and returns its length. On Windows it is WTF-8.
///
/// WASI has no current directory: fails with [`ErrorKind::Unsupported`].
///
/// # Errors
///
/// [`ErrorKind::BufferTooSmall`] if the path does not fit in `buf`, which
/// on Linux and macOS needs one byte more than the path is long.
#[inline]
pub fn current_dir(buf: &mut [u8]) -> Result<usize> {
    sys::fs::current_dir(buf)
}

/// Changes the current directory of the process, which relative paths are
/// relative to. It is shared by every thread.
///
/// WASI has no current directory: fails with [`ErrorKind::Unsupported`].
#[inline]
pub fn set_current_dir<P: AsPath + ?Sized>(path: &P) -> Result<()> {
    sys::fs::set_current_dir(path.as_path_bytes())
}

/// Calls `f` with larger and larger buffers until the path it returns fits.
#[cfg(feature = "alloc")]
fn to_vec(mut f: impl FnMut(&mut [u8]) -> Result<usize>) -> Result<alloc::vec::Vec<u8>> {
    // No path is anywhere near this long.
    const MAX: usize = 1 << 20;

    let mut buf = alloc::vec::Vec::new();
    let mut size = 256;
    loop {
        buf.try_reserve_exact(size - buf.len())
            .map_err(|_| ErrorKind::OutOfMemory)?;
        buf.resize(size, 0);
        match f(&mut buf) {
            Ok(len) => {
                buf.truncate(len);
                return Ok(buf);
            }
            Err(error) if error.kind() == ErrorKind::BufferTooSmall && size < MAX => size *= 2,
            Err(error) => return Err(error),
        }
    }
}

/// As [`read_link`], returning the target in a `Vec`.
#[cfg(feature = "alloc")]
pub fn read_link_vec<P: AsPath + ?Sized>(path: &P) -> Result<alloc::vec::Vec<u8>> {
    to_vec(|buf| read_link(path, buf))
}

/// As [`read_link_at`], returning the target in a `Vec`.
#[cfg(feature = "alloc")]
pub fn read_link_at_vec<P: AsPath + ?Sized>(
    dir: impl AsHandle,
    path: &P,
) -> Result<alloc::vec::Vec<u8>> {
    let dir = dir.as_handle();
    to_vec(|buf| read_link_at(dir, path, buf))
}

/// As [`canonicalize`], returning the path in a `Vec`.
#[cfg(feature = "alloc")]
pub fn canonicalize_vec<P: AsPath + ?Sized>(path: &P) -> Result<alloc::vec::Vec<u8>> {
    to_vec(|buf| canonicalize(path, buf))
}

/// As [`current_dir`], returning the path in a `Vec`.
#[cfg(feature = "alloc")]
pub fn current_dir_vec() -> Result<alloc::vec::Vec<u8>> {
    to_vec(current_dir)
}

/// An open directory, to list its entries.
///
/// It owns the directory's handle and a buffer the system fills with
/// several entries at a time, so that listing allocates nothing. The buffer
/// makes it a few kilobytes large: keep it in place rather than move it
/// around.
///
/// ```no_run
/// # fn main() -> oscall::Result<()> {
/// let mut dir = oscall::fs::Dir::open(".")?;
/// while let Some(entry) = dir.next()? {
///     println!("{}", String::from_utf8_lossy(entry.name()));
/// }
/// # Ok(())
/// # }
/// ```
///
/// `getdents64` on Linux, `getattrlistbulk` on macOS,
/// `NtQueryDirectoryFile` on Windows, `fd_readdir` on WASI.
pub struct Dir(sys::fs::Dir);

impl Dir {
    /// Opens the directory `path` to list it.
    ///
    /// Fails with [`ErrorKind::NotADirectory`] if it is something else.
    pub fn open<P: AsPath + ?Sized>(path: &P) -> Result<Self> {
        const OPTIONS: OpenOptions = OpenOptions::new().read(true).directory(true);
        Ok(Self::from_handle(open(path, &OPTIONS)?))
    }

    /// Opens the directory `path`, relative to the open directory `dir`, to
    /// list it: see [`open_at`].
    pub fn open_at<P: AsPath + ?Sized>(dir: impl AsHandle, path: &P) -> Result<Self> {
        const OPTIONS: OpenOptions = OpenOptions::new().read(true).directory(true);
        Ok(Self::from_handle(open_at(dir, path, &OPTIONS)?))
    }

    /// Lists the directory `handle` is open on: see
    /// [`OpenOptions::directory`].
    ///
    /// The listing goes on from wherever the handle's own position in the
    /// directory is, which is the start for a handle just opened. A handle
    /// that is not a directory makes [`next`](Self::next) fail.
    #[inline]
    pub fn from_handle(handle: OwnedHandle) -> Self {
        Self(sys::fs::Dir::new(handle))
    }

    /// The next entry of the directory, or `None` after the last one.
    ///
    /// The entries come in no particular order; `.` and `..` are not among
    /// them. Whether an entry created or removed while listing is seen is
    /// up to the system. The entry borrows from the `Dir`: copy what is to
    /// be kept before asking for the next one.
    ///
    /// After an error the listing may be continued, but entries may have
    /// been lost.
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Result<Option<DirEntry<'_>>> {
        loop {
            let Some(raw) = self.0.next()? else {
                return Ok(None);
            };
            if !matches!(self.0.name(&raw), b"." | b"..") {
                return Ok(Some(DirEntry {
                    name: self.0.name(&raw),
                    file_type: raw.file_type,
                    inode: raw.inode,
                }));
            }
        }
    }
}

impl AsHandle for Dir {
    #[inline]
    fn as_handle(&self) -> BorrowedHandle<'_> {
        self.0.handle()
    }
}

impl fmt::Debug for Dir {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Dir").field(&self.0.handle()).finish()
    }
}

/// An entry of a directory, as the system lists it: see [`Dir::next`].
#[derive(Clone, Copy, Debug)]
pub struct DirEntry<'a> {
    name: &'a [u8],
    file_type: Option<FileType>,
    inode: u64,
}

impl<'a> DirEntry<'a> {
    /// The name of the entry: one path component, not a path. WTF-8 on
    /// Windows.
    #[inline]
    pub const fn name(&self) -> &'a [u8] {
        self.name
    }

    /// The kind of the entry, when the system tells it while listing:
    /// always on Windows and macOS, on most filesystems on Linux and WASI.
    /// A symbolic link is reported as one, not as what it points to.
    ///
    /// When it is `None`, ask [`symlink_metadata`].
    #[inline]
    pub const fn file_type(&self) -> Option<FileType> {
        self.file_type
    }

    /// The identifier of the file: see [`Metadata::inode`]. Zero when the
    /// system does not tell it while listing.
    #[inline]
    pub const fn inode(&self) -> u64 {
        self.inode
    }
}

/// What a backend returns for a directory entry: where its name is in the
/// backend's buffer, and what is known of it.
pub(crate) struct RawDirEntry {
    pub(crate) name: (usize, usize),
    pub(crate) file_type: Option<FileType>,
    pub(crate) inode: u64,
}

/// What only Windows has.
#[cfg(windows)]
pub mod windows {
    mod sealed {
        pub trait Sealed {}
        impl Sealed for crate::fs::OpenOptions {}
    }

    /// The options of [`open`](super::open) that only Windows has.
    ///
    /// It is implemented for [`OpenOptions`](super::OpenOptions) and for
    /// nothing else: methods may be added to it.
    pub trait OpenOptionsExt: sealed::Sealed + Sized {
        /// Asks for the right to execute what the file holds
        /// (`FILE_EXECUTE`), with the access the other options ask for:
        /// what a file must have been opened with to be mapped as code,
        /// [`mem::map_file`](crate::mem::map_file) with
        /// [`Protection::EXECUTE`](crate::mem::Protection::EXECUTE).
        /// Without it that mapping fails with
        /// [`ErrorKind::PermissionDenied`](crate::ErrorKind::PermissionDenied).
        ///
        /// The right is one more that the file must grant its opener: a
        /// file whose access list denies execution is not opened
        /// ([`ErrorKind::PermissionDenied`](crate::ErrorKind::PermissionDenied)).
        /// It is not an access by itself: reading, writing or appending
        /// must still be asked for.
        ///
        /// Linux and macOS have no such right to ask for when a file is
        /// opened: there, a file opened for reading is mapped as code if
        /// its filesystem allows programs at all.
        fn execute(self, execute: bool) -> Self;
    }

    impl OpenOptionsExt for super::OpenOptions {
        #[inline]
        fn execute(mut self, execute: bool) -> Self {
            self.execute = execute;
            self
        }
    }

    pub use crate::thread::windows::IoPriority;

    /// The I/O priority of the requests made through an open file
    /// (`NtQueryInformationFile` with `FileIoPriorityHintInformation`;
    /// Win32 sets it and has no function that reads it):
    /// [`IoPriority::Normal`] unless [`set_io_priority_hint`] changed it.
    ///
    /// Fails with [`ErrorKind::Other`](crate::ErrorKind::Other) for a
    /// priority the enumeration has no name for.
    pub fn io_priority_hint(handle: impl crate::AsHandle) -> crate::Result<IoPriority> {
        IoPriority::from_raw(crate::sys::fs::io_priority_hint(handle.as_handle())?)
            .ok_or_else(|| crate::ErrorKind::Other.into())
    }

    /// Sets the I/O priority of the requests made through an open file
    /// (`SetFileInformationByHandle` with `FileIoPriorityHintInfo`): very
    /// low, low or normal.
    ///
    /// The hint belongs to this opening of the file, whichever thread
    /// uses it, and not to the file: another opening of the same file has
    /// its own. The priority of a thread is apart from it
    /// ([`thread::windows::set_io_priority`](crate::thread::windows::set_io_priority)).
    ///
    /// Fails with [`InvalidInput`](crate::ErrorKind::InvalidInput) for a
    /// priority above normal.
    pub fn set_io_priority_hint(
        handle: impl crate::AsHandle,
        priority: IoPriority,
    ) -> crate::Result<()> {
        crate::sys::fs::set_io_priority_hint(handle.as_handle(), priority.raw())
    }

    /// Windows-specific metadata.
    pub trait MetadataExt {
        /// The file attributes (`FILE_ATTRIBUTE_*`), as the system returned
        /// them. Zero for a handle that is not a file or a directory.
        fn file_attributes(&self) -> u32;
    }

    impl MetadataExt for super::Metadata {
        #[inline]
        fn file_attributes(&self) -> u32 {
            self.raw
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "fullrust"))]
pub mod linux;

/// What Linux and macOS have in common and the other systems lack: the
/// owner of a file, FIFOs and other special files ([`mknod`]), permission
/// checks against the real user ([`access`]), extended attributes
/// ([`get_xattr`] says what the two systems do not have in common about
/// those), the system's own open flags ([`OpenOptionsExt`]), timestamps
/// set to the time of the call ([`FileTimesExt`]) or on a symbolic link
/// itself ([`set_symlink_times`]), and the count of files a filesystem
/// holds ([`SpaceExt`]).
///
/// The functions whose name ends in `_at` take an open directory and a
/// path relative to it, as those of [`fs`](self) do: see
/// [working under a directory](self#working-under-a-directory).
///
/// [`access`]: unix::access
/// [`get_xattr`]: unix::get_xattr
/// [`mknod`]: unix::mknod
/// [`OpenOptionsExt`]: unix::OpenOptionsExt
/// [`FileTimesExt`]: unix::FileTimesExt
/// [`set_symlink_times`]: unix::set_symlink_times
/// [`SpaceExt`]: unix::SpaceExt
#[cfg(any(target_os = "linux", target_os = "fullrust", target_os = "macos"))]
pub mod unix {
    use super::{FileTimes, OpenOptions, Space};
    use crate::{AsHandle, AsPath, Result, sys};

    /// Unix-specific metadata.
    pub trait MetadataExt {
        /// The whole `st_mode`: the file type bits and the permission bits.
        fn raw_mode(&self) -> u32;

        /// The identifier of the user who owns the file.
        fn uid(&self) -> u32;

        /// The identifier of the group the file belongs to.
        fn gid(&self) -> u32;

        /// The device a block or character device file stands for
        /// (`st_rdev`, as `std` reports it); zero for other files, on most
        /// filesystems.
        fn rdev(&self) -> u64;

        /// The storage the file takes, in blocks of 512 bytes whatever the
        /// filesystem's own are: less than its size says for a file with
        /// holes.
        fn blocks(&self) -> u64;

        /// The size of the blocks the system suggests for I/O on the file.
        fn block_size(&self) -> u32;
    }

    impl MetadataExt for super::Metadata {
        #[inline]
        fn raw_mode(&self) -> u32 {
            self.raw
        }

        #[inline]
        fn uid(&self) -> u32 {
            self.unix.uid
        }

        #[inline]
        fn gid(&self) -> u32 {
            self.unix.gid
        }

        #[inline]
        fn rdev(&self) -> u64 {
            self.unix.rdev
        }

        #[inline]
        fn blocks(&self) -> u64 {
            self.unix.blocks
        }

        #[inline]
        fn block_size(&self) -> u32 {
            self.unix.block_size
        }
    }

    /// The identifier that leaves an owner as it is, for the system.
    const UNCHANGED: u32 = u32::MAX;

    /// Changes the user and the group that own what `path` names, following
    /// symbolic links. `None` leaves one as it is.
    ///
    /// Only the superuser can give a file away; its owner can change its
    /// group to one of their own. Anything else fails with
    /// [`ErrorKind::PermissionDenied`](crate::ErrorKind::PermissionDenied).
    ///
    /// `fchownat` on Linux, `chown` on macOS.
    #[inline]
    pub fn chown<P: AsPath + ?Sized>(path: &P, uid: Option<u32>, gid: Option<u32>) -> Result<()> {
        sys::fs::chown(
            path.as_path_bytes(),
            uid.unwrap_or(UNCHANGED),
            gid.unwrap_or(UNCHANGED),
            true,
        )
    }

    /// As [`chown`], without following a symbolic link in the last
    /// component of the path: the link itself changes owner.
    ///
    /// `fchownat` with `AT_SYMLINK_NOFOLLOW` on Linux, `lchown` on macOS.
    #[inline]
    pub fn lchown<P: AsPath + ?Sized>(path: &P, uid: Option<u32>, gid: Option<u32>) -> Result<()> {
        sys::fs::chown(
            path.as_path_bytes(),
            uid.unwrap_or(UNCHANGED),
            gid.unwrap_or(UNCHANGED),
            false,
        )
    }

    /// As [`chown`], for an open file.
    ///
    /// `fchownat` with `AT_EMPTY_PATH` on Linux, `fchown` on macOS.
    #[inline]
    pub fn fchown(handle: impl AsHandle, uid: Option<u32>, gid: Option<u32>) -> Result<()> {
        sys::fs::fchown(
            handle.as_handle(),
            uid.unwrap_or(UNCHANGED),
            gid.unwrap_or(UNCHANGED),
        )
    }

    /// Changes the current directory of the process to the directory
    /// `handle` is open on: what [`set_current_dir`](super::set_current_dir)
    /// does, without a path to look up, so that it is the directory the
    /// handle names whatever was renamed since. It is shared by every
    /// thread.
    ///
    /// The handle is one of a directory, as
    /// [`OpenOptions::directory`](super::OpenOptions::directory) or a
    /// [`Dir`](super::Dir) opens it. On Linux a handle of the path alone
    /// (`linux::OpenOptionsExt::path_only`) also works.
    /// What matters is the permission to search the directory,
    /// checked by this call, not the access the handle was opened with.
    ///
    /// Windows has no such call: its current directory is a path, which
    /// the handle's would be looked up again from, and that is what this
    /// function is there not to do. WASI has no current directory.
    ///
    /// `fchdir` on Linux and macOS.
    ///
    /// # Errors
    ///
    /// [`NotADirectory`](crate::ErrorKind::NotADirectory) for the handle
    /// of anything else than a directory;
    /// [`PermissionDenied`](crate::ErrorKind::PermissionDenied) when the
    /// directory may not be searched.
    #[inline]
    pub fn fchdir(handle: impl AsHandle) -> Result<()> {
        sys::fs::fchdir(handle.as_handle())
    }

    /// As [`chown`], with `path` relative to the open directory `dir`: see
    /// [working under a directory](super#working-under-a-directory).
    ///
    /// `fchownat` on Linux and macOS.
    ///
    /// # Errors
    ///
    /// As [`chown`], and
    /// [`ErrorKind::InvalidInput`](crate::ErrorKind::InvalidInput) for a
    /// path that may not be given there, an absolute one first of all.
    #[inline]
    pub fn chown_at<P: AsPath + ?Sized>(
        dir: impl AsHandle,
        path: &P,
        uid: Option<u32>,
        gid: Option<u32>,
    ) -> Result<()> {
        sys::fs::chown_at(
            dir.as_handle(),
            super::relative(path.as_path_bytes())?,
            uid.unwrap_or(UNCHANGED),
            gid.unwrap_or(UNCHANGED),
            true,
        )
    }

    /// As [`chown_at`], without following a symbolic link in the last
    /// component of the path: the link itself changes owner.
    ///
    /// `fchownat` with `AT_SYMLINK_NOFOLLOW` on Linux and macOS.
    #[inline]
    pub fn lchown_at<P: AsPath + ?Sized>(
        dir: impl AsHandle,
        path: &P,
        uid: Option<u32>,
        gid: Option<u32>,
    ) -> Result<()> {
        sys::fs::chown_at(
            dir.as_handle(),
            super::relative(path.as_path_bytes())?,
            uid.unwrap_or(UNCHANGED),
            gid.unwrap_or(UNCHANGED),
            false,
        )
    }

    /// Creates a FIFO, a pipe with a name, with the Unix permission bits
    /// `mode` (the process's `umask` is applied to them).
    ///
    /// It is opened like a file. Opening it for reading alone waits for a
    /// writer, and for writing alone for a reader.
    ///
    /// `mknodat` on Linux, `mkfifo` on macOS.
    #[inline]
    pub fn mkfifo<P: AsPath + ?Sized>(path: &P, mode: u32) -> Result<()> {
        sys::fs::mkfifo(path.as_path_bytes(), mode & 0o7777)
    }

    /// As [`mkfifo`], with `path` relative to the open directory `dir`: see
    /// [working under a directory](super#working-under-a-directory).
    ///
    /// `mknodat` on Linux, `mkfifoat` on macOS. macOS has it since version
    /// 13: it is looked up in the running system the first time it is
    /// needed, and before that version this fails with
    /// [`Unsupported`](crate::ErrorKind::Unsupported).
    ///
    /// # Errors
    ///
    /// As [`mkfifo`], and
    /// [`ErrorKind::InvalidInput`](crate::ErrorKind::InvalidInput) for a
    /// path that may not be given there, an absolute one first of all.
    #[inline]
    pub fn mkfifo_at<P: AsPath + ?Sized>(dir: impl AsHandle, path: &P, mode: u32) -> Result<()> {
        sys::fs::mkfifo_at(
            dir.as_handle(),
            super::relative(path.as_path_bytes())?,
            mode & 0o7777,
        )
    }

    /// Creates a file of any type, a device among them: `mode` holds the
    /// type (`S_IFREG`, `S_IFCHR`, `S_IFBLK`, `S_IFIFO` or `S_IFSOCK`, of
    /// `<sys/stat.h>`, the same values on Linux and macOS) and the Unix
    /// permission bits, to which the process's `umask` is applied.
    ///
    /// `device` is the device a character or block device stands for, in
    /// the encoding [`MetadataExt::rdev`] reports and [`make_device`]
    /// makes, so that what one file reports can create another; it is
    /// ignored for the other types. A type of 0 is a regular file on
    /// Linux. A device needs privileges (`CAP_MKNOD` on Linux, the
    /// superuser on macOS); a socket made this way is only a name, that
    /// nothing listens on.
    ///
    /// macOS makes only devices and FIFOs this way: a regular file or a
    /// socket fails with
    /// [`ErrorKind::PermissionDenied`](crate::ErrorKind::PermissionDenied)
    /// (`EPERM`) without the privilege of the superuser, which is asked
    /// for first, and with `EINVAL` with it.
    ///
    /// `mknodat` on Linux, `mknod` on macOS.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`](crate::ErrorKind::InvalidInput) for a
    /// device the system cannot encode (Linux keeps 12 bits of major and
    /// 20 of minor, macOS 8 and 24); otherwise what the system reports,
    /// [`ErrorKind::PermissionDenied`](crate::ErrorKind::PermissionDenied)
    /// for a device without the privilege, `EINVAL` for a type it does not
    /// create (a directory, a symbolic link).
    #[inline]
    pub fn mknod<P: AsPath + ?Sized>(path: &P, mode: u32, device: u64) -> Result<()> {
        sys::fs::mknod(path.as_path_bytes(), mode, device)
    }

    /// As [`mknod`], with `path` relative to the open directory `dir`: see
    /// [working under a directory](super#working-under-a-directory).
    ///
    /// `mknodat` on Linux and macOS. macOS has it since version 13: it is
    /// looked up in the running system the first time it is needed, and
    /// before that version this fails with
    /// [`Unsupported`](crate::ErrorKind::Unsupported).
    ///
    /// # Errors
    ///
    /// As [`mknod`], and
    /// [`ErrorKind::InvalidInput`](crate::ErrorKind::InvalidInput) for a
    /// path that may not be given there, an absolute one first of all.
    #[inline]
    pub fn mknod_at<P: AsPath + ?Sized>(
        dir: impl AsHandle,
        path: &P,
        mode: u32,
        device: u64,
    ) -> Result<()> {
        sys::fs::mknod_at(
            dir.as_handle(),
            super::relative(path.as_path_bytes())?,
            mode,
            device,
        )
    }

    /// The device number of `major` and `minor`, in the encoding of
    /// [`MetadataExt::rdev`] and [`mknod`]: glibc's `makedev` on Linux,
    /// which keeps the 32 bits of each, and on macOS the 8 low bits of
    /// `major` and the 24 low bits of `minor`.
    #[inline]
    pub const fn make_device(major: u32, minor: u32) -> u64 {
        sys::fs::make_device(major, minor)
    }

    /// The major number of `device`, the inverse of [`make_device`]: the
    /// driver.
    #[inline]
    pub const fn device_major(device: u64) -> u32 {
        sys::fs::device_major(device)
    }

    /// The minor number of `device`, the inverse of [`make_device`]: the
    /// unit of the driver.
    #[inline]
    pub const fn device_minor(device: u64) -> u32 {
        sys::fs::device_minor(device)
    }

    /// As [`set_times`](super::set_times), without following a symbolic
    /// link in the last component: the times of the link itself change.
    /// (Linux and macOS keep times on a link; Linux lets only its owner
    /// change them.)
    ///
    /// `utimensat` with `AT_SYMLINK_NOFOLLOW` on Linux and macOS.
    #[inline]
    pub fn set_symlink_times<P: AsPath + ?Sized>(path: &P, times: FileTimes) -> Result<()> {
        times.check()?;
        sys::fs::set_symlink_times(path.as_path_bytes(), &times)
    }

    /// As [`set_symlink_times`], with `path` relative to the open
    /// directory `dir`: see
    /// [working under a directory](super#working-under-a-directory).
    #[inline]
    pub fn set_symlink_times_at<P: AsPath + ?Sized>(
        dir: impl AsHandle,
        path: &P,
        times: FileTimes,
    ) -> Result<()> {
        times.check()?;
        sys::fs::set_symlink_times_at(
            dir.as_handle(),
            super::relative(path.as_path_bytes())?,
            &times,
        )
    }

    mod sealed {
        pub trait Sealed {}
        impl Sealed for crate::fs::OpenOptions {}
        impl Sealed for crate::fs::FileTimes {}
        impl Sealed for crate::fs::Space {}
    }

    /// The options of [`open`](super::open) that Linux and macOS have.
    ///
    /// It is implemented for [`OpenOptions`] and for nothing else: methods
    /// may be added to it.
    pub trait OpenOptionsExt: sealed::Sealed + Sized {
        /// Flags of the system's own `open`, given to it with those the
        /// other options make: whatever oscall has no option for (macOS's
        /// `O_SYMLINK`, Linux's `O_NOATIME`, `O_DIRECT` or `O_SYNC`...), or
        /// flags that come whole from elsewhere, such as those of a guest
        /// whose calls a program carries out.
        ///
        /// The values are those of the running system, taken from its
        /// headers: they differ between Linux and macOS, and between
        /// architectures of Linux (`O_DIRECTORY`, `O_NOFOLLOW`, `O_DIRECT`
        /// and `O_LARGEFILE` on arm and aarch64). The access mode
        /// (`O_ACCMODE`, the two low bits) is left out: it is what
        /// [`read`](OpenOptions::read), [`write`](OpenOptions::write) and
        /// [`append`](OpenOptions::append) say. `O_CLOEXEC` is always
        /// added. Each call replaces the flags of the one before.
        ///
        /// oscall neither checks these flags against the other options nor
        /// reads the answer differently because of them: it is the
        /// system's own. `O_CREAT` creates the file with
        /// [`mode`](OpenOptions::mode), with read access alone too. And
        /// where [`directory`](OpenOptions::directory) with
        /// [`no_follow`](OpenOptions::no_follow) fails on a symbolic link
        /// with [`ErrorKind::FilesystemLoop`](crate::ErrorKind::FilesystemLoop)
        /// on both systems, `O_DIRECTORY | O_NOFOLLOW` given here fails
        /// with what the system answers, `ENOTDIR` on Linux and macOS.
        /// [`open_beneath`](super::open_beneath) gives them to
        /// `openat2` on Linux, which refuses a flag it does not know with
        /// `EINVAL`, where `openat` ignores it.
        fn custom_flags(self, flags: i32) -> Self;

        /// Opens without waiting, and leaves the handle non-blocking
        /// (`O_NONBLOCK`): a FIFO opened for reading is opened at once
        /// whether a writer has it or not, one opened for writing alone
        /// fails with `ENXIO` when no reader has it, and a device does
        /// not wait for its carrier or its unit.
        ///
        /// What is done on the handle afterwards does not wait either, as
        /// after [`io::set_nonblocking`](crate::io::set_nonblocking):
        /// reading a FIFO, a terminal or a device with nothing to read
        /// fails with [`ErrorKind::WouldBlock`](crate::ErrorKind::WouldBlock).
        /// A regular file or a directory is read as always.
        fn nonblocking(self, nonblocking: bool) -> Self;
    }

    impl OpenOptionsExt for OpenOptions {
        #[inline]
        fn custom_flags(mut self, flags: i32) -> Self {
            self.custom_flags = flags & !sys::fs::O_ACCMODE;
            self
        }

        #[inline]
        fn nonblocking(mut self, nonblocking: bool) -> Self {
            self.nonblocking = nonblocking;
            self
        }
    }

    /// The timestamps of [`FileTimes`] that Linux and macOS have.
    ///
    /// It is implemented for [`FileTimes`] and for nothing else: methods
    /// may be added to it.
    pub trait FileTimesExt: sealed::Sealed + Sized {
        /// Sets the time of last access to the time of the system when the
        /// call is made (`UTIME_NOW`), read by the kernel. Unlike a time
        /// given, which only the owner of the file (or a privileged
        /// process) may set, this one may be set by anyone who may write
        /// the file. [`accessed`](FileTimes::accessed) replaces it, and it
        /// replaces that.
        fn accessed_now(self) -> Self;

        /// As [`accessed_now`](Self::accessed_now), for the time of last
        /// modification.
        fn modified_now(self) -> Self;
    }

    impl FileTimesExt for FileTimes {
        #[inline]
        fn accessed_now(mut self) -> Self {
            self.accessed = None;
            self.accessed_now = true;
            self
        }

        #[inline]
        fn modified_now(mut self) -> Self {
            self.modified = None;
            self.modified_now = true;
            self
        }
    }

    /// What Linux and macOS tell of a filesystem beyond its room: its
    /// files, which are counted on most Unix filesystems, and may run out
    /// before the room does.
    ///
    /// It is implemented for [`Space`] and for nothing else: methods may
    /// be added to it.
    pub trait SpaceExt: sealed::Sealed {
        /// How many files the filesystem can hold (`f_files`): the inodes
        /// it has, used or not. Zero for a filesystem that does not count
        /// them (btrfs, and other filesystems that make inodes as they go,
        /// report 0 or a figure of their own).
        fn files(&self) -> u64;

        /// How many more files the filesystem can hold (`f_ffree`): the
        /// inodes nothing uses. `statvfs` reports it twice, as `f_ffree`
        /// and as what this process may use, `f_favail`, which Linux and
        /// macOS take to be the same.
        fn files_free(&self) -> u64;
    }

    impl SpaceExt for Space {
        #[inline]
        fn files(&self) -> u64 {
            self.files
        }

        #[inline]
        fn files_free(&self) -> u64 {
            self.files_free
        }
    }

    crate::macros::flags! {
        /// What [`access`] checks the caller may do with a file. None of
        /// them checks only that the file exists (`F_OK`).
        pub struct Access: u32 {
            /// Read it (`R_OK`).
            const READ = 1;
            /// Write it (`W_OK`).
            const WRITE = 2;
            /// Execute it, or search it for a directory (`X_OK`).
            const EXECUTE = 4;
        }
    }

    crate::macros::flags! {
        /// How [`access`] checks.
        pub struct AccessFlags: u32 {
            /// Checks with the effective user and group, those every other
            /// call is checked with, rather than the real ones
            /// (`AT_EACCESS`).
            const EFFECTIVE_IDS = 1;
            /// Does not follow a symbolic link in the last component of
            /// the path: the link itself is checked
            /// (`AT_SYMLINK_NOFOLLOW`).
            const NO_FOLLOW = 2;
        }
    }

    /// Checks whether the caller may do with what `path` names all of
    /// `mode`, following symbolic links: `Ok(())` if so. An empty `mode`
    /// checks that the file exists.
    ///
    /// The check is made with the **real** user and group of the process,
    /// not with the effective ones every other call is checked with,
    /// unless `flags` has [`EFFECTIVE_IDS`](AccessFlags::EFFECTIVE_IDS):
    /// this is what a set-user-ID program asks to know whether the user who
    /// ran it may use a file. The two are the same in most processes.
    ///
    /// The answer can be out of date as soon as it is given, and is not
    /// always right then: the superuser is granted reading and writing
    /// whatever the permission bits say, a filesystem may decide otherwise
    /// when the file is opened (over the network), and a security module
    /// can refuse what the bits allow. A program that is about to open a
    /// file opens it and looks at the error.
    ///
    /// `faccessat` on Linux; `faccessat2` (Linux 5.8) when `flags` is not
    /// empty. Before Linux 5.8, [`EFFECTIVE_IDS`](AccessFlags::EFFECTIVE_IDS)
    /// is done with `faccessat` when the real and effective identifiers are
    /// the same, and the rest fails with
    /// [`Unsupported`](crate::ErrorKind::Unsupported). `faccessat` on
    /// macOS.
    ///
    /// # Errors
    ///
    /// [`PermissionDenied`](crate::ErrorKind::PermissionDenied) when the
    /// caller may not, or may not search a directory of the path;
    /// [`NotFound`](crate::ErrorKind::NotFound) when nothing is there;
    /// [`ReadOnlyFilesystem`](crate::ErrorKind::ReadOnlyFilesystem) when
    /// writing is checked on a filesystem mounted read-only.
    #[inline]
    pub fn access<P: AsPath + ?Sized>(path: &P, mode: Access, flags: AccessFlags) -> Result<()> {
        sys::fs::access(path.as_path_bytes(), mode.bits(), flags.bits())
    }

    /// As [`access`], with `path` relative to the open directory `dir`: see
    /// [working under a directory](super#working-under-a-directory).
    ///
    /// The same calls as [`access`].
    ///
    /// # Errors
    ///
    /// As [`access`], and
    /// [`ErrorKind::InvalidInput`](crate::ErrorKind::InvalidInput) for a
    /// path that may not be given there, an absolute one first of all.
    #[inline]
    pub fn access_at<P: AsPath + ?Sized>(
        dir: impl AsHandle,
        path: &P,
        mode: Access,
        flags: AccessFlags,
    ) -> Result<()> {
        sys::fs::access_at(
            dir.as_handle(),
            super::relative(path.as_path_bytes())?,
            mode.bits(),
            flags.bits(),
        )
    }

    /// Whether [`set_xattr`] may create the attribute, or replace it.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
    #[non_exhaustive]
    pub enum XattrMode {
        /// Creates the attribute, or replaces its value.
        #[default]
        Any,
        /// Fails with [`AlreadyExists`](crate::ErrorKind::AlreadyExists) if
        /// the file has the attribute (`XATTR_CREATE`).
        Create,
        /// Fails if the file does not have the attribute
        /// (`XATTR_REPLACE`), with the error of the system for that: see
        /// the [extended attributes](get_xattr#what-differs).
        Replace,
    }

    /// Reads the extended attribute `name` of what `path` names, following
    /// symbolic links, into `buf`. Returns the length of the value, or
    /// `None` if there is no such attribute.
    ///
    /// An extended attribute is a value with a name, kept with a file next
    /// to its data: [`set_xattr`] writes one, [`remove_xattr`] removes it,
    /// [`list_xattr`] names those a file has. Each has a form that does
    /// not follow a symbolic link (`l`) and one for an open file (`f`).
    ///
    /// **An empty `buf` asks for the length**: nothing is written and the
    /// length of the value is returned. Otherwise a `buf` shorter than the
    /// value fails with
    /// [`BufferTooSmall`](crate::ErrorKind::BufferTooSmall). The value can
    /// change between two calls: read into a buffer of the length asked
    /// for, and ask again if that fails.
    ///
    /// # What differs
    ///
    /// The calls are the same on Linux and macOS; what an attribute may
    /// be called, and where it may be, are not.
    ///
    /// - **Names.** On Linux a name starts with a class and a dot, which
    ///   decide who may use it: `user.` (whoever may read or write the
    ///   file), `trusted.` (`CAP_SYS_ADMIN`), `security.` (the kernel's:
    ///   file capabilities are `security.capability`), `system.` (access
    ///   control lists). A name of no class fails with
    ///   [`Unsupported`](crate::ErrorKind::Unsupported). On macOS any name
    ///   that is valid UTF-8 will do, and reverse domain names are the
    ///   custom (`com.example.thing`). `user.something` is a name both
    ///   accept. A name is at most 255 bytes on Linux and 127 on macOS.
    /// - **What has them.** On Linux `user.` attributes are for regular
    ///   files and directories only: a symbolic link, a FIFO or a device
    ///   has none, and writing one fails with
    ///   [`PermissionDenied`](crate::ErrorKind::PermissionDenied). On
    ///   macOS a symbolic link has its own.
    /// - **Which filesystems.** Those that cannot store them answer
    ///   [`Unsupported`](crate::ErrorKind::Unsupported): on Linux, a
    ///   `tmpfs` before Linux 6.6 for `user.` attributes, and `/proc`.
    /// - **The size of a value.** At most 64 KiB on Linux, less on most
    ///   filesystems (what fits in a block, on ext4): `E2BIG` or
    ///   [`StorageFull`](crate::ErrorKind::StorageFull) beyond.
    /// - **No such attribute** is `None` here; where it is an error (to
    ///   remove or to replace one), it is `ENODATA` on Linux and `ENOATTR`
    ///   on macOS, two numbers no [`ErrorKind`](crate::ErrorKind) names.
    ///
    /// Windows has nothing of the kind: its alternate data streams are
    /// files within a file, with their own handles, not values.
    ///
    /// `getxattr` on both systems.
    pub fn get_xattr<P: AsPath + ?Sized>(
        path: &P,
        name: &str,
        buf: &mut [u8],
    ) -> Result<Option<usize>> {
        sys::fs::xattr::get(path.as_path_bytes(), name.as_bytes(), buf, true)
    }

    /// As [`get_xattr`], without following a symbolic link in the last
    /// component of the path: the attribute is the link's own.
    ///
    /// `lgetxattr` on Linux, `getxattr` with `XATTR_NOFOLLOW` on macOS.
    pub fn lget_xattr<P: AsPath + ?Sized>(
        path: &P,
        name: &str,
        buf: &mut [u8],
    ) -> Result<Option<usize>> {
        sys::fs::xattr::get(path.as_path_bytes(), name.as_bytes(), buf, false)
    }

    /// As [`get_xattr`], for an open file.
    ///
    /// `fgetxattr` on both systems.
    pub fn fget_xattr(handle: impl AsHandle, name: &str, buf: &mut [u8]) -> Result<Option<usize>> {
        sys::fs::xattr::fget(handle.as_handle(), name.as_bytes(), buf)
    }

    /// Sets the extended attribute `name` of what `path` names, following
    /// symbolic links, to `value`, which may be empty. See [`get_xattr`]
    /// for the names and the files that can have one.
    ///
    /// `setxattr` on both systems.
    pub fn set_xattr<P: AsPath + ?Sized>(
        path: &P,
        name: &str,
        value: &[u8],
        mode: XattrMode,
    ) -> Result<()> {
        sys::fs::xattr::set(path.as_path_bytes(), name.as_bytes(), value, mode, true)
    }

    /// As [`set_xattr`], without following a symbolic link in the last
    /// component of the path.
    ///
    /// `lsetxattr` on Linux, `setxattr` with `XATTR_NOFOLLOW` on macOS.
    pub fn lset_xattr<P: AsPath + ?Sized>(
        path: &P,
        name: &str,
        value: &[u8],
        mode: XattrMode,
    ) -> Result<()> {
        sys::fs::xattr::set(path.as_path_bytes(), name.as_bytes(), value, mode, false)
    }

    /// As [`set_xattr`], for an open file.
    ///
    /// `fsetxattr` on both systems.
    pub fn fset_xattr(
        handle: impl AsHandle,
        name: &str,
        value: &[u8],
        mode: XattrMode,
    ) -> Result<()> {
        sys::fs::xattr::fset(handle.as_handle(), name.as_bytes(), value, mode)
    }

    /// Removes the extended attribute `name` of what `path` names,
    /// following symbolic links.
    ///
    /// # Errors
    ///
    /// When there is no such attribute: `ENODATA` on Linux, `ENOATTR` on
    /// macOS (see [`get_xattr`]).
    ///
    /// `removexattr` on both systems.
    pub fn remove_xattr<P: AsPath + ?Sized>(path: &P, name: &str) -> Result<()> {
        sys::fs::xattr::remove(path.as_path_bytes(), name.as_bytes(), true)
    }

    /// As [`remove_xattr`], without following a symbolic link in the last
    /// component of the path.
    ///
    /// `lremovexattr` on Linux, `removexattr` with `XATTR_NOFOLLOW` on
    /// macOS.
    pub fn lremove_xattr<P: AsPath + ?Sized>(path: &P, name: &str) -> Result<()> {
        sys::fs::xattr::remove(path.as_path_bytes(), name.as_bytes(), false)
    }

    /// As [`remove_xattr`], for an open file.
    ///
    /// `fremovexattr` on both systems.
    pub fn fremove_xattr(handle: impl AsHandle, name: &str) -> Result<()> {
        sys::fs::xattr::fremove(handle.as_handle(), name.as_bytes())
    }

    /// Writes into `buf` the names of the extended attributes of what
    /// `path` names, following symbolic links: each name followed by a NUL
    /// byte, in no particular order. Returns the number of bytes written;
    /// `buf[..n].split(|&byte| byte == 0)` yields the names, and one empty
    /// slice after the last.
    ///
    /// As for [`get_xattr`], an empty `buf` asks for the length, and one
    /// that is too short fails with
    /// [`BufferTooSmall`](crate::ErrorKind::BufferTooSmall).
    ///
    /// On Linux the list has the names the caller may know of: the
    /// `trusted.` ones are left out for who lacks `CAP_SYS_ADMIN`.
    ///
    /// `listxattr` on both systems.
    pub fn list_xattr<P: AsPath + ?Sized>(path: &P, buf: &mut [u8]) -> Result<usize> {
        sys::fs::xattr::list(path.as_path_bytes(), buf, true)
    }

    /// As [`list_xattr`], without following a symbolic link in the last
    /// component of the path.
    ///
    /// `llistxattr` on Linux, `listxattr` with `XATTR_NOFOLLOW` on macOS.
    pub fn llist_xattr<P: AsPath + ?Sized>(path: &P, buf: &mut [u8]) -> Result<usize> {
        sys::fs::xattr::list(path.as_path_bytes(), buf, false)
    }

    /// As [`list_xattr`], for an open file.
    ///
    /// `flistxattr` on both systems.
    pub fn flist_xattr(handle: impl AsHandle, buf: &mut [u8]) -> Result<usize> {
        sys::fs::xattr::flist(handle.as_handle(), buf)
    }
}

#[cfg(test)]
mod tests {
    use super::allocate_in_steps;
    use core::cell::Cell;

    #[test]
    fn allocate_keeps_growth_during_reservation() {
        let size = Cell::new(4);
        allocate_in_steps(
            8,
            || Ok((size.get(), 4)),
            |missing| {
                assert_eq!(missing, 4);
                // Another writer appends before the reservation completes.
                size.set(12);
                Ok(())
            },
            || panic!("a resize to 8 would lose the last 4 bytes"),
        )
        .unwrap();
        assert_eq!(size.get(), 12);
    }
}
