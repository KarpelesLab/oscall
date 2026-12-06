//! File handles: a file named by what its filesystem knows it by, rather
//! than by a path (`name_to_handle_at`, `open_by_handle_at`).

use core::fmt;

use crate::fs::OpenOptions;
use crate::{AsHandle, AsPath, BorrowedHandle, ErrorKind, OwnedHandle, Result, sys};

/// What a filesystem knows a file by, whatever its names: `struct
/// file_handle`, as [`file_handle`] returns it and a
/// [`fanotify`](super::fanotify) event reports it, and as
/// [`open_by_handle`] opens it again.
///
/// It is opaque: a type, which says how the filesystem encoded it, and up
/// to [`MAX`](Self::MAX) bytes. It stays valid across renames, and,
/// for the filesystems that say so, across reboots. Two handles of the
/// same file on the same filesystem are equal; the filesystem is
/// told apart by its identifier (the `fsid` of a `fanotify` event) or by
/// the mount it was asked on.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileHandle {
    handle_type: i32,
    len: u8,
    bytes: [u8; FileHandle::MAX],
}

impl FileHandle {
    /// The longest handle: `MAX_HANDLE_SZ`, 128 bytes.
    pub const MAX: usize = sys::fs::notify::MAX_HANDLE_SZ;

    /// A handle of the type `handle_type` made of `bytes`, as an event
    /// gave them or as they were kept. Fails with
    /// [`InvalidInput`](ErrorKind::InvalidInput) past [`MAX`](Self::MAX)
    /// bytes.
    pub fn new(handle_type: i32, bytes: &[u8]) -> Result<Self> {
        if bytes.len() > Self::MAX {
            return Err(ErrorKind::InvalidInput.into());
        }
        let mut handle = Self {
            handle_type,
            len: bytes.len() as u8,
            bytes: [0; Self::MAX],
        };
        handle.bytes[..bytes.len()].copy_from_slice(bytes);
        Ok(handle)
    }

    /// The type of the handle (`handle_type`): how the filesystem encoded
    /// it.
    #[inline]
    pub fn handle_type(&self) -> i32 {
        self.handle_type
    }

    /// The bytes of the handle (`f_handle`).
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }
}

impl fmt::Debug for FileHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileHandle")
            .field("handle_type", &self.handle_type)
            .field("bytes", &self.as_bytes())
            .finish()
    }
}

/// The handle of the file `path` names, relative to `dir` (or to the
/// current directory for `None`); with `follow`, of the target of a
/// symbolic link rather than the link. An empty `path` names `dir` itself,
/// which may be a handle of any file (`AT_EMPTY_PATH`).
///
/// `name_to_handle_at`. It needs no privilege; opening the file again
/// ([`open_by_handle`]) does. The mount the file was found on is not told:
/// [`mount_id`](super::mount_id) says it.
///
/// # Errors
///
/// [`NotFound`](ErrorKind::NotFound) and the others of a lookup;
/// [`Unsupported`](ErrorKind::Unsupported) for a filesystem that has no
/// handles (`/proc`, among others), or under an emulator that does not
/// pass the call on.
pub fn file_handle<P: AsPath + ?Sized>(
    dir: Option<BorrowedHandle<'_>>,
    path: &P,
    follow: bool,
) -> Result<FileHandle> {
    let mut bytes = [0; FileHandle::MAX];
    let (handle_type, len) =
        sys::fs::notify::name_to_handle_at(dir, path.as_path_bytes(), follow, &mut bytes)?;
    FileHandle::new(handle_type, &bytes[..len])
}

/// Opens the file `handle` stands for, on the filesystem that `mount` is a
/// handle of a file of (any file of it, a directory of [`fs::open`]'s or
/// one of [`OpenOptionsExt::path_only`](super::OpenOptionsExt::path_only)),
/// as `options` say: with what it opens, and how; what creates a file is
/// ignored.
///
/// `open_by_handle_at`, close-on-exec. The file is opened whatever the
/// permissions of the directories above it, and by a handle that may have
/// come from another process: **it takes `CAP_DAC_READ_SEARCH`** in the
/// initial user namespace. Since Linux 6.10 root of a user namespace may
/// also open a *directory*
/// ([`OpenOptions::directory`](crate::fs::OpenOptions::directory)) on a
/// filesystem mounted in it, or under a mount it could have made.
///
/// # Errors
///
/// [`PermissionDenied`](ErrorKind::PermissionDenied) without the
/// capability; `ESTALE` for a file that is gone; `EOPNOTSUPP` for a
/// filesystem that cannot open what its handles name.
///
/// [`fs::open`]: crate::fs::open
pub fn open_by_handle<H: AsHandle + ?Sized>(
    mount: &H,
    handle: &FileHandle,
    options: &OpenOptions,
) -> Result<OwnedHandle> {
    sys::fs::notify::open_by_handle_at(
        mount.as_handle(),
        handle.handle_type,
        handle.as_bytes(),
        sys::fs::open_flags(options),
    )
}
