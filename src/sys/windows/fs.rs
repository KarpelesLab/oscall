//! `fs` on Windows.

use core::ffi::c_void;
use core::ptr;

use crate::fs::{FileTimes, FileType, LockKind, Metadata, OpenOptions, RawDirEntry};
use crate::path::{wide_to_wtf8, with_wide};
use crate::sys::io::Overlapped;
use crate::sys::{cvt, dll, last_error};
use crate::time::Timestamp;
use crate::{AsHandle, BorrowedHandle, Error, ErrorKind, OwnedHandle, Result};

/// `FILETIME`: 100 ns intervals since 1601-01-01, in two halves.
#[derive(Clone, Copy, Default)]
#[repr(C)]
struct FileTime {
    low: u32,
    high: u32,
}

/// `BY_HANDLE_FILE_INFORMATION`.
#[derive(Default)]
#[repr(C)]
struct ByHandleFileInformation {
    attributes: u32,
    creation_time: FileTime,
    last_access_time: FileTime,
    last_write_time: FileTime,
    volume_serial_number: u32,
    file_size_high: u32,
    file_size_low: u32,
    number_of_links: u32,
    file_index_high: u32,
    file_index_low: u32,
}

/// `FILE_BASIC_INFO`. A time of zero leaves the file's as it is.
#[derive(Default)]
#[repr(C)]
struct FileBasicInfo {
    creation_time: i64,
    last_access_time: i64,
    last_write_time: i64,
    change_time: i64,
    attributes: u32,
}

/// `FILE_ATTRIBUTE_TAG_INFO`.
#[derive(Default)]
#[repr(C)]
struct FileAttributeTagInfo {
    attributes: u32,
    reparse_tag: u32,
}

dll!("kernel32.dll" {
    fn CreateFileW(
        name: *const u16,
        access: u32,
        share: u32,
        security: *const c_void,
        creation: u32,
        flags: u32,
        template: *mut c_void,
    ) -> *mut c_void;
    fn SetLastError(code: u32);
    fn GetFileType(handle: *mut c_void) -> u32;
    fn GetFileInformationByHandle(handle: *mut c_void, info: *mut ByHandleFileInformation) -> i32;
    fn GetFileInformationByHandleEx(
        handle: *mut c_void,
        class: i32,
        info: *mut c_void,
        size: u32,
    ) -> i32;
    fn SetFileInformationByHandle(
        handle: *mut c_void,
        class: i32,
        info: *const c_void,
        size: u32,
    ) -> i32;
    fn FlushFileBuffers(handle: *mut c_void) -> i32;
    fn SetFileTime(
        handle: *mut c_void,
        creation: *const FileTime,
        access: *const FileTime,
        write: *const FileTime,
    ) -> i32;
    fn LockFileEx(
        handle: *mut c_void,
        flags: u32,
        reserved: u32,
        len_low: u32,
        len_high: u32,
        overlapped: *mut Overlapped,
    ) -> i32;
    fn UnlockFile(
        handle: *mut c_void,
        offset_low: u32,
        offset_high: u32,
        len_low: u32,
        len_high: u32,
    ) -> i32;
    fn GetFileAttributesW(name: *const u16) -> u32;
    fn CreateDirectoryW(name: *const u16, security: *const c_void) -> i32;
    fn RemoveDirectoryW(name: *const u16) -> i32;
    fn DeleteFileW(name: *const u16) -> i32;
    fn MoveFileExW(from: *const u16, to: *const u16, flags: u32) -> i32;
    fn CreateHardLinkW(link: *const u16, original: *const u16, security: *const c_void) -> i32;
    // It returns a `BOOLEAN`, one byte, unlike the others.
    fn CreateSymbolicLinkW(link: *const u16, target: *const u16, flags: u32) -> u8;
    fn DeviceIoControl(
        handle: *mut c_void,
        code: u32,
        input: *const c_void,
        input_size: u32,
        output: *mut c_void,
        output_size: u32,
        returned: *mut u32,
        overlapped: *mut Overlapped,
    ) -> i32;
    fn GetFinalPathNameByHandleW(handle: *mut c_void, path: *mut u16, len: u32, flags: u32)
    -> u32;
    fn GetCurrentDirectoryW(len: u32, path: *mut u16) -> u32;
    fn SetCurrentDirectoryW(path: *const u16) -> i32;
});

const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const FILE_WRITE_DATA: u32 = 0x2;
const FILE_READ_ATTRIBUTES: u32 = 0x80;
const FILE_WRITE_ATTRIBUTES: u32 = 0x100;
const FILE_GENERIC_WRITE: u32 = 0x12_0116;

const FILE_SHARE_ALL: u32 = 0x1 | 0x2 | 0x4; // read, write, delete

const CREATE_NEW: u32 = 1;
const OPEN_EXISTING: u32 = 3;
const OPEN_ALWAYS: u32 = 4;
const TRUNCATE_EXISTING: u32 = 5;

const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x20_0000;
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x200_0000;

const FILE_ATTRIBUTE_READONLY: u32 = 0x1;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
const INVALID_FILE_ATTRIBUTES: u32 = u32::MAX;

// FILE_INFO_BY_HANDLE_CLASS
const FILE_BASIC_INFO: i32 = 0;
const FILE_END_OF_FILE_INFO: i32 = 6;
const FILE_ATTRIBUTE_TAG_INFO: i32 = 9;
const FILE_ID_BOTH_DIRECTORY_INFO: i32 = 10;

const FILE_TYPE_DISK: u32 = 1;
const FILE_TYPE_CHAR: u32 = 2;
const FILE_TYPE_PIPE: u32 = 3;

const LOCKFILE_FAIL_IMMEDIATELY: u32 = 1;
const LOCKFILE_EXCLUSIVE_LOCK: u32 = 2;

const MOVEFILE_REPLACE_EXISTING: u32 = 1;

const SYMBOLIC_LINK_FLAG_DIRECTORY: u32 = 1;
const SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE: u32 = 2;

const FSCTL_GET_REPARSE_POINT: u32 = 0x9_00a8;
const MAXIMUM_REPARSE_DATA_BUFFER_SIZE: usize = 16384;
const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xa000_0003;
const IO_REPARSE_TAG_SYMLINK: u32 = 0xa000_000c;
/// The bit of a reparse tag that says the reparse point stands for another
/// name: a symbolic link or a junction, as opposed to, say, a cloud file.
const REPARSE_TAG_NAME_SURROGATE: u32 = 0x2000_0000;
const SYMLINK_FLAG_RELATIVE: u32 = 1;

const ERROR_ACCESS_DENIED: i32 = 5;
const ERROR_NO_MORE_FILES: i32 = 18;
const ERROR_LOCK_VIOLATION: i32 = 33;
const ERROR_INVALID_PARAMETER: i32 = 87;
const ERROR_NOT_LOCKED: i32 = 158;
const ERROR_ALREADY_EXISTS: i32 = 183;
const ERROR_DIRECTORY: i32 = 267;
const ERROR_DIRECTORY_NOT_SUPPORTED: i32 = 336;
const ERROR_IO_PENDING: i32 = 997;
const ERROR_CANT_RESOLVE_FILENAME: i32 = 1921;
const ERROR_NOT_A_REPARSE_POINT: i32 = 4390;

/// Seconds from 1601-01-01 to 1970-01-01.
const EPOCH_DIFFERENCE: i64 = 11_644_473_600;
/// `FILETIME` units in a second.
const INTERVALS_PER_SEC: u64 = 10_000_000;

/// `CreateFileW`, with every sharing mode and no inheritance.
fn create_file(path: &[u16], access: u32, creation: u32, flags: u32) -> Result<OwnedHandle> {
    // SAFETY: `path` is a NUL-terminated wide string. Without security
    // attributes the handle is not inheritable.
    let handle = unsafe {
        CreateFileW(
            path.as_ptr(),
            access,
            FILE_SHARE_ALL,
            ptr::null(),
            creation,
            flags,
            ptr::null_mut(),
        )
    };
    if handle as isize == -1 {
        return Err(last_error());
    }
    // SAFETY: the handle was just created.
    Ok(unsafe { OwnedHandle::from_raw(handle) })
}

/// The attributes of what `path` names, without following a link.
fn attributes_of(path: &[u16]) -> Option<u32> {
    // SAFETY: `path` is a NUL-terminated wide string.
    let attributes = unsafe { GetFileAttributesW(path.as_ptr()) };
    (attributes != INVALID_FILE_ATTRIBUTES).then_some(attributes)
}

fn is_dir(path: &[u16]) -> bool {
    attributes_of(path).is_some_and(|attributes| attributes & FILE_ATTRIBUTE_DIRECTORY != 0)
}

fn attribute_tag(handle: BorrowedHandle<'_>) -> Result<FileAttributeTagInfo> {
    let mut info = FileAttributeTagInfo::default();
    // SAFETY: `info` is the structure of this class, of the size given.
    cvt(unsafe {
        GetFileInformationByHandleEx(
            handle.as_raw(),
            FILE_ATTRIBUTE_TAG_INFO,
            (&raw mut info).cast(),
            size_of::<FileAttributeTagInfo>() as u32,
        )
    })?;
    Ok(info)
}

/// Whether the attributes and the reparse tag are those of a symbolic link
/// or of a junction.
fn is_link(attributes: u32, reparse_tag: u32) -> bool {
    attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 && reparse_tag & REPARSE_TAG_NAME_SURROGATE != 0
}

pub(crate) fn open(path: &[u8], options: &OpenOptions) -> Result<OwnedHandle> {
    // As `std`: appending is the right to write less the right to write
    // anywhere but at the end.
    let mut access = 0;
    if options.read {
        access |= GENERIC_READ;
    }
    if options.append {
        access |= FILE_GENERIC_WRITE & !FILE_WRITE_DATA;
    } else if options.write {
        access |= GENERIC_WRITE;
    }
    let truncate_existing = options.create && options.truncate && !options.create_new;
    let creation = if options.create_new {
        CREATE_NEW
    } else {
        match (options.create, options.truncate) {
            (false, false) => OPEN_EXISTING,
            (false, true) => TRUNCATE_EXISTING,
            // CREATE_ALWAYS is not what truncating means: it fails on a
            // hidden file and replaces the attributes. Like `std`, open
            // or create, then empty a file that was there.
            (true, _) => OPEN_ALWAYS,
        }
    };
    let mut flags = 0;
    if options.directory {
        flags |= FILE_FLAG_BACKUP_SEMANTICS;
    }
    if options.no_follow || options.create_new {
        flags |= FILE_FLAG_OPEN_REPARSE_POINT;
    }

    with_wide(path, |path| {
        let handle = match create_file(path, access, creation, flags) {
            Ok(handle) => handle,
            Err(error) => {
                // A directory opened as a file is refused as "access
                // denied": say what the other systems say.
                if error.raw_os_error() == ERROR_ACCESS_DENIED && !options.directory && is_dir(path)
                {
                    return Err(Error::from_raw_os_error(ERROR_DIRECTORY_NOT_SUPPORTED));
                }
                return Err(error);
            }
        };
        // OPEN_ALWAYS says through the last error whether the file existed.
        if truncate_existing && last_error().raw_os_error() == ERROR_ALREADY_EXISTS {
            set_len(handle.as_handle(), 0)?;
        }
        if options.no_follow || options.directory {
            let info = attribute_tag(handle.as_handle())?;
            if options.no_follow && is_link(info.attributes, info.reparse_tag) {
                return Err(Error::from_raw_os_error(ERROR_CANT_RESOLVE_FILENAME));
            }
            if options.directory && info.attributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
                return Err(Error::from_raw_os_error(ERROR_DIRECTORY));
            }
        }
        Ok(handle)
    })
}

fn timestamp(time: FileTime) -> Timestamp {
    let intervals = (time.high as u64) << 32 | time.low as u64;
    Timestamp {
        secs: (intervals / INTERVALS_PER_SEC) as i64 - EPOCH_DIFFERENCE,
        nanos: (intervals % INTERVALS_PER_SEC) as u32 * 100,
    }
}

/// A timestamp as a `FILETIME`, if it can be one. Zero cannot be set: it
/// means "leave as it is" to the system.
fn file_time(time: Timestamp) -> Result<FileTime> {
    time.secs
        .checked_add(EPOCH_DIFFERENCE)
        .and_then(|secs| u64::try_from(secs).ok())
        .and_then(|secs| secs.checked_mul(INTERVALS_PER_SEC))
        .and_then(|intervals| intervals.checked_add(time.nanos as u64 / 100))
        .filter(|&intervals| intervals != 0 && intervals <= i64::MAX as u64)
        .map(|intervals| FileTime {
            low: intervals as u32,
            high: (intervals >> 32) as u32,
        })
        .ok_or(ErrorKind::InvalidInput.into())
}

/// The permission bits that stand for a set of attributes.
fn mode(attributes: u32) -> u32 {
    let mut mode = if attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
        0o777
    } else {
        0o666
    };
    if attributes & FILE_ATTRIBUTE_READONLY != 0 {
        mode &= !0o222;
    }
    mode
}

pub(crate) fn handle_metadata(handle: BorrowedHandle<'_>) -> Result<Metadata> {
    // Only files and directories have the information asked below.
    // SAFETY: no memory is involved. The last error is cleared first, to
    // tell a handle of unknown type from a failure.
    let kind = unsafe {
        SetLastError(0);
        GetFileType(handle.as_raw())
    };
    let file_type = match kind {
        FILE_TYPE_DISK => None,
        FILE_TYPE_CHAR => Some(FileType::CharDevice),
        FILE_TYPE_PIPE => Some(FileType::Fifo),
        _ => {
            let error = last_error();
            if error.raw_os_error() != 0 {
                return Err(error);
            }
            Some(FileType::Unknown)
        }
    };
    if let Some(file_type) = file_type {
        return Ok(Metadata {
            file_type,
            len: 0,
            mode: 0o666,
            modified: Timestamp::default(),
            accessed: Timestamp::default(),
            created: None,
            links: 1,
            device: 0,
            inode: 0,
            raw: 0,
        });
    }

    let mut info = ByHandleFileInformation::default();
    // SAFETY: `info` is the structure the call fills.
    cvt(unsafe { GetFileInformationByHandle(handle.as_raw(), &raw mut info) })?;
    let mut file_type = if info.attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
        FileType::Directory
    } else {
        FileType::File
    };
    // A reparse point is a link or something else, by its tag. (A handle
    // opened through a link is on what the link points to.)
    if info.attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        let tag = attribute_tag(handle)?;
        if is_link(tag.attributes, tag.reparse_tag) {
            file_type = FileType::Symlink;
        }
    }
    Ok(Metadata {
        file_type,
        len: (info.file_size_high as u64) << 32 | info.file_size_low as u64,
        mode: mode(info.attributes),
        modified: timestamp(info.last_write_time),
        accessed: timestamp(info.last_access_time),
        created: Some(timestamp(info.creation_time)),
        links: info.number_of_links as u64,
        device: info.volume_serial_number as u64,
        inode: (info.file_index_high as u64) << 32 | info.file_index_low as u64,
        raw: info.attributes,
    })
}

/// Opens what `path` names for something else than its content: a
/// directory will do, and no sharing mode of other handles gets in the way.
fn open_for(path: &[u8], access: u32, follow: bool) -> Result<OwnedHandle> {
    let mut flags = FILE_FLAG_BACKUP_SEMANTICS;
    if !follow {
        flags |= FILE_FLAG_OPEN_REPARSE_POINT;
    }
    with_wide(path, |path| create_file(path, access, OPEN_EXISTING, flags))
}

pub(crate) fn metadata(path: &[u8], follow: bool) -> Result<Metadata> {
    // Like `std`: there is no call that describes a path as completely as
    // a handle is described.
    let handle = open_for(path, 0, follow)?;
    handle_metadata(handle.as_handle())
}

pub(crate) fn set_len(handle: BorrowedHandle<'_>, len: u64) -> Result<()> {
    let end = len as i64;
    // SAFETY: the information of this class is one `LARGE_INTEGER`.
    cvt(unsafe {
        SetFileInformationByHandle(
            handle.as_raw(),
            FILE_END_OF_FILE_INFO,
            (&raw const end).cast(),
            size_of::<i64>() as u32,
        )
    })
}

pub(crate) fn sync(handle: BorrowedHandle<'_>, _data_only: bool) -> Result<()> {
    // SAFETY: no memory is involved.
    cvt(unsafe { FlushFileBuffers(handle.as_raw()) })
}

pub(crate) fn set_handle_permissions(handle: BorrowedHandle<'_>, mode: u32) -> Result<()> {
    let mut info = FileBasicInfo::default();
    let size = size_of::<FileBasicInfo>() as u32;
    // SAFETY: `info` is the structure of this class, of the size given.
    cvt(unsafe {
        GetFileInformationByHandleEx(
            handle.as_raw(),
            FILE_BASIC_INFO,
            (&raw mut info).cast(),
            size,
        )
    })?;
    let mut attributes = info.attributes;
    if mode & 0o222 == 0 {
        attributes |= FILE_ATTRIBUTE_READONLY;
    } else {
        attributes &= !FILE_ATTRIBUTE_READONLY;
    }
    // Zero would mean "leave the attributes": NORMAL is how none is said.
    if attributes == 0 {
        attributes = FILE_ATTRIBUTE_NORMAL;
    }
    // Zero times are left as they are.
    let info = FileBasicInfo {
        attributes,
        ..FileBasicInfo::default()
    };
    // SAFETY: as above.
    cvt(unsafe {
        SetFileInformationByHandle(
            handle.as_raw(),
            FILE_BASIC_INFO,
            (&raw const info).cast(),
            size,
        )
    })
}

pub(crate) fn set_permissions(path: &[u8], mode: u32) -> Result<()> {
    let handle = open_for(path, FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES, true)?;
    set_handle_permissions(handle.as_handle(), mode)
}

pub(crate) fn set_handle_times(handle: BorrowedHandle<'_>, times: &FileTimes) -> Result<()> {
    let accessed = times.accessed.map(file_time).transpose()?;
    let modified = times.modified.map(file_time).transpose()?;
    let pointer = |time: &Option<FileTime>| time.as_ref().map_or(ptr::null(), ptr::from_ref);
    // SAFETY: each pointer is null, for a time to leave alone, or points to
    // a `FILETIME` that lives until the call returns.
    cvt(unsafe {
        SetFileTime(
            handle.as_raw(),
            ptr::null(),
            pointer(&accessed),
            pointer(&modified),
        )
    })
}

pub(crate) fn set_times(path: &[u8], times: &FileTimes) -> Result<()> {
    let handle = open_for(path, FILE_WRITE_ATTRIBUTES, true)?;
    set_handle_times(handle.as_handle(), times)
}

pub(crate) fn lock(handle: BorrowedHandle<'_>, kind: LockKind, wait: bool) -> Result<bool> {
    let mut flags = match kind {
        LockKind::Shared => 0,
        LockKind::Exclusive => LOCKFILE_EXCLUSIVE_LOCK,
    };
    if !wait {
        flags |= LOCKFILE_FAIL_IMMEDIATELY;
    }
    // The whole file: every byte from offset zero.
    let mut overlapped = Overlapped::at(0);
    // SAFETY: on a synchronous handle the call completes before it returns,
    // so `overlapped` outlives the operation.
    let result = cvt(unsafe {
        LockFileEx(
            handle.as_raw(),
            flags,
            0,
            u32::MAX,
            u32::MAX,
            &raw mut overlapped,
        )
    });
    match result {
        Ok(()) => Ok(true),
        Err(error)
            if !wait
                && matches!(
                    error.raw_os_error(),
                    ERROR_LOCK_VIOLATION | ERROR_IO_PENDING
                ) =>
        {
            Ok(false)
        }
        Err(error) => Err(error),
    }
}

pub(crate) fn unlock(handle: BorrowedHandle<'_>) -> Result<()> {
    // Twice, like `std`: a handle may hold both an exclusive lock and a
    // shared one, and each call releases one of them. Having none to
    // release is not an error on the other systems.
    for _ in 0..2 {
        // SAFETY: no memory is involved.
        match cvt(unsafe { UnlockFile(handle.as_raw(), 0, 0, u32::MAX, u32::MAX) }) {
            Ok(()) => {}
            Err(error) if error.raw_os_error() == ERROR_NOT_LOCKED => break,
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

pub(crate) fn create_dir(path: &[u8], _mode: u32) -> Result<()> {
    with_wide(path, |path| {
        // SAFETY: `path` is a NUL-terminated wide string.
        cvt(unsafe { CreateDirectoryW(path.as_ptr(), ptr::null()) })
    })
}

pub(crate) fn remove_dir(path: &[u8]) -> Result<()> {
    with_wide(path, |path| {
        // SAFETY: `path` is a NUL-terminated wide string.
        cvt(unsafe { RemoveDirectoryW(path.as_ptr()) })
    })
}

pub(crate) fn remove_file(path: &[u8]) -> Result<()> {
    with_wide(path, |path| {
        // SAFETY: `path` is a NUL-terminated wide string.
        let Err(error) = cvt(unsafe { DeleteFileW(path.as_ptr()) }) else {
            return Ok(());
        };
        // A directory is refused as "access denied": say what the other
        // systems say.
        if error.raw_os_error() == ERROR_ACCESS_DENIED && is_dir(path) {
            return Err(Error::from_raw_os_error(ERROR_DIRECTORY_NOT_SUPPORTED));
        }
        Err(error)
    })
}

pub(crate) fn rename(from: &[u8], to: &[u8]) -> Result<()> {
    with_wide(from, |from| {
        with_wide(to, |to| {
            // SAFETY: both paths are NUL-terminated wide strings.
            cvt(unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), MOVEFILE_REPLACE_EXISTING) })
        })
    })
}

pub(crate) fn hard_link(original: &[u8], link: &[u8]) -> Result<()> {
    with_wide(original, |original| {
        with_wide(link, |link| {
            // SAFETY: both paths are NUL-terminated wide strings.
            cvt(unsafe { CreateHardLinkW(link.as_ptr(), original.as_ptr(), ptr::null()) })
        })
    })
}

fn is_separator(c: u8) -> bool {
    c == b'\\' || c == b'/'
}

/// Whether the target of a link to be created at `link` is a directory
/// right now. A relative target is relative to where the link is.
fn target_is_dir(target: &[u8], link: &[u8]) -> bool {
    let query = |path: &[u8]| with_wide(path, |path| Ok(is_dir(path))).unwrap_or(false);
    // Rooted (`\dir`, `\\server\share`) or with a drive (`C:\dir`, `C:dir`):
    // the place of the link does not matter.
    let absolute = target.first().is_some_and(|&c| is_separator(c)) || target.get(1) == Some(&b':');
    if absolute {
        return query(target);
    }
    // The directory of the link: up to its last separator, or to its drive.
    let parent = match link.iter().rposition(|&c| is_separator(c)) {
        Some(at) => &link[..=at],
        None if link.get(1) == Some(&b':') => &link[..2],
        None => &[],
    };
    let len = parent.len() + target.len();
    let mut stack = [0u8; 1024];
    if let Some(joined) = stack.get_mut(..len) {
        joined[..parent.len()].copy_from_slice(parent);
        joined[parent.len()..].copy_from_slice(target);
        return query(joined);
    }
    #[cfg(feature = "alloc")]
    {
        let mut joined = alloc::vec::Vec::new();
        if joined.try_reserve_exact(len).is_ok() {
            joined.extend_from_slice(parent);
            joined.extend_from_slice(target);
            return query(&joined);
        }
    }
    false
}

pub(crate) fn symlink(target: &[u8], link: &[u8]) -> Result<()> {
    let mut flags = SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE;
    if target_is_dir(target, link) {
        flags |= SYMBOLIC_LINK_FLAG_DIRECTORY;
    }
    with_wide(target, |target| {
        with_wide(link, |link| {
            // SAFETY: both paths are NUL-terminated wide strings.
            let create =
                |flags| unsafe { CreateSymbolicLinkW(link.as_ptr(), target.as_ptr(), flags) };
            if create(flags) != 0 {
                return Ok(());
            }
            let error = last_error();
            // Windows before 10.0.15063 does not know the flag that lets
            // the developer mode create links: try without it.
            if error.raw_os_error() == ERROR_INVALID_PARAMETER
                && create(flags & !SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE) != 0
            {
                return Ok(());
            }
            Err(error)
        })
    })
}

/// Converts a wide string from the system to WTF-8 in the caller's buffer.
fn to_wtf8(wide: &[u16], buf: &mut [u8]) -> Result<usize> {
    wide_to_wtf8(wide, buf).ok_or(ErrorKind::BufferTooSmall.into())
}

pub(crate) fn read_link(path: &[u8], buf: &mut [u8]) -> Result<usize> {
    let handle = open_for(path, 0, false)?;
    // `REPARSE_DATA_BUFFER`, read as 16-bit units: the tag (two units), the
    // length of the data and a reserved field (one each), then for a link
    // the offset and length in bytes of the substitute name and of the
    // print name (one each), flags (two units, symbolic links only), and
    // the buffer the names are in.
    let mut data = [0u16; MAXIMUM_REPARSE_DATA_BUFFER_SIZE / 2];
    let mut returned = 0;
    // SAFETY: `data` is writable for the size given, which is the largest
    // a reparse point can be.
    let result = cvt(unsafe {
        DeviceIoControl(
            handle.as_raw(),
            FSCTL_GET_REPARSE_POINT,
            ptr::null(),
            0,
            data.as_mut_ptr().cast(),
            MAXIMUM_REPARSE_DATA_BUFFER_SIZE as u32,
            &raw mut returned,
            ptr::null_mut(),
        )
    });
    let not_a_link = || Error::from(ErrorKind::InvalidInput);
    match result {
        Ok(()) => {}
        Err(error) if error.raw_os_error() == ERROR_NOT_A_REPARSE_POINT => {
            return Err(not_a_link());
        }
        Err(error) => return Err(error),
    }
    let tag = data[0] as u32 | (data[1] as u32) << 16;
    let (names, relative) = match tag {
        IO_REPARSE_TAG_SYMLINK => {
            let flags = data[8] as u32 | (data[9] as u32) << 16;
            (10, flags & SYMLINK_FLAG_RELATIVE != 0)
        }
        IO_REPARSE_TAG_MOUNT_POINT => (8, false),
        _ => return Err(not_a_link()),
    };
    let start = names + data[4] as usize / 2;
    let end = start + data[5] as usize / 2;
    let mut target = data.get(start..end).ok_or(Error::from(ErrorKind::Other))?;
    // An absolute target is in the form of the object manager: `\??\C:\dir`.
    const NT_PREFIX: [u16; 4] = [b'\\' as u16, b'?' as u16, b'?' as u16, b'\\' as u16];
    if !relative && let Some(rest) = target.strip_prefix(&NT_PREFIX) {
        target = rest;
    }
    to_wtf8(target, buf)
}

/// Runs one of the calls that write a path to a wide buffer and return its
/// length, or the size they need when the buffer is too small.
fn wide_path(buf: &mut [u8], mut call: impl FnMut(*mut u16, u32) -> u32) -> Result<usize> {
    let mut stack = [0u16; 1024];
    let len = call(stack.as_mut_ptr(), stack.len() as u32) as usize;
    if len == 0 {
        return Err(last_error());
    }
    if len < stack.len() {
        return to_wtf8(&stack[..len], buf);
    }
    #[cfg(feature = "alloc")]
    {
        let mut needed = len;
        // The path may grow between two calls: a few rounds, not a loop.
        for _ in 0..4 {
            let mut heap = alloc::vec::Vec::new();
            heap.try_reserve_exact(needed)
                .map_err(|_| ErrorKind::OutOfMemory)?;
            heap.resize(needed, 0u16);
            let len = call(heap.as_mut_ptr(), heap.len().min(u32::MAX as usize) as u32) as usize;
            if len == 0 {
                return Err(last_error());
            }
            if len < heap.len() {
                return to_wtf8(&heap[..len], buf);
            }
            needed = len + 1;
        }
    }
    // As for the paths given to oscall: long ones need `alloc`.
    Err(ErrorKind::InvalidFilename.into())
}

pub(crate) fn canonicalize(path: &[u8], buf: &mut [u8]) -> Result<usize> {
    let handle = open_for(path, 0, true)?;
    // SAFETY: the pointer and the length are those of a writable buffer.
    wide_path(buf, |path, len| unsafe {
        // Zero: the normalised name with its drive letter (VOLUME_NAME_DOS).
        GetFinalPathNameByHandleW(handle.as_raw(), path, len, 0)
    })
}

pub(crate) fn current_dir(buf: &mut [u8]) -> Result<usize> {
    // SAFETY: the pointer and the length are those of a writable buffer.
    wide_path(buf, |path, len| unsafe { GetCurrentDirectoryW(len, path) })
}

pub(crate) fn set_current_dir(path: &[u8]) -> Result<()> {
    with_wide(path, |path| {
        // SAFETY: `path` is a NUL-terminated wide string.
        cvt(unsafe { SetCurrentDirectoryW(path.as_ptr()) })
    })
}

/// The size of the buffer the system fills with entries.
const DIR_BUF: usize = 4096;
/// The longest name of an entry, in UTF-16 units.
const NAME_MAX: usize = 255;
/// `offsetof(FILE_ID_BOTH_DIR_INFO, FileName)`. Before it, the fields used
/// here: `NextEntryOffset` (at 0), `FileAttributes` (56), `FileNameLength`
/// in bytes (60), `EaSize` (64), which is the reparse tag of a reparse
/// point, and `FileId` (96).
const DIR_INFO_NAME: usize = 104;

/// The system wants the buffer aligned for the structure it writes.
#[repr(C, align(8))]
struct DirBuf([u8; DIR_BUF]);

pub(crate) struct Dir {
    handle: OwnedHandle,
    buf: DirBuf,
    /// Where the next entry starts in `buf`, if it holds one.
    pos: Option<usize>,
    /// The name of the current entry, converted to WTF-8.
    name: [u8; NAME_MAX * 3],
}

impl Dir {
    pub(crate) fn new(handle: OwnedHandle) -> Self {
        Self {
            handle,
            buf: DirBuf([0; DIR_BUF]),
            pos: None,
            name: [0; NAME_MAX * 3],
        }
    }

    pub(crate) fn handle(&self) -> BorrowedHandle<'_> {
        self.handle.as_handle()
    }

    pub(crate) fn name(&self, entry: &RawDirEntry) -> &[u8] {
        &self.name[entry.name.0..entry.name.1]
    }

    pub(crate) fn next(&mut self) -> Result<Option<RawDirEntry>> {
        let pos = match self.pos {
            Some(pos) => pos,
            None => {
                // SAFETY: `buf` is writable for its size and aligned for
                // the structures of this class.
                let result = cvt(unsafe {
                    GetFileInformationByHandleEx(
                        self.handle.as_raw(),
                        FILE_ID_BOTH_DIRECTORY_INFO,
                        self.buf.0.as_mut_ptr().cast(),
                        DIR_BUF as u32,
                    )
                });
                match result {
                    Ok(()) => 0,
                    Err(error) if error.raw_os_error() == ERROR_NO_MORE_FILES => {
                        return Ok(None);
                    }
                    Err(error) => return Err(error),
                }
            }
        };
        // What the system wrote is not trusted to be well formed.
        let malformed = || Error::from(ErrorKind::Other);
        self.pos = None;
        let entry = self.buf.0.get(pos..).ok_or_else(malformed)?;
        let u32_at = |at: usize| {
            entry
                .get(at..at + 4)
                .and_then(|bytes| bytes.try_into().ok())
                .map(u32::from_le_bytes)
                .ok_or_else(malformed)
        };
        let next = u32_at(0)? as usize;
        let attributes = u32_at(56)?;
        let name_len = u32_at(60)? as usize;
        let reparse_tag = u32_at(64)?;
        let inode = u32_at(96)? as u64 | (u32_at(100)? as u64) << 32;
        let name = entry
            .get(DIR_INFO_NAME..DIR_INFO_NAME + name_len)
            .ok_or_else(malformed)?;
        if next != 0 {
            self.pos = Some(pos + next);
        }

        let mut wide = [0u16; NAME_MAX];
        let units = name_len / 2;
        let wide = wide.get_mut(..units).ok_or(ErrorKind::InvalidFilename)?;
        for (unit, bytes) in wide.iter_mut().zip(name.as_chunks::<2>().0) {
            *unit = u16::from_le_bytes(*bytes);
        }
        let len = wide_to_wtf8(wide, &mut self.name).ok_or(ErrorKind::InvalidFilename)?;
        Ok(Some(RawDirEntry {
            name: (0, len),
            file_type: Some(if is_link(attributes, reparse_tag) {
                FileType::Symlink
            } else if attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
                FileType::Directory
            } else {
                FileType::File
            }),
            inode,
        }))
    }
}
