//! `fs` on Linux and fullrust.

pub(crate) mod mount;
pub(crate) mod notify;
pub(crate) mod watch;
pub(crate) mod xattr;

use core::ffi::CStr;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::fs::{
    FileTimes, FileType, LockKind, Metadata, OpenOptions, RawDirEntry, Space, UnixMetadata,
};
use crate::path::with_cstr;
use crate::sys::io::fcntl;
use crate::sys::{errno, syscall};
use crate::time::Timestamp;
use crate::{AsHandle, BorrowedHandle, Error, ErrorKind, OwnedHandle, Result};

// The open flags that are the same on every architecture
// (include/uapi/asm-generic/fcntl.h).
const O_WRONLY: usize = 0o1;
const O_RDWR: usize = 0o2;
const O_CREAT: usize = 0o100;
const O_EXCL: usize = 0o200;
const O_TRUNC: usize = 0o1000;
const O_APPEND: usize = 0o2000;
const O_CLOEXEC: usize = 0o2000000;
const O_PATH: usize = 0o10000000;
const O_NONBLOCK: usize = 0o4000;
/// The access mode: `O_RDONLY`, `O_WRONLY` or `O_RDWR`.
pub(crate) const O_ACCMODE: i32 = 0o3;

// Those that arm and aarch64 define differently
// (arch/arm/include/uapi/asm/fcntl.h, arch/arm64/include/uapi/asm/fcntl.h).
#[cfg(any(target_arch = "arm", target_arch = "aarch64"))]
mod arch_flags {
    pub(super) const O_DIRECTORY: usize = 0o40000;
    pub(super) const O_NOFOLLOW: usize = 0o100000;
    pub(super) const O_LARGEFILE: usize = 0o400000;
}
#[cfg(not(any(target_arch = "arm", target_arch = "aarch64")))]
mod arch_flags {
    pub(super) const O_DIRECTORY: usize = 0o200000;
    pub(super) const O_NOFOLLOW: usize = 0o400000;
    pub(super) const O_LARGEFILE: usize = 0o100000;
}
use arch_flags::*;

/// `__O_TMPFILE | O_DIRECTORY`: a file without a name, in the directory
/// the path names.
const O_TMPFILE: usize = 0o20000000 | O_DIRECTORY;

/// What every open needs: private to the process and, on 32-bit targets,
/// allowed to go past 2 GiB (64-bit kernels imply it).
const O_BASE: usize = if cfg!(target_pointer_width = "32") {
    O_CLOEXEC | O_LARGEFILE
} else {
    O_CLOEXEC
};

pub(crate) const AT_FDCWD: i32 = -100;
pub(crate) const AT_SYMLINK_NOFOLLOW: usize = 0x100;
pub(crate) const AT_REMOVEDIR: usize = 0x200;
const AT_SYMLINK_FOLLOW: usize = 0x400;
pub(crate) const AT_EMPTY_PATH: usize = 0x1000;

const STATX_BASIC_STATS: u32 = 0x7ff;
const STATX_BTIME: u32 = 0x800;

const S_IFMT: u32 = 0o170000;
const S_IFIFO: u32 = 0o010000;
const S_IFCHR: u32 = 0o020000;
const S_IFDIR: u32 = 0o040000;
const S_IFBLK: u32 = 0o060000;
const S_IFREG: u32 = 0o100000;
const S_IFLNK: u32 = 0o120000;
const S_IFSOCK: u32 = 0o140000;

const UTIME_NOW: i64 = (1 << 30) - 1;
const UTIME_OMIT: i64 = (1 << 30) - 2;

const LOCK_SH: usize = 1;
const LOCK_EX: usize = 2;
const LOCK_NB: usize = 4;
const LOCK_UN: usize = 8;

// <asm-generic/fcntl.h>, which every architecture here uses as it is.
const F_OFD_SETLK: usize = 37;
const F_OFD_SETLKW: usize = 38;
const F_RDLCK: i16 = 0;
const F_WRLCK: i16 = 1;
const F_UNLCK: i16 = 2;

/// `struct flock` on 64-bit architectures and `struct flock64` on 32-bit
/// ones, which `fcntl64` takes: the same members, with 64-bit offsets.
/// These are aligned as the architecture aligns them (to four bytes on
/// x86, to eight elsewhere), which is how `repr(C)` lays an `i64` out.
#[repr(C)]
struct Flock {
    kind: i16,
    whence: i16,
    start: i64,
    len: i64,
    pid: i32,
}

const _: () = {
    assert!(core::mem::offset_of!(Flock, start) == if cfg!(target_arch = "x86") { 4 } else { 8 });
    assert!(size_of::<Flock>() == if cfg!(target_arch = "x86") { 24 } else { 32 });
};

/// The longest path the kernel takes, with its NUL.
const PATH_MAX: usize = 4096;
/// How many symbolic links `canonicalize` follows before it gives up, as
/// the kernel does.
const SYMLOOP_MAX: usize = 40;

/// `struct statx_timestamp`.
#[derive(Clone, Copy, Default)]
#[repr(C)]
struct StatxTimestamp {
    sec: i64,
    nsec: u32,
    reserved: i32,
}

/// `struct statx` (include/uapi/linux/stat.h): 256 bytes.
#[derive(Default)]
#[repr(C)]
pub(crate) struct Statx {
    mask: u32,
    blksize: u32,
    attributes: u64,
    nlink: u32,
    uid: u32,
    gid: u32,
    mode: u16,
    spare0: u16,
    ino: u64,
    size: u64,
    blocks: u64,
    attributes_mask: u64,
    atime: StatxTimestamp,
    btime: StatxTimestamp,
    ctime: StatxTimestamp,
    mtime: StatxTimestamp,
    rdev_major: u32,
    rdev_minor: u32,
    dev_major: u32,
    dev_minor: u32,
    spare: [u64; 14],
}

const _: () = assert!(size_of::<Statx>() == 256);

pub(crate) fn is_separator(c: u8) -> bool {
    c == b'/'
}

pub(crate) fn open(path: &[u8], options: &OpenOptions) -> Result<OwnedHandle> {
    open_in(AT_FDCWD, path, options)
}

pub(crate) fn open_at(
    dir: BorrowedHandle<'_>,
    path: &[u8],
    options: &OpenOptions,
) -> Result<OwnedHandle> {
    open_in(dir.as_raw(), path, options)
}

/// The flags of `openat` for `options`: always close-on-exec.
pub(crate) fn open_flags(options: &OpenOptions) -> usize {
    let mut flags = options_flags(options) | options.custom_flags as u32 as usize;
    if options.nonblocking {
        flags |= O_NONBLOCK;
    }
    flags
}

/// The flags the portable options and those of `linux::OpenOptionsExt`
/// make.
fn options_flags(options: &OpenOptions) -> usize {
    let mut flags = O_BASE;
    if options.path_only {
        // The kernel ignores every other flag but these, the access mode
        // included; `openat2` refuses them (EINVAL), `O_LARGEFILE` of
        // 32-bit targets too, which a handle of a path alone has no use for.
        flags = O_CLOEXEC | O_PATH;
        if options.no_follow {
            flags |= O_NOFOLLOW;
        }
        if options.directory {
            flags |= O_DIRECTORY;
        }
        return flags;
    }
    if options.tmpfile || options.tmpfile_no_link {
        flags |= O_TMPFILE;
    }
    if options.tmpfile_no_link {
        // With `O_TMPFILE`, the file is never to be linked.
        flags |= O_EXCL;
    }
    flags |= match (options.read, options.write || options.append) {
        (_, false) => 0, // O_RDONLY
        (false, true) => O_WRONLY,
        (true, true) => O_RDWR,
    };
    if options.append {
        flags |= O_APPEND;
    }
    if options.create_new {
        flags |= O_CREAT | O_EXCL;
    } else {
        if options.create {
            flags |= O_CREAT;
        }
        if options.truncate {
            flags |= O_TRUNC;
        }
    }
    if options.exclusive {
        // Without `O_CREAT`: a block device that nothing else has.
        flags |= O_EXCL;
    }
    if options.no_follow {
        flags |= O_NOFOLLOW;
    }
    if options.directory {
        flags |= O_DIRECTORY;
    }
    flags
}

/// `openat`: `path` is relative to the directory `dirfd`, unless absolute.
fn open_in(dirfd: i32, path: &[u8], options: &OpenOptions) -> Result<OwnedHandle> {
    let flags = open_flags(options);
    with_cstr(path, |path| {
        // SAFETY: `path` is a NUL-terminated string.
        match unsafe { syscall!(OPENAT, dirfd, path.as_ptr(), flags, options.mode) } {
            // SAFETY: the descriptor was just created.
            Ok(fd) => Ok(unsafe { OwnedHandle::from_raw(fd as i32) }),
            // A link that is not followed is "not a directory" when a
            // directory is asked for: say that it is a link, as when a
            // file is asked for.
            Err(error)
                if error.raw_os_error() == errno::ENOTDIR
                    && options.directory
                    && options.no_follow
                    && statx(dirfd, path, AT_SYMLINK_NOFOLLOW)
                        .is_ok_and(|found| found.is_symlink()) =>
            {
                Err(Error::from_raw_os_error(errno::ELOOP))
            }
            Err(error) => Err(error),
        }
    })
}

/// `struct open_how` (include/uapi/linux/openat2.h): what `openat2` takes
/// in place of the flags and the mode of `openat`, and how to resolve.
#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

/// Fail rather than leave the directory, by `..`, by an absolute path or
/// by a symbolic link (absolute ones included, even back into it).
const RESOLVE_BENEATH: u64 = 0x08;

/// Set once `openat2` was found missing (`ENOSYS`, before Linux 5.6), not
/// to ask again.
static NO_OPENAT2: AtomicBool = AtomicBool::new(false);

/// `openat2` with `RESOLVE_BENEATH`: the kernel's own `fs::open_beneath`.
/// `None` when the kernel cannot answer, for the caller to resolve the path
/// itself: no `openat2` (Linux before 5.6, `ENOSYS`), a filter that refuses
/// it (`EPERM`, which the other way meets again if it was not the filter),
/// or a lookup the kernel kept losing to a rename (`EAGAIN`).
pub(crate) fn open_beneath(
    dir: BorrowedHandle<'_>,
    path: &[u8],
    options: &OpenOptions,
) -> Option<Result<OwnedHandle>> {
    // How many times a lookup that raced with a rename is tried again.
    const TRIES: usize = 4;
    if NO_OPENAT2.load(Ordering::Relaxed) {
        return None;
    }
    let flags = open_flags(options);
    let how = OpenHow {
        flags: flags as u64,
        // Any mode without O_CREAT is refused.
        mode: if flags & O_CREAT != 0 {
            options.mode.into()
        } else {
            0
        },
        resolve: RESOLVE_BENEATH,
    };
    let result = with_cstr(path, |path| {
        let mut result = Err(Error::from_raw_os_error(errno::EAGAIN));
        for _ in 0..TRIES {
            // SAFETY: `path` is a NUL-terminated string and `how` a
            // `struct open_how` of the size given.
            result = unsafe {
                syscall!(
                    OPENAT2,
                    dir.as_raw(),
                    path.as_ptr(),
                    &raw const how,
                    size_of::<OpenHow>()
                )
            };
            match result {
                Err(error) if error.raw_os_error() == errno::EAGAIN => {}
                _ => break,
            }
        }
        result
    });
    match result {
        // SAFETY: the descriptor was just created.
        Ok(fd) => Some(Ok(unsafe { OwnedHandle::from_raw(fd as i32) })),
        Err(error) => match error.raw_os_error() {
            errno::ENOSYS => {
                NO_OPENAT2.store(true, Ordering::Relaxed);
                None
            }
            errno::EPERM | errno::EAGAIN => None,
            // A link that is not followed, where a directory is asked for:
            // the other way tells it apart without looking outside.
            errno::ENOTDIR if options.directory && options.no_follow => None,
            _ => Some(Err(error)),
        },
    }
}

fn file_type(mode: u32) -> FileType {
    match mode & S_IFMT {
        S_IFREG => FileType::File,
        S_IFDIR => FileType::Directory,
        S_IFLNK => FileType::Symlink,
        S_IFBLK => FileType::BlockDevice,
        S_IFCHR => FileType::CharDevice,
        S_IFIFO => FileType::Fifo,
        S_IFSOCK => FileType::Socket,
        _ => FileType::Unknown,
    }
}

fn statx(dirfd: i32, path: &CStr, flags: usize) -> Result<Metadata> {
    let mut stx = Statx::default();
    // SAFETY: `path` is a NUL-terminated string and `stx` the structure the
    // call fills.
    unsafe { syscall!(STATX, dirfd, path.as_ptr(), flags, STATX_MASK, &raw mut stx) }?;
    Ok(statx_metadata(&stx))
}

/// What `statx` is asked for.
pub(crate) const STATX_MASK: u32 = STATX_BASIC_STATS | STATX_BTIME;

/// The metadata a `struct statx` filled for [`STATX_MASK`] holds.
pub(crate) fn statx_metadata(stx: &Statx) -> Metadata {
    let time = |t: StatxTimestamp| Timestamp {
        secs: t.sec,
        nanos: t.nsec,
    };
    // The device numbers as libc's `makedev` packs them into `st_dev` and
    // `st_rdev`, so that they compare equal to what other programs report.
    let makedev = make_device;
    let device = makedev(stx.dev_major, stx.dev_minor);
    let mode = stx.mode as u32;
    Metadata {
        file_type: file_type(mode),
        len: stx.size,
        mode: mode & 0o7777,
        modified: time(stx.mtime),
        accessed: time(stx.atime),
        created: (stx.mask & STATX_BTIME != 0).then(|| time(stx.btime)),
        links: stx.nlink as u64,
        device,
        inode: stx.ino,
        raw: mode,
        unix: UnixMetadata {
            uid: stx.uid,
            gid: stx.gid,
            rdev: makedev(stx.rdev_major, stx.rdev_minor),
            blocks: stx.blocks,
            block_size: stx.blksize,
        },
    }
}

pub(crate) fn metadata(path: &[u8], follow: bool) -> Result<Metadata> {
    let flags = if follow { 0 } else { AT_SYMLINK_NOFOLLOW };
    with_cstr(path, |path| statx(AT_FDCWD, path, flags))
}

pub(crate) fn metadata_at(dir: BorrowedHandle<'_>, path: &[u8], follow: bool) -> Result<Metadata> {
    let flags = if follow { 0 } else { AT_SYMLINK_NOFOLLOW };
    with_cstr(path, |path| statx(dir.as_raw(), path, flags))
}

pub(crate) fn handle_metadata(handle: BorrowedHandle<'_>) -> Result<Metadata> {
    statx(handle.as_raw(), c"", AT_EMPTY_PATH)
}

pub(crate) fn set_len(handle: BorrowedHandle<'_>, len: u64) -> Result<()> {
    let fd = handle.as_raw();
    #[cfg(target_pointer_width = "64")]
    // SAFETY: no memory is involved.
    unsafe { syscall!(FTRUNCATE, fd, len) }?;
    // On 32-bit targets the length takes two registers, low half first on
    // these little-endian architectures. arm wants a 64-bit argument to
    // start on an even register, hence the padding; x86 and riscv32 do not.
    #[cfg(all(target_pointer_width = "32", target_arch = "arm"))]
    // SAFETY: no memory is involved.
    unsafe { syscall!(FTRUNCATE64, fd, 0, len as u32, (len >> 32) as u32) }?;
    #[cfg(all(target_pointer_width = "32", not(target_arch = "arm")))]
    // SAFETY: no memory is involved.
    unsafe { syscall!(FTRUNCATE64, fd, len as u32, (len >> 32) as u32) }?;
    Ok(())
}

pub(crate) fn allocate(handle: BorrowedHandle<'_>, len: u64) -> Result<()> {
    let fd = handle.as_raw();
    // Mode 0: allocate, and extend the file if it is shorter.
    #[cfg(target_pointer_width = "64")]
    // SAFETY: no memory is involved.
    unsafe { syscall!(FALLOCATE, fd, 0, 0, len) }?;
    // On 32-bit targets the offset and the length take two registers each,
    // low half first. After two arguments, the offset starts on an even
    // register: arm needs no padding here, and the call is the same on
    // every architecture.
    #[cfg(target_pointer_width = "32")]
    // SAFETY: no memory is involved.
    unsafe { syscall!(FALLOCATE, fd, 0, 0, 0, len as u32, (len >> 32) as u32) }?;
    Ok(())
}

pub(crate) fn punch_hole(handle: BorrowedHandle<'_>, offset: u64, len: u64) -> Result<()> {
    /// `FALLOC_FL_KEEP_SIZE | FALLOC_FL_PUNCH_HOLE`: the kernel takes the
    /// second only with the first.
    const MODE: usize = 0x01 | 0x02;
    // KEEP_SIZE preserves the length, but a punch past EOF can still
    // release storage reserved there by an earlier fallocate.
    let meta = handle_metadata(handle)?;
    let len = if meta.is_file() {
        len.min(meta.len().saturating_sub(offset))
    } else {
        len
    };
    if len == 0 {
        return Ok(());
    }
    let fd = handle.as_raw();
    #[cfg(target_pointer_width = "64")]
    // SAFETY: no memory is involved.
    unsafe { syscall!(FALLOCATE, fd, MODE, offset, len) }?;
    // Two registers each, low half first, as in `allocate`.
    #[cfg(target_pointer_width = "32")]
    // SAFETY: no memory is involved.
    unsafe {
        syscall!(
            FALLOCATE,
            fd,
            MODE,
            offset as u32,
            (offset >> 32) as u32,
            len as u32,
            (len >> 32) as u32
        )
    }?;
    Ok(())
}

/// `struct statfs` on 64-bit targets (include/uapi/asm-generic/statfs.h).
#[cfg(target_pointer_width = "64")]
#[derive(Default)]
#[repr(C)]
struct Statfs {
    kind: i64,
    bsize: i64,
    blocks: u64,
    bfree: u64,
    bavail: u64,
    files: u64,
    ffree: u64,
    fsid: [i32; 2],
    namelen: i64,
    frsize: i64,
    flags: i64,
    spare: [i64; 4],
}

/// `struct statfs64` on 32-bit targets. arm packs it, to have no padding at
/// its end; x86 aligns 64-bit integers on 4 bytes and has none either;
/// riscv32 has it, and the kernel checks the size it is given.
#[cfg(target_pointer_width = "32")]
#[derive(Default)]
#[cfg_attr(target_arch = "arm", repr(C, packed(4)))]
#[cfg_attr(not(target_arch = "arm"), repr(C))]
struct Statfs {
    kind: u32,
    bsize: u32,
    blocks: u64,
    bfree: u64,
    bavail: u64,
    files: u64,
    ffree: u64,
    fsid: [i32; 2],
    namelen: u32,
    frsize: u32,
    flags: u32,
    spare: [u32; 4],
}

#[cfg(target_pointer_width = "64")]
const _: () = assert!(size_of::<Statfs>() == 120);
#[cfg(all(target_pointer_width = "32", not(target_arch = "riscv32")))]
const _: () = assert!(size_of::<Statfs>() == 84);
#[cfg(target_arch = "riscv32")]
const _: () = assert!(size_of::<Statfs>() == 88);

fn to_space(stat: &Statfs) -> Space {
    // Blocks are counted in fragments, which is what `f_frsize` is; a
    // filesystem that does not fill it has blocks of `f_bsize`.
    let (frsize, bsize) = (stat.frsize, stat.bsize);
    let unit = if frsize > 0 { frsize } else { bsize } as u64;
    let (blocks, bfree, bavail) = (stat.blocks, stat.bfree, stat.bavail);
    Space {
        total: blocks.saturating_mul(unit),
        free: bfree.saturating_mul(unit),
        available: bavail.saturating_mul(unit),
        files: stat.files,
        files_free: stat.ffree,
    }
}

pub(crate) fn space(path: &[u8]) -> Result<Space> {
    with_cstr(path, |path| {
        let mut stat = Statfs::default();
        #[cfg(target_pointer_width = "64")]
        // SAFETY: `path` is a NUL-terminated string and `stat` the
        // structure the call fills.
        unsafe { syscall!(STATFS, path.as_ptr(), &raw mut stat) }?;
        #[cfg(target_pointer_width = "32")]
        // SAFETY: as above, with the size of the structure.
        unsafe { syscall!(STATFS64, path.as_ptr(), size_of::<Statfs>(), &raw mut stat) }?;
        Ok(to_space(&stat))
    })
}

fn handle_statfs(handle: BorrowedHandle<'_>) -> Result<Statfs> {
    let fd = handle.as_raw();
    let mut stat = Statfs::default();
    #[cfg(target_pointer_width = "64")]
    // SAFETY: `stat` is the structure the call fills.
    unsafe { syscall!(FSTATFS, fd, &raw mut stat) }?;
    #[cfg(target_pointer_width = "32")]
    // SAFETY: as above, with the size of the structure.
    unsafe { syscall!(FSTATFS64, fd, size_of::<Statfs>(), &raw mut stat) }?;
    Ok(stat)
}

pub(crate) fn handle_space(handle: BorrowedHandle<'_>) -> Result<Space> {
    handle_statfs(handle).map(|stat| to_space(&stat))
}

/// The magic number of the filesystem `handle` is on: `f_type` of
/// `fstatfs`.
pub(crate) fn handle_fs_type(handle: BorrowedHandle<'_>) -> Result<u64> {
    let kind = handle_statfs(handle)?.kind;
    // `f_type` is a `long` on 64-bit targets: the magic numbers are 32
    // bits, which it holds unsigned.
    Ok(kind as u64)
}

pub(crate) fn copy(from: &[u8], to: &[u8]) -> Result<u64> {
    const READ: OpenOptions = OpenOptions::new().read(true);
    /// What one call is asked to copy: it may copy less.
    const CHUNK: usize = 1 << 30;

    let source = open(from, &READ)?;
    let source_meta = handle_metadata(source.as_handle())?;
    if source_meta.is_dir() {
        return Err(Error::from_raw_os_error(errno::EISDIR));
    }
    // The file is only emptied once it is known not to be the source.
    let options = OpenOptions::new()
        .write(true)
        .create(true)
        .mode(source_meta.mode);
    let dest = open(to, &options)?;
    let dest_meta = handle_metadata(dest.as_handle())?;
    if (source_meta.device, source_meta.inode) == (dest_meta.device, dest_meta.inode) {
        return Err(ErrorKind::InvalidInput.into());
    }
    // A device or a FIFO is written to, and nothing else.
    if dest_meta.is_file() {
        set_len(dest.as_handle(), 0)?;
        // Whatever the umask says, and also when the file existed.
        set_handle_permissions(dest.as_handle(), source_meta.mode)?;
    }

    let mut total = 0u64;
    loop {
        // SAFETY: without offsets, the call uses the positions of the two
        // descriptors: no memory is involved.
        let result = unsafe {
            syscall!(
                COPY_FILE_RANGE,
                source.as_raw(),
                0,
                dest.as_raw(),
                0,
                CHUNK,
                0
            )
        };
        match result {
            // The end of the file. Some files have content the kernel does
            // not know the length of (those of procfs): when nothing at all
            // was copied, reading is the way to know.
            Ok(0) if total == 0 => break,
            Ok(0) => return Ok(total),
            Ok(copied) => total += copied as u64,
            Err(error) if error.raw_os_error() == errno::EINTR => {}
            // What the call does not do, it refuses before copying
            // anything: another filesystem (before Linux 5.19, or between
            // two types of them), a filesystem without it, a file that is
            // not a regular one, a sandbox that knows nothing of the call.
            Err(error)
                if total == 0
                    && matches!(
                        error.raw_os_error(),
                        errno::EXDEV
                            | errno::ENOSYS
                            | errno::EINVAL
                            | errno::EPERM
                            | errno::EOPNOTSUPP
                    ) =>
            {
                break;
            }
            Err(error) => return Err(error),
        }
    }
    crate::fs::copy_loop(source.as_handle(), dest.as_handle())
}

pub(crate) fn chown(path: &[u8], uid: u32, gid: u32, follow: bool) -> Result<()> {
    chown_in(AT_FDCWD, path, uid, gid, follow)
}

pub(crate) fn chown_at(
    dir: BorrowedHandle<'_>,
    path: &[u8],
    uid: u32,
    gid: u32,
    follow: bool,
) -> Result<()> {
    chown_in(dir.as_raw(), path, uid, gid, follow)
}

fn chown_in(dirfd: i32, path: &[u8], uid: u32, gid: u32, follow: bool) -> Result<()> {
    let flags = if follow { 0 } else { AT_SYMLINK_NOFOLLOW };
    with_cstr(path, |path| {
        // SAFETY: `path` is a NUL-terminated string.
        unsafe { syscall!(FCHOWNAT, dirfd, path.as_ptr(), uid, gid, flags) }?;
        Ok(())
    })
}

pub(crate) fn fchown(handle: BorrowedHandle<'_>, uid: u32, gid: u32) -> Result<()> {
    // `fchown` itself takes 16-bit identifiers on the oldest architectures,
    // which have `fchown32` next to it: this call is the same everywhere.
    // SAFETY: the path is an empty NUL-terminated string.
    unsafe {
        syscall!(
            FCHOWNAT,
            handle.as_raw(),
            c"".as_ptr(),
            uid,
            gid,
            AT_EMPTY_PATH
        )
    }?;
    Ok(())
}

pub(crate) fn mkfifo(path: &[u8], mode: u32) -> Result<()> {
    mkfifo_in(AT_FDCWD, path, mode)
}

pub(crate) fn mkfifo_at(dir: BorrowedHandle<'_>, path: &[u8], mode: u32) -> Result<()> {
    mkfifo_in(dir.as_raw(), path, mode)
}

fn mkfifo_in(dirfd: i32, path: &[u8], mode: u32) -> Result<()> {
    mknod_in(dirfd, path, S_IFIFO | mode, 0)
}

pub(crate) fn mknod(path: &[u8], mode: u32, device: u64) -> Result<()> {
    mknod_in(AT_FDCWD, path, mode, kernel_device(device)?)
}

pub(crate) fn mknod_at(dir: BorrowedHandle<'_>, path: &[u8], mode: u32, device: u64) -> Result<()> {
    mknod_in(dir.as_raw(), path, mode, kernel_device(device)?)
}

/// `device`, in glibc's encoding, as `mknodat` takes it: the kernel's own
/// (`new_encode_dev`, 12 bits of major and 20 of minor), which is the low
/// half of glibc's when the numbers fit, as glibc's `mknodat` checks.
fn kernel_device(device: u64) -> Result<u32> {
    u32::try_from(device).map_err(|_| ErrorKind::InvalidInput.into())
}

fn mknod_in(dirfd: i32, path: &[u8], mode: u32, device: u32) -> Result<()> {
    with_cstr(path, |path| {
        // SAFETY: `path` is a NUL-terminated string.
        unsafe { syscall!(MKNODAT, dirfd, path.as_ptr(), mode, device) }?;
        Ok(())
    })
}

/// glibc's `makedev`, which is how `st_rdev` is reported.
pub(crate) const fn make_device(major: u32, minor: u32) -> u64 {
    let (major, minor) = (major as u64, minor as u64);
    (major & 0xffff_f000) << 32
        | (major & 0xfff) << 8
        | (minor & 0xffff_ff00) << 12
        | (minor & 0xff)
}

/// glibc's `major`.
pub(crate) const fn device_major(device: u64) -> u32 {
    (((device >> 32) & 0xffff_f000) | ((device >> 8) & 0xfff)) as u32
}

/// glibc's `minor`.
pub(crate) const fn device_minor(device: u64) -> u32 {
    (((device >> 12) & 0xffff_ff00) | (device & 0xff)) as u32
}

// <fcntl.h>, <unistd.h>: the same on every architecture.
const R_OK: usize = 4;
const W_OK: usize = 2;
const X_OK: usize = 1;
const AT_EACCESS: usize = 0x200;

pub(crate) fn access(path: &[u8], mode: u32, flags: u32) -> Result<()> {
    access_in(AT_FDCWD, path, mode, flags)
}

pub(crate) fn access_at(dir: BorrowedHandle<'_>, path: &[u8], mode: u32, flags: u32) -> Result<()> {
    access_in(dir.as_raw(), path, mode, flags)
}

fn access_in(dirfd: i32, path: &[u8], mode: u32, flags: u32) -> Result<()> {
    use crate::fs::unix::{Access, AccessFlags};
    let mut bits = 0; // F_OK
    for (flag, bit) in [
        (Access::READ, R_OK),
        (Access::WRITE, W_OK),
        (Access::EXECUTE, X_OK),
    ] {
        if mode & flag.bits() != 0 {
            bits |= bit;
        }
    }
    let mut at_flags = 0;
    if flags & AccessFlags::EFFECTIVE_IDS.bits() != 0 {
        // With the real identifiers the same as the effective ones, the
        // two checks are one: the call that every kernel has will do.
        let [uid, euid, gid, egid] = crate::sys::process::cred::ids();
        if uid != euid || gid != egid {
            at_flags |= AT_EACCESS;
        }
    }
    if flags & AccessFlags::NO_FOLLOW.bits() != 0 {
        at_flags |= AT_SYMLINK_NOFOLLOW;
    }
    with_cstr(path, |path| {
        // `faccessat` has no flags: they need `faccessat2`, which a kernel
        // older than 5.8 lacks (`ENOSYS`), and which some system call
        // filters of that time refuse. It is only made for what needs it.
        // SAFETY: `path` is a NUL-terminated string.
        unsafe {
            if at_flags == 0 {
                syscall!(FACCESSAT, dirfd, path.as_ptr(), bits)
            } else {
                syscall!(FACCESSAT2, dirfd, path.as_ptr(), bits, at_flags)
            }
        }?;
        Ok(())
    })
}

pub(crate) fn sync(handle: BorrowedHandle<'_>, data_only: bool) -> Result<()> {
    if data_only {
        // SAFETY: no memory is involved.
        unsafe { syscall!(FDATASYNC, handle.as_raw()) }?;
    } else {
        // SAFETY: no memory is involved.
        unsafe { syscall!(FSYNC, handle.as_raw()) }?;
    }
    Ok(())
}

pub(crate) fn set_permissions(path: &[u8], mode: u32) -> Result<()> {
    chmod_in(AT_FDCWD, path, mode)
}

pub(crate) fn set_permissions_at(dir: BorrowedHandle<'_>, path: &[u8], mode: u32) -> Result<()> {
    chmod_in(dir.as_raw(), path, mode)
}

fn chmod_in(dirfd: i32, path: &[u8], mode: u32) -> Result<()> {
    with_cstr(path, |path| {
        // SAFETY: `path` is a NUL-terminated string.
        unsafe { syscall!(FCHMODAT, dirfd, path.as_ptr(), mode) }?;
        Ok(())
    })
}

/// `fchmod`; on a handle of a path alone (`O_PATH`), which `fchmod`
/// refuses with `EBADF`, `fchmodat2` with `AT_EMPTY_PATH` (Linux 6.6), and
/// before that `fchmodat` on the handle's entry of `/proc/self/fd`.
pub(crate) fn set_handle_permissions(handle: BorrowedHandle<'_>, mode: u32) -> Result<()> {
    let fd = handle.as_raw();
    // SAFETY: no memory is involved.
    match unsafe { syscall!(FCHMOD, fd, mode) } {
        Err(error) if error.raw_os_error() == errno::EBADF => {}
        other => return other.map(drop),
    }
    // A handle of a path, or no handle at all, which this says again.
    // SAFETY: the path is an empty NUL-terminated string.
    match unsafe { syscall!(FCHMODAT2, fd, c"".as_ptr(), mode, AT_EMPTY_PATH) } {
        Err(error) if error.raw_os_error() == errno::ENOSYS => {}
        other => return other.map(drop),
    }
    // `fchmodat2` refuses to change a symbolic link itself, which some
    // filesystems would do through `/proc`: refused here the same way.
    if handle_metadata(handle)?.file_type() == FileType::Symlink {
        return Err(Error::from_raw_os_error(errno::EOPNOTSUPP));
    }
    let mut proc = [0u8; 32];
    let path = proc_fd_path(fd, &mut proc);
    // SAFETY: `path` is a NUL-terminated string.
    through_proc(unsafe { syscall!(FCHMODAT, AT_FDCWD, path.as_ptr(), mode) }.map(drop))
}

/// The result of a call made on `/proc/self/fd/<handle>` for a handle the
/// call that takes it refused with `EBADF`: `ENOENT` means that `/proc` is
/// not mounted (the entry of a valid handle is there, even for a file that
/// has no name left), and the error is then that first `EBADF`.
fn through_proc(result: Result<()>) -> Result<()> {
    match result {
        Err(error) if error.raw_os_error() == errno::ENOENT => {
            Err(Error::from_raw_os_error(errno::EBADF))
        }
        other => other,
    }
}

/// `struct __kernel_timespec`: two 64-bit fields on every architecture,
/// which is also what `struct timespec` is on the 64-bit ones.
#[repr(C)]
struct Timespec {
    sec: i64,
    nsec: i64,
}

fn utimens(dirfd: i32, path: *const u8, times: &FileTimes, flags: usize) -> Result<()> {
    let spec = |time: Option<Timestamp>, now: bool| match time {
        _ if now => Timespec {
            sec: 0,
            nsec: UTIME_NOW,
        },
        Some(time) => Timespec {
            sec: time.secs,
            nsec: time.nanos as i64,
        },
        None => Timespec {
            sec: 0,
            nsec: UTIME_OMIT,
        },
    };
    let times = [
        spec(times.accessed, times.accessed_now),
        spec(times.modified, times.modified_now),
    ];
    // 32-bit targets have a call of their own for 64-bit times.
    #[cfg(target_pointer_width = "32")]
    // SAFETY: `path` is null or a NUL-terminated string; `times` is the two
    // structures the call reads.
    unsafe { syscall!(UTIMENSAT_TIME64, dirfd, path, times.as_ptr(), flags) }?;
    #[cfg(target_pointer_width = "64")]
    // SAFETY: as above.
    unsafe { syscall!(UTIMENSAT, dirfd, path, times.as_ptr(), flags) }?;
    Ok(())
}

pub(crate) fn set_times(path: &[u8], times: &FileTimes) -> Result<()> {
    with_cstr(path, |path| {
        utimens(AT_FDCWD, path.as_ptr().cast(), times, 0)
    })
}

pub(crate) fn set_times_at(dir: BorrowedHandle<'_>, path: &[u8], times: &FileTimes) -> Result<()> {
    with_cstr(path, |path| {
        utimens(dir.as_raw(), path.as_ptr().cast(), times, 0)
    })
}

pub(crate) fn set_symlink_times(path: &[u8], times: &FileTimes) -> Result<()> {
    with_cstr(path, |path| {
        utimens(AT_FDCWD, path.as_ptr().cast(), times, AT_SYMLINK_NOFOLLOW)
    })
}

pub(crate) fn set_symlink_times_at(
    dir: BorrowedHandle<'_>,
    path: &[u8],
    times: &FileTimes,
) -> Result<()> {
    with_cstr(path, |path| {
        utimens(
            dir.as_raw(),
            path.as_ptr().cast(),
            times,
            AT_SYMLINK_NOFOLLOW,
        )
    })
}

/// `utimensat` without a path; on a handle of a path alone (`O_PATH`),
/// which that refuses with `EBADF`, `utimensat` with an empty path and
/// `AT_EMPTY_PATH` (Linux 5.8), and before that `utimensat` on the
/// handle's entry of `/proc/self/fd`.
pub(crate) fn set_handle_times(handle: BorrowedHandle<'_>, times: &FileTimes) -> Result<()> {
    let fd = handle.as_raw();
    // Without a path, the call applies to the descriptor itself.
    match utimens(fd, core::ptr::null(), times, 0) {
        Err(error) if error.raw_os_error() == errno::EBADF => {}
        other => return other,
    }
    // A handle of a path, or no handle at all, which this says again. An
    // older kernel refuses the flag with `EINVAL`.
    match utimens(fd, c"".as_ptr().cast(), times, AT_EMPTY_PATH) {
        Err(error) if error.raw_os_error() == errno::EINVAL => {}
        other => return other,
    }
    // The entry is followed to what the handle names, and no further: the
    // handle of a symbolic link changes the link, as above.
    let mut proc = [0u8; 32];
    let path = proc_fd_path(fd, &mut proc);
    through_proc(utimens(AT_FDCWD, path.as_ptr().cast(), times, 0))
}

pub(crate) fn lock(handle: BorrowedHandle<'_>, kind: LockKind, wait: bool) -> Result<bool> {
    let mut operation = match kind {
        LockKind::Shared => LOCK_SH,
        LockKind::Exclusive => LOCK_EX,
    };
    if !wait {
        operation |= LOCK_NB;
    }
    // SAFETY: no memory is involved.
    match unsafe { syscall!(FLOCK, handle.as_raw(), operation) } {
        Ok(_) => Ok(true),
        Err(error) if !wait && error.raw_os_error() == errno::EAGAIN => Ok(false),
        Err(error) => Err(error),
    }
}

pub(crate) fn unlock(handle: BorrowedHandle<'_>) -> Result<()> {
    // SAFETY: no memory is involved.
    unsafe { syscall!(FLOCK, handle.as_raw(), LOCK_UN) }?;
    Ok(())
}

/// Sets or clears an open file description lock (Linux 3.15) on a range
/// that `fs` checked: `kind` is `F_RDLCK`, `F_WRLCK` or `F_UNLCK`.
fn ofd_lock(fd: i32, command: usize, kind: i16, offset: u64, length: u64) -> Result<()> {
    let lock = Flock {
        kind,
        whence: 0, // SEEK_SET
        start: offset as i64,
        len: length as i64,
        // Must be zero for these commands.
        pid: 0,
    };
    // SAFETY: `lock` is the structure the command reads, `flock64` where
    // the call is `fcntl64`.
    unsafe { fcntl(fd, command, &raw const lock as usize) }?;
    Ok(())
}

pub(crate) fn lock_range(
    handle: BorrowedHandle<'_>,
    offset: u64,
    length: u64,
    kind: LockKind,
    wait: bool,
) -> Result<bool> {
    let command = if wait { F_OFD_SETLKW } else { F_OFD_SETLK };
    let kind = match kind {
        LockKind::Shared => F_RDLCK,
        LockKind::Exclusive => F_WRLCK,
    };
    match ofd_lock(handle.as_raw(), command, kind, offset, length) {
        Ok(()) => Ok(true),
        Err(error) if !wait && error.raw_os_error() == errno::EAGAIN => Ok(false),
        Err(error) => Err(error),
    }
}

pub(crate) fn unlock_range(handle: BorrowedHandle<'_>, offset: u64, length: u64) -> Result<()> {
    ofd_lock(handle.as_raw(), F_OFD_SETLK, F_UNLCK, offset, length)
}

pub(crate) fn create_dir(path: &[u8], mode: u32) -> Result<()> {
    mkdir_in(AT_FDCWD, path, mode)
}

pub(crate) fn create_dir_at(dir: BorrowedHandle<'_>, path: &[u8], mode: u32) -> Result<()> {
    mkdir_in(dir.as_raw(), path, mode)
}

fn mkdir_in(dirfd: i32, path: &[u8], mode: u32) -> Result<()> {
    with_cstr(path, |path| {
        // SAFETY: `path` is a NUL-terminated string.
        unsafe { syscall!(MKDIRAT, dirfd, path.as_ptr(), mode) }?;
        Ok(())
    })
}

pub(crate) fn remove_dir(path: &[u8]) -> Result<()> {
    unlink_in(AT_FDCWD, path, AT_REMOVEDIR)
}

pub(crate) fn remove_dir_at(dir: BorrowedHandle<'_>, path: &[u8]) -> Result<()> {
    unlink_in(dir.as_raw(), path, AT_REMOVEDIR)
}

pub(crate) fn remove_file(path: &[u8]) -> Result<()> {
    unlink_in(AT_FDCWD, path, 0)
}

pub(crate) fn remove_file_at(dir: BorrowedHandle<'_>, path: &[u8]) -> Result<()> {
    unlink_in(dir.as_raw(), path, 0)
}

fn unlink_in(dirfd: i32, path: &[u8], flags: usize) -> Result<()> {
    with_cstr(path, |path| {
        // SAFETY: `path` is a NUL-terminated string.
        unsafe { syscall!(UNLINKAT, dirfd, path.as_ptr(), flags) }?;
        Ok(())
    })
}

pub(crate) fn rename(from: &[u8], to: &[u8]) -> Result<()> {
    rename_in(AT_FDCWD, from, AT_FDCWD, to)
}

pub(crate) fn rename_at(
    from_dir: BorrowedHandle<'_>,
    from: &[u8],
    to_dir: BorrowedHandle<'_>,
    to: &[u8],
) -> Result<()> {
    rename_in(from_dir.as_raw(), from, to_dir.as_raw(), to)
}

fn rename_in(from_dir: i32, from: &[u8], to_dir: i32, to: &[u8]) -> Result<()> {
    with_cstr(from, |from| {
        with_cstr(to, |to| {
            // `renameat` does not exist on the newer architectures.
            // SAFETY: both paths are NUL-terminated strings.
            unsafe { syscall!(RENAMEAT2, from_dir, from.as_ptr(), to_dir, to.as_ptr(), 0) }?;
            Ok(())
        })
    })
}

pub(crate) fn hard_link(original: &[u8], link: &[u8]) -> Result<()> {
    link_in(AT_FDCWD, original, AT_FDCWD, link)
}

pub(crate) fn hard_link_at(
    original_dir: BorrowedHandle<'_>,
    original: &[u8],
    link_dir: BorrowedHandle<'_>,
    link: &[u8],
) -> Result<()> {
    link_in(original_dir.as_raw(), original, link_dir.as_raw(), link)
}

/// Gives the file `handle` is open on the name `link`, relative to
/// `link_dir`: `linkat` with `AT_EMPTY_PATH`, and, when the kernel refuses
/// that for want of `CAP_DAC_READ_SEARCH` (`ENOENT`), `linkat` with
/// `AT_SYMLINK_FOLLOW` on the handle's entry of `/proc/self/fd`.
pub(crate) fn link_handle(
    handle: BorrowedHandle<'_>,
    link_dir: BorrowedHandle<'_>,
    link: &[u8],
) -> Result<()> {
    with_cstr(link, |link| {
        // SAFETY: both paths are NUL-terminated strings.
        let direct = unsafe {
            syscall!(
                LINKAT,
                handle.as_raw(),
                c"".as_ptr(),
                link_dir.as_raw(),
                link.as_ptr(),
                AT_EMPTY_PATH
            )
        };
        match direct {
            Err(error) if error.raw_os_error() == errno::ENOENT => {}
            other => return other.map(drop),
        }
        let mut proc = [0u8; 32];
        let path = proc_fd_path(handle.as_raw(), &mut proc);
        // SAFETY: both paths are NUL-terminated strings.
        unsafe {
            syscall!(
                LINKAT,
                AT_FDCWD,
                path.as_ptr(),
                link_dir.as_raw(),
                link.as_ptr(),
                AT_SYMLINK_FOLLOW
            )
        }?;
        Ok(())
    })
}

/// `/proc/self/fd/<fd>`, NUL-terminated, in `buf`.
fn proc_fd_path(fd: i32, buf: &mut [u8; 32]) -> &CStr {
    const PREFIX: &[u8] = b"/proc/self/fd/";
    buf[..PREFIX.len()].copy_from_slice(PREFIX);
    let mut digits = [0u8; 10];
    let mut n = fd.unsigned_abs();
    let mut count = 0;
    loop {
        digits[count] = b'0' + (n % 10) as u8;
        count += 1;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    let mut end = PREFIX.len();
    for &digit in digits[..count].iter().rev() {
        buf[end] = digit;
        end += 1;
    }
    buf[end] = 0;
    // The buffer holds one NUL, which ends what was written.
    CStr::from_bytes_until_nul(&buf[..]).unwrap_or(c"")
}

fn link_in(original_dir: i32, original: &[u8], link_dir: i32, link: &[u8]) -> Result<()> {
    with_cstr(original, |original| {
        with_cstr(link, |link| {
            // SAFETY: both paths are NUL-terminated strings.
            unsafe {
                syscall!(
                    LINKAT,
                    original_dir,
                    original.as_ptr(),
                    link_dir,
                    link.as_ptr(),
                    0
                )
            }?;
            Ok(())
        })
    })
}

pub(crate) fn symlink(target: &[u8], link: &[u8]) -> Result<()> {
    symlink_in(target, AT_FDCWD, link)
}

pub(crate) fn symlink_at(target: &[u8], dir: BorrowedHandle<'_>, link: &[u8]) -> Result<()> {
    symlink_in(target, dir.as_raw(), link)
}

fn symlink_in(target: &[u8], dirfd: i32, link: &[u8]) -> Result<()> {
    with_cstr(target, |target| {
        with_cstr(link, |link| {
            // SAFETY: both paths are NUL-terminated strings.
            unsafe { syscall!(SYMLINKAT, target.as_ptr(), dirfd, link.as_ptr()) }?;
            Ok(())
        })
    })
}

fn readlink_in(dirfd: i32, path: &CStr, buf: &mut [u8]) -> Result<usize> {
    // SAFETY: `path` is a NUL-terminated string and `buf` is writable for
    // its length.
    unsafe {
        syscall!(
            READLINKAT,
            dirfd,
            path.as_ptr(),
            buf.as_mut_ptr(),
            buf.len()
        )
    }
}

fn readlink(path: &CStr, buf: &mut [u8]) -> Result<usize> {
    readlink_in(AT_FDCWD, path, buf)
}

pub(crate) fn read_link(path: &[u8], buf: &mut [u8]) -> Result<usize> {
    read_link_in(AT_FDCWD, path, buf)
}

pub(crate) fn read_link_at(dir: BorrowedHandle<'_>, path: &[u8], buf: &mut [u8]) -> Result<usize> {
    read_link_in(dir.as_raw(), path, buf)
}

pub(crate) fn read_link_handle(handle: BorrowedHandle<'_>, buf: &mut [u8]) -> Result<usize> {
    // An empty path names the handle itself, for one opened with `O_PATH`
    // and `O_NOFOLLOW` on a link: Linux 2.6.39.
    read_link_in(handle.as_raw(), b"", buf)
}

fn read_link_in(dirfd: i32, path: &[u8], buf: &mut [u8]) -> Result<usize> {
    with_cstr(path, |path| {
        if buf.is_empty() {
            // The kernel refuses an empty buffer as an invalid argument,
            // which would read as "not a link": find out what the path is
            // with a buffer of our own.
            readlink_in(dirfd, path, &mut [0])?;
            return Err(ErrorKind::BufferTooSmall.into());
        }
        let len = readlink_in(dirfd, path, buf)?;
        // The target is cut to fit without a word: a full buffer may be a
        // target that was cut.
        if len >= buf.len() {
            return Err(ErrorKind::BufferTooSmall.into());
        }
        Ok(len)
    })
}

fn getcwd(buf: &mut [u8]) -> Result<usize> {
    // SAFETY: `buf` is writable for its length.
    let len = unsafe { syscall!(GETCWD, buf.as_mut_ptr(), buf.len()) }?;
    // The length counts the NUL that ends the path.
    Ok(len.saturating_sub(1))
}

pub(crate) fn current_dir(buf: &mut [u8]) -> Result<usize> {
    // The kernel fails with ERANGE, which is `BufferTooSmall`, by itself.
    getcwd(buf)
}

pub(crate) fn set_current_dir(path: &[u8]) -> Result<()> {
    with_cstr(path, |path| {
        // SAFETY: `path` is a NUL-terminated string.
        unsafe { syscall!(CHDIR, path.as_ptr()) }?;
        Ok(())
    })
}

pub(crate) fn fchdir(handle: BorrowedHandle<'_>) -> Result<()> {
    // SAFETY: no memory is involved.
    unsafe { syscall!(FCHDIR, handle.as_raw()) }?;
    Ok(())
}

/// Resolves `path` to an absolute path without links, `.` or `..`.
///
/// The kernel has no call for this. The algorithm is the one of musl's
/// `realpath` (MIT license, Rich Felker): `stack` holds what remains to be
/// resolved, at its end, and `output` what is resolved so far. Each
/// component moves from the first to the second, unless it is a symbolic
/// link, whose target is then pushed back on the stack.
pub(crate) fn canonicalize(path: &[u8], buf: &mut [u8]) -> Result<usize> {
    // The last byte of the stack is a NUL that is never overwritten, so
    // that `stack[p]` is zero once everything has been consumed.
    const END: usize = PATH_MAX;
    let too_long = || Error::from_raw_os_error(errno::ENAMETOOLONG);

    if path.contains(&0) {
        return Err(ErrorKind::InvalidInput.into());
    }
    if path.is_empty() {
        return Err(ErrorKind::NotFound.into());
    }
    if path.len() >= PATH_MAX {
        return Err(too_long());
    }
    let mut stack = [0u8; PATH_MAX + 1];
    let mut output = [0u8; PATH_MAX];
    // `stack[p..END]` is what remains; `output[..q]` is resolved.
    let mut p = END - path.len();
    let mut q = 0;
    stack[p..END].copy_from_slice(path);
    // How many links were followed.
    let mut links = 0;
    // How many `..` lead a relative result, to apply to the current
    // directory at the end.
    let mut nup = 0;
    // Whether the last component must be checked to be a directory: it was
    // followed by a slash.
    let mut check_dir = false;
    // Whether to skip the slashes that follow the component just consumed.
    let mut skip_slashes = false;

    loop {
        if skip_slashes {
            while stack[p] == b'/' {
                p += 1;
            }
        }
        skip_slashes = true;

        // A slash here is the start of an absolute path, the one given or
        // a link's target: the result starts over.
        if stack[p] == b'/' {
            check_dir = false;
            nup = 0;
            output[0] = b'/';
            q = 1;
            p += 1;
            // (musl keeps exactly two leading slashes, which POSIX allows
            // a meaning of their own. On Linux they have none.)
            continue;
        }

        // The next component: up to a slash or to the end.
        let l0 = stack[p..END]
            .iter()
            .position(|&c| c == b'/')
            .unwrap_or(END - p);
        let mut l = l0;
        if l == 0 && !check_dir {
            break;
        }
        if l == 1 && stack[p] == b'.' {
            p += l;
            continue;
        }

        // Append it to the output, for now: the position only advances once
        // it is known not to be a link.
        if q > 0 && output[q - 1] != b'/' {
            if p == 0 {
                return Err(too_long());
            }
            p -= 1;
            stack[p] = b'/';
            l += 1;
        }
        if q + l >= PATH_MAX {
            return Err(too_long());
        }
        output[q..q + l].copy_from_slice(&stack[p..p + l]);
        output[q + l] = 0;
        p += l;

        let mut up = false;
        let mut is_link = None;
        let mut ask = true;
        if l0 == 2 && stack[p - 2] == b'.' && stack[p - 1] == b'.' {
            up = true;
            // With nothing but `..` so far in a relative result, there is
            // nothing to cancel: keep it for the current directory.
            if q <= 3 * nup {
                nup += 1;
                q += l;
                continue;
            }
            // What precedes is known to be a directory: no need to ask.
            ask = check_dir;
        }
        if ask {
            // `output[..q + l]` holds no NUL (it was copied from paths that
            // have none) and one follows it.
            let name = CStr::from_bytes_with_nul(&output[..=q + l])
                .map_err(|_| Error::from(ErrorKind::InvalidInput))?;
            match readlink(name, &mut stack[..p]) {
                Ok(k) => is_link = Some(k),
                // Not a symbolic link: it stays in the output.
                Err(error) if error.raw_os_error() == errno::EINVAL => {}
                Err(error) => return Err(error),
            }
        }

        let Some(k) = is_link else {
            check_dir = false;
            if up {
                // Drop the `..` and the component before it.
                while q > 0 && output[q - 1] != b'/' {
                    q -= 1;
                }
                if q > 1 {
                    q -= 1;
                }
                continue;
            }
            if l0 > 0 {
                q += l;
            }
            check_dir = stack[p] != 0;
            continue;
        };

        // A link: its target, read at the start of the stack, replaces it
        // in front of what remains.
        if k == p {
            return Err(too_long());
        }
        if k == 0 {
            return Err(ErrorKind::NotFound.into());
        }
        links += 1;
        if links > SYMLOOP_MAX {
            return Err(Error::from_raw_os_error(errno::ELOOP));
        }
        // A target that ends with a slash already has the one that
        // separates it from the rest.
        if stack[k - 1] == b'/' {
            while stack[p] == b'/' {
                p += 1;
            }
        }
        p -= k;
        stack.copy_within(0..k, p);
        // The target may be absolute: look at its first byte as it is.
        skip_slashes = false;
    }

    if q == 0 || output[0] != b'/' {
        // A relative result: put the current directory in front of it, less
        // one component for each leading `..`.
        let mut l = match getcwd(&mut stack) {
            Ok(l) => l,
            Err(error) if error.raw_os_error() == errno::ERANGE => return Err(too_long()),
            Err(error) => return Err(error),
        };
        if l == 0 {
            return Err(ErrorKind::NotFound.into());
        }
        let mut p = 0;
        for _ in 0..nup {
            while l > 1 && stack[l - 1] != b'/' {
                l -= 1;
            }
            if l > 1 {
                l -= 1;
            }
            p += 2;
            if p < q {
                p += 1;
            }
        }
        if q > p && stack[l - 1] != b'/' {
            stack[l] = b'/';
            l += 1;
        }
        if l + (q - p) >= PATH_MAX {
            return Err(too_long());
        }
        output.copy_within(p..q, l);
        output[..l].copy_from_slice(&stack[..l]);
        q = l + q - p;
    }

    let out = buf.get_mut(..q).ok_or(ErrorKind::BufferTooSmall)?;
    out.copy_from_slice(&output[..q]);
    Ok(q)
}

/// The size of the buffer `getdents64` fills: room for a dozen entries with
/// the longest names, and for a hundred ordinary ones.
const DIR_BUF: usize = 4096;
/// `offsetof(struct linux_dirent64, d_name)`: `d_ino` and `d_off` (8 bytes
/// each), `d_reclen` (2) and `d_type` (1) come before it.
const DIRENT_NAME: usize = 19;

pub(crate) struct Dir {
    handle: OwnedHandle,
    buf: [u8; DIR_BUF],
    /// Where the next entry starts in `buf`.
    pos: usize,
    /// Where what the kernel wrote ends.
    end: usize,
}

impl Dir {
    pub(crate) fn new(handle: OwnedHandle) -> Self {
        Self {
            handle,
            buf: [0; DIR_BUF],
            pos: 0,
            end: 0,
        }
    }

    pub(crate) fn handle(&self) -> BorrowedHandle<'_> {
        self.handle.as_handle()
    }

    pub(crate) fn name(&self, entry: &RawDirEntry) -> &[u8] {
        &self.buf[entry.name.0..entry.name.1]
    }

    pub(crate) fn next(&mut self) -> Result<Option<RawDirEntry>> {
        if self.pos >= self.end {
            self.pos = 0;
            self.end = 0;
            // SAFETY: `buf` is writable for its length.
            let len = unsafe {
                syscall!(
                    GETDENTS64,
                    self.handle.as_raw(),
                    self.buf.as_mut_ptr(),
                    DIR_BUF
                )
            }?;
            if len == 0 {
                return Ok(None);
            }
            self.end = len.min(DIR_BUF);
        }
        // What the kernel wrote is not trusted to be well formed: a record
        // that does not fit in what was written is an error, not a panic.
        let malformed = || Error::from(ErrorKind::Other);
        let record = &self.buf[self.pos..self.end];
        if record.len() <= DIRENT_NAME {
            self.pos = self.end;
            return Err(malformed());
        }
        let inode = u64::from_ne_bytes(record[..8].try_into().map_err(|_| malformed())?);
        let reclen = u16::from_ne_bytes([record[16], record[17]]) as usize;
        let kind = record[18];
        if reclen <= DIRENT_NAME || reclen > record.len() {
            self.pos = self.end;
            return Err(malformed());
        }
        let name = &record[DIRENT_NAME..reclen];
        let name_len = name.iter().position(|&c| c == 0).unwrap_or(name.len());
        let start = self.pos + DIRENT_NAME;
        self.pos += reclen;
        Ok(Some(RawDirEntry {
            name: (start, start + name_len),
            // `DT_*`: the file type bits of `st_mode`, shifted.
            file_type: match kind {
                0 => None, // DT_UNKNOWN
                kind => Some(file_type((kind as u32) << 12)),
            },
            inode,
        }))
    }
}
