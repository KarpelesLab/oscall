//! `fs` without a system: there are no files.

pub(crate) mod watch;

use crate::fs::{FileTimes, LockKind, Metadata, OpenOptions, RawDirEntry, Space};
use crate::{AsHandle, BorrowedHandle, ErrorKind, OwnedHandle, Result};

fn unsupported<T>() -> Result<T> {
    Err(ErrorKind::Unsupported.into())
}

pub(crate) fn is_separator(c: u8) -> bool {
    c == b'/'
}

pub(crate) fn open_at(_: BorrowedHandle<'_>, _: &[u8], _: &OpenOptions) -> Result<OwnedHandle> {
    unsupported()
}

pub(crate) fn metadata_at(_: BorrowedHandle<'_>, _: &[u8], _: bool) -> Result<Metadata> {
    unsupported()
}

pub(crate) fn set_permissions_at(_: BorrowedHandle<'_>, _: &[u8], _: u32) -> Result<()> {
    unsupported()
}

pub(crate) fn set_times_at(_: BorrowedHandle<'_>, _: &[u8], _: &FileTimes) -> Result<()> {
    unsupported()
}

pub(crate) fn create_dir_at(_: BorrowedHandle<'_>, _: &[u8], _: u32) -> Result<()> {
    unsupported()
}

pub(crate) fn remove_dir_at(_: BorrowedHandle<'_>, _: &[u8]) -> Result<()> {
    unsupported()
}

pub(crate) fn remove_file_at(_: BorrowedHandle<'_>, _: &[u8]) -> Result<()> {
    unsupported()
}

pub(crate) fn rename_at(
    _: BorrowedHandle<'_>,
    _: &[u8],
    _: BorrowedHandle<'_>,
    _: &[u8],
) -> Result<()> {
    unsupported()
}

pub(crate) fn hard_link_at(
    _: BorrowedHandle<'_>,
    _: &[u8],
    _: BorrowedHandle<'_>,
    _: &[u8],
) -> Result<()> {
    unsupported()
}

pub(crate) fn symlink_at(_: &[u8], _: BorrowedHandle<'_>, _: &[u8]) -> Result<()> {
    unsupported()
}

pub(crate) fn read_link_at(_: BorrowedHandle<'_>, _: &[u8], _: &mut [u8]) -> Result<usize> {
    unsupported()
}

pub(crate) fn allocate(_: BorrowedHandle<'_>, _: u64) -> Result<()> {
    unsupported()
}

pub(crate) fn punch_hole(_: BorrowedHandle<'_>, _: u64, _: u64) -> Result<()> {
    unsupported()
}

pub(crate) fn space(_: &[u8]) -> Result<Space> {
    unsupported()
}

pub(crate) fn handle_space(_: BorrowedHandle<'_>) -> Result<Space> {
    unsupported()
}

pub(crate) fn copy(_: &[u8], _: &[u8]) -> Result<u64> {
    unsupported()
}

pub(crate) fn open(_: &[u8], _: &OpenOptions) -> Result<OwnedHandle> {
    unsupported()
}

pub(crate) fn metadata(_: &[u8], _: bool) -> Result<Metadata> {
    unsupported()
}

pub(crate) fn handle_metadata(_: BorrowedHandle<'_>) -> Result<Metadata> {
    unsupported()
}

pub(crate) fn set_len(_: BorrowedHandle<'_>, _: u64) -> Result<()> {
    unsupported()
}

pub(crate) fn sync(_: BorrowedHandle<'_>, _: bool) -> Result<()> {
    unsupported()
}

pub(crate) fn set_permissions(_: &[u8], _: u32) -> Result<()> {
    unsupported()
}

pub(crate) fn set_handle_permissions(_: BorrowedHandle<'_>, _: u32) -> Result<()> {
    unsupported()
}

pub(crate) fn set_times(_: &[u8], _: &FileTimes) -> Result<()> {
    unsupported()
}

pub(crate) fn set_handle_times(_: BorrowedHandle<'_>, _: &FileTimes) -> Result<()> {
    unsupported()
}

pub(crate) fn lock(_: BorrowedHandle<'_>, _: LockKind, _: bool) -> Result<bool> {
    unsupported()
}

pub(crate) fn unlock(_: BorrowedHandle<'_>) -> Result<()> {
    unsupported()
}

pub(crate) fn lock_range(
    _: BorrowedHandle<'_>,
    _: u64,
    _: u64,
    _: LockKind,
    _: bool,
) -> Result<bool> {
    unsupported()
}

pub(crate) fn unlock_range(_: BorrowedHandle<'_>, _: u64, _: u64) -> Result<()> {
    unsupported()
}

pub(crate) fn create_dir(_: &[u8], _: u32) -> Result<()> {
    unsupported()
}

pub(crate) fn remove_dir(_: &[u8]) -> Result<()> {
    unsupported()
}

pub(crate) fn remove_file(_: &[u8]) -> Result<()> {
    unsupported()
}

pub(crate) fn rename(_: &[u8], _: &[u8]) -> Result<()> {
    unsupported()
}

pub(crate) fn hard_link(_: &[u8], _: &[u8]) -> Result<()> {
    unsupported()
}

pub(crate) fn symlink(_: &[u8], _: &[u8]) -> Result<()> {
    unsupported()
}

pub(crate) fn read_link(_: &[u8], _: &mut [u8]) -> Result<usize> {
    unsupported()
}

pub(crate) fn canonicalize(_: &[u8], _: &mut [u8]) -> Result<usize> {
    unsupported()
}

pub(crate) fn current_dir(_: &mut [u8]) -> Result<usize> {
    unsupported()
}

pub(crate) fn set_current_dir(_: &[u8]) -> Result<()> {
    unsupported()
}

pub(crate) struct Dir(OwnedHandle);

impl Dir {
    pub(crate) fn new(handle: OwnedHandle) -> Self {
        Self(handle)
    }

    pub(crate) fn handle(&self) -> BorrowedHandle<'_> {
        self.0.as_handle()
    }

    pub(crate) fn name(&self, entry: &RawDirEntry) -> &[u8] {
        let _ = entry.name;
        &[]
    }

    pub(crate) fn next(&mut self) -> Result<Option<RawDirEntry>> {
        unsupported()
    }
}
