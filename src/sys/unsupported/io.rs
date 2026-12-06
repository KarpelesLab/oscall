//! `io` without a system: nothing can be read or written.

use crate::io::{IoSlice, IoSliceMut, SeekFrom};
use crate::{BorrowedHandle, ErrorKind, OwnedHandle, Result};

/// The layout of WASI's `iovec`, for want of a system to dictate one.
#[derive(Clone, Copy)]
#[repr(C)]
pub(crate) struct RawIoSlice {
    base: *mut u8,
    len: usize,
}

impl RawIoSlice {
    #[inline]
    pub(crate) fn new(base: *mut u8, len: usize) -> Self {
        Self { base, len }
    }

    #[inline]
    pub(crate) fn ptr(&self) -> *mut u8 {
        self.base
    }

    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.len
    }
}

fn unsupported<T>() -> Result<T> {
    Err(ErrorKind::Unsupported.into())
}

pub(crate) fn read(_: BorrowedHandle<'_>, _: &mut [u8]) -> Result<usize> {
    unsupported()
}

pub(crate) fn write(_: BorrowedHandle<'_>, _: &[u8]) -> Result<usize> {
    unsupported()
}

pub(crate) fn read_at(_: BorrowedHandle<'_>, _: &mut [u8], _: u64) -> Result<usize> {
    unsupported()
}

pub(crate) fn write_at(_: BorrowedHandle<'_>, _: &[u8], _: u64) -> Result<usize> {
    unsupported()
}

pub(crate) fn read_vectored(_: BorrowedHandle<'_>, _: &mut [IoSliceMut<'_>]) -> Result<usize> {
    unsupported()
}

pub(crate) fn write_vectored(_: BorrowedHandle<'_>, _: &[IoSlice<'_>]) -> Result<usize> {
    unsupported()
}

pub(crate) fn seek(_: BorrowedHandle<'_>, _: SeekFrom) -> Result<u64> {
    unsupported()
}

pub(crate) fn pipe() -> Result<(OwnedHandle, OwnedHandle)> {
    unsupported()
}

pub(crate) fn duplicate(_: BorrowedHandle<'_>) -> Result<OwnedHandle> {
    unsupported()
}

pub(crate) fn stdin() -> Option<BorrowedHandle<'static>> {
    None
}

pub(crate) fn stdout() -> Option<BorrowedHandle<'static>> {
    None
}

pub(crate) fn stderr() -> Option<BorrowedHandle<'static>> {
    None
}

pub(crate) fn is_terminal(_: BorrowedHandle<'_>) -> bool {
    false
}

pub(crate) fn terminal_size(_: BorrowedHandle<'_>) -> Result<crate::io::TerminalSize> {
    unsupported()
}

pub(crate) fn set_inheritable(_: BorrowedHandle<'_>, _: bool) -> Result<()> {
    unsupported()
}

pub(crate) fn is_inheritable(_: BorrowedHandle<'_>) -> Result<bool> {
    unsupported()
}

pub(crate) fn set_nonblocking(_: BorrowedHandle<'_>, _: bool) -> Result<()> {
    unsupported()
}
