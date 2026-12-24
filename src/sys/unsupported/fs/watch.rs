//! `fs::Watcher` where the system has nothing to watch a directory with:
//! WASI preview 1, and WebAssembly without a system. No watcher is ever
//! made.

use core::time::Duration;

use crate::{BorrowedHandle, ErrorKind, Result};

/// What cannot exist.
enum Never {}

pub(crate) struct Watcher(Never);

impl Watcher {
    pub(crate) fn new(_: &[u8]) -> Result<Self> {
        Err(ErrorKind::Unsupported.into())
    }

    pub(crate) fn handle(&self) -> BorrowedHandle<'_> {
        match self.0 {}
    }

    pub(crate) fn read(&self, _: &mut [u8], _: Option<Duration>) -> Result<usize> {
        match self.0 {}
    }
}
