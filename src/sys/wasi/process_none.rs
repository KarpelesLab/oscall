//! Other processes on WebAssembly: there are none.

use crate::{ErrorKind, Result};

pub(crate) const HAS_PROCESSES: bool = false;
pub(crate) const SEARCH_SEPARATOR: u8 = b':';
pub(crate) const DIR_SEPARATOR: &[u8] = b"/";
pub(crate) const PROGRAM_SUFFIX: &[u8] = b"";

pub(crate) fn search_dir(entry: &[u8]) -> &[u8] {
    entry
}

pub(crate) fn is_bare_name(name: &[u8]) -> bool {
    !name.contains(&b'/')
}

pub(crate) fn is_program(_path: &[u8]) -> bool {
    false
}

pub(crate) fn exists(_pid: u32) -> Result<bool> {
    Err(ErrorKind::Unsupported.into())
}

pub(crate) fn kill(_pid: u32) -> Result<()> {
    Err(ErrorKind::Unsupported.into())
}
