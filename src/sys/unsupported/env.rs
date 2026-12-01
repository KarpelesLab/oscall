//! The arguments and the environment without a system: there are none to
//! ask for.

use crate::{ErrorKind, Result};

pub(crate) fn args(_buf: &mut [u8]) -> Result<usize> {
    Err(ErrorKind::Unsupported.into())
}

pub(crate) fn vars(_buf: &mut [u8]) -> Result<usize> {
    Err(ErrorKind::Unsupported.into())
}
