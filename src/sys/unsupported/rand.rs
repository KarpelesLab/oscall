//! `rand` without a system: there is no source of randomness.

use core::mem::MaybeUninit;

use crate::{ErrorKind, Result};

pub(crate) fn fill(_buf: &mut [MaybeUninit<u8>]) -> Result<()> {
    Err(ErrorKind::Unsupported.into())
}
