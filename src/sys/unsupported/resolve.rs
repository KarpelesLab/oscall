//! Name resolution on WebAssembly: there is no resolver to ask, and no
//! socket to ask a server with.

use core::net::{IpAddr, SocketAddr};

use crate::net::IpVersion;
use crate::{ErrorKind, Result};

pub(crate) fn resolve(_: &str, _: u16, _: IpVersion, _: &mut [SocketAddr]) -> Result<usize> {
    Err(ErrorKind::Unsupported.into())
}

pub(crate) fn reverse(_: IpAddr, _: &mut [u8]) -> Result<usize> {
    Err(ErrorKind::Unsupported.into())
}

pub(crate) fn services_path(_: &mut [u8]) -> Result<usize> {
    Err(ErrorKind::Unsupported.into())
}
