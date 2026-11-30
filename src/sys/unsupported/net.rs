//! `net` without a system: there are no sockets, and every call fails with
//! `Unsupported`.

use core::time::Duration;

use crate::io::{IoSlice, IoSliceMut};
use crate::net::{Direction, Family, Opt, Protocol, RawAddr, RecvFlags, SendFlags, Shutdown, Type};
use crate::{ErrorKind, Result};

pub(crate) type RawSocket = i32;

// No address ever leaves the crate: these only keep the portable code whole.
pub(crate) const AF_UNIX: u16 = 1;
pub(crate) const AF_INET: u16 = 2;
pub(crate) const AF_INET6: u16 = 10;
pub(crate) const SOCKADDR_LEN_BYTE: bool = false;
pub(crate) const UNIX_PATH_MAX: usize = 108;
pub(crate) const UNIX_ABSTRACT: bool = false;

fn unsupported<T>() -> Result<T> {
    Err(ErrorKind::Unsupported.into())
}

/// # Safety
///
/// None: there are no sockets to close.
pub(crate) unsafe fn close(_socket: RawSocket) {}

pub(crate) fn socket(_: Family, _: Type, _: Protocol) -> Result<RawSocket> {
    unsupported()
}

pub(crate) fn bind(_: RawSocket, _: &RawAddr) -> Result<()> {
    unsupported()
}

pub(crate) fn connect(_: RawSocket, _: &RawAddr) -> Result<()> {
    unsupported()
}

pub(crate) fn listen(_: RawSocket, _: i32) -> Result<()> {
    unsupported()
}

pub(crate) fn accept(_: RawSocket, _: &mut RawAddr) -> Result<RawSocket> {
    unsupported()
}

pub(crate) fn send(_: RawSocket, _: &[u8], _: SendFlags, _: Option<&RawAddr>) -> Result<usize> {
    unsupported()
}

pub(crate) fn recv(
    _: RawSocket,
    _: &mut [u8],
    _: RecvFlags,
    _: Option<&mut RawAddr>,
) -> Result<usize> {
    unsupported()
}

pub(crate) fn send_vectored(
    _: RawSocket,
    _: &[IoSlice<'_>],
    _: SendFlags,
    _: Option<&RawAddr>,
) -> Result<usize> {
    unsupported()
}

pub(crate) fn recv_vectored(
    _: RawSocket,
    _: &mut [IoSliceMut<'_>],
    _: RecvFlags,
    _: Option<&mut RawAddr>,
) -> Result<(usize, bool)> {
    unsupported()
}

pub(crate) fn shutdown(_: RawSocket, _: Shutdown) -> Result<()> {
    unsupported()
}

pub(crate) fn local_addr(_: RawSocket, _: &mut RawAddr) -> Result<()> {
    unsupported()
}

pub(crate) fn peer_addr(_: RawSocket, _: &mut RawAddr) -> Result<()> {
    unsupported()
}

pub(crate) fn set_nonblocking(_: RawSocket, _: bool) -> Result<()> {
    unsupported()
}

pub(crate) fn socket_type(_: RawSocket) -> Result<Type> {
    unsupported()
}

pub(crate) fn set_opt(_: RawSocket, _: Opt, _: i32) -> Result<()> {
    unsupported()
}

pub(crate) fn get_opt(_: RawSocket, _: Opt) -> Result<i32> {
    unsupported()
}

pub(crate) fn bind_interface(_: RawSocket, _: u32) -> Result<()> {
    unsupported()
}

pub(crate) fn bound_interface(_: RawSocket) -> Result<u32> {
    unsupported()
}

pub(crate) fn set_linger(_: RawSocket, _: Option<u32>) -> Result<()> {
    unsupported()
}

pub(crate) fn linger(_: RawSocket) -> Result<Option<u32>> {
    unsupported()
}

pub(crate) fn set_timeout(_: RawSocket, _: Direction, _: Option<Duration>) -> Result<()> {
    unsupported()
}

pub(crate) fn timeout(_: RawSocket, _: Direction) -> Result<Option<Duration>> {
    unsupported()
}

pub(crate) fn membership_v4(_: RawSocket, _: bool, _: [u8; 4], _: [u8; 4]) -> Result<()> {
    unsupported()
}

pub(crate) fn membership_v6(_: RawSocket, _: bool, _: [u8; 16], _: u32) -> Result<()> {
    unsupported()
}

pub(crate) fn interfaces(_: &mut crate::net::InterfaceVisitor<'_>) -> Result<()> {
    unsupported()
}

pub(crate) fn interface_addrs(_: &mut crate::net::AddrVisitor<'_>) -> Result<()> {
    unsupported()
}
