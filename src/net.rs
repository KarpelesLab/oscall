//! Sockets: TCP, UDP and Unix-domain, their addresses and their options.
//!
//! A socket is an [`OwnedSocket`], closed when dropped. Every function takes
//! the socket by reference (`&impl AsSocket`) and maps onto one system call:
//! there is no buffering and no retry. Internet addresses are
//! [`core::net::SocketAddr`]; Unix-domain addresses are [`UnixAddr`]; an
//! [`Address`] is either.
//!
//! ```no_run
//! use oscall::net::{self, Address, Family, Protocol, RecvFlags, SendFlags, Type};
//!
//! # fn main() -> oscall::Result<()> {
//! let listener = net::socket(Family::Ipv4, Type::Stream, Protocol::Default)?;
//! net::set_reuse_addr(&listener, true)?;
//! let any: core::net::SocketAddr = "127.0.0.1:0".parse().unwrap();
//! net::bind(&listener, &any.into())?;
//! net::listen(&listener, 16)?;
//!
//! let client = net::socket(Family::Ipv4, Type::Stream, Protocol::Default)?;
//! net::connect(&client, &net::local_addr(&listener)?)?;
//! let (server, _peer) = net::accept(&listener)?;
//!
//! net::send(&client, b"ping", SendFlags::empty())?;
//! let mut buf = [0; 4];
//! net::recv(&server, &mut buf, RecvFlags::WAIT_ALL)?;
//! # Ok(())
//! # }
//! ```
//!
//! # What is the same everywhere
//!
//! - **Sockets are private to the process**: close-on-exec on Linux and
//!   macOS, non-inheritable on Windows. This is atomic with the creation on
//!   Linux and Windows; macOS has no way to do it atomically, and neither has
//!   Windows for [`accept`]: there the flag is set right after the call.
//! - **No `SIGPIPE`**: sending to a peer that closed the connection fails
//!   with [`BrokenPipe`](crate::ErrorKind::BrokenPipe) or
//!   [`ConnectionReset`](crate::ErrorKind::ConnectionReset) and never raises
//!   a signal (`MSG_NOSIGNAL` on Linux, `SO_NOSIGPIPE` on macOS).
//! - **No handle arrives unasked**: the handles a peer sends over a
//!   Unix-domain socket are given to `unix::recv_with_handles` alone.
//!   Every other receive drops them (macOS would create them in the
//!   process and leave them open, out of reach: oscall takes them there,
//!   and closes them).
//! - **A socket returned by [`accept`] is in blocking mode**, whatever the
//!   mode of the listener (macOS and Windows would inherit it).
//! - **A non-blocking [`connect`] that has not completed** fails with
//!   [`InProgress`](crate::ErrorKind::InProgress) (Windows alone would say
//!   `WouldBlock`).
//! - **A datagram longer than the buffer is cut**: [`recv`] returns the
//!   length of the buffer and the rest of the datagram is lost (Windows alone
//!   would fail with `WSAEMSGSIZE`).
//!
//! # What differs and could not be hidden
//!
//! - A blocking call that runs into a timeout set with [`set_recv_timeout`]
//!   or [`set_send_timeout`] fails with
//!   [`WouldBlock`](crate::ErrorKind::WouldBlock) on Linux and macOS and with
//!   [`TimedOut`](crate::ErrorKind::TimedOut) on Windows.
//! - The default of some options ([`only_v6`], [`reuse_addr`]) and the exact
//!   buffer sizes the system grants differ; each option says so.
//! - Unix-domain sockets on Windows are stream sockets only.
//!
//! # Not here
//!
//! - Ancillary data other than handles, which `unix` passes between
//!   processes.
//! - Readiness polling: see [`event`](crate::event), which builds on
//!   [`set_nonblocking`], [`take_error`] and the raw socket.
//!
//! # Names
//!
//! [`resolve`] finds the addresses of a host name and [`reverse`] the name
//! of an address, by asking the resolver of the system; what that resolver
//! consults is the one thing the systems do not share, and [`resolve`]
//! says what each does. Linux has no resolver of its own: oscall's is
//! there, built on [`dns`], a DNS client that is the same on every system
//! and can be given its servers by the program.
//!
//! # WebAssembly
//!
//! WASI preview 1 cannot create, bind or connect a socket: a program only
//! gets the sockets its host opened for it. [`accept`], [`recv`], [`send`]
//! (and their vectored forms), [`shutdown`], [`set_nonblocking`] and
//! [`socket_type`] work on those;
//! everything else fails with
//! [`Unsupported`](crate::ErrorKind::Unsupported). Without WASI every
//! function fails that way.

use core::fmt;
use core::marker::PhantomData;
use core::mem::ManuallyDrop;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use core::time::Duration;

use crate::io::{IoSlice, IoSliceMut};
use crate::macros::flags;
use crate::path::AsPath;
use crate::{Error, ErrorKind, Result, sys};

// ---------------------------------------------------------------------------
// Ownership
// ---------------------------------------------------------------------------

/// The operating system's own socket type: a file descriptor (`i32`) on
/// Linux, macOS and WASI, a `SOCKET` (`usize`) on Windows.
pub type RawSocket = sys::net::RawSocket;

/// An owned socket. It is closed when dropped.
///
/// On Linux, macOS and WASI a socket is a handle like any other, and
/// converts to and from [`OwnedHandle`](crate::OwnedHandle). On Windows it is
/// a different kind of object, closed with `closesocket`.
#[repr(transparent)]
pub struct OwnedSocket(RawSocket);

/// A socket borrowed from its owner.
#[derive(Clone, Copy)]
#[repr(transparent)]
pub struct BorrowedSocket<'a>(RawSocket, PhantomData<&'a OwnedSocket>);

impl OwnedSocket {
    /// Takes ownership of a raw socket.
    ///
    /// # Safety
    ///
    /// `raw` must be an open socket that nothing else will close.
    #[inline]
    pub const unsafe fn from_raw(raw: RawSocket) -> Self {
        Self(raw)
    }

    /// The raw socket, still owned by `self`.
    #[inline]
    pub const fn as_raw(&self) -> RawSocket {
        self.0
    }

    /// Releases ownership: the caller is now responsible for closing it.
    #[inline]
    pub fn into_raw(self) -> RawSocket {
        ManuallyDrop::new(self).0
    }
}

impl Drop for OwnedSocket {
    fn drop(&mut self) {
        // SAFETY: the socket is open and owned by `self`. Like `std`, a
        // failure to close is ignored: there is nothing to do about it.
        unsafe { sys::net::close(self.0) };
    }
}

impl<'a> BorrowedSocket<'a> {
    /// Borrows a raw socket.
    ///
    /// # Safety
    ///
    /// `raw` must stay open for the lifetime `'a`.
    #[inline]
    pub const unsafe fn borrow_raw(raw: RawSocket) -> Self {
        Self(raw, PhantomData)
    }

    /// The raw socket.
    #[inline]
    pub const fn as_raw(self) -> RawSocket {
        self.0
    }
}

/// Types that hold a socket.
pub trait AsSocket {
    /// Borrows the socket.
    fn as_socket(&self) -> BorrowedSocket<'_>;
}

impl AsSocket for OwnedSocket {
    #[inline]
    fn as_socket(&self) -> BorrowedSocket<'_> {
        BorrowedSocket(self.0, PhantomData)
    }
}

impl AsSocket for BorrowedSocket<'_> {
    #[inline]
    fn as_socket(&self) -> BorrowedSocket<'_> {
        *self
    }
}

impl<T: AsSocket + ?Sized> AsSocket for &T {
    #[inline]
    fn as_socket(&self) -> BorrowedSocket<'_> {
        T::as_socket(self)
    }
}

impl fmt::Debug for OwnedSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("OwnedSocket").field(&self.0).finish()
    }
}

impl fmt::Debug for BorrowedSocket<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("BorrowedSocket").field(&self.0).finish()
    }
}

#[inline]
fn raw<S: AsSocket + ?Sized>(socket: &S) -> RawSocket {
    socket.as_socket().0
}

// Where a socket is a file descriptor, it is a handle too.
#[cfg(not(windows))]
mod handle_impls {
    use super::*;
    use crate::{AsHandle, BorrowedHandle, OwnedHandle};

    impl From<OwnedHandle> for OwnedSocket {
        fn from(handle: OwnedHandle) -> Self {
            Self(handle.into_raw())
        }
    }

    impl From<OwnedSocket> for OwnedHandle {
        fn from(socket: OwnedSocket) -> Self {
            // SAFETY: the socket is an open descriptor whose ownership moves.
            unsafe { Self::from_raw(socket.into_raw()) }
        }
    }

    impl<'a> From<BorrowedHandle<'a>> for BorrowedSocket<'a> {
        fn from(handle: BorrowedHandle<'a>) -> Self {
            Self(handle.as_raw(), PhantomData)
        }
    }

    impl<'a> From<BorrowedSocket<'a>> for BorrowedHandle<'a> {
        fn from(socket: BorrowedSocket<'a>) -> Self {
            // SAFETY: the descriptor stays open for 'a.
            unsafe { Self::borrow_raw(socket.0) }
        }
    }

    impl AsHandle for OwnedSocket {
        fn as_handle(&self) -> BorrowedHandle<'_> {
            self.as_socket().into()
        }
    }

    impl AsHandle for BorrowedSocket<'_> {
        fn as_handle(&self) -> BorrowedHandle<'_> {
            (*self).into()
        }
    }
}

// Conversions with std's own types. fullrust is not `cfg(unix)` but has
// `std::os::fd` like Linux.
#[cfg(all(feature = "std", any(unix, target_os = "fullrust", target_os = "wasi")))]
mod std_impls {
    use std::net::{TcpListener, TcpStream, UdpSocket};
    use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, IntoRawFd, OwnedFd};

    use super::*;

    impl From<OwnedFd> for OwnedSocket {
        fn from(fd: OwnedFd) -> Self {
            Self(fd.into_raw_fd())
        }
    }

    impl From<OwnedSocket> for OwnedFd {
        fn from(socket: OwnedSocket) -> Self {
            // SAFETY: the socket is an open descriptor whose ownership moves.
            unsafe { Self::from_raw_fd(socket.into_raw()) }
        }
    }

    impl<'a> From<BorrowedFd<'a>> for BorrowedSocket<'a> {
        fn from(fd: BorrowedFd<'a>) -> Self {
            Self(fd.as_raw_fd(), PhantomData)
        }
    }

    impl<'a> From<BorrowedSocket<'a>> for BorrowedFd<'a> {
        fn from(socket: BorrowedSocket<'a>) -> Self {
            // SAFETY: the descriptor stays open for 'a.
            unsafe { Self::borrow_raw(socket.0) }
        }
    }

    impl AsFd for OwnedSocket {
        fn as_fd(&self) -> BorrowedFd<'_> {
            self.as_socket().into()
        }
    }

    impl AsFd for BorrowedSocket<'_> {
        fn as_fd(&self) -> BorrowedFd<'_> {
            (*self).into()
        }
    }

    macro_rules! std_socket {
        ($($ty:ty),*) => {$(
            impl From<$ty> for OwnedSocket {
                fn from(socket: $ty) -> Self {
                    OwnedFd::from(socket).into()
                }
            }

            impl From<OwnedSocket> for $ty {
                fn from(socket: OwnedSocket) -> Self {
                    OwnedFd::from(socket).into()
                }
            }
        )*};
    }
    std_socket!(TcpStream, TcpListener, UdpSocket);
}

#[cfg(all(feature = "std", windows))]
mod std_impls {
    use std::net::{TcpListener, TcpStream, UdpSocket};
    use std::os::windows::io as stdio;
    use std::os::windows::io::{AsRawSocket, FromRawSocket, IntoRawSocket};

    use super::*;

    impl From<stdio::OwnedSocket> for OwnedSocket {
        fn from(socket: stdio::OwnedSocket) -> Self {
            Self(socket.into_raw_socket() as RawSocket)
        }
    }

    impl From<OwnedSocket> for stdio::OwnedSocket {
        fn from(socket: OwnedSocket) -> Self {
            // SAFETY: the socket is open and its ownership moves.
            unsafe { Self::from_raw_socket(socket.into_raw() as stdio::RawSocket) }
        }
    }

    impl<'a> From<stdio::BorrowedSocket<'a>> for BorrowedSocket<'a> {
        fn from(socket: stdio::BorrowedSocket<'a>) -> Self {
            Self(socket.as_raw_socket() as RawSocket, PhantomData)
        }
    }

    impl<'a> From<BorrowedSocket<'a>> for stdio::BorrowedSocket<'a> {
        fn from(socket: BorrowedSocket<'a>) -> Self {
            // SAFETY: the socket stays open for 'a.
            unsafe { Self::borrow_raw(socket.0 as stdio::RawSocket) }
        }
    }

    impl stdio::AsSocket for OwnedSocket {
        fn as_socket(&self) -> stdio::BorrowedSocket<'_> {
            AsSocket::as_socket(self).into()
        }
    }

    impl stdio::AsSocket for BorrowedSocket<'_> {
        fn as_socket(&self) -> stdio::BorrowedSocket<'_> {
            (*self).into()
        }
    }

    macro_rules! std_socket {
        ($($ty:ty),*) => {$(
            impl From<$ty> for OwnedSocket {
                fn from(socket: $ty) -> Self {
                    stdio::OwnedSocket::from(socket).into()
                }
            }

            impl From<OwnedSocket> for $ty {
                fn from(socket: OwnedSocket) -> Self {
                    stdio::OwnedSocket::from(socket).into()
                }
            }
        )*};
    }
    std_socket!(TcpStream, TcpListener, UdpSocket);
}

// ---------------------------------------------------------------------------
// Addresses
// ---------------------------------------------------------------------------

/// The size of `sun_path` on the most generous system.
const UNIX_BUF: usize = 108;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum UnixKind {
    Unnamed,
    Path,
    #[allow(dead_code)] // only made where the system has abstract names
    Abstract,
}

/// The address of a Unix-domain socket: a path in the filesystem, or no name
/// at all (a socket that was never bound, or one of a pair).
///
/// Linux has a third kind, names that are not in the filesystem: see
/// `linux::abstract_addr`.
///
/// The system limits the length of the path: at most 107 bytes on Linux and
/// Windows, 103 on macOS. A relative path is often the way to stay below it.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct UnixAddr {
    kind: UnixKind,
    len: u8,
    // Zero beyond `len`, so that the derived comparisons hold.
    bytes: [u8; UNIX_BUF],
}

impl UnixAddr {
    /// The address of the socket bound, or to bind, at `path`.
    ///
    /// Fails with `InvalidInput` if the path is empty, contains a NUL or is
    /// longer than the system allows. On Windows the path is UTF-8, as
    /// everywhere in oscall.
    pub fn new<P: AsPath + ?Sized>(path: &P) -> Result<Self> {
        let path = path.as_path_bytes();
        // The system wants room for a terminating NUL.
        if path.is_empty() || path.len() >= sys::net::UNIX_PATH_MAX || path.contains(&0) {
            return Err(ErrorKind::InvalidInput.into());
        }
        Ok(Self::from_parts(UnixKind::Path, path))
    }

    /// The address of a socket that has no name.
    ///
    /// It is what the system reports for an unbound socket; it cannot be
    /// bound or connected to.
    pub const fn unnamed() -> Self {
        Self {
            kind: UnixKind::Unnamed,
            len: 0,
            bytes: [0; UNIX_BUF],
        }
    }

    fn from_parts(kind: UnixKind, name: &[u8]) -> Self {
        let mut bytes = [0; UNIX_BUF];
        bytes[..name.len()].copy_from_slice(name);
        Self {
            kind,
            len: name.len() as u8,
            bytes,
        }
    }

    /// The path, if this is the address of a socket bound to one.
    pub fn path_bytes(&self) -> Option<&[u8]> {
        match self.kind {
            UnixKind::Path => Some(&self.bytes[..self.len as usize]),
            _ => None,
        }
    }

    /// Whether this is the address of a socket with no name.
    pub fn is_unnamed(&self) -> bool {
        self.kind == UnixKind::Unnamed
    }
}

impl fmt::Debug for UnixAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = &self.bytes[..self.len as usize];
        match self.kind {
            UnixKind::Unnamed => f.write_str("(unnamed)"),
            UnixKind::Path => write!(f, "\"{}\" (path)", name.escape_ascii()),
            UnixKind::Abstract => write!(f, "\"{}\" (abstract)", name.escape_ascii()),
        }
    }
}

/// The address of a socket of any family.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Address {
    /// An IPv4 or IPv6 address and a port.
    Ip(SocketAddr),
    /// A Unix-domain address.
    Unix(UnixAddr),
}

impl Address {
    /// The Internet address, if it is one.
    pub fn as_ip(&self) -> Option<SocketAddr> {
        match self {
            Self::Ip(addr) => Some(*addr),
            _ => None,
        }
    }

    /// The Unix-domain address, if it is one.
    pub fn as_unix(&self) -> Option<&UnixAddr> {
        match self {
            Self::Unix(addr) => Some(addr),
            _ => None,
        }
    }

    /// The family of socket this address is for.
    pub fn family(&self) -> Family {
        match self {
            Self::Ip(SocketAddr::V4(_)) => Family::Ipv4,
            Self::Ip(SocketAddr::V6(_)) => Family::Ipv6,
            Self::Unix(_) => Family::Unix,
        }
    }
}

impl From<SocketAddr> for Address {
    fn from(addr: SocketAddr) -> Self {
        Self::Ip(addr)
    }
}

impl From<SocketAddrV4> for Address {
    fn from(addr: SocketAddrV4) -> Self {
        Self::Ip(addr.into())
    }
}

impl From<SocketAddrV6> for Address {
    fn from(addr: SocketAddrV6) -> Self {
        Self::Ip(addr.into())
    }
}

impl From<UnixAddr> for Address {
    fn from(addr: UnixAddr) -> Self {
        Self::Unix(addr)
    }
}

/// What a call reports when the system gave no address.
const NO_ADDRESS: Address = Address::Unix(UnixAddr::unnamed());

/// A socket address in the system's own layout (`sockaddr_storage`, cut to
/// what the three families need), and its length.
///
/// The three families have the same layout on every system, apart from the
/// first two bytes: a 16-bit family, or on macOS a length byte and an 8-bit
/// family. The backends say which, and the value of each family.
#[repr(C, align(8))]
pub(crate) struct RawAddr {
    bytes: [u8; RawAddr::CAPACITY],
    len: u32,
}

const SIZE_V4: usize = 16;
const SIZE_V6: usize = 28;

#[allow(dead_code)] // the WebAssembly backends never look inside
impl RawAddr {
    pub(crate) const CAPACITY: usize = 128;

    /// Where the length is, for the calls that are given a pointer to it.
    #[allow(dead_code)] // io_uring alone
    pub(crate) const LEN_OFFSET: usize = core::mem::offset_of!(Self, len);

    /// An empty buffer for the system to fill, then [`set_len`](Self::set_len).
    pub(crate) const fn new() -> Self {
        Self {
            bytes: [0; Self::CAPACITY],
            len: 0,
        }
    }

    /// The address: `len()` initialized bytes, aligned for any `sockaddr`.
    pub(crate) const fn as_ptr(&self) -> *const u8 {
        self.bytes.as_ptr()
    }

    /// Room for `CAPACITY` bytes, aligned for any `sockaddr`.
    pub(crate) const fn as_mut_ptr(&mut self) -> *mut u8 {
        self.bytes.as_mut_ptr()
    }

    pub(crate) const fn len(&self) -> u32 {
        self.len
    }

    /// The address, as the system wrote it.
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes[..self.len as usize]
    }

    /// The family of the address the system wrote, a system value; 0 if it
    /// wrote none.
    pub(crate) fn family(&self) -> u16 {
        if self.len < 2 {
            0
        } else if sys::net::SOCKADDR_LEN_BYTE {
            self.bytes[1] as u16
        } else {
            u16::from_ne_bytes([self.bytes[0], self.bytes[1]])
        }
    }

    /// Records the length the system returned. It may be more than it wrote
    /// (a truncated address): the excess is ignored.
    pub(crate) fn set_len(&mut self, len: usize) {
        self.len = len.min(Self::CAPACITY) as u32;
    }

    /// Makes this the unspecified address of `family`, a system value: all
    /// zeros, the address of a socket that is not bound. `false` if the
    /// family is not one of the three.
    pub(crate) fn set_unspecified(&mut self, family: u16) -> bool {
        let len = match family {
            sys::net::AF_INET => SIZE_V4,
            sys::net::AF_INET6 => SIZE_V6,
            sys::net::AF_UNIX => 2,
            _ => return false,
        };
        self.bytes = [0; Self::CAPACITY];
        if sys::net::SOCKADDR_LEN_BYTE {
            self.bytes[0] = len as u8;
            self.bytes[1] = family as u8;
        } else {
            self.bytes[..2].copy_from_slice(&family.to_ne_bytes());
        }
        self.len = len as u32;
        true
    }

    pub(crate) fn encode(addr: &Address) -> Result<Self> {
        let mut raw = Self::new();
        let b = &mut raw.bytes;
        let (family, len) = match addr {
            Address::Ip(SocketAddr::V4(a)) => {
                b[2..4].copy_from_slice(&a.port().to_be_bytes());
                b[4..8].copy_from_slice(&a.ip().octets());
                (sys::net::AF_INET, SIZE_V4)
            }
            Address::Ip(SocketAddr::V6(a)) => {
                b[2..4].copy_from_slice(&a.port().to_be_bytes());
                // Like std, the flow information is passed through as the
                // system stores it.
                b[4..8].copy_from_slice(&a.flowinfo().to_ne_bytes());
                b[8..24].copy_from_slice(&a.ip().octets());
                b[24..28].copy_from_slice(&a.scope_id().to_ne_bytes());
                (sys::net::AF_INET6, SIZE_V6)
            }
            Address::Unix(a) => {
                let name = &a.bytes[..a.len as usize];
                let len = match a.kind {
                    UnixKind::Unnamed => return Err(ErrorKind::InvalidInput.into()),
                    UnixKind::Path => {
                        b[2..2 + name.len()].copy_from_slice(name);
                        // With the terminating NUL.
                        2 + name.len() + 1
                    }
                    UnixKind::Abstract => {
                        // A leading NUL, and no terminator: the length alone
                        // delimits the name.
                        b[3..3 + name.len()].copy_from_slice(name);
                        3 + name.len()
                    }
                };
                (sys::net::AF_UNIX, len)
            }
        };
        if sys::net::SOCKADDR_LEN_BYTE {
            b[0] = len as u8;
            b[1] = family as u8;
        } else {
            b[..2].copy_from_slice(&family.to_ne_bytes());
        }
        raw.len = len as u32;
        Ok(raw)
    }

    /// `None` if the system wrote no address, or one of another family.
    pub(crate) fn decode(&self) -> Option<Address> {
        let len = self.len as usize;
        let b = &self.bytes;
        if len < 2 {
            return None;
        }
        let family = if sys::net::SOCKADDR_LEN_BYTE {
            b[1] as u16
        } else {
            u16::from_ne_bytes([b[0], b[1]])
        };
        let port = u16::from_be_bytes([b[2], b[3]]);
        if family == sys::net::AF_INET && len >= SIZE_V4 {
            let ip = Ipv4Addr::new(b[4], b[5], b[6], b[7]);
            Some(SocketAddrV4::new(ip, port).into())
        } else if family == sys::net::AF_INET6 && len >= SIZE_V6 {
            let flowinfo = u32::from_ne_bytes([b[4], b[5], b[6], b[7]]);
            let mut ip = [0; 16];
            ip.copy_from_slice(&b[8..24]);
            let scope_id = u32::from_ne_bytes([b[24], b[25], b[26], b[27]]);
            Some(SocketAddrV6::new(Ipv6Addr::from(ip), port, flowinfo, scope_id).into())
        } else if family == sys::net::AF_UNIX {
            let name = &b[2..len.min(2 + UNIX_BUF)];
            let addr = match name.first() {
                None => UnixAddr::unnamed(),
                Some(0) if sys::net::UNIX_ABSTRACT && name.len() > 1 => {
                    UnixAddr::from_parts(UnixKind::Abstract, &name[1..])
                }
                // macOS and Windows report an unnamed socket as an empty
                // path rather than as a short address.
                Some(0) => UnixAddr::unnamed(),
                Some(_) => {
                    let end = name.iter().position(|&c| c == 0).unwrap_or(name.len());
                    UnixAddr::from_parts(UnixKind::Path, &name[..end])
                }
            };
            Some(addr.into())
        } else {
            None
        }
    }
}

// ---------------------------------------------------------------------------
// Names
// ---------------------------------------------------------------------------

pub mod dns;

/// Which addresses of a name are wanted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum IpVersion {
    /// Those of IPv6 and those of IPv4.
    #[default]
    Any,
    /// Those of IPv4 only.
    V4,
    /// Those of IPv6 only.
    V6,
}

/// Finds the addresses of `host` the way the system is set up to, writes
/// them to `addrs` with `port`, and returns how many were written.
/// Addresses that do not fit in `addrs` are left out: the first ones are
/// the ones to try first.
///
/// The call blocks, for as long as the system's resolver takes: seconds
/// when servers do not answer.
///
/// # What is the same everywhere
///
/// - A `host` that is an address already (`192.0.2.1`, `2001:db8::1`; no
///   interface after a `%`) is returned as it is, and nothing is asked.
/// - Otherwise `host` must be a name in ASCII: labels of letters, digits,
///   `-` and `_`, 63 characters at most each, with dots between them and
///   maybe one at the end, 253 characters in all. Anything else fails with
///   [`InvalidInput`](ErrorKind::InvalidInput) before the system is
///   asked: a name in another script is to be converted to its `xn--`
///   form by the caller, since the systems differ in doing it.
/// - `localhost` is this machine.
/// - A name that does not exist, or has no address of the kind asked for,
///   fails with [`NotFound`](ErrorKind::NotFound). When the resolver could
///   not find out, because nothing answered in time, it fails with
///   [`TimedOut`](ErrorKind::TimedOut).
/// - Each address comes once, whatever kinds of socket it could serve.
///
/// # What differs and could not be hidden
///
/// The resolver is the system's, and *what it consults* is the system's
/// business:
///
/// - **macOS**: `getaddrinfo`. The system's resolver knows `/etc/hosts`,
///   the name servers of each network interface and of each VPN,
///   multicast DNS (`.local`), and keeps a cache.
/// - **Windows**: `GetAddrInfoW`. The DNS client service knows the
///   `hosts` file, the name servers of each interface, its cache, and
///   falls back on multicast DNS, LLMNR and NetBIOS for short names.
/// - **Linux**: there is no resolver in the system, only in its C
///   library, which oscall does not use. oscall's own reads the `hosts`
///   line of `/etc/nsswitch.conf` (`files dns` without one) and asks
///   the sources it names in their order, with the actions it gives
///   (`[NOTFOUND=return]`, `[!UNAVAIL=return]`...): `files` is
///   `/etc/hosts`; `dns` the name servers of `/etc/resolv.conf`
///   ([`dns::Config`], which says exactly what is done with them), asked
///   every time; `myhostname` the name of the machine (`uname`), which
///   has the addresses of its interfaces but those of the loopback and
///   of a link, or `127.0.0.2` and `::1`, and as `systemd`'s module
///   `_gateway` (the gateways of the default routes), `_outbound` (the
///   addresses the machine sends to them from), `_localdnsstub` and
///   `_localdnsproxy` (`127.0.0.53` and `127.0.0.54`); `resolve` is
///   `systemd-resolved`, asked over varlink on its socket, and not
///   available where the socket is not. The other sources (multicast DNS,
///   LDAP, the machines of `systemd-machined`...) are taken as not
///   installed, as a C library takes a module it cannot load. The first
///   source that has the name gives all the addresses: none are merged.
///   `localhost` and the names under it are this machine whatever the
///   sources say: what `/etc/hosts` gives them, or the loopback.
///
/// *The order* of the addresses is the one RFC 6724 gives: by what the
/// machine can reach, and from which of its addresses, and prefers. The
/// system resolvers of macOS and Windows sort what they return that way;
/// on Linux oscall does it, as [`dns::sort`] says (a host with no IPv6
/// connectivity gets the IPv4 addresses first).
///
/// When the resolver could not find out for another reason than time, the
/// error is the system's: see [`dns`] for Linux.
///
/// Fails with [`Unsupported`](ErrorKind::Unsupported) on WebAssembly for
/// anything but an address.
pub fn resolve(
    host: &str,
    port: u16,
    version: IpVersion,
    addrs: &mut [SocketAddr],
) -> Result<usize> {
    if let Some(count) = dns::literal(host, port, version, addrs)? {
        return Ok(count);
    }
    if !dns::is_name(host) {
        return Err(ErrorKind::InvalidInput.into());
    }
    sys::resolve::resolve(host, port, version, addrs)
}

/// As [`resolve`], returning every address in a `Vec`.
#[cfg(feature = "alloc")]
pub fn resolve_vec(
    host: &str,
    port: u16,
    version: IpVersion,
) -> Result<alloc::vec::Vec<SocketAddr>> {
    /// More addresses than any name has.
    const MAX: usize = 4096;

    let mut addrs = alloc::vec::Vec::new();
    let mut size = 32;
    loop {
        addrs
            .try_reserve_exact(size - addrs.len())
            .map_err(|_| ErrorKind::OutOfMemory)?;
        addrs.resize(size, SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
        let count = resolve(host, port, version, &mut addrs)?;
        // A list that was filled may have been cut: ask again, with room.
        if count < size || size >= MAX {
            addrs.truncate(count);
            return Ok(addrs);
        }
        size *= 4;
    }
}

/// Finds the name of the machine at `addr` the way the system is set up
/// to, writes it to `buf` without a last dot, and returns it.
///
/// The name is what whoever is in charge of the address says it is:
/// nothing guarantees that it leads back to the address
/// ([`resolve`] it to check).
///
/// The same everywhere: an address with no name fails with
/// [`NotFound`](ErrorKind::NotFound), as does one whose name is not a
/// host name as [`resolve`] takes them; a `buf` too small for the name
/// fails with [`BufferTooSmall`](ErrorKind::BufferTooSmall), and 253
/// bytes hold any.
///
/// What differs is what [`resolve`] says: who is asked. macOS:
/// `getnameinfo`. Windows: `GetNameInfoW`. Linux: the sources of
/// `/etc/nsswitch.conf` in their order: in `/etc/hosts` the name is the
/// first of the address's line, the name servers are asked for it
/// ([`dns::Config::reverse`]), `systemd-resolved` gives its first that
/// is a host name, and `myhostname` calls the loopback `localhost`, the
/// machine's own addresses by its name and a gateway `_gateway`. For this machine's own addresses the
/// systems do not agree either: `127.0.0.1` is `localhost` where
/// `/etc/hosts` says so, and the name of the computer on Windows.
///
/// Fails with [`Unsupported`](ErrorKind::Unsupported) on WebAssembly.
pub fn reverse(addr: IpAddr, buf: &mut [u8]) -> Result<&str> {
    let len = sys::resolve::reverse(addr, buf)?;
    let name = buf.get(..len).ok_or(ErrorKind::Other)?;
    let name = name.strip_suffix(b".").unwrap_or(name);
    match core::str::from_utf8(name) {
        Ok(name) if dns::is_name(name) => Ok(name),
        _ => Err(ErrorKind::NotFound.into()),
    }
}

/// The longest path of a database of services oscall reads.
const SERVICES_PATH: usize = 1024;

/// Calls `f` with each line of the system's database of services until
/// it says to stop. A line longer than the buffer is left out: none of
/// the file that means something is.
fn services(mut f: impl FnMut(&[u8]) -> bool) -> Result<()> {
    let mut path = [0u8; SERVICES_PATH];
    let len = sys::resolve::services_path(&mut path)?;
    let path = path.get(..len).ok_or(ErrorKind::Other)?;
    let file = match crate::fs::open(path, &crate::fs::OpenOptions::new().read(true)) {
        // No file: no service.
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
        file => file?,
    };
    let mut buf = [0u8; 4096];
    let mut filled = 0;
    // Inside a line that did not fit: what is read belongs to it until
    // its end.
    let mut skipping = false;
    loop {
        let read = match crate::io::read(&file, &mut buf[filled..]) {
            Ok(read) => read,
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        if read == 0 {
            // The last line may have no end.
            if filled != 0 && !skipping {
                f(&buf[..filled]);
            }
            return Ok(());
        }
        filled += read;
        let mut start = 0;
        while let Some(len) = buf[start..filled].iter().position(|&byte| byte == b'\n') {
            let line = &buf[start..start + len];
            // Windows ends its lines with `\r\n`.
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if !skipping && !f(line) {
                return Ok(());
            }
            skipping = false;
            start += len + 1;
        }
        buf.copy_within(start..filled, 0);
        filled -= start;
        if filled == buf.len() {
            skipping = true;
            filled = 0;
        }
    }
}

/// The name of `protocol` in a database of services; `None` for any.
fn service_protocol(protocol: Protocol) -> Result<Option<&'static [u8]>> {
    match protocol {
        Protocol::Default => Ok(None),
        Protocol::Tcp => Ok(Some(b"tcp")),
        Protocol::Udp => Ok(Some(b"udp")),
        _ => Err(ErrorKind::InvalidInput.into()),
    }
}

/// The port of the service `name` (`http`, `imaps`...) for `protocol`, as
/// the system's database of services has it: the first line whose name
/// or one of whose other names is `name`, without regard to case (as
/// RFC 6335 has service names), and whose protocol is `protocol`, or any
/// for [`Protocol::Default`].
///
/// The database is the same file everywhere, read by oscall the same
/// way, so that a name means the same port on every system that has the
/// same file:
///
/// - **Linux**: `/etc/services`, unless the `services` line of
///   `/etc/nsswitch.conf` does not name `files` (the other sources of
///   services, `db`, `sss`..., are taken as not installed).
/// - **macOS**: `/etc/services`. Its `getservbyname` reads the same file,
///   but returns a structure that is the C library's, shared by the
///   threads of the process.
/// - **Windows**: `drivers\etc\services` in the system directory
///   (`GetSystemDirectoryW`), the file Winsock's `getservbyname` reads
///   unless the registry sends it elsewhere (`DataBasePath`), which is
///   not followed.
///
/// Fails with [`NotFound`](ErrorKind::NotFound) when no line has the
/// name, or there is no file; with
/// [`InvalidInput`](ErrorKind::InvalidInput) for an empty `name`, one
/// with spaces or `#`, and a protocol that is neither TCP nor UDP; with
/// the system's error when the file cannot be read; and with
/// [`Unsupported`](ErrorKind::Unsupported) on WebAssembly.
pub fn service_port(name: &str, protocol: Protocol) -> Result<u16> {
    let wanted = service_protocol(protocol)?;
    let name = name.as_bytes();
    if name.is_empty()
        || name
            .iter()
            .any(|&byte| byte.is_ascii_whitespace() || byte == b'#')
    {
        return Err(ErrorKind::InvalidInput.into());
    }
    let mut found = None;
    services(|line| {
        if let Some((first, port, protocol, mut aliases)) = dns::conf::services_line(line)
            && wanted.is_none_or(|wanted| protocol.eq_ignore_ascii_case(wanted))
            && (first.eq_ignore_ascii_case(name)
                || aliases.any(|alias| alias.eq_ignore_ascii_case(name)))
        {
            found = Some(port);
        }
        found.is_none()
    })?;
    found.ok_or_else(|| ErrorKind::NotFound.into())
}

/// The name of the service on `port` for `protocol` (any for
/// [`Protocol::Default`]), as the system's database of services has it:
/// the first name of the first line with that port and protocol, written
/// to `buf`. See [`service_port`] for the database, and for the errors;
/// a `buf` too small for the name fails with
/// [`BufferTooSmall`](ErrorKind::BufferTooSmall).
pub fn service_name(port: u16, protocol: Protocol, buf: &mut [u8]) -> Result<&str> {
    let wanted = service_protocol(protocol)?;
    let mut found: Option<Result<usize>> = None;
    services(|line| {
        if let Some((name, known, protocol, _)) = dns::conf::services_line(line)
            && known == port
            && wanted.is_none_or(|wanted| protocol.eq_ignore_ascii_case(wanted))
            && core::str::from_utf8(name).is_ok()
        {
            found = Some(match buf.get_mut(..name.len()) {
                Some(slot) => {
                    slot.copy_from_slice(name);
                    Ok(name.len())
                }
                None => Err(ErrorKind::BufferTooSmall.into()),
            });
        }
        found.is_none()
    })?;
    let len = found.ok_or(ErrorKind::NotFound)??;
    core::str::from_utf8(&buf[..len]).map_err(|_| ErrorKind::Other.into())
}

// ---------------------------------------------------------------------------
// Creation
// ---------------------------------------------------------------------------

/// The address family of a socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Family {
    /// IPv4 (`AF_INET`).
    Ipv4,
    /// IPv6 (`AF_INET6`).
    Ipv6,
    /// Unix-domain (`AF_UNIX`): sockets named by a path, local to the
    /// machine. On Windows (10 version 1803 and later) only [`Type::Stream`]
    /// exists in this family.
    Unix,
}

/// The type of a socket: how data travels over it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Type {
    /// A reliable stream of bytes over a connection (`SOCK_STREAM`): TCP.
    Stream,
    /// Separate messages, with no connection and no guarantee
    /// (`SOCK_DGRAM`): UDP.
    Datagram,
    /// Direct access to the network protocol (`SOCK_RAW`). Every system
    /// reserves it to privileged processes.
    Raw,
    /// Separate messages over a connection, reliable and in order
    /// (`SOCK_SEQPACKET`): what a stream is, without losing where each
    /// send ends.
    ///
    /// Only Linux has it for [`Family::Unix`]: macOS and Windows fail with
    /// `Unsupported`. No system has it for the Internet families with the
    /// protocols of [`Protocol`].
    SeqPacket,
}

/// The protocol of a socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Protocol {
    /// The protocol the family has for the type: TCP for a stream, UDP for
    /// datagrams. The only choice for Unix-domain sockets.
    Default,
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
    /// ICMP, for [`Family::Ipv4`] and [`Type::Raw`] (Linux and macOS also
    /// allow [`Type::Datagram`], for echo requests without privileges).
    Icmpv4,
    /// ICMPv6, likewise for [`Family::Ipv6`].
    Icmpv6,
}

impl Protocol {
    /// The protocol's number, assigned by IANA and thus the same on every
    /// system.
    #[allow(dead_code)] // not on WebAssembly
    pub(crate) const fn number(self) -> i32 {
        match self {
            Self::Default => 0,
            Self::Icmpv4 => 1,
            Self::Tcp => 6,
            Self::Udp => 17,
            Self::Icmpv6 => 58,
        }
    }
}

/// Creates a socket (`socket`, `WSASocketW`).
///
/// The socket is in blocking mode and is not inherited by child processes.
/// On Windows it is created for overlapped I/O, like every socket there
/// unless asked otherwise, and the first call initializes Winsock for the
/// process (`WSAStartup`, never undone).
///
/// A family, type or protocol the system does not have fails with
/// `Unsupported`; so does every call on WebAssembly.
pub fn socket(family: Family, ty: Type, protocol: Protocol) -> Result<OwnedSocket> {
    sys::net::socket(family, ty, protocol).map(OwnedSocket)
}

/// Gives the socket its local address (`bind`).
///
/// For an Internet address, port 0 lets the system choose a port:
/// [`local_addr`] tells which. For a Unix-domain path, the call creates the
/// socket file, which must not exist (`AddrInUse`) and is not removed when
/// the socket is closed.
pub fn bind<S: AsSocket + ?Sized>(socket: &S, addr: &Address) -> Result<()> {
    sys::net::bind(raw(socket), &RawAddr::encode(addr)?)
}

/// Starts accepting connections on a bound stream socket (`listen`).
///
/// `backlog` is a hint of how many connections may wait to be accepted; the
/// system bounds it.
pub fn listen<S: AsSocket + ?Sized>(socket: &S, backlog: u32) -> Result<()> {
    sys::net::listen(raw(socket), backlog.min(i32::MAX as u32) as i32)
}

/// Takes the next connection waiting on a listening socket, and returns it
/// with the address of the peer (`accept4`, `accept`).
///
/// The new socket is in blocking mode, whatever the mode of the listener,
/// and is not inherited by child processes (on macOS and Windows that is set
/// right after the call, not atomically).
///
/// The address is [`UnixAddr::unnamed`] when the system has none to report,
/// which is always the case on WASI.
pub fn accept<S: AsSocket + ?Sized>(socket: &S) -> Result<(OwnedSocket, Address)> {
    let mut addr = RawAddr::new();
    let new = OwnedSocket(sys::net::accept(raw(socket), &mut addr)?);
    Ok((new, addr.decode().unwrap_or(NO_ADDRESS)))
}

/// Connects the socket to `addr` (`connect`).
///
/// On a datagram socket this only sets the default destination of [`send`]
/// and filters what [`recv`] receives.
///
/// On a non-blocking socket a connection that cannot be made at once fails
/// with `InProgress` and goes on in the background: wait for the socket to be
/// writable, then read its outcome with [`take_error`].
pub fn connect<S: AsSocket + ?Sized>(socket: &S, addr: &Address) -> Result<()> {
    sys::net::connect(raw(socket), &RawAddr::encode(addr)?)
}

// ---------------------------------------------------------------------------
// Data
// ---------------------------------------------------------------------------

flags! {
    /// How [`send`] and [`send_to`] send.
    pub struct SendFlags: u32 {
        /// Send out-of-band data (`MSG_OOB`): TCP's urgent data.
        const OUT_OF_BAND = 1;
        /// Send to a host on a directly connected network only, without
        /// looking at the routing table (`MSG_DONTROUTE`).
        const DONT_ROUTE = 2;
    }
}

flags! {
    /// How [`recv`] and [`recv_from`] receive.
    pub struct RecvFlags: u32 {
        /// Leave the data in the socket: the next call returns it again
        /// (`MSG_PEEK`).
        const PEEK = 1;
        /// Receive out-of-band data (`MSG_OOB`).
        const OUT_OF_BAND = 2;
        /// On a stream, wait until the buffer is full, the connection ends
        /// or an error occurs (`MSG_WAITALL`). The call can still return
        /// less.
        const WAIT_ALL = 4;
    }
}

/// `MSG_DONTWAIT`, a flag Windows does not have (see [`unix`]).
#[allow(dead_code)]
const DONT_WAIT: u32 = 0x100;

/// Sends data on a connected socket, and returns how many bytes were taken
/// (`sendto`, `send`, `sock_send`). A stream may take fewer than `buf`
/// holds; a datagram is sent whole or not at all.
///
/// If the peer closed the connection the call fails with `BrokenPipe` or
/// `ConnectionReset`; no signal is raised.
///
/// WASI has no flags to send with: any flag fails with `Unsupported` there.
pub fn send<S: AsSocket + ?Sized>(socket: &S, buf: &[u8], flags: SendFlags) -> Result<usize> {
    sys::net::send(raw(socket), buf, flags, None)
}

/// Sends a datagram to `addr` (`sendto`).
///
/// Fails with `Unsupported` on WASI.
pub fn send_to<S: AsSocket + ?Sized>(
    socket: &S,
    buf: &[u8],
    addr: &Address,
    flags: SendFlags,
) -> Result<usize> {
    sys::net::send(raw(socket), buf, flags, Some(&RawAddr::encode(addr)?))
}

/// Receives data, and returns how many bytes were written to `buf`
/// (`recvfrom`, `recv`, `sock_recv`; `recvmsg` on macOS, to close the
/// handles a peer may have sent with the data).
///
/// On a stream, 0 means the peer closed its side of the connection (or `buf`
/// is empty). A datagram is received whole: if it is longer than `buf`, the
/// rest is lost and the call returns the length of `buf`.
///
/// WASI cannot receive out-of-band data: that flag fails with `Unsupported`
/// there.
pub fn recv<S: AsSocket + ?Sized>(socket: &S, buf: &mut [u8], flags: RecvFlags) -> Result<usize> {
    sys::net::recv(raw(socket), buf, flags, None)
}

/// Receives data like [`recv`], and also returns the address it came from
/// (`recvfrom`).
///
/// The address is [`UnixAddr::unnamed`] when the system has none to report:
/// on a connected stream socket, or for a datagram from a Unix-domain socket
/// that is not bound.
///
/// Fails with `Unsupported` on WASI.
pub fn recv_from<S: AsSocket + ?Sized>(
    socket: &S,
    buf: &mut [u8],
    flags: RecvFlags,
) -> Result<(usize, Address)> {
    let mut addr = RawAddr::new();
    let n = sys::net::recv(raw(socket), buf, flags, Some(&mut addr))?;
    Ok((n, addr.decode().unwrap_or(NO_ADDRESS)))
}

/// The most buffers one vectored call takes (`IOV_MAX`, `UIO_MAXIOV`).
const MAX_BUFFERS: usize = 1024;

fn check_buffers(count: usize) -> Result<()> {
    if count > MAX_BUFFERS {
        return Err(ErrorKind::InvalidInput.into());
    }
    Ok(())
}

/// What [`recv_vectored`] and [`recv_from_vectored`] received.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Received {
    /// How many bytes were written to the buffers.
    pub len: usize,
    /// Whether the datagram was longer than the buffers, and its end lost.
    /// Always `false` on a stream, where what did not fit stays to be read.
    ///
    /// Linux and macOS say so in the flags of the message (`MSG_TRUNC`),
    /// Windows by failing with `WSAEMSGSIZE` after it filled the buffers,
    /// WASI in `roflags`.
    pub truncated: bool,
}

/// Sends the content of several buffers, in order, as [`send`] would send
/// their concatenation: one datagram, or the next bytes of a stream
/// (`sendmsg`, `WSASend`, `sock_send`). Returns how many bytes were taken.
///
/// At most 1024 buffers: more fail with `InvalidInput`, on every system. No
/// buffer at all is an empty message. See [`send`] for the rest, including
/// what WASI lacks.
pub fn send_vectored<S: AsSocket + ?Sized>(
    socket: &S,
    bufs: &[IoSlice<'_>],
    flags: SendFlags,
) -> Result<usize> {
    check_buffers(bufs.len())?;
    sys::net::send_vectored(raw(socket), bufs, flags, None)
}

/// Sends the content of several buffers as one datagram to `addr`
/// (`sendmsg`, `WSASendTo`): the vectored form of [`send_to`].
///
/// At most 1024 buffers, as for [`send_vectored`]. Fails with `Unsupported`
/// on WASI.
pub fn send_to_vectored<S: AsSocket + ?Sized>(
    socket: &S,
    bufs: &[IoSlice<'_>],
    addr: &Address,
    flags: SendFlags,
) -> Result<usize> {
    check_buffers(bufs.len())?;
    sys::net::send_vectored(raw(socket), bufs, flags, Some(&RawAddr::encode(addr)?))
}

/// Receives data into several buffers, filling each one before using the
/// next (`recvmsg`, `WSARecv`, `sock_recv`): the vectored form of [`recv`].
///
/// Unlike [`recv`], it tells whether a datagram was cut for being longer
/// than the buffers: see [`Received`].
///
/// At most 1024 buffers: more fail with `InvalidInput`, on every system.
/// With no room at all (no buffer, or empty ones) a datagram is taken and
/// lost whole, and reported as truncated unless it was empty; but macOS
/// does not wait for one then, and returns at once with nothing if none
/// has arrived yet.
///
/// See [`recv`] for the rest, including what WASI lacks.
pub fn recv_vectored<S: AsSocket + ?Sized>(
    socket: &S,
    bufs: &mut [IoSliceMut<'_>],
    flags: RecvFlags,
) -> Result<Received> {
    check_buffers(bufs.len())?;
    let (len, truncated) = sys::net::recv_vectored(raw(socket), bufs, flags, None)?;
    Ok(Received { len, truncated })
}

/// Receives data into several buffers like [`recv_vectored`], and also
/// returns the address it came from (`recvmsg`, `WSARecvFrom`): the vectored
/// form of [`recv_from`], with the same meaning of the address.
///
/// Fails with `Unsupported` on WASI.
pub fn recv_from_vectored<S: AsSocket + ?Sized>(
    socket: &S,
    bufs: &mut [IoSliceMut<'_>],
    flags: RecvFlags,
) -> Result<(Received, Address)> {
    check_buffers(bufs.len())?;
    let mut addr = RawAddr::new();
    let (len, truncated) = sys::net::recv_vectored(raw(socket), bufs, flags, Some(&mut addr))?;
    let received = Received { len, truncated };
    Ok((received, addr.decode().unwrap_or(NO_ADDRESS)))
}

/// Which half of a connection [`shutdown`] closes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Shutdown {
    /// No more data will be received.
    Read,
    /// No more data will be sent: the peer reads the end of the stream once
    /// it has read what was sent before.
    Write,
    /// Both.
    Both,
}

/// Closes one or both halves of a connection, while keeping the socket
/// (`shutdown`).
///
/// Sending after the write half was shut down fails with `BrokenPipe`.
pub fn shutdown<S: AsSocket + ?Sized>(socket: &S, how: Shutdown) -> Result<()> {
    sys::net::shutdown(raw(socket), how)
}

/// The address the socket is bound to (`getsockname`).
///
/// A socket that is not bound has the unspecified address of its family:
/// `0.0.0.0:0`, `[::]:0` or [`UnixAddr::unnamed`]. (Windows reports an error
/// instead; oscall then asks for the socket's family, `SO_PROTOCOL_INFOW`.)
///
/// A socket of a family oscall has no address type for fails with
/// `Unsupported`, as does every socket on WASI.
pub fn local_addr<S: AsSocket + ?Sized>(socket: &S) -> Result<Address> {
    let mut addr = RawAddr::new();
    sys::net::local_addr(raw(socket), &mut addr)?;
    addr.decode().ok_or(ErrorKind::Unsupported.into())
}

/// The address of the peer the socket is connected to (`getpeername`).
///
/// Fails with `NotConnected` if there is none, and with `Unsupported` as
/// [`local_addr`] does.
pub fn peer_addr<S: AsSocket + ?Sized>(socket: &S) -> Result<Address> {
    let mut addr = RawAddr::new();
    sys::net::peer_addr(raw(socket), &mut addr)?;
    addr.decode().ok_or(ErrorKind::Unsupported.into())
}

/// Puts the socket in non-blocking mode, or back in blocking mode
/// (`ioctl(FIONBIO)`, `ioctlsocket`, `fd_fdstat_set_flags`).
///
/// In non-blocking mode a call that would have to wait fails with
/// `WouldBlock` instead ([`connect`]: `InProgress`).
pub fn set_nonblocking<S: AsSocket + ?Sized>(socket: &S, nonblocking: bool) -> Result<()> {
    sys::net::set_nonblocking(raw(socket), nonblocking)
}

// ---------------------------------------------------------------------------
// Options
// ---------------------------------------------------------------------------

/// The options that are one integer, named portably for the backends.
#[derive(Clone, Copy)]
#[allow(dead_code)] // WebAssembly has none of them
pub(crate) enum Opt {
    ReuseAddr,
    KeepAlive,
    Broadcast,
    SendBuffer,
    RecvBuffer,
    Error,
    NoDelay,
    KeepAliveIdle,
    KeepAliveInterval,
    KeepAliveCount,
    Ttl,
    MulticastTtlV4,
    MulticastLoopV4,
    HopLimit,
    MulticastHopsV6,
    MulticastLoopV6,
    OnlyV6,
}

/// The two directions of a socket, for its timeouts.
#[derive(Clone, Copy)]
#[allow(dead_code)] // WebAssembly has no timeouts
pub(crate) enum Direction {
    Send,
    Recv,
}

fn set_bool<S: AsSocket + ?Sized>(socket: &S, opt: Opt, value: bool) -> Result<()> {
    sys::net::set_opt(raw(socket), opt, value as i32)
}

fn get_bool<S: AsSocket + ?Sized>(socket: &S, opt: Opt) -> Result<bool> {
    Ok(sys::net::get_opt(raw(socket), opt)? != 0)
}

fn set_uint<S: AsSocket + ?Sized>(socket: &S, opt: Opt, value: u32) -> Result<()> {
    let value = i32::try_from(value).map_err(|_| ErrorKind::InvalidInput)?;
    sys::net::set_opt(raw(socket), opt, value)
}

fn get_uint<S: AsSocket + ?Sized>(socket: &S, opt: Opt) -> Result<u32> {
    Ok(sys::net::get_opt(raw(socket), opt)?.max(0) as u32)
}

/// Lets the socket bind to a local address that is still held by
/// connections of a previous socket: what a server sets to restart at once
/// (`SO_REUSEADDR`). Set it before [`bind`].
///
/// It does not let two sockets listen on the same address and port. Windows'
/// own `SO_REUSEADDR` would, so oscall does not use it there: Windows allows
/// rebinding by default, and this option is mapped to the absence of
/// `SO_EXCLUSIVEADDRUSE`. The option therefore reads `true` on a new socket
/// on Windows and `false` elsewhere.
///
/// What it means for datagram sockets bound to the same multicast address
/// depends on the system.
pub fn set_reuse_addr<S: AsSocket + ?Sized>(socket: &S, reuse: bool) -> Result<()> {
    set_bool(socket, Opt::ReuseAddr, reuse)
}

/// Whether [`set_reuse_addr`] is in effect.
pub fn reuse_addr<S: AsSocket + ?Sized>(socket: &S) -> Result<bool> {
    get_bool(socket, Opt::ReuseAddr)
}

/// Sends small segments at once instead of gathering them (`TCP_NODELAY`:
/// turns off Nagle's algorithm). For TCP sockets.
pub fn set_nodelay<S: AsSocket + ?Sized>(socket: &S, nodelay: bool) -> Result<()> {
    set_bool(socket, Opt::NoDelay, nodelay)
}

/// Whether [`set_nodelay`] is in effect.
pub fn nodelay<S: AsSocket + ?Sized>(socket: &S) -> Result<bool> {
    get_bool(socket, Opt::NoDelay)
}

/// Probes an idle connection to notice that the peer is gone
/// (`SO_KEEPALIVE`). The delays are the system's defaults (two hours of
/// silence before the first probe, usually), unless set with
/// [`set_keepalive_idle`], [`set_keepalive_interval`] and
/// [`set_keepalive_count`].
pub fn set_keepalive<S: AsSocket + ?Sized>(socket: &S, keepalive: bool) -> Result<()> {
    set_bool(socket, Opt::KeepAlive, keepalive)
}

/// Whether [`set_keepalive`] is in effect.
pub fn keepalive<S: AsSocket + ?Sized>(socket: &S) -> Result<bool> {
    get_bool(socket, Opt::KeepAlive)
}

/// A duration in whole seconds, rounded up, as the options that count in
/// seconds take it.
fn whole_seconds(time: Duration) -> u32 {
    let up = time.subsec_nanos() != 0;
    time.as_secs()
        .saturating_add(up as u64)
        .min(i32::MAX as u64) as u32
}

fn set_seconds<S: AsSocket + ?Sized>(socket: &S, opt: Opt, time: Duration) -> Result<()> {
    if time.is_zero() {
        return Err(ErrorKind::InvalidInput.into());
    }
    sys::net::set_opt(raw(socket), opt, whole_seconds(time) as i32)
}

/// Sets how long a TCP connection stays silent before [keep-alive](set_keepalive)
/// probes start (`TCP_KEEPIDLE`; `TCP_KEEPALIVE` on macOS).
///
/// It only matters once [`set_keepalive`] is on. The time is in whole
/// seconds: a fraction is rounded up, zero fails with `InvalidInput`, and
/// the system refuses what is beyond its range (32767 seconds on Linux).
///
/// On Windows this needs Windows 10 version 1709.
pub fn set_keepalive_idle<S: AsSocket + ?Sized>(socket: &S, time: Duration) -> Result<()> {
    set_seconds(socket, Opt::KeepAliveIdle, time)
}

/// The value set by [`set_keepalive_idle`], or the system's default.
pub fn keepalive_idle<S: AsSocket + ?Sized>(socket: &S) -> Result<Duration> {
    Ok(Duration::from_secs(
        get_uint(socket, Opt::KeepAliveIdle)? as u64
    ))
}

/// Sets the time between two keep-alive probes that got no answer
/// (`TCP_KEEPINTVL`), in whole seconds like [`set_keepalive_idle`], with the
/// same limits.
pub fn set_keepalive_interval<S: AsSocket + ?Sized>(socket: &S, time: Duration) -> Result<()> {
    set_seconds(socket, Opt::KeepAliveInterval, time)
}

/// The value set by [`set_keepalive_interval`], or the system's default.
pub fn keepalive_interval<S: AsSocket + ?Sized>(socket: &S) -> Result<Duration> {
    Ok(Duration::from_secs(
        get_uint(socket, Opt::KeepAliveInterval)? as u64,
    ))
}

/// Sets how many keep-alive probes go unanswered before the connection is
/// given up (`TCP_KEEPCNT`): the next call on the socket then fails with
/// `TimedOut`.
///
/// Zero fails with `InvalidInput`; the system refuses what is beyond its
/// range (127 on Linux, 255 on Windows). On Windows this needs Windows 10
/// version 1703.
pub fn set_keepalive_count<S: AsSocket + ?Sized>(socket: &S, count: u32) -> Result<()> {
    if count == 0 {
        return Err(ErrorKind::InvalidInput.into());
    }
    set_uint(socket, Opt::KeepAliveCount, count)
}

/// The value set by [`set_keepalive_count`], or the system's default.
pub fn keepalive_count<S: AsSocket + ?Sized>(socket: &S) -> Result<u32> {
    get_uint(socket, Opt::KeepAliveCount)
}

/// Allows a datagram socket to send to a broadcast address
/// (`SO_BROADCAST`).
pub fn set_broadcast<S: AsSocket + ?Sized>(socket: &S, broadcast: bool) -> Result<()> {
    set_bool(socket, Opt::Broadcast, broadcast)
}

/// Whether [`set_broadcast`] is in effect.
pub fn broadcast<S: AsSocket + ?Sized>(socket: &S) -> Result<bool> {
    get_bool(socket, Opt::Broadcast)
}

/// Sets what closing the socket does with data not sent yet (`SO_LINGER`).
///
/// `None`, the default, closes in the background. `Some(time)` makes closing
/// wait until the data is sent, for at most `time`; with a zero `time` the
/// connection is reset instead and the data discarded.
///
/// The time is in whole seconds: a fraction is rounded up, and a time beyond
/// what the system can hold (65535 seconds on Windows) is cut to that.
pub fn set_linger<S: AsSocket + ?Sized>(socket: &S, linger: Option<Duration>) -> Result<()> {
    let seconds = linger.map(whole_seconds);
    sys::net::set_linger(raw(socket), seconds)
}

/// The value set by [`set_linger`].
pub fn linger<S: AsSocket + ?Sized>(socket: &S) -> Result<Option<Duration>> {
    Ok(sys::net::linger(raw(socket))?.map(|seconds| Duration::from_secs(seconds as u64)))
}

/// Asks for a send buffer of `size` bytes (`SO_SNDBUF`).
///
/// The system bounds the size and may grant more than asked: Linux doubles
/// it to account for its own bookkeeping.
pub fn set_send_buffer_size<S: AsSocket + ?Sized>(socket: &S, size: usize) -> Result<()> {
    sys::net::set_opt(
        raw(socket),
        Opt::SendBuffer,
        size.min(i32::MAX as usize) as i32,
    )
}

/// The size of the send buffer, as the system reports it.
pub fn send_buffer_size<S: AsSocket + ?Sized>(socket: &S) -> Result<usize> {
    Ok(get_uint(socket, Opt::SendBuffer)? as usize)
}

/// Asks for a receive buffer of `size` bytes (`SO_RCVBUF`), with the same
/// reservations as [`set_send_buffer_size`].
pub fn set_recv_buffer_size<S: AsSocket + ?Sized>(socket: &S, size: usize) -> Result<()> {
    sys::net::set_opt(
        raw(socket),
        Opt::RecvBuffer,
        size.min(i32::MAX as usize) as i32,
    )
}

/// The size of the receive buffer, as the system reports it.
pub fn recv_buffer_size<S: AsSocket + ?Sized>(socket: &S) -> Result<usize> {
    Ok(get_uint(socket, Opt::RecvBuffer)? as usize)
}

fn set_timeout<S: AsSocket + ?Sized>(
    socket: &S,
    direction: Direction,
    timeout: Option<Duration>,
) -> Result<()> {
    // To the system a zero timeout means none: refuse it rather than turn
    // "do not wait" into "wait forever".
    if timeout == Some(Duration::ZERO) {
        return Err(ErrorKind::InvalidInput.into());
    }
    sys::net::set_timeout(raw(socket), direction, timeout)
}

/// Bounds the time a blocking [`send`] may wait (`SO_SNDTIMEO`). `None`, the
/// default, is no bound; a zero duration fails with `InvalidInput`.
///
/// When the time runs out the call fails with `WouldBlock` on Linux and
/// macOS and with `TimedOut` on Windows. The resolution is the microsecond,
/// or the millisecond on Windows; the duration is rounded up to it.
pub fn set_send_timeout<S: AsSocket + ?Sized>(socket: &S, timeout: Option<Duration>) -> Result<()> {
    set_timeout(socket, Direction::Send, timeout)
}

/// The value set by [`set_send_timeout`].
pub fn send_timeout<S: AsSocket + ?Sized>(socket: &S) -> Result<Option<Duration>> {
    sys::net::timeout(raw(socket), Direction::Send)
}

/// Bounds the time a blocking [`recv`] or [`accept`] may wait
/// (`SO_RCVTIMEO`), like [`set_send_timeout`] does for sending.
pub fn set_recv_timeout<S: AsSocket + ?Sized>(socket: &S, timeout: Option<Duration>) -> Result<()> {
    set_timeout(socket, Direction::Recv, timeout)
}

/// The value set by [`set_recv_timeout`].
pub fn recv_timeout<S: AsSocket + ?Sized>(socket: &S) -> Result<Option<Duration>> {
    sys::net::timeout(raw(socket), Direction::Recv)
}

/// Sets the time-to-live of the IPv4 packets the socket sends (`IP_TTL`):
/// the number of routers they may cross, from 1 to 255.
pub fn set_ttl<S: AsSocket + ?Sized>(socket: &S, ttl: u32) -> Result<()> {
    set_uint(socket, Opt::Ttl, ttl)
}

/// The value set by [`set_ttl`], or the system's default.
pub fn ttl<S: AsSocket + ?Sized>(socket: &S) -> Result<u32> {
    get_uint(socket, Opt::Ttl)
}

/// Sets the hop limit of the IPv6 packets the socket sends
/// (`IPV6_UNICAST_HOPS`): IPv6's time-to-live.
pub fn set_hop_limit<S: AsSocket + ?Sized>(socket: &S, hops: u32) -> Result<()> {
    set_uint(socket, Opt::HopLimit, hops)
}

/// The value set by [`set_hop_limit`], or the system's default. macOS does
/// not tell its default: until a limit is set, the result there is 0.
pub fn hop_limit<S: AsSocket + ?Sized>(socket: &S) -> Result<u32> {
    get_uint(socket, Opt::HopLimit)
}

/// Restricts an IPv6 socket to IPv6 (`IPV6_V6ONLY`). When off, the socket
/// also carries IPv4, with peers shown as IPv4-mapped addresses
/// (`::ffff:a.b.c.d`). Set it before [`bind`].
///
/// The default is the system's: on for Windows, off for macOS, configurable
/// (and usually off) on Linux. Set it to rely on it.
pub fn set_only_v6<S: AsSocket + ?Sized>(socket: &S, only_v6: bool) -> Result<()> {
    set_bool(socket, Opt::OnlyV6, only_v6)
}

/// Whether the IPv6 socket is restricted to IPv6: see [`set_only_v6`].
pub fn only_v6<S: AsSocket + ?Sized>(socket: &S) -> Result<bool> {
    get_bool(socket, Opt::OnlyV6)
}

/// Joins an IPv4 multicast group (`IP_ADD_MEMBERSHIP`): the socket receives
/// the datagrams sent to `group` that arrive on the interface whose address
/// is `interface`. `Ipv4Addr::UNSPECIFIED` lets the system choose the
/// interface.
pub fn join_multicast_v4<S: AsSocket + ?Sized>(
    socket: &S,
    group: Ipv4Addr,
    interface: Ipv4Addr,
) -> Result<()> {
    sys::net::membership_v4(raw(socket), true, group.octets(), interface.octets())
}

/// Leaves a group joined with [`join_multicast_v4`], given the same
/// arguments (`IP_DROP_MEMBERSHIP`).
pub fn leave_multicast_v4<S: AsSocket + ?Sized>(
    socket: &S,
    group: Ipv4Addr,
    interface: Ipv4Addr,
) -> Result<()> {
    sys::net::membership_v4(raw(socket), false, group.octets(), interface.octets())
}

/// Sets whether the IPv4 multicast datagrams the socket sends are also
/// delivered to this host's own members of the group (`IP_MULTICAST_LOOP`;
/// on by default).
///
/// On Windows the option applies to the receiving socket rather than to the
/// sending one.
pub fn set_multicast_loop_v4<S: AsSocket + ?Sized>(socket: &S, enabled: bool) -> Result<()> {
    set_bool(socket, Opt::MulticastLoopV4, enabled)
}

/// Whether [`set_multicast_loop_v4`] is in effect.
pub fn multicast_loop_v4<S: AsSocket + ?Sized>(socket: &S) -> Result<bool> {
    get_bool(socket, Opt::MulticastLoopV4)
}

/// Sets the time-to-live of the IPv4 multicast datagrams the socket sends
/// (`IP_MULTICAST_TTL`; 1 by default: the local network only).
pub fn set_multicast_ttl_v4<S: AsSocket + ?Sized>(socket: &S, ttl: u32) -> Result<()> {
    set_uint(socket, Opt::MulticastTtlV4, ttl)
}

/// The value set by [`set_multicast_ttl_v4`].
pub fn multicast_ttl_v4<S: AsSocket + ?Sized>(socket: &S) -> Result<u32> {
    get_uint(socket, Opt::MulticastTtlV4)
}

/// Joins an IPv6 multicast group (`IPV6_ADD_MEMBERSHIP`, `IPV6_JOIN_GROUP`)
/// on the interface of index `interface`; 0 lets the system choose it.
pub fn join_multicast_v6<S: AsSocket + ?Sized>(
    socket: &S,
    group: Ipv6Addr,
    interface: u32,
) -> Result<()> {
    sys::net::membership_v6(raw(socket), true, group.octets(), interface)
}

/// Leaves a group joined with [`join_multicast_v6`], given the same
/// arguments (`IPV6_DROP_MEMBERSHIP`, `IPV6_LEAVE_GROUP`).
pub fn leave_multicast_v6<S: AsSocket + ?Sized>(
    socket: &S,
    group: Ipv6Addr,
    interface: u32,
) -> Result<()> {
    sys::net::membership_v6(raw(socket), false, group.octets(), interface)
}

/// The IPv6 counterpart of [`set_multicast_loop_v4`]
/// (`IPV6_MULTICAST_LOOP`).
pub fn set_multicast_loop_v6<S: AsSocket + ?Sized>(socket: &S, enabled: bool) -> Result<()> {
    set_bool(socket, Opt::MulticastLoopV6, enabled)
}

/// Whether [`set_multicast_loop_v6`] is in effect.
pub fn multicast_loop_v6<S: AsSocket + ?Sized>(socket: &S) -> Result<bool> {
    get_bool(socket, Opt::MulticastLoopV6)
}

/// Sets the hop limit of the IPv6 multicast datagrams the socket sends
/// (`IPV6_MULTICAST_HOPS`; 1 by default).
pub fn set_multicast_hops_v6<S: AsSocket + ?Sized>(socket: &S, hops: u32) -> Result<()> {
    set_uint(socket, Opt::MulticastHopsV6, hops)
}

/// The value set by [`set_multicast_hops_v6`].
pub fn multicast_hops_v6<S: AsSocket + ?Sized>(socket: &S) -> Result<u32> {
    get_uint(socket, Opt::MulticastHopsV6)
}

/// Makes an Internet socket send through the interface of index `index`,
/// whatever the routing table says; 0 lets the routing table choose again
/// (`SO_BINDTOIFINDEX` on Linux; `IP_BOUND_IF` or `IPV6_BOUND_IF` on macOS;
/// `IP_UNICAST_IF` or `IPV6_UNICAST_IF` on Windows).
///
/// This is how a host with several interfaces chooses the one a connection
/// or a datagram leaves from. What it does beyond that differs:
///
/// - On Linux the socket is bound to the device: it also receives only
///   what arrives on that interface. Going back to 0, or to another
///   interface, needs the `CAP_NET_RAW` privilege (`PermissionDenied`).
/// - On macOS the socket is scoped to the interface, for what it sends and
///   for the addresses it can reach.
/// - On Windows only the unicast packets sent are affected: the socket
///   receives from every interface.
///
/// An index that names no interface is refused by macOS, and by Windows
/// for an IPv6 socket. Linux takes any number, and the socket then has no
/// interface to send through; so does Windows for an IPv4 socket. Take the
/// index from [`interfaces`].
///
/// Linux and macOS can tell which interface a socket is bound to
/// (`unix::bound_interface`); Windows cannot: reading `IP_UNICAST_IF`
/// back does not give the index that was set.
///
/// The socket must be an IPv4 or IPv6 one: another family fails with
/// `InvalidInput` on macOS and Windows, which ask the socket for its family
/// first (`getsockname`). Fails with `Unsupported` on WebAssembly.
pub fn bind_interface<S: AsSocket + ?Sized>(socket: &S, index: u32) -> Result<()> {
    if index > i32::MAX as u32 {
        return Err(ErrorKind::InvalidInput.into());
    }
    sys::net::bind_interface(raw(socket), index)
}

/// Returns the error pending on the socket, and clears it (`SO_ERROR`).
///
/// This is how the outcome of a non-blocking [`connect`] is read once the
/// socket is writable: `None` means it succeeded.
pub fn take_error<S: AsSocket + ?Sized>(socket: &S) -> Result<Option<Error>> {
    let code = sys::net::get_opt(raw(socket), Opt::Error)?;
    Ok((code != 0).then(|| Error::from_raw_os_error(code)))
}

/// The type the socket was created with (`SO_TYPE`; on WASI,
/// `fd_fdstat_get`).
///
/// Fails with `Unsupported` for a type [`Type`] does not have.
pub fn socket_type<S: AsSocket + ?Sized>(socket: &S) -> Result<Type> {
    sys::net::socket_type(raw(socket))
}

// ---------------------------------------------------------------------------
// Interfaces
// ---------------------------------------------------------------------------

flags! {
    /// The state of a network [`Interface`].
    pub struct InterfaceFlags: u32 {
        /// The interface is up: it can carry packets (`IFF_UP`; on
        /// Windows, an operational status of `IfOperStatusUp`).
        const UP = 1;
        /// The interface is a loopback: what is sent to it comes back to
        /// this host (`IFF_LOOPBACK`, `IF_TYPE_SOFTWARE_LOOPBACK`).
        const LOOPBACK = 2;
    }
}

/// What a backend calls with each interface: its index, its name, whether it
/// is up and whether it is a loopback.
pub(crate) type InterfaceVisitor<'a> = dyn FnMut(u32, &[u8], bool, bool) + 'a;

/// What a backend calls with each address: the index of its interface, the
/// address and the length of its prefix.
pub(crate) type AddrVisitor<'a> = dyn FnMut(u32, IpAddr, u8) + 'a;

/// A network interface of the system, as [`interfaces`] reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Interface<'a> {
    index: u32,
    name: &'a [u8],
    flags: InterfaceFlags,
}

impl<'a> Interface<'a> {
    /// The index of the interface: the number that names it to
    /// [`join_multicast_v6`], to [`bind_interface`] and as the scope of a
    /// link-local [`SocketAddrV6`]. It is never 0, and stays the same for
    /// as long as the interface exists.
    pub fn index(&self) -> u32 {
        self.index
    }

    /// The name of the interface, if it is UTF-8, which it is in practice:
    /// see [`name_bytes`](Self::name_bytes).
    pub fn name(&self) -> Option<&'a str> {
        core::str::from_utf8(self.name).ok()
    }

    /// The name of the interface.
    ///
    /// On Linux and macOS it is the short name the system's tools use
    /// (`lo`, `eth0`, `en0`), which on Linux can be any bytes. On Windows
    /// it is the name shown to users (`Ethernet`, `Wi-Fi`,
    /// `Loopback Pseudo-Interface 1`), converted to UTF-8; users can
    /// change it.
    pub fn name_bytes(&self) -> &'a [u8] {
        self.name
    }

    /// The state of the interface.
    pub fn flags(&self) -> InterfaceFlags {
        self.flags
    }

    /// Whether the interface is up ([`InterfaceFlags::UP`]).
    pub fn is_up(&self) -> bool {
        self.flags.contains(InterfaceFlags::UP)
    }

    /// Whether the interface is a loopback ([`InterfaceFlags::LOOPBACK`]).
    pub fn is_loopback(&self) -> bool {
        self.flags.contains(InterfaceFlags::LOOPBACK)
    }
}

/// An address of a network interface, as [`interface_addrs`] reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct InterfaceAddr {
    interface: u32,
    addr: IpAddr,
    prefix_len: u8,
}

impl InterfaceAddr {
    /// The [index](Interface::index) of the interface that has the address.
    pub fn interface(&self) -> u32 {
        self.interface
    }

    /// The address.
    pub fn addr(&self) -> IpAddr {
        self.addr
    }

    /// The length of the network prefix, in bits: how much of the address
    /// names the network the interface is on (24 for a netmask of
    /// `255.255.255.0`).
    pub fn prefix_len(&self) -> u8 {
        self.prefix_len
    }
}

/// Calls `f` with each network interface of the system, in the system's
/// order.
///
/// Nothing is allocated by oscall: the interfaces are visited as the system
/// lists them. Those that are down are listed too. The addresses are
/// another list: [`interface_addrs`].
///
/// - Linux has no system call for this: oscall asks over a `NETLINK_ROUTE`
///   socket (an `RTM_GETLINK` dump), which it opens and closes. If the
///   configuration changes while the kernel lists it, the call fails with
///   `Interrupted` after `f` saw what may be an inconsistent list: call
///   again.
/// - macOS: `getifaddrs`, which allocates the list in the C library.
/// - Windows: `GetAdaptersAddresses`, into 32 KiB of stack; a machine with
///   more adapters than fit needs the `alloc` feature, without which the
///   call fails (`ERROR_BUFFER_OVERFLOW`).
///
/// Fails with `Unsupported` on WebAssembly.
pub fn interfaces<F: FnMut(&Interface<'_>)>(mut f: F) -> Result<()> {
    sys::net::interfaces(&mut |index, name, up, loopback| {
        let mut flags = InterfaceFlags::empty();
        if up {
            flags |= InterfaceFlags::UP;
        }
        if loopback {
            flags |= InterfaceFlags::LOOPBACK;
        }
        f(&Interface { index, name, flags });
    })
}

/// Calls `f` with each IPv4 and IPv6 address of each network interface, in
/// the system's order: an `RTM_GETADDR` dump on Linux, and otherwise as
/// [`interfaces`], with the same reservations.
///
/// The address of an interface is the one this host has on it, also on a
/// point-to-point link. An IPv6 link-local address is reported without its
/// scope: the scope is [`InterfaceAddr::interface`].
///
/// Every address the system holds is listed, whatever its state: also
/// those of interfaces that are down, and IPv6 addresses that are not
/// usable yet or any more (tentative, deprecated).
///
/// Fails with `Unsupported` on WebAssembly.
pub fn interface_addrs<F: FnMut(&InterfaceAddr)>(mut f: F) -> Result<()> {
    sys::net::interface_addrs(&mut |interface, addr, prefix_len| {
        f(&InterfaceAddr {
            interface,
            addr,
            prefix_len,
        });
    })
}

// ---------------------------------------------------------------------------
// Extensions
// ---------------------------------------------------------------------------

/// What Linux and macOS have and Windows has not.
#[cfg(any(target_os = "linux", target_os = "fullrust", target_os = "macos"))]
pub mod unix {
    use super::*;

    /// For [`send`] and [`send_to`]: do not wait, whatever the mode of the
    /// socket, and fail with `WouldBlock` instead (`MSG_DONTWAIT`).
    pub const SEND_DONT_WAIT: SendFlags = SendFlags(DONT_WAIT);

    /// For [`recv`] and [`recv_from`]: do not wait, whatever the mode of the
    /// socket, and fail with `WouldBlock` instead (`MSG_DONTWAIT`).
    pub const RECV_DONT_WAIT: RecvFlags = RecvFlags(DONT_WAIT);

    /// The most handles one message carries (`SCM_MAX_FD` on Linux; macOS
    /// would take one more).
    pub const MAX_HANDLES: usize = 253;

    /// Room for the control data of any message a Unix-domain socket
    /// delivers: `MAX_HANDLES` descriptors need half of it on Linux, and
    /// macOS cannot queue a control message longer than this (`MCLBYTES`).
    const CONTROL_SIZE: usize = 2048;

    /// Control data: `cmsghdr`s, aligned as the system wants them.
    #[repr(C, align(8))]
    struct Control([u8; CONTROL_SIZE]);

    /// The size of `cmsg_len`, which differs between the systems and is
    /// also what control messages are aligned to.
    const LEN: usize = sys::net::CMSG_LEN_BYTES;
    /// The size of `struct cmsghdr`: the length, the level and the type.
    /// It is a multiple of the alignment on every target.
    const HEADER: usize = LEN + 8;

    /// `CMSG_ALIGN`.
    const fn cmsg_align(len: usize) -> usize {
        (len + LEN - 1) & !(LEN - 1)
    }

    fn put_cmsg_len(header: &mut [u8], len: usize) {
        if LEN == size_of::<usize>() {
            header[..LEN].copy_from_slice(&len.to_ne_bytes());
        } else {
            header[..4].copy_from_slice(&(len as u32).to_ne_bytes());
        }
    }

    fn cmsg_len(header: &[u8]) -> usize {
        if LEN == size_of::<usize>() {
            let mut bytes = [0; size_of::<usize>()];
            bytes.copy_from_slice(&header[..LEN]);
            usize::from_ne_bytes(bytes)
        } else {
            u32::from_ne_bytes([header[0], header[1], header[2], header[3]]) as usize
        }
    }

    fn int_at(bytes: &[u8], at: usize) -> i32 {
        i32::from_ne_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
    }

    /// What [`recv_with_handles`] received.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    #[non_exhaustive]
    pub struct ReceivedHandles {
        /// How many bytes were written to the buffers.
        pub len: usize,
        /// Whether the datagram was longer than the buffers, and its end
        /// lost: see [`Received::truncated`].
        pub truncated: bool,
        /// How many handles were received: they are in the first slots.
        pub handles: usize,
        /// Whether the message carried handles that are not among them,
        /// for lack of slots or because the system cut the control data
        /// (`MSG_CTRUNC`). Those handles were closed; none is leaked.
        pub handles_truncated: bool,
    }

    /// Sends the content of `bufs` like [`send_vectored`], and with it the
    /// handles of `handles`: the receiver gets handles of its own to the
    /// same open files, sockets or pipes, as if duplicated across the two
    /// processes (`sendmsg` with an `SCM_RIGHTS` control message).
    ///
    /// The socket must be a Unix-domain one. The handles are only borrowed:
    /// the sender keeps its own, and may close them as soon as the call
    /// returns. Receive them with [`recv_with_handles`]; a receiver that
    /// uses [`recv`] instead gets the data alone, and the handles are
    /// dropped.
    ///
    /// At most [`MAX_HANDLES`] handles (`InvalidInput` beyond). On a stream,
    /// send at least one byte with them: handles attached to no data are
    /// not sent at all on Linux. The handles travel with the first byte of
    /// the data they were sent with.
    pub fn send_with_handles<S: AsSocket + ?Sized>(
        socket: &S,
        bufs: &[IoSlice<'_>],
        handles: &[crate::BorrowedHandle<'_>],
        flags: SendFlags,
    ) -> Result<usize> {
        check_buffers(bufs.len())?;
        if handles.len() > MAX_HANDLES {
            return Err(ErrorKind::InvalidInput.into());
        }
        let mut control = Control([0; CONTROL_SIZE]);
        let mut len = 0;
        if !handles.is_empty() {
            // One message: its header, then the descriptors.
            let data = 4 * handles.len();
            let buf = &mut control.0;
            put_cmsg_len(buf, HEADER + data);
            buf[LEN..LEN + 4].copy_from_slice(&sys::net::CMSG_SOL_SOCKET.to_ne_bytes());
            buf[LEN + 4..HEADER].copy_from_slice(&sys::net::SCM_RIGHTS.to_ne_bytes());
            let (slots, _) = buf[HEADER..].as_chunks_mut::<4>();
            for (slot, handle) in slots.iter_mut().zip(handles) {
                *slot = handle.as_raw().to_ne_bytes();
            }
            len = HEADER + cmsg_align(data);
        }
        sys::net::send_control(raw(socket), bufs, flags, &control.0[..len])
    }

    /// Receives data like [`recv_vectored`], and the handles that were sent
    /// with it by [`send_with_handles`] (`recvmsg`).
    ///
    /// The handles are written to the first slots of `handles`, as `Some`;
    /// what a slot held before is dropped, and the other slots are left
    /// alone. They are owned by the caller and, like every handle of
    /// oscall, not inherited by child processes (`MSG_CMSG_CLOEXEC` on
    /// Linux; on macOS the flag is set right after the call, not
    /// atomically).
    ///
    /// **No handle is ever leaked**: if the message carries more handles
    /// than there are slots, the others are closed and
    /// [`handles_truncated`](ReceivedHandles::handles_truncated) says so.
    /// The pidfd of the sender that Linux adds to every message on a
    /// socket with `SO_PASSPIDFD` is closed too.
    /// oscall always gives the system room for the control data of the
    /// largest message, whatever the number of slots, since macOS would
    /// otherwise leave the handles that did not fit open in the process,
    /// out of reach.
    ///
    /// On a stream, one call does not read past the data a set of handles
    /// was sent with, so that sets are not mixed.
    ///
    /// [`RecvFlags::PEEK`] fails with `InvalidInput`: peeking at a message
    /// would create handles on Linux and report meaningless ones on macOS.
    pub fn recv_with_handles<S: AsSocket + ?Sized>(
        socket: &S,
        bufs: &mut [IoSliceMut<'_>],
        handles: &mut [Option<crate::OwnedHandle>],
        flags: RecvFlags,
    ) -> Result<ReceivedHandles> {
        check_buffers(bufs.len())?;
        if flags.contains(RecvFlags::PEEK) {
            return Err(ErrorKind::InvalidInput.into());
        }
        let mut control = Control([0; CONTROL_SIZE]);
        let (len, truncated, control_truncated, control_len) =
            sys::net::recv_control(raw(socket), bufs, flags, &mut control.0)?;
        let mut received = ReceivedHandles {
            len,
            truncated,
            handles: 0,
            handles_truncated: control_truncated,
        };
        let data = &control.0[..control_len.min(CONTROL_SIZE)];
        let mut at = 0;
        while data.len() - at >= HEADER {
            let message = &data[at..];
            let message_len = cmsg_len(message);
            if message_len < HEADER {
                break;
            }
            // A message cut by the system says its full length.
            let end = message_len.min(message.len());
            let is_socket = int_at(message, LEN) == sys::net::CMSG_SOL_SOCKET;
            let kind = int_at(message, LEN + 4);
            if is_socket && Some(kind) == sys::net::SCM_PIDFD {
                // The pidfd of the sender, which Linux 6.5 creates when the
                // socket has `SO_PASSPIDFD`: not a handle that was sent, so
                // it is closed.
                if let Some(fd) = message[HEADER..end].as_chunks::<4>().0.first() {
                    let fd = i32::from_ne_bytes(*fd);
                    if fd >= 0 {
                        // SAFETY: the system just created this descriptor
                        // for the process, and nothing else knows of it.
                        drop(unsafe { crate::OwnedHandle::from_raw(fd) });
                    }
                }
            } else if is_socket && kind == sys::net::SCM_RIGHTS {
                for fd in message[HEADER..end].as_chunks::<4>().0 {
                    let fd = i32::from_ne_bytes(*fd);
                    if fd < 0 {
                        continue;
                    }
                    // SAFETY: the system just created this descriptor for
                    // the process, and nothing else knows of it. Owning it
                    // at once is what closes it on every path below.
                    let handle = unsafe { crate::OwnedHandle::from_raw(fd) };
                    let slot = handles.get_mut(received.handles);
                    match (slot, sys::net::received_handle(fd)) {
                        (Some(slot), Ok(())) => {
                            *slot = Some(handle);
                            received.handles += 1;
                        }
                        _ => received.handles_truncated = true,
                    }
                }
            }
            at = match at.checked_add(cmsg_align(message_len)) {
                Some(next) if next <= data.len() => next,
                _ => break,
            };
        }
        Ok(received)
    }

    /// Who is at the other end of a Unix-domain socket.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    #[non_exhaustive]
    pub struct PeerCred {
        /// The effective user of the peer.
        pub uid: u32,
        /// The effective group of the peer.
        pub gid: u32,
        /// The process of the peer, when the system tells.
        pub pid: Option<u32>,
    }

    /// The credentials of the process that connected the socket, or that
    /// listened on the other end: its user, its group and its process, as
    /// they were when it called [`connect`], [`listen`] or [`pair`]
    /// (`SO_PEERCRED` on Linux; `LOCAL_PEERCRED` and `LOCAL_PEERPID` on
    /// macOS). The system recorded them: the peer cannot forge them.
    ///
    /// The socket must be a connected Unix-domain stream socket: anything
    /// else fails, with `NotConnected` or `InvalidInput`. (Linux also
    /// answers for the datagram sockets of a [`pair`].)
    ///
    /// A handle can be passed to another process, and a process can change
    /// its user after connecting: the credentials say who opened the
    /// connection, not who is writing to it now.
    pub fn peer_cred<S: AsSocket + ?Sized>(socket: &S) -> Result<PeerCred> {
        let (uid, gid, pid) = sys::net::peer_cred(raw(socket))?;
        Ok(PeerCred { uid, gid, pid })
    }

    /// The index of the interface set by [`bind_interface`], or 0 if the
    /// socket is bound to none (`SO_BINDTOIFINDEX`; `IP_BOUND_IF` or
    /// `IPV6_BOUND_IF`).
    pub fn bound_interface<S: AsSocket + ?Sized>(socket: &S) -> Result<u32> {
        sys::net::bound_interface(raw(socket))
    }

    /// Lets several sockets bind the same address and port, if each sets
    /// this before [`bind`] (`SO_REUSEPORT`).
    ///
    /// What the sockets then share differs, and this is why the option is
    /// not portable:
    ///
    /// - On Linux, incoming connections and datagrams are distributed
    ///   between the sockets (by a hash of the peer's address): the way
    ///   several threads or processes share the load of one port. All the
    ///   sockets must belong to the same user.
    /// - On macOS, there is no distribution: which socket gets a
    ///   connection or a unicast datagram is not specified, and in
    ///   practice it is the last one bound. Multicast and broadcast
    ///   datagrams are delivered to each of the sockets.
    ///
    /// On both, [`set_reuse_addr`] is what several datagram sockets set to
    /// receive the same multicast group on one port.
    pub fn set_reuse_port<S: AsSocket + ?Sized>(socket: &S, reuse: bool) -> Result<()> {
        sys::net::set_ext_opt(raw(socket), sys::net::ExtOpt::ReusePort, reuse as i32)
    }

    /// Whether [`set_reuse_port`] is in effect.
    pub fn reuse_port<S: AsSocket + ?Sized>(socket: &S) -> Result<bool> {
        Ok(sys::net::get_ext_opt(raw(socket), sys::net::ExtOpt::ReusePort)? != 0)
    }

    /// Creates two Unix-domain sockets connected to each other
    /// (`socketpair`). Neither has a name.
    ///
    /// `ty` is [`Type::Stream`] or [`Type::Datagram`], or on Linux
    /// [`Type::SeqPacket`]. Like every socket of oscall, they are not
    /// inherited by child processes.
    pub fn pair(ty: Type) -> Result<(OwnedSocket, OwnedSocket)> {
        let (a, b) = sys::net::pair(ty)?;
        Ok((OwnedSocket(a), OwnedSocket(b)))
    }

    /// Sets the option `name` of `level` to the bytes of `value`, as the
    /// system's `setsockopt` takes them: for the options oscall has no
    /// function for.
    ///
    /// The levels, the names and what each value is (most often a C
    /// `int`, in the byte order of the machine) differ between systems,
    /// and on Linux between architectures for a few: take them from the
    /// system's headers. `SOL_SOCKET` is 1 on Linux and `0xffff` on macOS.
    ///
    /// ```
    /// # #[cfg(any(target_os = "linux", target_os = "fullrust"))] {
    /// use core::ffi::c_int;
    /// use oscall::net::{self, Family, Protocol, Type, unix};
    ///
    /// // `SOL_SOCKET` and `SO_KEEPALIVE` on Linux (`<asm-generic/socket.h>`).
    /// const SOL_SOCKET: c_int = 1;
    /// const SO_KEEPALIVE: c_int = 9;
    ///
    /// let socket = net::socket(Family::Ipv4, Type::Stream, Protocol::Default)?;
    /// // SAFETY: the option takes an `int`.
    /// unsafe { unix::setsockopt(&socket, SOL_SOCKET, SO_KEEPALIVE, &1i32.to_ne_bytes()) }?;
    /// let mut on = [0; 4];
    /// // SAFETY: the option yields an `int`.
    /// let len = unsafe { unix::getsockopt(&socket, SOL_SOCKET, SO_KEEPALIVE, &mut on) }?;
    /// assert_eq!((len, i32::from_ne_bytes(on)), (4, 1));
    /// # }
    /// # Ok::<(), oscall::Error>(())
    /// ```
    ///
    /// `setsockopt`, the system call on Linux, the function of `libSystem`
    /// on macOS.
    ///
    /// # Safety
    ///
    /// `value` must be what the option takes. Some options hold pointers
    /// to other memory (Linux's `SO_ATTACH_FILTER` and its
    /// `struct sock_fprog`, for one), which must then be valid for what the
    /// system does with them; and some change the socket behind what
    /// oscall knows of it (its non-blocking mode, its `SO_LINGER`): that
    /// is the caller's to keep sound.
    ///
    /// # Errors
    ///
    /// What the system reports: `ENOPROTOOPT` for an option it does not
    /// know at that level, `EINVAL` for a value it refuses or of the wrong
    /// size; [`ErrorKind::InvalidInput`] for a value of 4 GiB or more.
    pub unsafe fn setsockopt<S: AsSocket + ?Sized>(
        socket: &S,
        level: i32,
        name: i32,
        value: &[u8],
    ) -> Result<()> {
        let len = u32::try_from(value.len()).map_err(|_| ErrorKind::InvalidInput)?;
        // SAFETY: the caller's contract; `len` bytes are readable at
        // `value`.
        unsafe { sys::net::setsockopt_raw(raw(socket), level, name, value.as_ptr(), len) }
    }

    /// Reads the option `name` of `level` into `value`, and returns how
    /// many bytes the system wrote there: the size of what the option
    /// holds, or less when `value` is shorter, the value then cut. See
    /// [`setsockopt`] for what levels, names and values are.
    ///
    /// `getsockopt`, the system call on Linux, the function of `libSystem`
    /// on macOS.
    ///
    /// # Safety
    ///
    /// The option must be one that only writes `value`: a few read it
    /// first, as a request, and some of those find pointers in it (the
    /// tables of Linux's netfilter), which must then be valid for what the
    /// system does with them.
    ///
    /// # Errors
    ///
    /// As [`setsockopt`]. Some options fail with `EINVAL` when `value` is
    /// shorter than what they hold, instead of cutting it.
    pub unsafe fn getsockopt<S: AsSocket + ?Sized>(
        socket: &S,
        level: i32,
        name: i32,
        value: &mut [u8],
    ) -> Result<usize> {
        let len = u32::try_from(value.len()).map_err(|_| ErrorKind::InvalidInput)?;
        // SAFETY: the caller's contract; `len` bytes are writable at
        // `value`.
        unsafe { sys::net::getsockopt_raw(raw(socket), level, name, value.as_mut_ptr(), len) }
    }
}

/// What only Linux has.
#[cfg(any(target_os = "linux", target_os = "fullrust"))]
pub mod linux {
    use super::*;

    /// The Unix-domain address with the abstract name `name`: a name that is
    /// not in the filesystem, and disappears with the last socket bound to
    /// it.
    ///
    /// The name is any bytes, at most 107 of them (`InvalidInput` beyond).
    pub fn abstract_addr(name: &[u8]) -> Result<UnixAddr> {
        // The name follows a NUL in `sun_path`.
        if name.len() >= sys::net::UNIX_PATH_MAX {
            return Err(ErrorKind::InvalidInput.into());
        }
        Ok(UnixAddr::from_parts(UnixKind::Abstract, name))
    }

    fn set<S: AsSocket + ?Sized>(socket: &S, opt: sys::net::ExtOpt, value: i32) -> Result<()> {
        sys::net::set_ext_opt(raw(socket), opt, value)
    }

    fn get<S: AsSocket + ?Sized>(socket: &S, opt: sys::net::ExtOpt) -> Result<i32> {
        sys::net::get_ext_opt(raw(socket), opt)
    }

    /// Holds back what a TCP socket sends until a full segment is ready, or
    /// until the option is turned off, which sends what is held
    /// (`TCP_CORK`). The kernel does not hold data for more than 200
    /// milliseconds.
    ///
    /// It is for a sender that writes a message in several calls and wants
    /// it in as few packets as possible: cork, write, uncork.
    pub fn set_cork<S: AsSocket + ?Sized>(socket: &S, cork: bool) -> Result<()> {
        set(socket, sys::net::ExtOpt::Cork, cork as i32)
    }

    /// Whether [`set_cork`] is in effect.
    pub fn cork<S: AsSocket + ?Sized>(socket: &S) -> Result<bool> {
        Ok(get(socket, sys::net::ExtOpt::Cork)? != 0)
    }

    /// Makes a TCP socket acknowledge what it receives at once rather than
    /// wait for data to send along (`TCP_QUICKACK`), or with `false` lets
    /// it delay acknowledgements.
    ///
    /// The setting is not permanent: the kernel goes back to its own
    /// judgement as the connection goes on. Set it again after a receive
    /// to keep it.
    pub fn set_quickack<S: AsSocket + ?Sized>(socket: &S, quickack: bool) -> Result<()> {
        set(socket, sys::net::ExtOpt::QuickAck, quickack as i32)
    }

    /// Whether the socket acknowledges at once now: see [`set_quickack`].
    pub fn quickack<S: AsSocket + ?Sized>(socket: &S) -> Result<bool> {
        Ok(get(socket, sys::net::ExtOpt::QuickAck)? != 0)
    }

    /// Lets a listening TCP socket accept connections that carry data in
    /// their first packet (TCP Fast Open, `TCP_FASTOPEN`), with at most
    /// `queue` of them waiting for the end of their handshake; 0 turns it
    /// off. Set it before or after [`listen`].
    ///
    /// The system must allow it for servers (`net.ipv4.tcp_fastopen`),
    /// and clients must ask for it.
    pub fn set_fastopen<S: AsSocket + ?Sized>(socket: &S, queue: u32) -> Result<()> {
        set(
            socket,
            sys::net::ExtOpt::FastOpen,
            queue.min(i32::MAX as u32) as i32,
        )
    }

    /// The value set by [`set_fastopen`].
    pub fn fastopen<S: AsSocket + ?Sized>(socket: &S) -> Result<u32> {
        Ok(get(socket, sys::net::ExtOpt::FastOpen)?.max(0) as u32)
    }

    /// The identifier of the queue of a network device the socket last
    /// received from (`SO_INCOMING_NAPI_ID`, Linux 4.12): what
    /// [`Ring::napi_add_id`](crate::io::linux::Ring::napi_add_id) polls.
    /// 0 when it has received nothing yet, or from a device that has no
    /// such queues, as the loopback interface.
    pub fn napi_id<S: AsSocket + ?Sized>(socket: &S) -> Result<u32> {
        Ok(get(socket, sys::net::ExtOpt::IncomingNapiId)? as u32)
    }

    /// The name servers and the search list of the system, as
    /// `/etc/resolv.conf` has them: what [`resolve`] asks when
    /// `/etc/nsswitch.conf` names `dns` (or there is no such line) and
    /// the sources before it do not know. A file that is missing, or names
    /// no server, gives the server of the machine itself (`127.0.0.1`),
    /// as it does to a C library.
    ///
    /// Then, as in the C libraries, the environment: `LOCALDOMAIN`
    /// replaces the search list with its words (none when it is empty),
    /// and `RES_OPTIONS` is applied after the file's `options`
    /// ([`Config::with_options`](super::dns::Config::with_options)).
    /// The environment is the one the process was *started with*, which
    /// is what the kernel keeps ([`process::vars`](crate::process::vars)
    /// says why): a variable the program sets or removes afterwards does
    /// not count. Both are ignored in a program that runs with privileges
    /// its caller did not have (set-user-ID; `AT_SECURE`), where glibc's
    /// dynamic linker removes them, and where `/proc` cannot tell.
    ///
    /// Fails if the file is there and cannot be read.
    pub fn dns_config() -> Result<super::dns::Config> {
        sys::resolve::config()
    }

    /// The abstract name of `addr`, if it is an abstract address.
    pub fn abstract_name(addr: &UnixAddr) -> Option<&[u8]> {
        match addr.kind {
            UnixKind::Abstract => Some(&addr.bytes[..addr.len as usize]),
            _ => None,
        }
    }
}

/// What only Windows has.
#[cfg(windows)]
pub mod windows {
    use super::*;

    /// Lets the socket bind an address and port that another socket has
    /// bound, if that one set this option too: Windows' own `SO_REUSEADDR`.
    /// Set it before [`bind`].
    ///
    /// This is what several datagram sockets need to receive the same
    /// multicast group on one port, which [`set_reuse_addr`](super::set_reuse_addr)
    /// gives elsewhere and does not give on Windows. It is not for servers:
    /// between two stream sockets bound to the same port, which one gets a
    /// connection is not defined, and a socket of another program that sets
    /// the option can take over the port of one that did.
    ///
    /// It excludes `SO_EXCLUSIVEADDRUSE`, which is what
    /// [`set_reuse_addr(socket, false)`](super::set_reuse_addr) sets: after
    /// one of the two, the other fails with `InvalidInput`.
    pub fn set_reuse_addr<S: AsSocket + ?Sized>(socket: &S, reuse: bool) -> Result<()> {
        sys::net::set_ext_opt(raw(socket), sys::net::ExtOpt::ReuseAddr, reuse as i32)
    }

    /// Whether [`set_reuse_addr`] is in effect.
    pub fn reuse_addr<S: AsSocket + ?Sized>(socket: &S) -> Result<bool> {
        Ok(sys::net::get_ext_opt(raw(socket), sys::net::ExtOpt::ReuseAddr)? != 0)
    }

    /// Makes a datagram socket tell, with each datagram it receives, the
    /// address the datagram was sent to and the interface it came in by
    /// (`IP_PKTINFO`; on an IPv6 socket `IPV6_PKTINFO`, and `IP_PKTINFO`
    /// as well unless it is [IPv6 only](super::set_only_v6), for the
    /// IPv4 datagrams it receives).
    ///
    /// That is control data, which only a receive that takes it sees:
    /// [`PinnedOperation::recv_msg`](crate::io::windows::PinnedOperation::recv_msg)
    /// or `Operation::recv_msg` with `alloc`, and
    /// [`PacketInfo`](crate::io::windows::PacketInfo). The other
    /// receives of `net` drop it.
    pub fn set_packet_info<S: AsSocket + ?Sized>(socket: &S, enabled: bool) -> Result<()> {
        sys::net::set_told(raw(socket), sys::net::Told::PacketInfo, enabled)
    }

    /// Whether [`set_packet_info`] is in effect (for an IPv6 socket, the
    /// IPv6 option).
    pub fn packet_info<S: AsSocket + ?Sized>(socket: &S) -> Result<bool> {
        sys::net::told(raw(socket), sys::net::Told::PacketInfo)
    }

    /// Makes a datagram socket tell, with each datagram it receives, the
    /// byte of the IP header that carries the type of service of IPv4 or
    /// the traffic class of IPv6: the code of differentiated services and
    /// the two bits of ECN (`IP_RECVTOS`; on an IPv6 socket
    /// `IPV6_RECVTCLASS`, and `IP_RECVTOS` as well unless it is IPv6 only).
    ///
    /// As control data, which
    /// [`ControlMessage::tos`](crate::io::windows::ControlMessage::tos) and
    /// [`traffic_class`](crate::io::windows::ControlMessage::traffic_class)
    /// read. They are recent: a version of Windows that does not have
    /// them refuses them.
    pub fn set_recv_tos<S: AsSocket + ?Sized>(socket: &S, enabled: bool) -> Result<()> {
        sys::net::set_told(raw(socket), sys::net::Told::Tos, enabled)
    }

    /// Whether [`set_recv_tos`] is in effect (for an IPv6 socket, the IPv6
    /// option).
    pub fn recv_tos<S: AsSocket + ?Sized>(socket: &S) -> Result<bool> {
        sys::net::told(raw(socket), sys::net::Told::Tos)
    }

    /// Makes a datagram socket tell, with each datagram it receives, its
    /// codepoint of Explicit Congestion Notification (`IP_RECVECN`; on an
    /// IPv6 socket `IPV6_RECVECN`, and `IP_RECVECN` as well unless it is
    /// IPv6 only), which
    /// [`ControlMessage::ecn`](crate::io::windows::ControlMessage::ecn)
    /// reads. A version of Windows that does not have the options (they
    /// came after those of [`set_recv_tos`]) refuses them.
    ///
    /// A send sets the codepoint of a datagram with control data of its
    /// own: [`ControlBuilder::ecn_v4`](crate::io::windows::ControlBuilder::ecn_v4).
    pub fn set_recv_ecn<S: AsSocket + ?Sized>(socket: &S, enabled: bool) -> Result<()> {
        sys::net::set_told(raw(socket), sys::net::Told::Ecn, enabled)
    }

    /// Whether [`set_recv_ecn`] is in effect (for an IPv6 socket, the IPv6
    /// option).
    pub fn recv_ecn<S: AsSocket + ?Sized>(socket: &S) -> Result<bool> {
        sys::net::told(raw(socket), sys::net::Told::Ecn)
    }

    /// Makes a datagram socket tell, with each datagram it receives, the
    /// time to live of IPv4 or the hop limit of IPv6 that the datagram
    /// arrived with (`IP_RECVTTL`; on an IPv6 socket `IPV6_HOPLIMIT`,
    /// which is what Windows calls `IPV6_RECVHOPLIMIT`, and `IP_RECVTTL`
    /// as well unless it is IPv6 only), which
    /// [`ControlMessage::hop_limit`](crate::io::windows::ControlMessage::hop_limit)
    /// reads.
    ///
    /// Microsoft's documentation has `IP_RECVTTL` from Windows 10 on, and
    /// `IPV6_HOPLIMIT` from Vista; a version that does not have them
    /// refuses them, and msquic leaves them off on Windows Server 2022
    /// (build 20348), where a fault of the system loses them.
    pub fn set_recv_hop_limit<S: AsSocket + ?Sized>(socket: &S, enabled: bool) -> Result<()> {
        sys::net::set_told(raw(socket), sys::net::Told::HopLimit, enabled)
    }

    /// Whether [`set_recv_hop_limit`] is in effect (for an IPv6 socket,
    /// the IPv6 option).
    pub fn recv_hop_limit<S: AsSocket + ?Sized>(socket: &S) -> Result<bool> {
        sys::net::told(raw(socket), sys::net::Told::HopLimit)
    }

    /// Makes a datagram socket tell, with each datagram it receives, what
    /// [`set_packet_info`] tells and the scope of the interface besides
    /// (`IP_PKTINFO_EX`; on an IPv6 socket `IPV6_PKTINFO_EX`, and
    /// `IP_PKTINFO_EX` as well unless it is IPv6 only), which
    /// [`ControlMessage::packet_info_ex`](crate::io::windows::ControlMessage::packet_info_ex)
    /// reads.
    ///
    /// The options are in the headers of the Windows SDK (51, "receive
    /// extended packet information") and in no page of Microsoft's
    /// documentation: that the message has the name of the option for its
    /// type, as packet information has, is the headers' layout
    /// (`IN_PKTINFO_EX`, `IN6_PKTINFO_EX`) and not a promise. A version of
    /// Windows that does not have them refuses them. While they are on,
    /// [`set_packet_info`] is refused (`InvalidInput`, measured on the CI
    /// runners): what this tells has the packet information in it.
    pub fn set_packet_info_ex<S: AsSocket + ?Sized>(socket: &S, enabled: bool) -> Result<()> {
        sys::net::set_told(raw(socket), sys::net::Told::PacketInfoEx, enabled)
    }

    /// Whether [`set_packet_info_ex`] is in effect (for an IPv6 socket,
    /// the IPv6 option).
    pub fn packet_info_ex<S: AsSocket + ?Sized>(socket: &S) -> Result<bool> {
        sys::net::told(raw(socket), sys::net::Told::PacketInfoEx)
    }

    /// Makes a datagram socket tell the ICMP errors that come back for
    /// what it sent, the address that sent the error, its type and its
    /// code, as control data (`IP_RECVERR`; on an IPv6 socket
    /// `IPV6_RECVERR`, and `IP_RECVERR` as well unless it is IPv6 only),
    /// which
    /// [`ControlMessage::icmp_error`](crate::io::windows::ControlMessage::icmp_error)
    /// reads.
    ///
    /// The options are in the headers of the Windows SDK (75, "receive
    /// ICMP errors"), and the structure of the message
    /// (`ICMP_ERROR_INFO`) in Microsoft's documentation, from Windows 10
    /// version 2004; the options themselves, and the type of the message
    /// (taken to be the name of the option), are not. A version of
    /// Windows that does not have them refuses them.
    pub fn set_recv_errors<S: AsSocket + ?Sized>(socket: &S, enabled: bool) -> Result<()> {
        sys::net::set_told(raw(socket), sys::net::Told::Errors, enabled)
    }

    /// Whether [`set_recv_errors`] is in effect (for an IPv6 socket, the
    /// IPv6 option).
    pub fn recv_errors<S: AsSocket + ?Sized>(socket: &S) -> Result<bool> {
        sys::net::told(raw(socket), sys::net::Told::Errors)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_round_trip() {
        let v4 = Address::from(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 7), 8080));
        let raw = RawAddr::encode(&v4).unwrap();
        assert_eq!(raw.len(), 16);
        assert_eq!(raw.bytes[2..8], [0x1f, 0x90, 192, 0, 2, 7]);
        assert_eq!(raw.decode(), Some(v4));

        let ip = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        let v6 = Address::from(SocketAddrV6::new(ip, 443, 5, 9));
        let raw = RawAddr::encode(&v6).unwrap();
        assert_eq!(raw.len(), 28);
        assert_eq!(raw.bytes[8..24], ip.octets());
        assert_eq!(raw.decode(), Some(v6));

        let unix = Address::from(UnixAddr::new("some/socket").unwrap());
        let raw = RawAddr::encode(&unix).unwrap();
        assert_eq!(raw.len(), 2 + 11 + 1);
        assert_eq!(raw.decode(), Some(unix));
        assert_eq!(
            unix.as_unix().unwrap().path_bytes(),
            Some(&b"some/socket"[..])
        );

        // No address, and an address with no name.
        assert_eq!(RawAddr::new().decode(), None);
        let mut raw = RawAddr::encode(&unix).unwrap();
        raw.set_len(2);
        assert_eq!(raw.decode(), Some(NO_ADDRESS));
        assert!(RawAddr::encode(&NO_ADDRESS).is_err());

        assert!(UnixAddr::new("").is_err());
        assert!(UnixAddr::new("a\0b").is_err());
        assert!(UnixAddr::new(&[b'a'; 200][..]).is_err());
    }
}
