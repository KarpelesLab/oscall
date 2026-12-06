//! `net` on Windows: Winsock 2 (`ws2_32.dll`).
//!
//! A socket is a `SOCKET` (a `usize`), not a file handle; errors come from
//! `WSAGetLastError`; the library must be started once per process.
//!
//! Constants and layouts are those of `<winsock2.h>`, `<ws2def.h>`,
//! `<ws2ipdef.h>` and `<afunix.h>`.

use core::mem::size_of;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use core::sync::atomic::{AtomicBool, Ordering};
use core::time::Duration;

use crate::io::{IoSlice, IoSliceMut};
use crate::net::{Direction, Family, Opt, Protocol, RawAddr, RecvFlags, SendFlags, Shutdown, Type};
use crate::{Error, ErrorKind, Result};

pub(crate) type RawSocket = usize;

pub(crate) const AF_UNIX: u16 = 1;
pub(crate) const AF_INET: u16 = 2;
pub(crate) const AF_INET6: u16 = 23;
/// `sockaddr` starts with a 16-bit family.
pub(crate) const SOCKADDR_LEN_BYTE: bool = false;
/// The size of `sun_path`.
pub(crate) const UNIX_PATH_MAX: usize = 108;
pub(crate) const UNIX_ABSTRACT: bool = false;

const INVALID_SOCKET: usize = usize::MAX;
const SOCKET_ERROR: i32 = -1;

const SOCK_STREAM: i32 = 1;
const SOCK_DGRAM: i32 = 2;
const SOCK_RAW: i32 = 3;
const SOCK_SEQPACKET: i32 = 5;
const WSA_FLAG_OVERLAPPED: u32 = 0x01;
const WSA_FLAG_NO_HANDLE_INHERIT: u32 = 0x80;
const HANDLE_FLAG_INHERIT: u32 = 1;

const MSG_OOB: i32 = 0x1;
const MSG_PEEK: i32 = 0x2;
const MSG_DONTROUTE: i32 = 0x4;
const MSG_WAITALL: i32 = 0x8;

const FIONBIO: i32 = 0x8004667e_u32 as i32;

const WSAEINVAL: i32 = 10022;
const WSAEWOULDBLOCK: i32 = 10035;
const WSAEINPROGRESS: i32 = 10036;
const WSAEMSGSIZE: i32 = 10040;

const SOL_SOCKET: i32 = 0xffff;
const IPPROTO_IP: i32 = 0;
const IPPROTO_TCP: i32 = 6;
const IPPROTO_IPV6: i32 = 41;

const SO_REUSEADDR: i32 = 0x0004;
const SO_KEEPALIVE: i32 = 0x0008;
const SO_BROADCAST: i32 = 0x0020;
const SO_LINGER: i32 = 0x0080;
/// `~SO_REUSEADDR`.
const SO_EXCLUSIVEADDRUSE: i32 = -5;
const SO_SNDBUF: i32 = 0x1001;
const SO_RCVBUF: i32 = 0x1002;
const SO_SNDTIMEO: i32 = 0x1005;
const SO_RCVTIMEO: i32 = 0x1006;
const SO_ERROR: i32 = 0x1007;
const SO_TYPE: i32 = 0x1008;
const SO_PROTOCOL_INFOW: i32 = 0x2005;

const TCP_NODELAY: i32 = 1;
// Windows 10 version 1709 and later (the count: 1703).
const TCP_KEEPIDLE: i32 = 3;
const TCP_KEEPCNT: i32 = 16;
const TCP_KEEPINTVL: i32 = 17;
const IP_UNICAST_IF: i32 = 31;
const IPV6_UNICAST_IF: i32 = 31;
const IP_TTL: i32 = 4;
const IP_MULTICAST_TTL: i32 = 10;
const IP_MULTICAST_LOOP: i32 = 11;
const IP_ADD_MEMBERSHIP: i32 = 12;
const IP_DROP_MEMBERSHIP: i32 = 13;
const IPV6_UNICAST_HOPS: i32 = 4;
const IPV6_MULTICAST_HOPS: i32 = 10;
const IPV6_MULTICAST_LOOP: i32 = 11;
const IPV6_ADD_MEMBERSHIP: i32 = 12;
const IPV6_DROP_MEMBERSHIP: i32 = 13;
const IPV6_V6ONLY: i32 = 27;

/// Buffer lengths are an `int`.
const MAX_IO: usize = i32::MAX as usize;

/// `WSADATA`: the order of its fields depends on the pointer size.
#[repr(C)]
struct WsaData {
    version: u16,
    high_version: u16,
    #[cfg(target_pointer_width = "64")]
    max_sockets: u16,
    #[cfg(target_pointer_width = "64")]
    max_udp_dg: u16,
    #[cfg(target_pointer_width = "64")]
    vendor_info: *mut u8,
    description: [u8; 257],
    system_status: [u8; 129],
    #[cfg(target_pointer_width = "32")]
    max_sockets: u16,
    #[cfg(target_pointer_width = "32")]
    max_udp_dg: u16,
    #[cfg(target_pointer_width = "32")]
    vendor_info: *mut u8,
}

// In a module of their own: several have the name of a function here.
mod ws2 {
    use core::ffi::c_void;

    use super::WsaData;
    use crate::sys::dll;

    dll!("ws2_32.dll" {
        pub(super) fn WSAStartup(version: u16, data: *mut WsaData) -> i32;
        pub(super) fn WSAGetLastError() -> i32;
        pub(super) fn WSASocketW(
            family: i32,
            ty: i32,
            protocol: i32,
            protocol_info: *const c_void,
            group: u32,
            flags: u32,
        ) -> usize;
        pub(super) fn closesocket(socket: usize) -> i32;
        pub(super) fn bind(socket: usize, addr: *const u8, len: i32) -> i32;
        pub(super) fn connect(socket: usize, addr: *const u8, len: i32) -> i32;
        pub(super) fn listen(socket: usize, backlog: i32) -> i32;
        pub(super) fn accept(socket: usize, addr: *mut u8, len: *mut i32) -> usize;
        pub(super) fn send(socket: usize, buf: *const u8, len: i32, flags: i32) -> i32;
        pub(super) fn recv(socket: usize, buf: *mut u8, len: i32, flags: i32) -> i32;
        pub(super) fn sendto(
            socket: usize,
            buf: *const u8,
            len: i32,
            flags: i32,
            addr: *const u8,
            addr_len: i32,
        ) -> i32;
        pub(super) fn recvfrom(
            socket: usize,
            buf: *mut u8,
            len: i32,
            flags: i32,
            addr: *mut u8,
            addr_len: *mut i32,
        ) -> i32;
        // The buffers are `WSABUF`s, which `IoSlice` and `IoSliceMut` are.
        pub(super) fn WSASend(
            socket: usize,
            bufs: *const c_void,
            count: u32,
            sent: *mut u32,
            flags: u32,
            overlapped: *mut c_void,
            completion: *const c_void,
        ) -> i32;
        pub(super) fn WSASendTo(
            socket: usize,
            bufs: *const c_void,
            count: u32,
            sent: *mut u32,
            flags: u32,
            addr: *const u8,
            addr_len: i32,
            overlapped: *mut c_void,
            completion: *const c_void,
        ) -> i32;
        pub(super) fn WSARecv(
            socket: usize,
            bufs: *mut c_void,
            count: u32,
            received: *mut u32,
            flags: *mut u32,
            overlapped: *mut c_void,
            completion: *const c_void,
        ) -> i32;
        pub(super) fn WSARecvFrom(
            socket: usize,
            bufs: *mut c_void,
            count: u32,
            received: *mut u32,
            flags: *mut u32,
            addr: *mut u8,
            addr_len: *mut i32,
            overlapped: *mut c_void,
            completion: *const c_void,
        ) -> i32;
        pub(super) fn shutdown(socket: usize, how: i32) -> i32;
        pub(super) fn getsockname(socket: usize, addr: *mut u8, len: *mut i32) -> i32;
        pub(super) fn getpeername(socket: usize, addr: *mut u8, len: *mut i32) -> i32;
        pub(super) fn setsockopt(
            socket: usize,
            level: i32,
            name: i32,
            value: *const u8,
            len: i32,
        ) -> i32;
        pub(super) fn getsockopt(
            socket: usize,
            level: i32,
            name: i32,
            value: *mut u8,
            len: *mut i32,
        ) -> i32;
        pub(super) fn ioctlsocket(socket: usize, command: i32, arg: *mut u32) -> i32;
        // The message is a `WSAMSG`.
        pub(super) fn WSASendMsg(
            socket: usize,
            msg: *const c_void,
            flags: u32,
            sent: *mut u32,
            overlapped: *mut c_void,
            completion: *const c_void,
        ) -> i32;
        pub(super) fn WSAIoctl(
            socket: usize,
            code: u32,
            input: *const c_void,
            input_length: u32,
            output: *mut c_void,
            output_length: u32,
            returned: *mut u32,
            overlapped: *mut c_void,
            completion: *const c_void,
        ) -> i32;
    });

    dll!("mswsock.dll" {
        pub(super) fn AcceptEx(
            listener: usize,
            socket: usize,
            output: *mut c_void,
            receive_length: u32,
            local_length: u32,
            remote_length: u32,
            received: *mut u32,
            overlapped: *mut c_void,
        ) -> i32;
        pub(super) fn TransmitFile(
            socket: usize,
            file: *mut c_void,
            bytes_to_write: u32,
            bytes_per_send: u32,
            overlapped: *mut c_void,
            buffers: *const c_void,
            flags: u32,
        ) -> i32;
    });

    dll!("iphlpapi.dll" {
        pub(super) fn GetAdaptersAddresses(
            family: u32,
            flags: u32,
            reserved: *const c_void,
            addresses: *mut c_void,
            size: *mut u32,
        ) -> u32;
    });

    dll!("kernel32.dll" {
        pub(super) fn SetHandleInformation(handle: *mut c_void, mask: u32, flags: u32) -> i32;
    });
}

/// The calling thread's last Winsock error.
fn last_error() -> Error {
    // SAFETY: WSAGetLastError only reads thread-local state.
    Error::from_raw_os_error(unsafe { ws2::WSAGetLastError() })
}

/// Converts the result of the functions that return 0 or `SOCKET_ERROR`.
fn cvt(ret: i32) -> Result<()> {
    if ret == 0 { Ok(()) } else { Err(last_error()) }
}

/// Starts Winsock, once per process. It is never stopped: sockets may
/// outlive any point where that could be done.
pub(crate) fn startup() -> Result<()> {
    static STARTED: AtomicBool = AtomicBool::new(false);
    if STARTED.load(Ordering::Acquire) {
        return Ok(());
    }
    // SAFETY: WSADATA is plain data, for which zero is a valid value.
    let mut data: WsaData = unsafe { core::mem::zeroed() };
    // Version 2.2. Threads that race here each make the call, which only
    // counts references.
    // SAFETY: WSAStartup fills `data`.
    let code = unsafe { ws2::WSAStartup(0x0202, &raw mut data) };
    if code != 0 {
        // The one function that returns its error.
        return Err(Error::from_raw_os_error(code));
    }
    STARTED.store(true, Ordering::Release);
    Ok(())
}

/// # Safety
///
/// `socket` must be an open socket that nothing uses afterwards.
pub(crate) unsafe fn close(socket: RawSocket) {
    // SAFETY: closing a socket the caller owns.
    unsafe { ws2::closesocket(socket) };
}

fn family(family: Family) -> i32 {
    (match family {
        Family::Ipv4 => AF_INET,
        Family::Ipv6 => AF_INET6,
        Family::Unix => AF_UNIX,
    }) as i32
}

pub(crate) fn socket(domain: Family, ty: Type, protocol: Protocol) -> Result<RawSocket> {
    socket_with_flags(domain, ty, protocol, 0)
}

/// [`socket`], with flags of `WSASocketW` besides those of every socket.
pub(crate) fn socket_with_flags(
    domain: Family,
    ty: Type,
    protocol: Protocol,
    extra: u32,
) -> Result<RawSocket> {
    startup()?;
    let ty = match ty {
        Type::Stream => SOCK_STREAM,
        Type::Datagram => SOCK_DGRAM,
        Type::Raw => SOCK_RAW,
        Type::SeqPacket => SOCK_SEQPACKET,
    };
    let flags = WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT | extra;
    // SAFETY: WSASocketW takes integers and an optional structure.
    let socket = unsafe {
        ws2::WSASocketW(
            family(domain),
            ty,
            protocol.number(),
            core::ptr::null(),
            0,
            flags,
        )
    };
    if socket == INVALID_SOCKET {
        return Err(last_error());
    }
    Ok(socket)
}

pub(crate) fn bind(socket: RawSocket, addr: &RawAddr) -> Result<()> {
    // SAFETY: `addr` holds `len` initialized bytes.
    cvt(unsafe { ws2::bind(socket, addr.as_ptr(), addr.len() as i32) })
}

pub(crate) fn connect(socket: RawSocket, addr: &RawAddr) -> Result<()> {
    // SAFETY: `addr` holds `len` initialized bytes.
    cvt(unsafe { ws2::connect(socket, addr.as_ptr(), addr.len() as i32) }).map_err(|err| {
        // Windows alone reports a connection under way as "would block".
        if err.raw_os_error() == WSAEWOULDBLOCK {
            Error::from_raw_os_error(WSAEINPROGRESS)
        } else {
            err
        }
    })
}

pub(crate) fn listen(socket: RawSocket, backlog: i32) -> Result<()> {
    // SAFETY: listen takes two integers.
    cvt(unsafe { ws2::listen(socket, backlog) })
}

pub(crate) fn accept(socket: RawSocket, addr: &mut RawAddr) -> Result<RawSocket> {
    let mut len = RawAddr::CAPACITY as i32;
    // SAFETY: the system writes at most `len` bytes to `addr`, and the
    // address's real length to `len`.
    let new = unsafe { ws2::accept(socket, addr.as_mut_ptr(), &raw mut len) };
    if new == INVALID_SOCKET {
        return Err(last_error());
    }
    addr.set_len(len.max(0) as usize);
    // The new socket is inheritable, and nothing can ask for another one.
    // Clearing the flag fails for the sockets of some layered providers,
    // which are not kernel handles and cannot be inherited anyway.
    // SAFETY: the call only changes a flag of the handle.
    unsafe { ws2::SetHandleInformation(new as *mut _, HANDLE_FLAG_INHERIT, 0) };
    // It also has the listener's non-blocking mode, which cannot be read.
    if let Err(err) = set_nonblocking(new, false) {
        // SAFETY: `new` is open and owned here.
        unsafe { close(new) };
        return Err(err);
    }
    Ok(new)
}

fn send_flags(flags: SendFlags) -> i32 {
    let mut raw = 0;
    if flags.contains(SendFlags::OUT_OF_BAND) {
        raw |= MSG_OOB;
    }
    if flags.contains(SendFlags::DONT_ROUTE) {
        raw |= MSG_DONTROUTE;
    }
    raw
}

fn recv_flags(flags: RecvFlags) -> i32 {
    let mut raw = 0;
    if flags.contains(RecvFlags::PEEK) {
        raw |= MSG_PEEK;
    }
    if flags.contains(RecvFlags::OUT_OF_BAND) {
        raw |= MSG_OOB;
    }
    if flags.contains(RecvFlags::WAIT_ALL) {
        raw |= MSG_WAITALL;
    }
    raw
}

pub(crate) fn send(
    socket: RawSocket,
    buf: &[u8],
    flags: SendFlags,
    addr: Option<&RawAddr>,
) -> Result<usize> {
    let raw = send_flags(flags);
    let (ptr, len) = (buf.as_ptr(), buf.len().min(MAX_IO) as i32);
    let n = match addr {
        // SAFETY: the system reads `len` bytes of `buf` and the address.
        Some(addr) => unsafe {
            ws2::sendto(socket, ptr, len, raw, addr.as_ptr(), addr.len() as i32)
        },
        // SAFETY: the system reads `len` bytes of `buf`.
        None => unsafe { ws2::send(socket, ptr, len, raw) },
    };
    if n == SOCKET_ERROR {
        return Err(last_error());
    }
    Ok(n as usize)
}

pub(crate) fn recv(
    socket: RawSocket,
    buf: &mut [u8],
    flags: RecvFlags,
    addr: Option<&mut RawAddr>,
) -> Result<usize> {
    let raw = recv_flags(flags);
    let (ptr, len) = (buf.as_mut_ptr(), buf.len().min(MAX_IO) as i32);
    let n = match addr {
        Some(addr) => {
            let mut addr_len = RawAddr::CAPACITY as i32;
            let from = addr.as_mut_ptr();
            // SAFETY: the system writes at most `len` bytes to `buf`, at
            // most `addr_len` to `addr`, and the address's length.
            let n = unsafe { ws2::recvfrom(socket, ptr, len, raw, from, &raw mut addr_len) };
            addr.set_len(addr_len.max(0) as usize);
            n
        }
        // SAFETY: the system writes at most `len` bytes to `buf`.
        None => unsafe { ws2::recv(socket, ptr, len, raw) },
    };
    if n == SOCKET_ERROR {
        let err = last_error();
        // A datagram longer than the buffer: the buffer was filled and the
        // rest dropped, which the other systems do not call an error.
        if err.raw_os_error() == WSAEMSGSIZE {
            return Ok(len as usize);
        }
        return Err(err);
    }
    Ok(n as usize)
}

pub(crate) fn send_vectored(
    socket: RawSocket,
    bufs: &[IoSlice<'_>],
    flags: SendFlags,
    addr: Option<&RawAddr>,
) -> Result<usize> {
    let raw = send_flags(flags) as u32;
    // No buffer at all is an empty message elsewhere; make sure of it here.
    let empty = [IoSlice::new(&[])];
    let bufs = if bufs.is_empty() { &empty[..] } else { bufs };
    let (ptr, count) = (bufs.as_ptr().cast(), bufs.len() as u32);
    let mut sent = 0u32;
    let (none, no_routine) = (core::ptr::null_mut(), core::ptr::null());
    let ret = match addr {
        // SAFETY: the system reads the `WSABUF`s, the buffers they describe
        // and the address, and writes the count to `sent`. With no
        // OVERLAPPED the call is synchronous.
        Some(addr) => unsafe {
            ws2::WSASendTo(
                socket,
                ptr,
                count,
                &raw mut sent,
                raw,
                addr.as_ptr(),
                addr.len() as i32,
                none,
                no_routine,
            )
        },
        // SAFETY: as above, without an address.
        None => unsafe { ws2::WSASend(socket, ptr, count, &raw mut sent, raw, none, no_routine) },
    };
    cvt(ret)?;
    Ok(sent as usize)
}

pub(crate) fn recv_vectored(
    socket: RawSocket,
    bufs: &mut [IoSliceMut<'_>],
    flags: RecvFlags,
    addr: Option<&mut RawAddr>,
) -> Result<(usize, bool)> {
    let mut raw = recv_flags(flags) as u32;
    // No buffer at all receives into an empty one, as elsewhere.
    let mut empty = [IoSliceMut::new(&mut [])];
    let capacity: usize = bufs.iter().map(|buf| buf.len()).sum();
    let (ptr, count) = if bufs.is_empty() {
        (empty.as_mut_ptr().cast(), 1)
    } else {
        (bufs.as_mut_ptr().cast(), bufs.len() as u32)
    };
    let mut received = 0u32;
    let (none, no_routine) = (core::ptr::null_mut(), core::ptr::null());
    let ret = match addr {
        Some(addr) => {
            let mut addr_len = RawAddr::CAPACITY as i32;
            // SAFETY: the system writes to the buffers the `WSABUF`s
            // describe, at most `addr_len` bytes to `addr`, and the three
            // integers. With no OVERLAPPED the call is synchronous.
            let ret = unsafe {
                ws2::WSARecvFrom(
                    socket,
                    ptr,
                    count,
                    &raw mut received,
                    &raw mut raw,
                    addr.as_mut_ptr(),
                    &raw mut addr_len,
                    none,
                    no_routine,
                )
            };
            addr.set_len(addr_len.max(0) as usize);
            ret
        }
        // SAFETY: as above, without an address.
        None => unsafe {
            ws2::WSARecv(
                socket,
                ptr,
                count,
                &raw mut received,
                &raw mut raw,
                none,
                no_routine,
            )
        },
    };
    if let Err(err) = cvt(ret) {
        // A datagram longer than the buffers: they were filled and the rest
        // dropped. This is how Windows tells.
        if err.raw_os_error() == WSAEMSGSIZE {
            return Ok((capacity, true));
        }
        return Err(err);
    }
    Ok((received as usize, false))
}

pub(crate) fn shutdown(socket: RawSocket, how: Shutdown) -> Result<()> {
    let how = match how {
        Shutdown::Read => 0,  // SD_RECEIVE
        Shutdown::Write => 1, // SD_SEND
        Shutdown::Both => 2,  // SD_BOTH
    };
    // SAFETY: shutdown takes two integers.
    cvt(unsafe { ws2::shutdown(socket, how) })
}

pub(crate) fn local_addr(socket: RawSocket, addr: &mut RawAddr) -> Result<()> {
    let mut len = RawAddr::CAPACITY as i32;
    // SAFETY: the system writes at most `len` bytes to `addr`.
    match cvt(unsafe { ws2::getsockname(socket, addr.as_mut_ptr(), &raw mut len) }) {
        Ok(()) => {
            addr.set_len(len.max(0) as usize);
            Ok(())
        }
        // Windows alone refuses to name a socket that is not bound, where
        // the others report the unspecified address of its family.
        Err(err) if err.raw_os_error() == WSAEINVAL => {
            // `WSAPROTOCOL_INFOW`, 628 bytes, as 32-bit words: the socket's
            // family (`iAddressFamily`) is the twentieth.
            let info = [0u32; 157];
            // SAFETY: SO_PROTOCOL_INFOW yields a WSAPROTOCOL_INFOW, which is
            // plain data of this size and alignment.
            let info = unsafe { getsockopt(socket, SOL_SOCKET, SO_PROTOCOL_INFOW, info) };
            match info {
                Ok(info) if addr.set_unspecified(info[19] as u16) => Ok(()),
                _ => Err(err),
            }
        }
        Err(err) => Err(err),
    }
}

pub(crate) fn peer_addr(socket: RawSocket, addr: &mut RawAddr) -> Result<()> {
    let mut len = RawAddr::CAPACITY as i32;
    // SAFETY: the system writes at most `len` bytes to `addr`.
    cvt(unsafe { ws2::getpeername(socket, addr.as_mut_ptr(), &raw mut len) })?;
    addr.set_len(len.max(0) as usize);
    Ok(())
}

pub(crate) fn set_nonblocking(socket: RawSocket, nonblocking: bool) -> Result<()> {
    let mut value = nonblocking as u32;
    // SAFETY: FIONBIO reads a u_long.
    cvt(unsafe { ws2::ioctlsocket(socket, FIONBIO, &raw mut value) })
}

/// Sets an option whose value is a `T`.
///
/// # Safety
///
/// `T` must be the type the option takes, with no padding.
unsafe fn setsockopt<T>(socket: RawSocket, level: i32, name: i32, value: &T) -> Result<()> {
    let ptr = (value as *const T).cast::<u8>();
    // SAFETY: the system reads `size_of::<T>()` bytes at `value`.
    cvt(unsafe { ws2::setsockopt(socket, level, name, ptr, size_of::<T>() as i32) })
}

/// Reads an option whose value is a `T`, over the initial `value` (some
/// boolean options write one byte only).
///
/// # Safety
///
/// `T` must be the type the option yields, valid for any bit pattern.
unsafe fn getsockopt<T>(socket: RawSocket, level: i32, name: i32, mut value: T) -> Result<T> {
    let mut len = size_of::<T>() as i32;
    let ptr = (&raw mut value).cast::<u8>();
    // SAFETY: the system writes at most `len` bytes at `value`.
    cvt(unsafe { ws2::getsockopt(socket, level, name, ptr, &raw mut len) })?;
    Ok(value)
}

/// The level and name of an integer option.
fn option(opt: Opt) -> (i32, i32) {
    match opt {
        // Inverted by its users: see `net::set_reuse_addr`.
        Opt::ReuseAddr => (SOL_SOCKET, SO_EXCLUSIVEADDRUSE),
        Opt::KeepAlive => (SOL_SOCKET, SO_KEEPALIVE),
        Opt::Broadcast => (SOL_SOCKET, SO_BROADCAST),
        Opt::SendBuffer => (SOL_SOCKET, SO_SNDBUF),
        Opt::RecvBuffer => (SOL_SOCKET, SO_RCVBUF),
        Opt::Error => (SOL_SOCKET, SO_ERROR),
        Opt::NoDelay => (IPPROTO_TCP, TCP_NODELAY),
        Opt::KeepAliveIdle => (IPPROTO_TCP, TCP_KEEPIDLE),
        Opt::KeepAliveInterval => (IPPROTO_TCP, TCP_KEEPINTVL),
        Opt::KeepAliveCount => (IPPROTO_TCP, TCP_KEEPCNT),
        Opt::Ttl => (IPPROTO_IP, IP_TTL),
        Opt::MulticastTtlV4 => (IPPROTO_IP, IP_MULTICAST_TTL),
        Opt::MulticastLoopV4 => (IPPROTO_IP, IP_MULTICAST_LOOP),
        Opt::HopLimit => (IPPROTO_IPV6, IPV6_UNICAST_HOPS),
        Opt::MulticastHopsV6 => (IPPROTO_IPV6, IPV6_MULTICAST_HOPS),
        Opt::MulticastLoopV6 => (IPPROTO_IPV6, IPV6_MULTICAST_LOOP),
        Opt::OnlyV6 => (IPPROTO_IPV6, IPV6_V6ONLY),
    }
}

pub(crate) fn set_opt(socket: RawSocket, opt: Opt, value: i32) -> Result<()> {
    let (level, name) = option(opt);
    let value = match opt {
        Opt::ReuseAddr => (value == 0) as i32,
        _ => value,
    };
    // SAFETY: these options are a BOOL or a DWORD.
    unsafe { setsockopt(socket, level, name, &value) }
}

pub(crate) fn get_opt(socket: RawSocket, opt: Opt) -> Result<i32> {
    let (level, name) = option(opt);
    // SAFETY: these options are a BOOL or a DWORD.
    let value = unsafe { getsockopt(socket, level, name, 0i32) }?;
    Ok(match opt {
        Opt::ReuseAddr => (value == 0) as i32,
        _ => value,
    })
}

/// The integer options of the extension module.
#[derive(Clone, Copy)]
pub(crate) enum ExtOpt {
    ReuseAddr,
}

fn ext_option(opt: ExtOpt) -> (i32, i32) {
    match opt {
        ExtOpt::ReuseAddr => (SOL_SOCKET, SO_REUSEADDR),
    }
}

pub(crate) fn set_ext_opt(socket: RawSocket, opt: ExtOpt, value: i32) -> Result<()> {
    let (level, name) = ext_option(opt);
    // SAFETY: these options are a BOOL.
    unsafe { setsockopt(socket, level, name, &value) }
}

pub(crate) fn get_ext_opt(socket: RawSocket, opt: ExtOpt) -> Result<i32> {
    let (level, name) = ext_option(opt);
    // SAFETY: these options are a BOOL.
    unsafe { getsockopt(socket, level, name, 0i32) }
}

/// Whether the socket is an IPv6 one, for the option that chooses its
/// interface: there is one for each of the two Internet families.
fn is_v6(socket: RawSocket) -> Result<bool> {
    let mut addr = RawAddr::new();
    local_addr(socket, &mut addr)?;
    match addr.family() {
        AF_INET => Ok(false),
        AF_INET6 => Ok(true),
        _ => Err(ErrorKind::InvalidInput.into()),
    }
}

const IP_PKTINFO: i32 = 19;
const IPV6_PKTINFO: i32 = 19;
const IP_TOS: i32 = 3;
const IPV6_TCLASS: i32 = 39;
const IP_RECVTOS: i32 = 40;
const IPV6_RECVTCLASS: i32 = 40;
const IP_ECN: i32 = 50;
const IPV6_ECN: i32 = 50;
const IP_RECVECN: i32 = 56;
const IPV6_RECVECN: i32 = 56;
// ws2ipdef.h: `IP_RECVTTL` is `IP_HOPLIMIT`, 21, as is `IPV6_HOPLIMIT`,
// which is both the option and the message of IPv6 (Windows has no
// `IPV6_RECVHOPLIMIT`).
const IP_RECVTTL: i32 = 21;
const IP_HOPLIMIT: i32 = 21;
const IPV6_HOPLIMIT: i32 = 21;
const IP_PKTINFO_EX: i32 = 51;
const IPV6_PKTINFO_EX: i32 = 51;
const IP_RECVERR: i32 = 75;
const IPV6_RECVERR: i32 = 75;

/// The levels and types of the control messages of packet information
/// (`IN_PKTINFO`, `IN6_PKTINFO`).
pub(crate) const PKTINFO_V4: (i32, i32) = (IPPROTO_IP, IP_PKTINFO);
pub(crate) const PKTINFO_V6: (i32, i32) = (IPPROTO_IPV6, IPV6_PKTINFO);
/// Those of the type of service and the traffic class, an `INT` each.
pub(crate) const TOS_V4: (i32, i32) = (IPPROTO_IP, IP_TOS);
pub(crate) const TCLASS_V6: (i32, i32) = (IPPROTO_IPV6, IPV6_TCLASS);
/// Those of the codepoint of ECN, an `INT` each.
pub(crate) const ECN_V4: (i32, i32) = (IPPROTO_IP, IP_ECN);
pub(crate) const ECN_V6: (i32, i32) = (IPPROTO_IPV6, IPV6_ECN);
/// Those of the time to live of IPv4: `IP_TTL` (as msquic reads it), or
/// `IP_HOPLIMIT`, the name of the option; and of the hop limit of IPv6.
/// An `INT` each.
pub(crate) const TTL_V4: (i32, i32) = (IPPROTO_IP, IP_TTL);
pub(crate) const HOPLIMIT_V4: (i32, i32) = (IPPROTO_IP, IP_HOPLIMIT);
pub(crate) const HOPLIMIT_V6: (i32, i32) = (IPPROTO_IPV6, IPV6_HOPLIMIT);
/// Those of the extended packet information, taken to be the names of
/// the options (`IN_PKTINFO_EX`, `IN6_PKTINFO_EX`).
pub(crate) const PKTINFO_EX_V4: (i32, i32) = (IPPROTO_IP, IP_PKTINFO_EX);
pub(crate) const PKTINFO_EX_V6: (i32, i32) = (IPPROTO_IPV6, IPV6_PKTINFO_EX);
/// Those of an ICMP error, taken to be the names of the options
/// (`ICMP_ERROR_INFO`).
pub(crate) const RECVERR_V4: (i32, i32) = (IPPROTO_IP, IP_RECVERR);
pub(crate) const RECVERR_V6: (i32, i32) = (IPPROTO_IPV6, IPV6_RECVERR);

/// What a socket can be asked to tell of each datagram it receives, as
/// control data.
#[derive(Clone, Copy)]
pub(crate) enum Told {
    /// `IP_PKTINFO`, `IPV6_PKTINFO`.
    PacketInfo,
    /// `IP_RECVTOS`, `IPV6_RECVTCLASS`.
    Tos,
    /// `IP_RECVECN`, `IPV6_RECVECN`.
    Ecn,
    /// `IP_RECVTTL`, `IPV6_HOPLIMIT`.
    HopLimit,
    /// `IP_PKTINFO_EX`, `IPV6_PKTINFO_EX`.
    PacketInfoEx,
    /// `IP_RECVERR`, `IPV6_RECVERR`.
    Errors,
}

impl Told {
    /// The names of the option for IPv4 and for IPv6.
    fn names(self) -> (i32, i32) {
        match self {
            Told::PacketInfo => (IP_PKTINFO, IPV6_PKTINFO),
            Told::Tos => (IP_RECVTOS, IPV6_RECVTCLASS),
            Told::Ecn => (IP_RECVECN, IPV6_RECVECN),
            Told::HopLimit => (IP_RECVTTL, IPV6_HOPLIMIT),
            Told::PacketInfoEx => (IP_PKTINFO_EX, IPV6_PKTINFO_EX),
            Told::Errors => (IP_RECVERR, IPV6_RECVERR),
        }
    }
}

/// The IPv4 option of `what`; on an IPv6 socket the IPv6 one, and the
/// IPv4 one too unless it is IPv6 only, for the IPv4 datagrams of a
/// dual-stack socket, which are told by that one (by the documentation of
/// `WSARecvMsg`).
pub(crate) fn set_told(socket: RawSocket, what: Told, on: bool) -> Result<()> {
    let value = i32::from(on);
    let (v4, v6) = what.names();
    if !is_v6(socket)? {
        // SAFETY: the option is a DWORD.
        return unsafe { setsockopt(socket, IPPROTO_IP, v4, &value) };
    }
    // SAFETY: the options are DWORDs.
    unsafe {
        setsockopt(socket, IPPROTO_IPV6, v6, &value)?;
        if getsockopt(socket, IPPROTO_IPV6, IPV6_V6ONLY, 0i32)? == 0 {
            setsockopt(socket, IPPROTO_IP, v4, &value)?;
        }
    }
    Ok(())
}

/// Whether the option of `what` is set: the IPv6 one on an IPv6 socket.
pub(crate) fn told(socket: RawSocket, what: Told) -> Result<bool> {
    let (v4, v6) = what.names();
    let (level, name) = if is_v6(socket)? {
        (IPPROTO_IPV6, v6)
    } else {
        (IPPROTO_IP, v4)
    };
    // SAFETY: the option is a DWORD.
    Ok(unsafe { getsockopt(socket, level, name, 0i32) }? != 0)
}

pub(crate) fn bind_interface(socket: RawSocket, index: u32) -> Result<()> {
    if is_v6(socket)? {
        // SAFETY: IPV6_UNICAST_IF is a DWORD.
        unsafe { setsockopt(socket, IPPROTO_IPV6, IPV6_UNICAST_IF, &index) }
    } else {
        // The IPv4 option alone wants the index in network byte order.
        // SAFETY: IP_UNICAST_IF is a DWORD.
        unsafe { setsockopt(socket, IPPROTO_IP, IP_UNICAST_IF, &index.to_be()) }
    }
}

pub(crate) fn socket_type(socket: RawSocket) -> Result<Type> {
    // SAFETY: SO_TYPE is an int.
    match unsafe { getsockopt(socket, SOL_SOCKET, SO_TYPE, 0i32) }? {
        SOCK_STREAM => Ok(Type::Stream),
        SOCK_DGRAM => Ok(Type::Datagram),
        SOCK_RAW => Ok(Type::Raw),
        SOCK_SEQPACKET => Ok(Type::SeqPacket),
        _ => Err(ErrorKind::Unsupported.into()),
    }
}

/// `LINGER`.
#[repr(C)]
struct Linger {
    onoff: u16,
    seconds: u16,
}

pub(crate) fn set_linger(socket: RawSocket, seconds: Option<u32>) -> Result<()> {
    let value = Linger {
        onoff: seconds.is_some() as u16,
        seconds: seconds.unwrap_or(0).min(u16::MAX as u32) as u16,
    };
    // SAFETY: SO_LINGER takes a LINGER.
    unsafe { setsockopt(socket, SOL_SOCKET, SO_LINGER, &value) }
}

pub(crate) fn linger(socket: RawSocket) -> Result<Option<u32>> {
    let value = Linger {
        onoff: 0,
        seconds: 0,
    };
    // SAFETY: SO_LINGER yields a LINGER.
    let value = unsafe { getsockopt(socket, SOL_SOCKET, SO_LINGER, value) }?;
    Ok((value.onoff != 0).then_some(value.seconds as u32))
}

fn timeout_name(direction: Direction) -> i32 {
    match direction {
        Direction::Send => SO_SNDTIMEO,
        Direction::Recv => SO_RCVTIMEO,
    }
}

pub(crate) fn set_timeout(
    socket: RawSocket,
    direction: Direction,
    timeout: Option<Duration>,
) -> Result<()> {
    // A DWORD of milliseconds, where zero means no timeout: round up.
    let millis: u32 = match timeout {
        None => 0,
        Some(time) => time.as_nanos().div_ceil(1_000_000).min(u32::MAX as u128) as u32,
    };
    // SAFETY: the option takes a DWORD.
    unsafe { setsockopt(socket, SOL_SOCKET, timeout_name(direction), &millis) }
}

pub(crate) fn timeout(socket: RawSocket, direction: Direction) -> Result<Option<Duration>> {
    // SAFETY: the option yields a DWORD.
    let millis = unsafe { getsockopt(socket, SOL_SOCKET, timeout_name(direction), 0u32) }?;
    Ok((millis != 0).then(|| Duration::from_millis(millis as u64)))
}

pub(crate) fn membership_v4(
    socket: RawSocket,
    join: bool,
    group: [u8; 4],
    interface: [u8; 4],
) -> Result<()> {
    // `IP_MREQ`: the group, then the address of the interface.
    let value = [group, interface];
    let name = if join {
        IP_ADD_MEMBERSHIP
    } else {
        IP_DROP_MEMBERSHIP
    };
    // SAFETY: the option takes an IP_MREQ.
    unsafe { setsockopt(socket, IPPROTO_IP, name, &value) }
}

/// `IPV6_MREQ`.
#[repr(C)]
struct Ipv6Mreq {
    group: [u8; 16],
    interface: u32,
}

pub(crate) fn membership_v6(
    socket: RawSocket,
    join: bool,
    group: [u8; 16],
    interface: u32,
) -> Result<()> {
    let value = Ipv6Mreq { group, interface };
    let name = if join {
        IPV6_ADD_MEMBERSHIP
    } else {
        IPV6_DROP_MEMBERSHIP
    };
    // SAFETY: the option takes an IPV6_MREQ.
    unsafe { setsockopt(socket, IPPROTO_IPV6, name, &value) }
}

#[cfg(feature = "alloc")]
const ERROR_BUFFER_OVERFLOW: u32 = 111;
const ERROR_NO_DATA: u32 = 232;
/// `GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST |
/// GAA_FLAG_SKIP_DNS_SERVER`: the unicast addresses are all that is read.
const GAA_FLAGS: u32 = 2 | 4 | 8;
const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
/// `IfOperStatusUp`.
const OPER_STATUS_UP: i32 = 1;

/// The start of `IP_ADAPTER_ADDRESSES_LH` (`<iptypes.h>`), as far as it is
/// read. The first two fields are a union with a 64-bit integer, which
/// only matters for the alignment of the whole.
#[repr(C)]
struct Adapter {
    length: u32,
    if_index: u32,
    next: *const Adapter,
    adapter_name: *const u8,
    first_unicast: *const Unicast,
    first_anycast: *const u8,
    first_multicast: *const u8,
    first_dns_server: *const u8,
    dns_suffix: *const u16,
    description: *const u16,
    friendly_name: *const u16,
    physical_address: [u8; 8],
    physical_address_len: u32,
    flags: u32,
    mtu: u32,
    if_type: u32,
    oper_status: i32,
    ipv6_if_index: u32,
}

/// `SOCKET_ADDRESS`: a structure of its own, with its own padding.
#[repr(C)]
struct SocketAddress {
    sockaddr: *const u8,
    len: i32,
}

/// `IP_ADAPTER_UNICAST_ADDRESS_LH`.
#[repr(C)]
struct Unicast {
    length: u32,
    flags: u32,
    next: *const Unicast,
    address: SocketAddress,
    prefix_origin: i32,
    suffix_origin: i32,
    dad_state: i32,
    valid_lifetime: u32,
    preferred_lifetime: u32,
    lease_lifetime: u32,
    on_link_prefix_length: u8,
}

/// The size of the buffer on the stack, in 64-bit words: 32 KiB, twice
/// what Microsoft suggests to start with.
const ADAPTERS_WORDS: usize = 4096;

/// Asks for the adapters into `buf`. `Ok(true)` if it holds the list,
/// `Ok(false)` if there is no adapter; `size` is the room needed when the
/// call fails with `ERROR_BUFFER_OVERFLOW`.
fn get_adapters(buf: &mut [u64], size: &mut u32) -> Result<bool> {
    *size = (buf.len() * 8).min(u32::MAX as usize) as u32;
    // SAFETY: the system writes at most `size` bytes to `buf`, which is
    // aligned for the structures it writes.
    let code = unsafe {
        ws2::GetAdaptersAddresses(
            0, // AF_UNSPEC
            GAA_FLAGS,
            core::ptr::null(),
            buf.as_mut_ptr().cast(),
            size,
        )
    };
    match code {
        0 => Ok(true),
        ERROR_NO_DATA => Ok(false),
        // The one function here that returns its error.
        code => Err(Error::from_raw_os_error(code as i32)),
    }
}

/// Calls `each` with every adapter of the system (`GetAdaptersAddresses`).
fn adapters(each: &mut dyn FnMut(&Adapter)) -> Result<()> {
    /// # Safety
    ///
    /// `buf` must hold the list `GetAdaptersAddresses` just wrote.
    unsafe fn walk(buf: &[u64], each: &mut dyn FnMut(&Adapter)) {
        let mut adapter = buf.as_ptr().cast::<Adapter>();
        while !adapter.is_null() {
            // SAFETY: the system wrote a list of adapters whose links
            // point into `buf`, which is borrowed for the whole walk.
            let current = unsafe { &*adapter };
            each(current);
            adapter = current.next;
        }
    }

    let mut stack = [0u64; ADAPTERS_WORDS];
    let mut size = 0;
    match get_adapters(&mut stack, &mut size) {
        Ok(true) => {
            // SAFETY: the call just filled `stack`.
            unsafe { walk(&stack, each) };
            Ok(())
        }
        Ok(false) => Ok(()),
        // A machine with more adapters than fit on the stack.
        #[cfg(feature = "alloc")]
        Err(err) if err.raw_os_error() == ERROR_BUFFER_OVERFLOW as i32 => {
            // Some room to spare: the list may have grown since.
            let words = (size as usize).div_ceil(8) + 512;
            let mut heap = alloc::vec::Vec::new();
            if heap.try_reserve_exact(words).is_err() {
                return Err(ErrorKind::OutOfMemory.into());
            }
            heap.resize(words, 0u64);
            if get_adapters(&mut heap, &mut size)? {
                // SAFETY: the call just filled `heap`.
                unsafe { walk(&heap, each) };
            }
            Ok(())
        }
        Err(err) => Err(err),
    }
}

pub(crate) fn interfaces(f: &mut crate::net::InterfaceVisitor<'_>) -> Result<()> {
    adapters(&mut |adapter| {
        // The name users know, as UTF-8: at most 256 UTF-16 units.
        let mut name = [0u8; 1024];
        let mut len = 0;
        if !adapter.friendly_name.is_null() {
            let units = (0..512)
                // SAFETY: the name is a NUL-terminated string in the
                // buffer, and reading stops at its NUL.
                .map(|at| unsafe { adapter.friendly_name.add(at).read_unaligned() })
                .take_while(|&unit| unit != 0);
            for ch in char::decode_utf16(units) {
                let ch = ch.unwrap_or(char::REPLACEMENT_CHARACTER);
                if len + ch.len_utf8() > name.len() {
                    break;
                }
                len += ch.encode_utf8(&mut name[len..]).len();
            }
        }
        // The IPv4 index is 0 on an adapter without IPv4; when both
        // exist they are the same.
        let index = if adapter.if_index != 0 {
            adapter.if_index
        } else {
            adapter.ipv6_if_index
        };
        f(
            index,
            &name[..len],
            adapter.oper_status == OPER_STATUS_UP,
            adapter.if_type == IF_TYPE_SOFTWARE_LOOPBACK,
        );
    })
}

pub(crate) fn interface_addrs(f: &mut crate::net::AddrVisitor<'_>) -> Result<()> {
    adapters(&mut |adapter| {
        let mut unicast = adapter.first_unicast;
        while !unicast.is_null() {
            // SAFETY: the list of addresses is in the same buffer as the
            // adapter, which is borrowed.
            let current = unsafe { &*unicast };
            unicast = current.next;
            let len = current.address.len.max(0) as usize;
            if current.address.sockaddr.is_null() || len < 2 {
                continue;
            }
            // SAFETY: the address is `len` bytes in the same buffer.
            let addr = unsafe { core::slice::from_raw_parts(current.address.sockaddr, len) };
            let family = u16::from_ne_bytes([addr[0], addr[1]]);
            // `sockaddr_in` has its address at 4, `sockaddr_in6` at 8.
            if family == AF_INET && len >= 8 {
                let ip = Ipv4Addr::new(addr[4], addr[5], addr[6], addr[7]);
                f(
                    adapter.if_index,
                    IpAddr::V4(ip),
                    current.on_link_prefix_length,
                );
            } else if family == AF_INET6 && len >= 24 {
                let mut ip = [0; 16];
                ip.copy_from_slice(&addr[8..24]);
                let index = if adapter.ipv6_if_index != 0 {
                    adapter.ipv6_if_index
                } else {
                    adapter.if_index
                };
                f(
                    index,
                    IpAddr::V6(Ipv6Addr::from(ip)),
                    current.on_link_prefix_length,
                );
            }
        }
    })
}

// ---------------------------------------------------------------------------
// Overlapped operations: `io::windows`
// ---------------------------------------------------------------------------

#[cfg_attr(not(feature = "alloc"), allow(unused_imports))]
pub(crate) use overlapped::*;

#[cfg(feature = "alloc")]
pub(crate) mod rio;

#[cfg_attr(not(feature = "alloc"), allow(dead_code))]
mod overlapped {
    use core::ffi::c_void;
    use core::ptr;

    use super::*;
    use crate::sys::io::RawIoSlice;

    /// `ERROR_IO_PENDING`, which is `WSA_IO_PENDING`.
    const WSA_IO_PENDING: i32 = 997;
    const SO_UPDATE_ACCEPT_CONTEXT: i32 = 0x700B;
    const SO_UPDATE_CONNECT_CONTEXT: i32 = 0x7010;
    const SIO_GET_EXTENSION_FUNCTION_POINTER: u32 = 0xC800_0006;

    /// `WSAID_CONNECTEX`: {25a207b9-ddf3-4660-8ee9-76e58c74063e}.
    #[repr(C)]
    pub(super) struct Guid(
        pub(super) u32,
        pub(super) u16,
        pub(super) u16,
        pub(super) [u8; 8],
    );
    static WSAID_CONNECTEX: Guid = Guid(
        0x25a2_07b9,
        0xddf3,
        0x4660,
        [0x8e, 0xe9, 0x76, 0xe5, 0x8c, 0x74, 0x06, 0x3e],
    );

    /// `LPFN_CONNECTEX`.
    type ConnectEx = unsafe extern "system" fn(
        socket: usize,
        addr: *const u8,
        addr_len: i32,
        send_buffer: *const c_void,
        send_length: u32,
        sent: *mut u32,
        overlapped: *mut c_void,
    ) -> i32;

    /// The room `AcceptEx` wants for each of the two addresses it writes:
    /// sixteen bytes more than the largest address.
    pub(crate) const ACCEPT_ADDR: usize = RawAddr::CAPACITY + 16;

    /// Whether a call that starts an overlapped operation started one:
    /// `ok` is whether it reported success, which like "pending" means
    /// that the operation will complete, and a completion packet be queued
    /// if the socket has a port. Any other error means nothing was started.
    ///
    /// `Ok(true)` is an operation that was complete when the call
    /// returned.
    fn started(ok: bool) -> Result<bool> {
        if ok {
            return Ok(true);
        }
        let error = last_error();
        if error.raw_os_error() == WSA_IO_PENDING {
            Ok(false)
        } else {
            Err(error)
        }
    }

    /// [`started`], for a receive. A datagram longer than the buffers is
    /// an error to Winsock and a warning to the system, for which an
    /// operation completes: should the call report it, rather than an
    /// operation that is pending (which is what it was seen to do), the
    /// status of the operation tells whether there is one.
    ///
    /// # Safety
    ///
    /// `overlapped` must point to the `OVERLAPPED` the call was given,
    /// whose status was pending before it.
    unsafe fn started_receive(ok: bool, overlapped: *mut c_void) -> Result<bool> {
        match started(ok) {
            Err(error) if error.raw_os_error() == WSAEMSGSIZE => {
                // SAFETY: the caller's contract; the structure starts
                // with the status.
                let status = unsafe { overlapped.cast::<usize>().read_volatile() } as i32;
                if status == crate::sys::io::STATUS_PENDING {
                    Err(error)
                } else {
                    Ok(true)
                }
            }
            started => started,
        }
    }

    /// `WSARecv`, overlapped.
    ///
    /// # Safety
    ///
    /// `overlapped` must point to an `OVERLAPPED` that lives, with the
    /// `len` writable bytes at `buf`, until the operation is complete.
    pub(crate) unsafe fn recv_overlapped(
        socket: RawSocket,
        buf: *mut u8,
        len: u32,
        flags: RecvFlags,
        overlapped: *mut c_void,
    ) -> Result<bool> {
        let mut bufs = RawIoSlice::new(buf, len as usize);
        // SAFETY: the caller's contract; the one buffer is as good as
        // several.
        unsafe { recv_vectored_overlapped(socket, &raw mut bufs, 1, flags, None, overlapped) }
    }

    /// `WSARecv` or, with `from`, `WSARecvFrom`, overlapped, into the
    /// `count` buffers at `bufs`.
    ///
    /// # Safety
    ///
    /// `overlapped` must point to an `OVERLAPPED` that lives, with the
    /// memory the buffers describe, which is written, until the operation
    /// is complete; so must `from`, where the system writes the address
    /// and its length when the operation completes. The array of buffers
    /// is read by the call.
    pub(crate) unsafe fn recv_vectored_overlapped(
        socket: RawSocket,
        bufs: *mut RawIoSlice,
        count: u32,
        flags: RecvFlags,
        from: Option<*mut RawAddr>,
        overlapped: *mut c_void,
    ) -> Result<bool> {
        // The flags are read and written by the call, not by the
        // operation.
        let mut flags = recv_flags(flags) as u32;
        // SAFETY: the caller's contract. No count is asked for: the
        // operation reports it.
        let ret = unsafe {
            match from {
                None => ws2::WSARecv(
                    socket,
                    bufs.cast(),
                    count,
                    ptr::null_mut(),
                    &raw mut flags,
                    overlapped,
                    ptr::null(),
                ),
                Some(from) => {
                    let len = from.cast::<u8>().add(RawAddr::LEN_OFFSET).cast::<i32>();
                    len.write(RawAddr::CAPACITY as i32);
                    ws2::WSARecvFrom(
                        socket,
                        bufs.cast(),
                        count,
                        ptr::null_mut(),
                        &raw mut flags,
                        from.cast(),
                        len,
                        overlapped,
                        ptr::null(),
                    )
                }
            }
        };
        // SAFETY: the structure is the one the call was given.
        unsafe { started_receive(ret == 0, overlapped) }
    }

    /// `WSASend`, overlapped.
    ///
    /// # Safety
    ///
    /// As [`recv_overlapped`]; the bytes are read.
    pub(crate) unsafe fn send_overlapped(
        socket: RawSocket,
        buf: *const u8,
        len: u32,
        flags: SendFlags,
        overlapped: *mut c_void,
    ) -> Result<bool> {
        let bufs = RawIoSlice::new(buf.cast_mut(), len as usize);
        // SAFETY: the caller's contract.
        unsafe { send_vectored_overlapped(socket, &raw const bufs, 1, flags, None, overlapped) }
    }

    /// `WSASend` or, with `to`, `WSASendTo`, overlapped, from the `count`
    /// buffers at `bufs`.
    ///
    /// # Safety
    ///
    /// As [`recv_vectored_overlapped`]; the memory is read, and so is the
    /// address.
    pub(crate) unsafe fn send_vectored_overlapped(
        socket: RawSocket,
        bufs: *const RawIoSlice,
        count: u32,
        flags: SendFlags,
        to: Option<*const RawAddr>,
        overlapped: *mut c_void,
    ) -> Result<bool> {
        let flags = send_flags(flags) as u32;
        // SAFETY: the caller's contract.
        let ret = unsafe {
            match to {
                None => ws2::WSASend(
                    socket,
                    bufs.cast(),
                    count,
                    ptr::null_mut(),
                    flags,
                    overlapped,
                    ptr::null(),
                ),
                Some(to) => ws2::WSASendTo(
                    socket,
                    bufs.cast(),
                    count,
                    ptr::null_mut(),
                    flags,
                    (*to).as_ptr(),
                    (*to).len() as i32,
                    overlapped,
                    ptr::null(),
                ),
            }
        };
        started(ret == 0)
    }

    /// `WSAMSG`. The control data is a `WSABUF` of its own, aligned as a
    /// pointer.
    #[repr(C)]
    pub(crate) struct WsaMsg {
        pub(crate) name: *mut u8,
        pub(crate) name_len: i32,
        pub(crate) bufs: *mut RawIoSlice,
        pub(crate) count: u32,
        pub(crate) control: RawIoSlice,
        pub(crate) flags: u32,
    }

    impl WsaMsg {
        pub(crate) const EMPTY: Self = Self {
            name: ptr::null_mut(),
            name_len: 0,
            bufs: ptr::null_mut(),
            count: 0,
            control: RawIoSlice::EMPTY,
            flags: 0,
        };
    }

    const _: () = {
        #[cfg(target_pointer_width = "64")]
        assert!(size_of::<WsaMsg>() == 56 && core::mem::offset_of!(WsaMsg, control) == 32);
        #[cfg(target_pointer_width = "32")]
        assert!(size_of::<WsaMsg>() == 28 && core::mem::offset_of!(WsaMsg, control) == 16);
    };

    /// What `WSARecvMsg` says of a message in the flags of the `WSAMSG`.
    pub(crate) const MSG_TRUNC: u32 = 0x0100;
    pub(crate) const MSG_CTRUNC: u32 = 0x0200;
    pub(crate) const MSG_BCAST: u32 = 0x0400;
    pub(crate) const MSG_MCAST: u32 = 0x0800;

    /// `WSAID_WSARECVMSG`: {f689d7c8-6f1f-436b-8a53-e54fe351c322}.
    static WSAID_WSARECVMSG: Guid = Guid(
        0xf689_d7c8,
        0x6f1f,
        0x436b,
        [0x8a, 0x53, 0xe5, 0x4f, 0xe3, 0x51, 0xc3, 0x22],
    );

    /// `LPFN_WSARECVMSG`.
    type WsaRecvMsg = unsafe extern "system" fn(
        socket: usize,
        msg: *mut WsaMsg,
        received: *mut u32,
        overlapped: *mut c_void,
        completion: *const c_void,
    ) -> i32;

    /// `WSARecvMsg`, overlapped: a datagram into the buffers of `msg`,
    /// with its address and its control data. `flags` are put in the
    /// message, where the system writes its own when the operation
    /// completes.
    ///
    /// # Safety
    ///
    /// `overlapped` must point to an `OVERLAPPED` that lives, with `msg`,
    /// the array of buffers and the memory it names, until the operation
    /// is complete.
    pub(crate) unsafe fn recv_msg_overlapped(
        socket: RawSocket,
        msg: *mut WsaMsg,
        flags: RecvFlags,
        overlapped: *mut c_void,
    ) -> Result<bool> {
        let function = extension(socket, &WSAID_WSARECVMSG)?;
        // SAFETY: the function the provider gave for that GUID, which has
        // this type.
        let recv_msg = unsafe { core::mem::transmute::<*mut c_void, WsaRecvMsg>(function) };
        // SAFETY: the caller's contract. No count is asked for: the
        // operation reports it.
        let ret = unsafe {
            (*msg).flags = recv_flags(flags) as u32;
            recv_msg(socket, msg, ptr::null_mut(), overlapped, ptr::null())
        };
        // SAFETY: the structure is the one the call was given.
        unsafe { started_receive(ret == 0, overlapped) }
    }

    /// `WSASendMsg`, overlapped: the buffers of `msg`, to its address if
    /// it has one, with its control data.
    ///
    /// # Safety
    ///
    /// As [`recv_msg_overlapped`]; the memory is read.
    pub(crate) unsafe fn send_msg_overlapped(
        socket: RawSocket,
        msg: *const WsaMsg,
        flags: SendFlags,
        overlapped: *mut c_void,
    ) -> Result<bool> {
        let flags = send_flags(flags) as u32;
        // SAFETY: the caller's contract.
        let ret = unsafe {
            ws2::WSASendMsg(
                socket,
                msg.cast(),
                flags,
                ptr::null_mut(),
                overlapped,
                ptr::null(),
            )
        };
        started(ret == 0)
    }

    /// `TRANSMIT_FILE_BUFFERS`: what `TransmitFile` sends before and after
    /// the file.
    #[repr(C)]
    pub(crate) struct TransmitBuffers {
        pub(crate) head: *const u8,
        pub(crate) head_len: u32,
        pub(crate) tail: *const u8,
        pub(crate) tail_len: u32,
    }

    impl TransmitBuffers {
        pub(crate) const NONE: Self = Self {
            head: ptr::null(),
            head_len: 0,
            tail: ptr::null(),
            tail_len: 0,
        };
    }

    const _: () = assert!(size_of::<TransmitBuffers>() == 4 * size_of::<usize>());

    /// `TransmitFile`: sends `len` bytes of `file`, or with 0 the rest of
    /// it, from the offset the `OVERLAPPED` says; with `buffers`, what
    /// they describe before and after it. `file` may be null: then the
    /// buffers alone are sent.
    ///
    /// # Safety
    ///
    /// `overlapped` must point to an `OVERLAPPED` that lives until the
    /// operation is complete; so must `buffers`, and the memory they
    /// describe.
    pub(crate) unsafe fn transmit_file(
        socket: RawSocket,
        file: *mut c_void,
        len: u32,
        buffers: Option<*const TransmitBuffers>,
        overlapped: *mut c_void,
        flags: u32,
    ) -> Result<bool> {
        let buffers = buffers.unwrap_or(ptr::null());
        // SAFETY: the caller's contract. The system chooses the size of
        // each send.
        let ok =
            unsafe { ws2::TransmitFile(socket, file, len, 0, overlapped, buffers.cast(), flags) };
        started(ok != 0)
    }

    /// The flags of `TransmitFile` (`TF_*`) and of `TransmitPackets`
    /// (`TP_*`, the same values, but for `TF_WRITE_BEHIND`, which it has
    /// not).
    pub(crate) const TF_DISCONNECT: u32 = 0x01;
    pub(crate) const TF_REUSE_SOCKET: u32 = 0x02;
    pub(crate) const TF_WRITE_BEHIND: u32 = 0x04;
    pub(crate) const TF_USE_SYSTEM_THREAD: u32 = 0x10;
    pub(crate) const TF_USE_KERNEL_APC: u32 = 0x20;

    /// `TP_ELEMENT_MEMORY`, `TP_ELEMENT_FILE` and `TP_ELEMENT_EOP`.
    pub(crate) const TP_ELEMENT_MEMORY: u32 = 1;
    pub(crate) const TP_ELEMENT_FILE: u32 = 2;
    pub(crate) const TP_ELEMENT_EOP: u32 = 4;

    /// Where the data of a `TRANSMIT_PACKETS_ELEMENT` is: an offset in a
    /// file, or the address of memory. The two share their first bytes.
    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(crate) union PacketPlace {
        pub(crate) offset: i64,
        pub(crate) buffer: *const u8,
    }

    /// `TRANSMIT_PACKETS_ELEMENT`: 24 bytes on every target, the file
    /// handle after the offset (`LARGE_INTEGER` aligns the union on eight
    /// bytes in 32-bit code too).
    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(crate) struct PacketElement {
        pub(crate) flags: u32,
        pub(crate) len: u32,
        pub(crate) place: PacketPlace,
        pub(crate) file: *mut c_void,
    }

    const _: () = {
        assert!(size_of::<PacketElement>() == 24);
        assert!(core::mem::offset_of!(PacketElement, place) == 8);
        assert!(core::mem::offset_of!(PacketElement, file) == 16);
    };

    /// `WSAID_TRANSMITPACKETS`: {d9689da0-1f90-11d3-9971-00c04f68c876}.
    static WSAID_TRANSMITPACKETS: Guid = Guid(
        0xd968_9da0,
        0x1f90,
        0x11d3,
        [0x99, 0x71, 0x00, 0xc0, 0x4f, 0x68, 0xc8, 0x76],
    );

    /// `LPFN_TRANSMITPACKETS`.
    type TransmitPackets = unsafe extern "system" fn(
        socket: usize,
        packets: *const PacketElement,
        count: u32,
        send_size: u32,
        overlapped: *mut c_void,
        flags: u32,
    ) -> i32;

    /// `TransmitPackets`: sends the `count` elements at `packets`, memory
    /// and parts of files, one after the other.
    ///
    /// # Safety
    ///
    /// `overlapped` must point to an `OVERLAPPED` that lives, with the
    /// array and the memory its elements describe, until the operation is
    /// complete.
    pub(crate) unsafe fn transmit_packets(
        socket: RawSocket,
        packets: *const PacketElement,
        count: u32,
        overlapped: *mut c_void,
        flags: u32,
    ) -> Result<bool> {
        let function = extension(socket, &WSAID_TRANSMITPACKETS)?;
        // SAFETY: the function the provider gave for that GUID, which has
        // this type.
        let transmit_packets =
            unsafe { core::mem::transmute::<*mut c_void, TransmitPackets>(function) };
        // SAFETY: the caller's contract. The system chooses the size of
        // each send.
        let ok = unsafe { transmit_packets(socket, packets, count, 0, overlapped, flags) };
        started(ok != 0)
    }

    /// `AcceptEx`: accepts a connection of `listener` on `socket`, which
    /// is new, and writes the two addresses to `output`.
    ///
    /// # Safety
    ///
    /// `overlapped` must point to an `OVERLAPPED` that lives, with the
    /// `2 * ACCEPT_ADDR` writable bytes at `output`, until the operation
    /// is complete.
    pub(crate) unsafe fn accept_overlapped(
        listener: RawSocket,
        socket: RawSocket,
        output: *mut u8,
        overlapped: *mut c_void,
    ) -> Result<bool> {
        let mut received = 0;
        // SAFETY: the caller's contract. No data is waited for.
        let ok = unsafe {
            ws2::AcceptEx(
                listener,
                socket,
                output.cast(),
                0,
                ACCEPT_ADDR as u32,
                ACCEPT_ADDR as u32,
                &raw mut received,
                overlapped,
            )
        };
        started(ok != 0)
    }

    /// Makes a socket `AcceptEx` connected one like any other
    /// (`SO_UPDATE_ACCEPT_CONTEXT`): until then it has no addresses and
    /// cannot be shut down.
    pub(crate) fn accept_finish(listener: RawSocket, socket: RawSocket) -> Result<()> {
        // SAFETY: the option reads one `SOCKET`.
        cvt(unsafe {
            ws2::setsockopt(
                socket,
                SOL_SOCKET,
                SO_UPDATE_ACCEPT_CONTEXT,
                (&raw const listener).cast(),
                size_of::<usize>() as i32,
            )
        })
    }

    /// `ConnectEx`, which each socket's provider has to be asked for.
    fn connect_ex(socket: RawSocket) -> Result<ConnectEx> {
        let function = extension(socket, &WSAID_CONNECTEX)?;
        // SAFETY: the function the provider gave for that GUID, which has
        // this type.
        Ok(unsafe { core::mem::transmute::<*mut c_void, ConnectEx>(function) })
    }

    /// The function of the socket's provider that `guid` names
    /// (`SIO_GET_EXTENSION_FUNCTION_POINTER`): never null.
    pub(super) fn extension(socket: RawSocket, guid: &Guid) -> Result<*mut c_void> {
        let mut function: *mut c_void = ptr::null_mut();
        let mut returned = 0;
        // SAFETY: the call reads a GUID and writes one function pointer.
        cvt(unsafe {
            ws2::WSAIoctl(
                socket,
                SIO_GET_EXTENSION_FUNCTION_POINTER,
                ptr::from_ref(guid).cast(),
                size_of::<Guid>() as u32,
                (&raw mut function).cast(),
                size_of::<*mut c_void>() as u32,
                &raw mut returned,
                ptr::null_mut(),
                ptr::null(),
            )
        })?;
        if function.is_null() {
            return Err(ErrorKind::Unsupported.into());
        }
        Ok(function)
    }

    /// `ConnectEx`: connects `socket`, which must be bound, to `addr`.
    ///
    /// # Safety
    ///
    /// `overlapped` must point to an `OVERLAPPED` that lives until the
    /// operation is complete.
    pub(crate) unsafe fn connect_overlapped(
        socket: RawSocket,
        addr: &RawAddr,
        overlapped: *mut c_void,
    ) -> Result<bool> {
        let connect_ex = connect_ex(socket)?;
        // SAFETY: the address is read by the call; the rest is the
        // caller's contract. Nothing is sent with the connection.
        let ok = unsafe {
            connect_ex(
                socket,
                addr.as_ptr(),
                addr.len() as i32,
                ptr::null(),
                0,
                ptr::null_mut(),
                overlapped,
            )
        };
        started(ok != 0)
    }

    /// Makes a socket `ConnectEx` connected one like any other
    /// (`SO_UPDATE_CONNECT_CONTEXT`).
    pub(crate) fn connect_finish(socket: RawSocket) -> Result<()> {
        // SAFETY: the option takes no value.
        cvt(unsafe {
            ws2::setsockopt(
                socket,
                SOL_SOCKET,
                SO_UPDATE_CONNECT_CONTEXT,
                ptr::null(),
                0,
            )
        })
    }
}
