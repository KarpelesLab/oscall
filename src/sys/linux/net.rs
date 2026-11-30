//! `net` on Linux and fullrust: the socket system calls, made directly on
//! every architecture (32-bit x86 has had them next to `socketcall` since
//! Linux 4.3).
//!
//! Constants are those of `include/uapi/asm-generic/socket.h`,
//! `linux/in.h`, `linux/in6.h` and `linux/tcp.h`, which every architecture
//! oscall supports shares.

use core::mem::size_of;
use core::time::Duration;

use crate::io::{IoSlice, IoSliceMut};
use crate::net::{Direction, Family, Opt, Protocol, RawAddr, RecvFlags, SendFlags, Shutdown, Type};
use crate::sys::syscall;
use crate::{ErrorKind, Result};

pub(crate) type RawSocket = i32;

pub(crate) const AF_UNIX: u16 = 1;
pub(crate) const AF_INET: u16 = 2;
pub(crate) const AF_INET6: u16 = 10;
/// `sockaddr` starts with a 16-bit family.
pub(crate) const SOCKADDR_LEN_BYTE: bool = false;
/// The size of `sun_path`.
pub(crate) const UNIX_PATH_MAX: usize = 108;
pub(crate) const UNIX_ABSTRACT: bool = true;

const SOCK_STREAM: i32 = 1;
const SOCK_DGRAM: i32 = 2;
const SOCK_RAW: i32 = 3;
const SOCK_SEQPACKET: i32 = 5;
/// `O_CLOEXEC`, which has this value on every supported architecture.
const SOCK_CLOEXEC: i32 = 0o2000000;

const MSG_OOB: i32 = 1;
const MSG_PEEK: i32 = 2;
const MSG_DONTROUTE: i32 = 4;
const MSG_CTRUNC: i32 = 8;
const MSG_TRUNC: i32 = 0x20;
const MSG_DONTWAIT: i32 = 0x40;
const MSG_WAITALL: i32 = 0x100;
const MSG_NOSIGNAL: i32 = 0x4000;
const MSG_CMSG_CLOEXEC: i32 = 0x40000000;

const FIONBIO: u32 = 0x5421;

const SOL_SOCKET: i32 = 1;
const IPPROTO_IP: i32 = 0;
const IPPROTO_TCP: i32 = 6;
const IPPROTO_IPV6: i32 = 41;

const SO_REUSEADDR: i32 = 2;
const SO_TYPE: i32 = 3;
const SO_ERROR: i32 = 4;
const SO_BROADCAST: i32 = 6;
const SO_SNDBUF: i32 = 7;
const SO_RCVBUF: i32 = 8;
const SO_KEEPALIVE: i32 = 9;
const SO_LINGER: i32 = 13;
const SO_REUSEPORT: i32 = 15;
const SO_PEERCRED: i32 = 17;
// The timeouts are a `timeval` of two longs under the old names, and of two
// 64-bit integers under the new ones: the same thing on 64-bit targets,
// where the old names are the ones every kernel and emulator knows.
#[cfg(target_pointer_width = "64")]
const SO_RCVTIMEO: i32 = 20; // SO_RCVTIMEO_OLD
#[cfg(target_pointer_width = "64")]
const SO_SNDTIMEO: i32 = 21; // SO_SNDTIMEO_OLD
#[cfg(target_pointer_width = "32")]
const SO_RCVTIMEO: i32 = 66; // SO_RCVTIMEO_NEW
#[cfg(target_pointer_width = "32")]
const SO_SNDTIMEO: i32 = 67; // SO_SNDTIMEO_NEW

const SO_BINDTOIFINDEX: i32 = 62;

const TCP_NODELAY: i32 = 1;
const TCP_CORK: i32 = 3;
const TCP_KEEPIDLE: i32 = 4;
const TCP_KEEPINTVL: i32 = 5;
const TCP_KEEPCNT: i32 = 6;
const TCP_QUICKACK: i32 = 12;
const TCP_FASTOPEN: i32 = 23;
const IP_TTL: i32 = 2;
const IP_MULTICAST_TTL: i32 = 33;
const IP_MULTICAST_LOOP: i32 = 34;
const IP_ADD_MEMBERSHIP: i32 = 35;
const IP_DROP_MEMBERSHIP: i32 = 36;
const IPV6_UNICAST_HOPS: i32 = 16;
const IPV6_MULTICAST_HOPS: i32 = 18;
const IPV6_MULTICAST_LOOP: i32 = 19;
const IPV6_ADD_MEMBERSHIP: i32 = 20;
const IPV6_DROP_MEMBERSHIP: i32 = 21;
const IPV6_V6ONLY: i32 = 26;

/// # Safety
///
/// `socket` must be an open descriptor that nothing uses afterwards.
pub(crate) unsafe fn close(socket: RawSocket) {
    // SAFETY: the caller's contract is that of `sys::close`.
    unsafe { crate::sys::close(socket) }
}

fn family(family: Family) -> i32 {
    (match family {
        Family::Ipv4 => AF_INET,
        Family::Ipv6 => AF_INET6,
        Family::Unix => AF_UNIX,
    }) as i32
}

fn socket_kind(ty: Type) -> i32 {
    match ty {
        Type::Stream => SOCK_STREAM,
        Type::Datagram => SOCK_DGRAM,
        Type::Raw => SOCK_RAW,
        Type::SeqPacket => SOCK_SEQPACKET,
    }
}

pub(crate) fn socket(domain: Family, ty: Type, protocol: Protocol) -> Result<RawSocket> {
    let ty = socket_kind(ty) | SOCK_CLOEXEC;
    // SAFETY: socket takes three integers.
    let fd = unsafe { syscall!(SOCKET, family(domain), ty, protocol.number()) }?;
    Ok(fd as RawSocket)
}

pub(crate) fn pair(ty: Type) -> Result<(RawSocket, RawSocket)> {
    let mut fds = [0i32; 2];
    let ty = socket_kind(ty) | SOCK_CLOEXEC;
    // SAFETY: socketpair writes two descriptors to `fds`.
    unsafe { syscall!(SOCKETPAIR, AF_UNIX, ty, 0, fds.as_mut_ptr()) }?;
    Ok((fds[0], fds[1]))
}

pub(crate) fn bind(socket: RawSocket, addr: &RawAddr) -> Result<()> {
    // SAFETY: `addr` holds `len` initialized bytes.
    unsafe { syscall!(BIND, socket, addr.as_ptr(), addr.len()) }?;
    Ok(())
}

pub(crate) fn connect(socket: RawSocket, addr: &RawAddr) -> Result<()> {
    // SAFETY: `addr` holds `len` initialized bytes.
    unsafe { syscall!(CONNECT, socket, addr.as_ptr(), addr.len()) }?;
    Ok(())
}

pub(crate) fn listen(socket: RawSocket, backlog: i32) -> Result<()> {
    // SAFETY: listen takes two integers.
    unsafe { syscall!(LISTEN, socket, backlog) }?;
    Ok(())
}

pub(crate) fn accept(socket: RawSocket, addr: &mut RawAddr) -> Result<RawSocket> {
    let mut len = RawAddr::CAPACITY as u32;
    // SAFETY: the kernel writes at most `len` bytes to `addr`, and the
    // address's real length to `len`. The new socket is always blocking.
    let fd = unsafe {
        syscall!(
            ACCEPT4,
            socket,
            addr.as_mut_ptr(),
            &raw mut len,
            SOCK_CLOEXEC
        )
    }?;
    addr.set_len(len as usize);
    Ok(fd as RawSocket)
}

fn send_flags(flags: SendFlags) -> i32 {
    let mut raw = MSG_NOSIGNAL;
    if flags.contains(SendFlags::OUT_OF_BAND) {
        raw |= MSG_OOB;
    }
    if flags.contains(SendFlags::DONT_ROUTE) {
        raw |= MSG_DONTROUTE;
    }
    if flags.contains(crate::net::unix::SEND_DONT_WAIT) {
        raw |= MSG_DONTWAIT;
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
    if flags.contains(crate::net::unix::RECV_DONT_WAIT) {
        raw |= MSG_DONTWAIT;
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
    let (to, to_len) = match addr {
        Some(addr) => (addr.as_ptr(), addr.len()),
        None => (core::ptr::null(), 0),
    };
    // SAFETY: the kernel reads `buf`, and `to_len` bytes at `to` when it is
    // not null. There is no `send` system call on most architectures: it is
    // `sendto` with no address.
    unsafe { syscall!(SENDTO, socket, buf.as_ptr(), buf.len(), raw, to, to_len) }
}

pub(crate) fn recv(
    socket: RawSocket,
    buf: &mut [u8],
    flags: RecvFlags,
    addr: Option<&mut RawAddr>,
) -> Result<usize> {
    let raw = recv_flags(flags);
    let (ptr, len) = (buf.as_mut_ptr(), buf.len());
    match addr {
        Some(addr) => {
            let mut addr_len = RawAddr::CAPACITY as u32;
            let from = addr.as_mut_ptr();
            // SAFETY: the kernel writes at most `len` bytes to `buf`, at
            // most `addr_len` to `addr`, and the address's length.
            let n = unsafe { syscall!(RECVFROM, socket, ptr, len, raw, from, &raw mut addr_len) }?;
            addr.set_len(addr_len as usize);
            Ok(n)
        }
        // SAFETY: the kernel writes at most `len` bytes to `buf`.
        None => unsafe { syscall!(RECVFROM, socket, ptr, len, raw, 0, 0) },
    }
}

/// `struct user_msghdr` (`include/linux/socket.h`): pointers and `size_t`
/// lengths, apart from the length of the address, which is an `int`. The
/// same declaration is right for 32-bit and 64-bit targets.
#[repr(C)]
struct MsgHdr {
    name: *mut u8,
    name_len: i32,
    iov: *mut u8,
    iov_len: usize,
    control: *mut u8,
    control_len: usize,
    flags: u32,
}

/// `sendmsg`: the buffers of `iov`, to `addr` if there is one, with the
/// control messages `control` holds.
fn sendmsg(
    socket: RawSocket,
    bufs: &[IoSlice<'_>],
    flags: i32,
    addr: Option<&RawAddr>,
    control: &[u8],
) -> Result<usize> {
    let (name, name_len) = match addr {
        Some(addr) => (addr.as_ptr().cast_mut(), addr.len() as i32),
        None => (core::ptr::null_mut(), 0),
    };
    let msg = MsgHdr {
        name,
        name_len,
        // `IoSlice` is a transparent `iovec`.
        iov: bufs.as_ptr().cast_mut().cast(),
        iov_len: bufs.len(),
        control: if control.is_empty() {
            core::ptr::null_mut()
        } else {
            control.as_ptr().cast_mut()
        },
        control_len: control.len(),
        flags: 0,
    };
    // SAFETY: the kernel only reads what `msg` points to: the address, the
    // `iovec`s and the readable buffers they describe, the control data.
    unsafe { syscall!(SENDMSG, socket, &raw const msg, flags) }
}

/// `recvmsg`. Returns the number of bytes received, the flags of the
/// message (`MSG_TRUNC`, `MSG_CTRUNC`) and the length of the control data
/// written to `control`.
fn recvmsg(
    socket: RawSocket,
    bufs: &mut [IoSliceMut<'_>],
    flags: i32,
    addr: Option<&mut RawAddr>,
    control: &mut [u8],
) -> Result<(usize, i32, usize)> {
    let (control, control_len) = if control.is_empty() {
        (core::ptr::null_mut(), 0)
    } else {
        (control.as_mut_ptr(), control.len())
    };
    let mut addr = addr;
    let (name, name_len) = match addr.as_deref_mut() {
        Some(addr) => (addr.as_mut_ptr(), RawAddr::CAPACITY as i32),
        None => (core::ptr::null_mut(), 0),
    };
    // No buffer at all is passed as one empty buffer: the same thing to the
    // kernel, but qemu-user answers 0 to a `recvmsg` without buffers by
    // itself, and leaves the datagram in the socket.
    let mut empty = [IoSliceMut::new(&mut [])];
    let (iov, iov_len) = if bufs.is_empty() {
        (empty.as_mut_ptr().cast(), 1)
    } else {
        (bufs.as_mut_ptr().cast(), bufs.len())
    };
    let mut msg = MsgHdr {
        name,
        name_len,
        // `IoSliceMut` is a transparent `iovec`.
        iov,
        iov_len,
        control,
        control_len,
        flags: 0,
    };
    // SAFETY: the kernel writes to the writable buffers the `iovec`s
    // describe, at most `name_len` bytes to the address (which `addr`
    // borrows mutably) and `control_len` to `control`, and updates `msg`.
    let n = unsafe { syscall!(RECVMSG, socket, &raw mut msg, flags) }?;
    if let Some(addr) = addr {
        addr.set_len(msg.name_len.max(0) as usize);
    }
    Ok((n, msg.flags as i32, msg.control_len.min(control_len)))
}

pub(crate) fn send_vectored(
    socket: RawSocket,
    bufs: &[IoSlice<'_>],
    flags: SendFlags,
    addr: Option<&RawAddr>,
) -> Result<usize> {
    sendmsg(socket, bufs, send_flags(flags), addr, &[])
}

pub(crate) fn recv_vectored(
    socket: RawSocket,
    bufs: &mut [IoSliceMut<'_>],
    flags: RecvFlags,
    addr: Option<&mut RawAddr>,
) -> Result<(usize, bool)> {
    let (n, flags, _) = recvmsg(socket, bufs, recv_flags(flags), addr, &mut [])?;
    Ok((n, flags & MSG_TRUNC != 0))
}

/// The size of `cmsg_len` in `struct cmsghdr`, a `size_t`, which is also
/// what control messages are aligned to. Two `int`s follow it: the level
/// and the type.
pub(crate) const CMSG_LEN_BYTES: usize = size_of::<usize>();
pub(crate) const CMSG_SOL_SOCKET: i32 = SOL_SOCKET;
pub(crate) const SCM_RIGHTS: i32 = 1;

pub(crate) fn send_control(
    socket: RawSocket,
    bufs: &[IoSlice<'_>],
    flags: SendFlags,
    control: &[u8],
) -> Result<usize> {
    sendmsg(socket, bufs, send_flags(flags), None, control)
}

/// Receives with control data. Returns the number of bytes received,
/// whether the data and the control data were truncated, and the length of
/// the control data.
pub(crate) fn recv_control(
    socket: RawSocket,
    bufs: &mut [IoSliceMut<'_>],
    flags: RecvFlags,
    control: &mut [u8],
) -> Result<(usize, bool, bool, usize)> {
    // The descriptors received are close-on-exec from the start.
    let flags = recv_flags(flags) | MSG_CMSG_CLOEXEC;
    let (n, flags, len) = recvmsg(socket, bufs, flags, None, control)?;
    Ok((n, flags & MSG_TRUNC != 0, flags & MSG_CTRUNC != 0, len))
}

/// Makes a descriptor that `recv_control` received private to the process:
/// it already is.
pub(crate) fn received_handle(_fd: i32) -> Result<()> {
    Ok(())
}

/// `struct ucred`.
#[repr(C)]
struct Ucred {
    pid: i32,
    uid: u32,
    gid: u32,
}

/// The user, the group and the process of the peer.
pub(crate) fn peer_cred(socket: RawSocket) -> Result<(u32, u32, Option<u32>)> {
    let value = Ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    // SAFETY: SO_PEERCRED yields a `struct ucred`.
    let value = unsafe { getsockopt(socket, SOL_SOCKET, SO_PEERCRED, value) }?;
    // A socket that has no peer, or is not a Unix-domain one, has "no
    // credentials": no process, and the user and group -1.
    if value.pid == 0 && value.uid == u32::MAX {
        return Err(crate::Error::from_raw_os_error(crate::sys::errno::ENOTCONN));
    }
    Ok((
        value.uid,
        value.gid,
        (value.pid > 0).then_some(value.pid as u32),
    ))
}

pub(crate) fn shutdown(socket: RawSocket, how: Shutdown) -> Result<()> {
    let how = match how {
        Shutdown::Read => 0,  // SHUT_RD
        Shutdown::Write => 1, // SHUT_WR
        Shutdown::Both => 2,  // SHUT_RDWR
    };
    // SAFETY: shutdown takes two integers.
    unsafe { syscall!(SHUTDOWN, socket, how) }?;
    Ok(())
}

pub(crate) fn local_addr(socket: RawSocket, addr: &mut RawAddr) -> Result<()> {
    let mut len = RawAddr::CAPACITY as u32;
    // SAFETY: the kernel writes at most `len` bytes to `addr`.
    unsafe { syscall!(GETSOCKNAME, socket, addr.as_mut_ptr(), &raw mut len) }?;
    addr.set_len(len as usize);
    Ok(())
}

pub(crate) fn peer_addr(socket: RawSocket, addr: &mut RawAddr) -> Result<()> {
    let mut len = RawAddr::CAPACITY as u32;
    // SAFETY: the kernel writes at most `len` bytes to `addr`.
    unsafe { syscall!(GETPEERNAME, socket, addr.as_mut_ptr(), &raw mut len) }?;
    addr.set_len(len as usize);
    Ok(())
}

pub(crate) fn set_nonblocking(socket: RawSocket, nonblocking: bool) -> Result<()> {
    let mut value = nonblocking as i32;
    // SAFETY: FIONBIO reads an int.
    unsafe { syscall!(IOCTL, socket, FIONBIO, &raw mut value) }?;
    Ok(())
}

/// Sets an option whose value is a `T`.
///
/// # Safety
///
/// `T` must be the type the option takes, with no padding.
unsafe fn setsockopt<T>(socket: RawSocket, level: i32, name: i32, value: &T) -> Result<()> {
    // SAFETY: the kernel reads `size_of::<T>()` bytes at `value`.
    unsafe {
        syscall!(
            SETSOCKOPT,
            socket,
            level,
            name,
            value as *const T,
            size_of::<T>()
        )
    }?;
    Ok(())
}

/// Reads an option whose value is a `T`, over the initial `value`.
///
/// # Safety
///
/// `T` must be the type the option yields, valid for any bit pattern.
unsafe fn getsockopt<T>(socket: RawSocket, level: i32, name: i32, mut value: T) -> Result<T> {
    let mut len = size_of::<T>() as u32;
    // SAFETY: the kernel writes at most `len` bytes at `value`.
    unsafe {
        syscall!(
            GETSOCKOPT,
            socket,
            level,
            name,
            &raw mut value,
            &raw mut len
        )
    }?;
    Ok(value)
}

/// The level and name of an integer option.
fn option(opt: Opt) -> (i32, i32) {
    match opt {
        Opt::ReuseAddr => (SOL_SOCKET, SO_REUSEADDR),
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
    // SAFETY: these options are an int.
    unsafe { setsockopt(socket, level, name, &value) }
}

pub(crate) fn get_opt(socket: RawSocket, opt: Opt) -> Result<i32> {
    let (level, name) = option(opt);
    // SAFETY: these options are an int.
    unsafe { getsockopt(socket, level, name, 0i32) }
}

/// The integer options of the extension modules.
#[derive(Clone, Copy)]
pub(crate) enum ExtOpt {
    ReusePort,
    Cork,
    QuickAck,
    FastOpen,
}

fn ext_option(opt: ExtOpt) -> (i32, i32) {
    match opt {
        ExtOpt::ReusePort => (SOL_SOCKET, SO_REUSEPORT),
        ExtOpt::Cork => (IPPROTO_TCP, TCP_CORK),
        ExtOpt::QuickAck => (IPPROTO_TCP, TCP_QUICKACK),
        ExtOpt::FastOpen => (IPPROTO_TCP, TCP_FASTOPEN),
    }
}

pub(crate) fn set_ext_opt(socket: RawSocket, opt: ExtOpt, value: i32) -> Result<()> {
    let (level, name) = ext_option(opt);
    // SAFETY: these options are an int.
    unsafe { setsockopt(socket, level, name, &value) }
}

pub(crate) fn get_ext_opt(socket: RawSocket, opt: ExtOpt) -> Result<i32> {
    let (level, name) = ext_option(opt);
    // SAFETY: these options are an int.
    unsafe { getsockopt(socket, level, name, 0i32) }
}

pub(crate) fn bind_interface(socket: RawSocket, index: u32) -> Result<()> {
    // SAFETY: SO_BINDTOIFINDEX is an int.
    unsafe { setsockopt(socket, SOL_SOCKET, SO_BINDTOIFINDEX, &(index as i32)) }
}

pub(crate) fn bound_interface(socket: RawSocket) -> Result<u32> {
    // SAFETY: SO_BINDTOIFINDEX is an int.
    let index = unsafe { getsockopt(socket, SOL_SOCKET, SO_BINDTOIFINDEX, 0i32) }?;
    Ok(index.max(0) as u32)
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

/// `struct linger`.
#[repr(C)]
struct Linger {
    onoff: i32,
    seconds: i32,
}

pub(crate) fn set_linger(socket: RawSocket, seconds: Option<u32>) -> Result<()> {
    let value = Linger {
        onoff: seconds.is_some() as i32,
        seconds: seconds.unwrap_or(0).min(i32::MAX as u32) as i32,
    };
    // SAFETY: SO_LINGER takes a `struct linger`.
    unsafe { setsockopt(socket, SOL_SOCKET, SO_LINGER, &value) }
}

pub(crate) fn linger(socket: RawSocket) -> Result<Option<u32>> {
    let value = Linger {
        onoff: 0,
        seconds: 0,
    };
    // SAFETY: SO_LINGER yields a `struct linger`.
    let value = unsafe { getsockopt(socket, SOL_SOCKET, SO_LINGER, value) }?;
    Ok((value.onoff != 0).then_some(value.seconds.max(0) as u32))
}

/// `struct __kernel_sock_timeval`, which is also the `timeval` of 64-bit
/// targets.
#[repr(C)]
struct Timeval {
    sec: i64,
    usec: i64,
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
    let value = match timeout {
        None => Timeval { sec: 0, usec: 0 },
        Some(time) => {
            let sec = time.as_secs().min(i64::MAX as u64) as i64;
            // Rounded up to the microsecond: zero would mean no timeout.
            let usec = time.subsec_nanos().div_ceil(1000) as i64;
            if usec == 1_000_000 {
                Timeval {
                    sec: sec.saturating_add(1),
                    usec: 0,
                }
            } else {
                Timeval { sec, usec }
            }
        }
    };
    // SAFETY: the option takes this structure (see `SO_RCVTIMEO`).
    unsafe { setsockopt(socket, SOL_SOCKET, timeout_name(direction), &value) }
}

pub(crate) fn timeout(socket: RawSocket, direction: Direction) -> Result<Option<Duration>> {
    let value = Timeval { sec: 0, usec: 0 };
    // SAFETY: the option yields this structure (see `SO_RCVTIMEO`).
    let value = unsafe { getsockopt(socket, SOL_SOCKET, timeout_name(direction), value) }?;
    if value.sec <= 0 && value.usec <= 0 {
        return Ok(None);
    }
    let micros = value.usec.clamp(0, 999_999) as u32;
    Ok(Some(Duration::new(value.sec.max(0) as u64, micros * 1000)))
}

pub(crate) fn membership_v4(
    socket: RawSocket,
    join: bool,
    group: [u8; 4],
    interface: [u8; 4],
) -> Result<()> {
    // `struct ip_mreq`: the group, then the address of the interface.
    let value = [group, interface];
    let name = if join {
        IP_ADD_MEMBERSHIP
    } else {
        IP_DROP_MEMBERSHIP
    };
    // SAFETY: the option takes a `struct ip_mreq`.
    unsafe { setsockopt(socket, IPPROTO_IP, name, &value) }
}

/// `struct ipv6_mreq`.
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
    // SAFETY: the option takes a `struct ipv6_mreq`.
    unsafe { setsockopt(socket, IPPROTO_IPV6, name, &value) }
}
