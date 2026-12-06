//! Name resolution on Linux, where the kernel has none: the sources the
//! `hosts` line of `/etc/nsswitch.conf` names, in its order and with its
//! actions, as far as oscall knows them: `files` (`/etc/hosts`), `dns`
//! (the name servers of `/etc/resolv.conf`, asked by `net::dns`),
//! `myhostname`, and `resolve` (`systemd-resolved`, over varlink). The
//! others are taken as not installed. Without the line, `files dns`.

use core::ffi::CStr;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};

use crate::net::IpVersion;
use crate::net::dns::conf::{Source, Status, Switch};
use crate::net::dns::sort::{self, Policy, Replaced};
use crate::net::dns::{self, Config, conf};
use crate::sys::route;
use crate::sys::{errno, syscall};
use crate::{Error, ErrorKind, Result};

const AT_FDCWD: i32 = -100;
const O_RDONLY: usize = 0;
/// The same on every architecture oscall supports.
const O_CLOEXEC: usize = 0o2000000;

/// Calls `f` with each line of the file at `path`, without its end of
/// line, until `f` says to stop. A line longer than the buffer is left
/// out: no line of these files that means something is.
fn lines(path: &CStr, f: impl FnMut(&[u8]) -> bool) -> Result<()> {
    records(path, b'\n', f)
}

/// As [`lines`], for records that end with `end`.
fn records(path: &CStr, end: u8, mut f: impl FnMut(&[u8]) -> bool) -> Result<()> {
    // SAFETY: the path is NUL-terminated, and opening a file for reading
    // has no effect on the process but the descriptor returned.
    let fd = unsafe { syscall!(OPENAT, AT_FDCWD, path.as_ptr(), O_RDONLY | O_CLOEXEC, 0) }?;
    let mut buf = [0u8; 4096];
    let mut filled = 0;
    // Inside a line that did not fit: what is read belongs to it until
    // its end.
    let mut skipping = false;
    let result = 'file: loop {
        // SAFETY: the destination is the unfilled end of `buf`, which is
        // never empty here.
        let read = unsafe { syscall!(READ, fd, buf.as_mut_ptr().add(filled), buf.len() - filled) };
        let read = match read {
            Ok(read) => read,
            // Reading a file is not a wait a signal should end.
            Err(error) if error.raw_os_error() == errno::EINTR => continue,
            Err(error) => break Err(error),
        };
        if read == 0 {
            // The last line may have no end.
            if filled != 0 && !skipping {
                f(&buf[..filled]);
            }
            break Ok(());
        }
        filled += read;
        let mut start = 0;
        while let Some(len) = buf[start..filled].iter().position(|&byte| byte == end) {
            if !skipping && !f(&buf[start..start + len]) {
                break 'file Ok(());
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
    };
    // SAFETY: `fd` was opened above and is used by nothing else.
    unsafe { crate::sys::close(fd as i32) };
    result
}

/// `AT_SECURE`: whether the process runs with more privileges than its
/// caller had (set-user-ID and the like).
const AT_SECURE: usize = 23;

pub(crate) fn config() -> Result<Config> {
    let mut config = Config::empty();
    let read = lines(c"/etc/resolv.conf", |line| {
        conf::resolv_line(line, &mut config);
        true
    });
    match read {
        Ok(()) => {}
        // No file: the defaults, as for a C library.
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    // The variables, in the environment the process was started with
    // (what the kernel kept: see `process::vars`): `LOCALDOMAIN` is the
    // search list, `RES_OPTIONS` more options. A program that runs with
    // privileges its caller did not have ignores them, as the dynamic
    // linker of glibc removes them then; so does one that cannot tell
    // (no `/proc/self/auxv`). An environment that cannot be read has
    // none.
    if crate::sys::auxv::get(AT_SECURE) == Some(0) {
        let _ = records(c"/proc/self/environ", 0, |var| {
            if let Some(domains) = var.strip_prefix(b"LOCALDOMAIN=") {
                config.replace_search(conf::split(domains));
            } else if let Some(options) = var.strip_prefix(b"RES_OPTIONS=") {
                conf::options(conf::split(options), &mut config);
            }
            true
        });
    }
    Ok(config.or_local())
}

/// The policy of RFC 6724: that of `/etc/gai.conf`, as far as the file
/// has one, and the default otherwise.
pub(crate) fn policy() -> Policy {
    let mut policy = Policy::DEFAULT;
    let mut replaced = Replaced::default();
    let _ = lines(c"/etc/gai.conf", |line| {
        policy.gai_line(line, &mut replaced);
        true
    });
    policy.finish(&replaced);
    policy
}

/// Says of each source of `sources` whether it is deprecated, whether it
/// is a home address, and whether its interface is a tunnel, as the
/// kernel has them. What cannot be found out is left as it is: no
/// difference.
pub(crate) fn source_states(sources: &mut [sort::Source]) {
    // Nothing to tell apart.
    if sources
        .iter()
        .filter(|source| source.addr.is_some())
        .count()
        < 2
    {
        return;
    }
    let _ = route::addresses(&mut |addr, interface, flags| {
        for source in sources.iter_mut() {
            // An address on several interfaces: the first.
            if source.addr == Some(addr) && source.interface == 0 {
                source.interface = interface;
                source.deprecated = flags & route::IFA_F_DEPRECATED != 0;
                source.home = flags & route::IFA_F_HOMEADDRESS != 0;
            }
        }
    });
    if sources.iter().all(|source| source.interface == 0) {
        return;
    }
    let _ = route::tunnels(&mut |index, tunnel| {
        for source in sources.iter_mut() {
            if source.interface == index {
                source.tunnel = tunnel;
            }
        }
    });
}

/// The `hosts` line of `/etc/nsswitch.conf`, or `files dns` without one.
fn switch() -> Switch {
    let mut found = None;
    let _ = lines(c"/etc/nsswitch.conf", |line| {
        found = conf::hosts_switch(line);
        found.is_none()
    });
    found.unwrap_or(Switch::DEFAULT)
}

/// Where the addresses found are written.
struct Found<'a> {
    addrs: &'a mut [SocketAddr],
    count: usize,
    /// Whether there was an address of the kind asked for, written or
    /// not: with nowhere to write, the name is known all the same.
    known: bool,
    port: u16,
    version: IpVersion,
}

impl Found<'_> {
    /// Writes `addr`, if it is of the kind asked for and there is room,
    /// with `interface` as its scope when it is of a link.
    fn push(&mut self, addr: IpAddr, interface: u32) {
        let wanted = match self.version {
            IpVersion::Any => true,
            IpVersion::V4 => addr.is_ipv4(),
            IpVersion::V6 => addr.is_ipv6(),
        };
        if !wanted {
            return;
        }
        self.known = true;
        if let Some(slot) = self.addrs.get_mut(self.count) {
            *slot = match addr {
                IpAddr::V6(v6) if link_local(&addr) => {
                    SocketAddr::V6(SocketAddrV6::new(v6, self.port, 0, interface))
                }
                _ => SocketAddr::new(addr, self.port),
            };
            self.count += 1;
        }
    }

    /// Forgets what a source that did not succeed wrote.
    fn clear(&mut self) {
        self.count = 0;
        self.known = false;
    }

    /// The addresses, in the order to try them in.
    fn finish(self) -> Result<usize> {
        let found = self.addrs.get_mut(..self.count).ok_or(ErrorKind::Other)?;
        dns::sort(found);
        Ok(self.count)
    }
}

fn link_local(addr: &IpAddr) -> bool {
    match addr {
        IpAddr::V4(addr) => addr.is_link_local(),
        IpAddr::V6(addr) => addr.segments()[0] & 0xffc0 == 0xfe80,
    }
}

/// What a source said: its status, and the error that goes with it.
type Said = (Status, Option<Error>);

/// The status a lookup of the name servers ends with.
fn dns_status(error: Error) -> Said {
    match error.kind() {
        ErrorKind::NotFound => (Status::NotFound, None),
        ErrorKind::TimedOut => (Status::TryAgain, Some(error)),
        _ => (Status::Unavailable, Some(error)),
    }
}

/// The addresses `/etc/hosts` has for `name`. A file that is not there
/// is a source that is not available; one that cannot be read knows no
/// name.
fn files(name: &[u8], found: &mut Found<'_>) -> Said {
    let read = lines(c"/etc/hosts", |line| {
        if let Some((addr, mut names)) = conf::hosts_line(line)
            && names.any(|known| conf::same_host(known, name))
        {
            found.push(addr, 0);
        }
        true
    });
    match read {
        _ if found.known => (Status::Success, None),
        Err(error) if error.kind() == ErrorKind::NotFound => (Status::Unavailable, Some(error)),
        _ => (Status::NotFound, None),
    }
}

/// The name of the machine, as the kernel has it (`uname`).
fn hostname(buf: &mut [u8; 65]) -> Option<&[u8]> {
    let names = crate::sys::process::cred::uname().ok()?;
    *buf = names[1];
    let len = buf.iter().position(|&byte| byte == 0).unwrap_or(buf.len());
    (len != 0).then(|| &buf[..len])
}

/// Whether `addr` is one of the machine's own that `myhostname` gives for
/// its name: of an interface, not of the loopback nor of a link.
fn own(addr: &IpAddr) -> bool {
    !addr.is_loopback() && !link_local(addr)
}

/// What `nss-myhostname` says of `name`: the name of the machine has its
/// addresses, or `127.0.0.2` and `::1` when it has none. (`localhost` is
/// answered before any source; `_gateway` and `_outbound`, which need
/// the routes, are not known.)
fn myhostname(name: &[u8], found: &mut Found<'_>) -> Said {
    let mut buf = [0u8; 65];
    match hostname(&mut buf) {
        Some(host) if conf::same_host(host, name) => {}
        _ => return (Status::NotFound, None),
    }
    let _ = crate::net::interface_addrs(|interface| {
        if own(&interface.addr()) {
            found.push(interface.addr(), interface.interface());
        }
    });
    if !found.known {
        found.push(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), 0);
        found.push(IpAddr::V6(Ipv6Addr::LOCALHOST), 0);
    }
    if found.known {
        (Status::Success, None)
    } else {
        (Status::NotFound, None)
    }
}

pub(crate) fn resolve(
    host: &str,
    port: u16,
    version: IpVersion,
    addrs: &mut [SocketAddr],
) -> Result<usize> {
    let name = host.as_bytes();
    let mut found = Found {
        addrs,
        count: 0,
        known: false,
        port,
        version,
    };
    // `localhost` is this machine, whatever any source says (RFC 6761):
    // the addresses `/etc/hosts` gives it, or the loopback.
    if conf::is_localhost(name) {
        files(name, &mut found);
        if !found.known {
            found.push(IpAddr::V6(Ipv6Addr::LOCALHOST), 0);
            found.push(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        }
        return found.finish();
    }
    let mut said: Said = (Status::NotFound, None);
    for (source, ends) in switch().sources() {
        found.clear();
        said = match source {
            Source::Files => files(name, &mut found),
            // A name `/etc/hosts` has, with no address of the kind asked
            // for, is still asked of the servers: so does glibc.
            Source::Dns => {
                match config().and_then(|config| config.resolve(host, port, version, found.addrs)) {
                    Ok(count) => {
                        found.count = count;
                        (Status::Success, None)
                    }
                    Err(error) => dns_status(error),
                }
            }
            Source::MyHostname => myhostname(name, &mut found),
            Source::Resolve => {
                let asked = dns::varlink::hostname(
                    dns::varlink::SOCKET,
                    host,
                    version,
                    &mut |addr, interface| {
                        found.push(addr, interface);
                    },
                );
                match asked {
                    Ok(()) if found.known => (Status::Success, None),
                    Ok(()) => (Status::NotFound, None),
                    Err((status, error)) => (status, Some(error)),
                }
            }
            // Not asked: as if it were not installed.
            Source::Other => (Status::Unavailable, None),
        };
        // Whatever the file says, a success ends the lookup: addresses
        // are not merged from several sources.
        if said.0 == Status::Success || ends(said.0) {
            break;
        }
    }
    match said {
        (Status::Success, _) => found.finish(),
        (_, Some(error)) if said.0 != Status::NotFound => Err(error),
        _ => Err(ErrorKind::NotFound.into()),
    }
}

/// Writes `name` to `buf`.
fn copy(name: &[u8], buf: &mut [u8]) -> Result<usize> {
    let slot = buf.get_mut(..name.len()).ok_or(ErrorKind::BufferTooSmall)?;
    slot.copy_from_slice(name);
    Ok(name.len())
}

/// The first name `/etc/hosts` gives `addr`.
fn files_reverse(addr: IpAddr, buf: &mut [u8]) -> Option<Result<usize>> {
    let mut found = None;
    let _ = lines(c"/etc/hosts", |line| {
        if let Some((known, mut names)) = conf::hosts_line(line)
            && known == addr
            && let Some(name) = names.next()
        {
            found = Some(copy(name, buf));
            return false;
        }
        true
    });
    found
}

/// What `nss-myhostname` says of `addr`: the loopback is `localhost`, and
/// the machine's own addresses and `127.0.0.2` are its name.
fn myhostname_reverse(addr: IpAddr, buf: &mut [u8]) -> Option<Result<usize>> {
    if addr == Ipv4Addr::LOCALHOST || addr == Ipv6Addr::LOCALHOST {
        return Some(copy(b"localhost", buf));
    }
    let mut mine = addr == Ipv4Addr::new(127, 0, 0, 2);
    if !mine && own(&addr) {
        let _ = crate::net::interface_addrs(|interface| mine |= interface.addr() == addr);
    }
    let mut name = [0u8; 65];
    let host = hostname(&mut name).filter(|_| mine)?;
    Some(copy(host, buf))
}

pub(crate) fn reverse(addr: IpAddr, buf: &mut [u8]) -> Result<usize> {
    let mut said: Said = (Status::NotFound, None);
    for (source, ends) in switch().sources() {
        let result = match source {
            Source::Files => files_reverse(addr, buf).ok_or((Status::NotFound, None)),
            Source::Dns => match config().and_then(|config| Ok(config.reverse(addr, buf)?.len())) {
                Ok(len) => Ok(Ok(len)),
                Err(error) if error.kind() == ErrorKind::BufferTooSmall => Ok(Err(error)),
                Err(error) => Err(dns_status(error)),
            },
            Source::MyHostname => myhostname_reverse(addr, buf).ok_or((Status::NotFound, None)),
            Source::Resolve => {
                let mut written = None;
                let asked = dns::varlink::address(dns::varlink::SOCKET, addr, &mut |name| {
                    // The first that is a host name.
                    match core::str::from_utf8(name) {
                        Ok(text) if dns::is_name(text) => {
                            written = Some(copy(name, buf));
                            false
                        }
                        _ => true,
                    }
                });
                match (asked, written) {
                    (Ok(()), Some(result)) => Ok(result),
                    (Ok(()), None) => Err((Status::NotFound, None)),
                    (Err((status, error)), _) => Err((status, Some(error))),
                }
            }
            Source::Other => Err((Status::Unavailable, None)),
        };
        match result {
            Ok(result) => return result,
            Err(status) => said = status,
        }
        if ends(said.0) {
            break;
        }
    }
    match said {
        (status, Some(error)) if status != Status::NotFound => Err(error),
        _ => Err(ErrorKind::NotFound.into()),
    }
}
