//! Name resolution: `net::resolve`, `net::reverse` and `net::dns`.
//!
//! Nothing here leaves the machine. The DNS client is tested against a
//! name server the test runs itself on a loopback address, which answers
//! by the name it is asked (see `zone`); the system's resolver is only
//! asked for `localhost` and for addresses.

use core::net::{IpAddr, Ipv4Addr, SocketAddr};

use oscall::ErrorKind;
use oscall::net::{self, IpVersion};

const NO_ADDR: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);

/// An address written as text.
fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

#[test]
fn literals() {
    let mut addrs = [NO_ADDR; 4];
    for (host, version) in [
        ("127.0.0.1", IpVersion::Any),
        ("192.0.2.200", IpVersion::V4),
        ("::1", IpVersion::Any),
        ("2001:db8::7", IpVersion::V6),
        ("::ffff:192.0.2.1", IpVersion::V6),
    ] {
        let count = net::resolve(host, 8080, version, &mut addrs).unwrap();
        assert_eq!(count, 1, "{host}");
        assert_eq!(addrs[0], SocketAddr::new(ip(host), 8080));
        #[cfg(feature = "alloc")]
        assert_eq!(
            net::resolve_vec(host, 8080, version).unwrap(),
            [SocketAddr::new(ip(host), 8080)]
        );
    }
    // An address of the other kind is not converted.
    for (host, version) in [("127.0.0.1", IpVersion::V6), ("::1", IpVersion::V4)] {
        let error = net::resolve(host, 1, version, &mut addrs).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::NotFound, "{host}");
    }
    // Nowhere to write it.
    assert_eq!(net::resolve("127.0.0.1", 1, IpVersion::Any, &mut []), Ok(0));
    assert_eq!(IpVersion::default(), IpVersion::Any);
}

#[test]
fn names_that_are_not() {
    let mut addrs = [NO_ADDR; 4];
    let long_label = format!("{}.example", "a".repeat(64));
    let long_name = format!("{}example", "abcdefg.".repeat(31));
    assert_eq!(long_name.len(), 255);
    for host in [
        "",
        ".",
        " ",
        "a b",
        "exa mple.com",
        "a..b",
        ".example.com",
        "example.com..",
        "h\u{e9}llo.example",
        "\u{4e16}\u{754c}",
        "a/b",
        "user@example.com",
        "example.com:80",
        "fe80::1%eth0",
        "[::1]",
        "a\0b",
        "a\nb",
        &long_label,
        &long_name,
    ] {
        let error = net::resolve(host, 80, IpVersion::Any, &mut addrs).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput, "{host:?}");
        #[cfg(feature = "alloc")]
        assert_eq!(
            net::resolve_vec(host, 80, IpVersion::Any)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput
        );
    }
}

/// `localhost` is this machine on every system, whoever answers for it.
#[test]
#[cfg(not(target_family = "wasm"))]
fn localhost() {
    let mut addrs = [NO_ADDR; 8];
    for (version, v4, v6) in [
        (IpVersion::Any, true, true),
        (IpVersion::V4, true, false),
        (IpVersion::V6, false, true),
    ] {
        for host in ["localhost", "LOCALHOST"] {
            let count = net::resolve(host, 4321, version, &mut addrs).unwrap();
            assert!(count >= 1, "{host} {version:?}");
            for addr in &addrs[..count] {
                assert!(addr.ip().is_loopback(), "{host} {version:?}: {addr}");
                assert_eq!(addr.port(), 4321);
                assert!(if addr.is_ipv4() { v4 } else { v6 }, "{version:?}: {addr}");
            }
            #[cfg(feature = "alloc")]
            assert_eq!(
                net::resolve_vec(host, 4321, version).unwrap(),
                &addrs[..count]
            );
        }
    }
    // One address at most is asked for: one is given.
    let count = net::resolve("localhost", 1, IpVersion::Any, &mut addrs[..1]).unwrap();
    assert_eq!(count, 1);
    // The address the system prefers is one this machine answers on,
    // where the machine has that kind of address at all.
    let listener = match addrs[0] {
        SocketAddr::V4(_) => std::net::TcpListener::bind("127.0.0.1:0"),
        SocketAddr::V6(_) => std::net::TcpListener::bind("[::1]:0"),
    };
    if let Ok(listener) = listener {
        let port = listener.local_addr().unwrap().port();
        net::resolve("localhost", port, IpVersion::Any, &mut addrs[..1]).unwrap();
        std::net::TcpStream::connect(addrs[0]).unwrap();
    }
}

/// RFC 6724, with what this machine has: the loopback of IPv6 first where
/// there is one (precedence), then that of IPv4 (smaller scope), then an
/// address of the Internet, which goes last also when it has no route.
#[test]
#[cfg(not(target_family = "wasm"))]
fn sort() {
    let has_v6 = std::net::UdpSocket::bind("[::1]:0").is_ok();
    let mut addrs: Vec<SocketAddr> = ["192.0.2.1:80", "127.0.0.1:80", "[::1]:80"]
        .iter()
        .map(|addr| addr.parse().unwrap())
        .collect();
    net::dns::sort(&mut addrs);
    let expected = if has_v6 {
        ["[::1]:80", "127.0.0.1:80", "192.0.2.1:80"]
    } else {
        ["127.0.0.1:80", "192.0.2.1:80", "[::1]:80"]
    };
    let expected: Vec<SocketAddr> = expected.iter().map(|addr| addr.parse().unwrap()).collect();
    assert_eq!(addrs, expected);
    net::dns::sort(&mut []);
}

/// The name of the loopback address is the system's business; it has one
/// or it does not, and what comes back is a name.
#[test]
#[cfg(not(target_family = "wasm"))]
fn reverse_of_loopback() {
    use core::net::Ipv6Addr;

    let mut buf = [0u8; 256];
    #[cfg_attr(
        not(any(target_os = "linux", target_os = "fullrust")),
        allow(unused_mut)
    )]
    let mut loopbacks = vec![
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
    ];
    // On Linux an address `/etc/hosts` does not have is asked of the name
    // servers, which are not this test's to count on.
    #[cfg(any(target_os = "linux", target_os = "fullrust"))]
    {
        let hosts = std::fs::read_to_string("/etc/hosts").unwrap_or_default();
        loopbacks.retain(|addr| {
            hosts.lines().any(|line| {
                let line = line.split('#').next().unwrap();
                let mut words = line.split_ascii_whitespace();
                words.next().and_then(|word| word.parse().ok()) == Some(*addr)
                    && words.next().is_some()
            })
        });
    }
    for addr in loopbacks {
        match net::reverse(addr, &mut buf) {
            Ok(name) => {
                assert!(!name.is_empty() && !name.ends_with('.'), "{name:?}");
                assert!(
                    name.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)),
                    "{name:?}"
                );
                let len = name.len();
                // A buffer that is too small says so.
                let error = net::reverse(addr, &mut buf[..len - 1]).unwrap_err();
                assert_eq!(error.kind(), ErrorKind::BufferTooSmall, "{addr}");
            }
            // Windows names the address after the computer, when the
            // computer has a name that is a host name.
            Err(error) => {
                if !cfg!(windows) {
                    panic!("{addr}: {error}");
                }
                assert_eq!(error.kind(), ErrorKind::NotFound, "{addr}: {error}");
            }
        }
    }
    // Where there is an `/etc/hosts`, it is read: the first name of the
    // line of 127.0.0.1.
    #[cfg(any(target_os = "linux", target_os = "fullrust"))]
    if let Ok(hosts) = std::fs::read_to_string("/etc/hosts") {
        let expected = hosts.lines().find_map(|line| {
            let line = line.split('#').next().unwrap();
            let mut words = line.split_ascii_whitespace();
            (words.next() == Some("127.0.0.1"))
                .then(|| words.next())
                .flatten()
        });
        if let Some(expected) = expected {
            assert_eq!(
                net::reverse(IpAddr::V4(Ipv4Addr::LOCALHOST), &mut buf),
                Ok(expected.trim_end_matches('.'))
            );
        }
    }
}

/// What `/etc/resolv.conf` says is what the system's configuration is.
#[test]
#[cfg(any(target_os = "linux", target_os = "fullrust"))]
fn linux_dns_config() {
    let config = net::linux::dns_config().unwrap();
    assert!(!config.servers().is_empty());
    assert!(config.servers().len() <= net::dns::MAX_SERVERS);
    match std::fs::read("/etc/resolv.conf") {
        Ok(text) => {
            let expected = net::dns::Config::from_resolv_conf(&text);
            assert_eq!(config.servers(), expected.servers());
            assert!(config.search().eq(expected.search()));
            assert_eq!(config.ndots(), expected.ndots());
            assert_eq!(config.timeout(), expected.timeout());
            assert_eq!(config.attempts(), expected.attempts());
        }
        Err(_) => assert_eq!(config.servers(), ["127.0.0.1:53".parse().unwrap()]),
    }
}

/// Services by name, from the system's file: `http` is port 80 in every
/// copy of it there is.
#[test]
#[cfg(not(target_family = "wasm"))]
fn services() {
    use oscall::net::Protocol;

    // A minimal system (a container) may have no file at all; Windows
    // always has one.
    let has_file = cfg!(windows) || std::path::Path::new("/etc/services").exists();
    match net::service_port("http", Protocol::Tcp) {
        Ok(port) => assert_eq!(port, 80),
        Err(error) => {
            assert!(!has_file, "{error}");
            assert_eq!(error.kind(), ErrorKind::NotFound);
            return;
        }
    }
    // Names are matched without case. (Ubuntu's and Windows' files have
    // http for tcp only, so no udp here.)
    assert_eq!(net::service_port("HTTP", Protocol::Tcp), Ok(80));
    assert_eq!(net::service_port("http", Protocol::Default), Ok(80));
    // Another name of the service.
    assert_eq!(net::service_port("www", Protocol::Tcp), Ok(80));
    assert_eq!(net::service_port("domain", Protocol::Udp), Ok(53));
    let mut buf = [0u8; 64];
    assert_eq!(net::service_name(80, Protocol::Tcp, &mut buf), Ok("http"));
    assert_eq!(
        net::service_name(53, Protocol::Default, &mut buf),
        Ok("domain")
    );
    let error = net::service_name(80, Protocol::Tcp, &mut buf[..3]).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::BufferTooSmall);

    for name in ["no-such-service-oscall", "80"] {
        let error = net::service_port(name, Protocol::Tcp).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::NotFound, "{name}");
    }
    let error = net::service_name(0, Protocol::Tcp, &mut buf).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::NotFound);
    for (name, protocol) in [
        ("", Protocol::Tcp),
        ("a b", Protocol::Tcp),
        ("http#", Protocol::Tcp),
        ("http", Protocol::Icmpv4),
    ] {
        let error = net::service_port(name, protocol).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput, "{name:?}");
    }
}

/// `LOCALDOMAIN` and `RES_OPTIONS`, in the environment the process was
/// started with: the test runs itself again with them.
#[test]
#[cfg(any(target_os = "linux", target_os = "fullrust"))]
fn linux_dns_environment() {
    if std::env::var_os("OSCALL_TEST_DNS_CHILD").is_some() {
        let config = net::linux::dns_config().unwrap();
        assert!(config.search().eq(["one.example", "two.example"]));
        assert_eq!(config.ndots(), 4);
        assert!(config.use_tcp());
        return;
    }
    const ENOEXEC: i32 = 8;
    let exe = std::env::current_exe().unwrap();
    let status = std::process::Command::new(&exe)
        .args(["--exact", "linux_dns_environment", "--test-threads=1"])
        .env("OSCALL_TEST_DNS_CHILD", "1")
        .env("LOCALDOMAIN", "one.example\ttwo.example  ")
        .env("RES_OPTIONS", "ndots:4 nonsense use-vc")
        .status();
    match status {
        Ok(status) => assert!(status.success()),
        // A foreign binary, under an emulator the system does not run
        // binaries with.
        Err(error) if error.raw_os_error() == Some(ENOEXEC) => {
            eprintln!("skipped: the system cannot execute {}", exe.display());
        }
        Err(error) => panic!("cannot run {}: {error}", exe.display()),
    }
}

/// WebAssembly has no resolver and no sockets to ask a server with.
#[test]
#[cfg(target_family = "wasm")]
fn unsupported() {
    let mut addrs = [NO_ADDR; 2];
    let error = net::resolve("localhost", 80, IpVersion::Any, &mut addrs).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Unsupported);
    let mut buf = [0u8; 64];
    let error = net::reverse(ip("127.0.0.1"), &mut buf).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Unsupported);
    let config = net::dns::Config::new(&["127.0.0.1:53".parse().unwrap()]).unwrap();
    let error = config
        .resolve("example.com", 80, IpVersion::Any, &mut addrs)
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Unsupported);
    // An address needs nobody.
    assert_eq!(config.resolve("::1", 80, IpVersion::Any, &mut addrs), Ok(1));
}

/// The client, against a server of the test's own.
#[cfg(not(target_family = "wasm"))]
mod client {
    use std::io::{Read, Write};
    use std::net::{TcpListener, UdpSocket};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use core::net::Ipv6Addr;

    use oscall::net::dns::{Config, Query, RecordData, RecordType};

    use super::*;

    const A: u16 = 1;
    const NS: u16 = 2;
    const CNAME: u16 = 5;
    const SOA: u16 = 6;
    const PTR: u16 = 12;
    const MX: u16 = 15;
    const TXT: u16 = 16;
    const AAAA: u16 = 28;
    const SRV: u16 = 33;
    const CAA: u16 = 257;

    const OK: u16 = 0;
    const FORMAT_ERROR: u16 = 1;
    const SERVER_FAILURE: u16 = 2;
    const NAME_ERROR: u16 = 3;
    const TRUNCATED: u16 = 0x0200;
    const AUTHENTIC: u16 = 0x0020;

    /// A name as it travels.
    fn wire(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for label in name.split('.').filter(|label| !label.is_empty()) {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out
    }

    /// A record: a name, a type and data.
    type Rr = (Vec<u8>, u16, Vec<u8>);

    /// A response to `query`: its identifier and its question, `flags`
    /// (the response code, and `TRUNCATED`), and `records`, each a name,
    /// a type and data.
    fn response(query: &[u8], question_len: usize, flags: u16, records: &[Rr]) -> Vec<u8> {
        response_with(query, question_len, flags, records, &[], false)
    }

    /// The same, with records in the authority section, and an `OPT`
    /// record.
    fn response_with(
        query: &[u8],
        question_len: usize,
        flags: u16,
        records: &[Rr],
        authority: &[Rr],
        opt: bool,
    ) -> Vec<u8> {
        let mut msg = Vec::new();
        msg.extend_from_slice(&query[..2]);
        msg.extend_from_slice(&(0x8180 | flags).to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&(records.len() as u16).to_be_bytes());
        msg.extend_from_slice(&(authority.len() as u16).to_be_bytes());
        msg.extend_from_slice(&u16::from(opt).to_be_bytes());
        msg.extend_from_slice(&query[12..12 + question_len]);
        for (name, rtype, data) in records.iter().chain(authority) {
            msg.extend_from_slice(name);
            msg.extend_from_slice(&rtype.to_be_bytes());
            msg.extend_from_slice(&1u16.to_be_bytes());
            msg.extend_from_slice(&60u32.to_be_bytes());
            msg.extend_from_slice(&(data.len() as u16).to_be_bytes());
            msg.extend_from_slice(data);
        }
        if opt {
            msg.extend_from_slice(&[0, 0, 41, 4, 0xd0, 0, 0, 0, 0, 0, 0]);
        }
        msg
    }

    /// What the server was asked: the name, the type, whether with the
    /// `AD` bit and with an `OPT` record, and when.
    #[derive(Clone, Debug)]
    struct Asked {
        name: String,
        qtype: u16,
        ad: bool,
        edns: bool,
        at: Instant,
    }

    type Log = Mutex<(Vec<(String, u16, bool)>, Vec<Asked>)>;

    /// What the server sends for a question: over UDP every message of
    /// the list, over TCP the last one; an empty list is silence.
    fn zone(query: &[u8], tcp: bool, log: &Log) -> Vec<Vec<u8>> {
        // The question: labels, then a type and a class.
        let mut name = String::new();
        let mut at = 12;
        while let Some(&len) = query.get(at) {
            if len == 0 {
                break;
            }
            let label = &query[at + 1..at + 1 + usize::from(len)];
            name.push_str(&String::from_utf8_lossy(label).to_ascii_lowercase());
            name.push('.');
            at += 1 + usize::from(len);
        }
        let question_len = at + 1 + 4 - 12;
        let qtype = u16::from_be_bytes([query[at + 1], query[at + 2]]);
        let ad = query[3] & 0x20 != 0;
        let edns = query[11] == 1 && query.get(at + 5..at + 8) == Some(&[0, 0, 41][..]);
        {
            let mut log = log.lock().unwrap();
            log.0.push((name.clone(), qtype, tcp));
            log.1.push(Asked {
                name: name.clone(),
                qtype,
                ad,
                edns,
                at: Instant::now(),
            });
        }

        // The name of a record: a pointer to the question's.
        let same = vec![0xc0, 12];
        let v4 = |last: u8| (same.clone(), A, vec![192, 0, 2, last]);
        let v6 = |last: u8| {
            let mut addr = Ipv6Addr::from([0x2001, 0xdb8, 0, 0, 0, 0, 0, 0]).octets();
            addr[15] = last;
            (same.clone(), AAAA, addr.to_vec())
        };
        let reply =
            |flags: u16, records: &[Rr]| vec![response(query, question_len, flags, records)];
        let soa = || {
            let mut data = wire("ns1.test");
            data.extend_from_slice(&wire("admin.test"));
            for value in [2026u32, 3600, 600, 86400, 300] {
                data.extend_from_slice(&value.to_be_bytes());
            }
            (wire("test"), SOA, data)
        };
        let mx = |preference: u16, host: &str| {
            let mut data = preference.to_be_bytes().to_vec();
            data.extend_from_slice(&wire(host));
            data
        };
        let many = |count: u16| -> Vec<Rr> {
            (0..count)
                .map(|i| (same.clone(), A, vec![198, 51, (i >> 8) as u8, i as u8]))
                .collect()
        };
        match (name.as_str(), qtype) {
            ("host.test.", A) => reply(OK, &[v4(1), v4(2)]),
            ("host.test.", AAAA) => reply(OK, &[v6(1)]),
            ("v4only.test.", A) => reply(OK, &[v4(4)]),
            ("v4only.test.", AAAA) => reply(OK, &[]),
            ("v6only.test.", A) => reply(OK, &[]),
            ("v6only.test.", AAAA) => reply(OK, &[v6(6)]),
            ("alias.test.", A) => reply(
                OK,
                &[
                    (same.clone(), CNAME, wire("middle.test")),
                    (wire("middle.test"), CNAME, wire("target.test")),
                    (wire("target.test"), A, vec![192, 0, 2, 7]),
                    (wire("elsewhere.test"), A, vec![192, 0, 2, 66]),
                ],
            ),
            ("alias.test.", AAAA) => reply(OK, &[(same.clone(), CNAME, wire("middle.test"))]),
            // Addresses of several networks, for a sort list.
            ("networks.test.", A) => reply(
                OK,
                &[
                    v4(1),
                    (same.clone(), A, vec![198, 51, 100, 2]),
                    (same.clone(), A, vec![10, 1, 2, 3]),
                    v4(4),
                    (same.clone(), A, vec![198, 51, 100, 5]),
                ],
            ),
            ("networks.test.", AAAA) => reply(OK, &[v6(1)]),
            ("short.sub.test.", A) => reply(OK, &[v4(9)]),
            ("short.sub.test.", AAAA) => reply(OK, &[]),
            ("short.other.test.", AAAA) => reply(OK, &[v6(13)]),
            ("dotted.name.sub.test.", A) => reply(OK, &[v4(10)]),
            ("dotted.name.sub.test.", AAAA) => reply(OK, &[]),
            ("second.other.test.", A) => reply(OK, &[v4(11)]),
            ("second.other.test.", AAAA) => reply(OK, &[]),
            // More than a datagram holds: cut over UDP, whole over TCP.
            ("big.test.", A) if tcp => reply(OK, &many(40)),
            ("big.test.", A) => reply(TRUNCATED, &[]),
            ("big.test.", AAAA) => reply(OK, &[]),
            // More than the client reads without allocating.
            ("huge.test.", A) if tcp => reply(OK, &many(600)),
            ("huge.test.", A) => reply(TRUNCATED, &[]),
            ("huge.test.", AAAA) => reply(OK, &[]),
            // Cut over UDP, and nothing over TCP: the connection closes.
            ("nostream.test.", _) if tcp => Vec::new(),
            ("nostream.test.", _) => reply(TRUNCATED, &[]),
            ("failure.test.", _) => reply(SERVER_FAILURE, &[]),
            ("silent.test.", _) => Vec::new(),
            // Noise before the answer: bytes that mean nothing, the
            // answer to another identifier, to another question, a query.
            ("noisy.test.", A) => {
                let good = response(query, question_len, OK, &[v4(42)]);
                let mut other_id = good.clone();
                other_id[1] ^= 0xff;
                other_id[good.len() - 1] = 13;
                let mut other_name = good.clone();
                other_name[13] ^= 1;
                other_name[good.len() - 1] = 14;
                let mut a_query = good.clone();
                a_query[2] &= 0x7f;
                a_query[good.len() - 1] = 15;
                vec![
                    vec![0xff; 5],
                    Vec::new(),
                    vec![0; 600],
                    other_id,
                    other_name,
                    a_query,
                    good,
                ]
            }
            ("noisy.test.", AAAA) => reply(OK, &[]),
            // An answer that ends in the middle of a record.
            ("broken.test.", _) => {
                let mut msg = response(query, question_len, OK, &[v4(1), v4(2)]);
                msg.truncate(msg.len() - 3);
                vec![msg]
            }
            // One record that is not an address, in an answer that is
            // well formed.
            ("badlength.test.", A) => reply(OK, &[(same.clone(), A, vec![1, 2, 3])]),
            ("badlength.test.", AAAA) => reply(OK, &[]),
            ("1.2.0.192.in-addr.arpa.", PTR) => reply(
                OK,
                &[
                    (same.clone(), PTR, wire("host.test")),
                    (same.clone(), PTR, wire("other.test")),
                ],
            ),
            ("9.2.0.192.in-addr.arpa.", PTR) => {
                reply(OK, &[(same.clone(), PTR, wire("not a name.test"))])
            }
            ("8.2.0.192.in-addr.arpa.", PTR) => reply(OK, &[]),
            ("1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.", PTR) => {
                reply(OK, &[(same.clone(), PTR, wire("six.test"))])
            }
            // Records of other types.
            ("mx.test.", MX) => reply(
                OK,
                &[
                    (same.clone(), MX, mx(20, "mail2.test")),
                    (same.clone(), MX, mx(10, "mail1.test")),
                ],
            ),
            ("mxalias.test.", MX) => reply(
                OK,
                &[
                    (same.clone(), CNAME, wire("mx.test")),
                    (wire("mx.test"), MX, mx(10, "mail1.test")),
                    (wire("other.test"), MX, mx(5, "nobody.test")),
                ],
            ),
            ("txt.test.", TXT) => reply(
                OK,
                &[
                    (same.clone(), TXT, b"\x0bv=spf1 -all".to_vec()),
                    (same.clone(), TXT, b"\x03one\x00\x03two".to_vec()),
                ],
            ),
            ("short.sub.test.", TXT) => reply(OK, &[(same.clone(), TXT, b"\x05found".to_vec())]),
            ("_sip._tcp.test.", SRV) => {
                let mut data = [0, 1, 0, 2, 0x13, 0xc4].to_vec();
                data.extend_from_slice(&wire("sip.test"));
                reply(OK, &[(same.clone(), SRV, data)])
            }
            ("caa.test.", CAA) => reply(
                OK,
                &[(same.clone(), CAA, b"\x80\x05issueca.example".to_vec())],
            ),
            ("test.", NS) => reply(OK, &[(same.clone(), NS, wire("ns1.test"))]),
            ("test.", SOA) => reply(OK, &[soa()]),
            // A name with no record of the type: the zone's `SOA` says
            // for how long.
            ("nodata.test.", _) => {
                vec![response_with(query, question_len, OK, &[], &[soa()], false)]
            }
            // A record of a type the client does not know.
            ("unknown.test.", 99) => reply(OK, &[(same.clone(), 99, vec![1, 2, 3])]),
            // An `MX` whose name runs past its data.
            ("badmx.test.", MX) => reply(OK, &[(same.clone(), MX, vec![0, 10, 4, b'm'])]),
            // With EDNS, 40 addresses fit in a datagram; without, they are
            // cut.
            ("edns.test.", A) if tcp => reply(OK, &many(40)),
            ("edns.test.", A) if edns => {
                vec![response_with(query, question_len, OK, &many(40), &[], true)]
            }
            ("edns.test.", A) => reply(TRUNCATED, &[]),
            // A server that does not know EDNS, and says so.
            ("old.test.", A) if edns => reply(FORMAT_ERROR, &[]),
            ("old.test.", A) => reply(OK, &[v4(5)]),
            // An answer not to be kept.
            ("ttl0.test.", A) => {
                let mut msg = response(query, question_len, OK, &[v4(8)]);
                let ttl = msg.len() - 10;
                msg[ttl..ttl + 4].fill(0);
                vec![msg]
            }
            // Nor one whose time to live has the top bit set, which
            // is zero (RFC 2181, section 8).
            ("ttlhigh.test.", A) => {
                let mut msg = response(query, question_len, OK, &[v4(8)]);
                let ttl = msg.len() - 10;
                msg[ttl..ttl + 4].copy_from_slice(&0x8000_0000u32.to_be_bytes());
                vec![msg]
            }
            // An answer the server says it validated.
            ("secure.test.", A) => reply(AUTHENTIC, &[v4(3)]),
            // `AAAA` answered late (see `late`).
            ("slow.test.", AAAA) => vec![],
            ("slow.test.", A) => reply(OK, &[v4(6)]),
            _ => reply(NAME_ERROR, &[]),
        }
    }

    /// The answer to the `AAAA` question of `slow.test`, which the server
    /// sends after [`SLOW`].
    fn late(query: &[u8]) -> Option<Vec<u8>> {
        let name = wire("slow.test");
        let question = query.get(12..12 + name.len() + 4)?;
        let aaaa = AAAA.to_be_bytes();
        if question[..name.len()] != name[..] || question[name.len()..name.len() + 2] != aaaa {
            return None;
        }
        Some(response(query, name.len() + 4, OK, &[]))
    }

    /// How late `slow.test` is answered.
    const SLOW: Duration = Duration::from_millis(300);

    /// A name server on a loopback address, on the same port for UDP and
    /// TCP, for as long as the value lives.
    struct Server {
        addr: SocketAddr,
        /// The questions it was asked: the name, the type, and whether
        /// over TCP; and more of each.
        log: Arc<Log>,
        stop: Arc<AtomicBool>,
        threads: Vec<std::thread::JoinHandle<()>>,
    }

    // A free TCP port can be taken or reserved for UDP, and vice versa.
    // Let each protocol pick a port in turn. Keep rejected sockets open
    // until we have a pair so the system cannot keep giving us the same port.
    fn server_sockets(mut tcp: TcpListener) -> std::io::Result<(TcpListener, UdpSocket)> {
        use std::io::ErrorKind::{AddrInUse, PermissionDenied};

        // Bound the search to 50 ports, two per round.
        let mut conflicts = Vec::new();
        loop {
            let round = conflicts.len() + 1;
            let addr = tcp.local_addr()?;
            match UdpSocket::bind(addr) {
                Ok(udp) => return Ok((tcp, udp)),
                Err(error) if matches!(error.kind(), AddrInUse | PermissionDenied) => {}
                Err(error) => return Err(error),
            }
            let any = SocketAddr::new(addr.ip(), 0);
            let udp = UdpSocket::bind(any)?;
            match TcpListener::bind(udp.local_addr()?) {
                Ok(tcp) => return Ok((tcp, udp)),
                Err(error)
                    if round < 25 && matches!(error.kind(), AddrInUse | PermissionDenied) =>
                {
                    conflicts.push((tcp, udp));
                }
                Err(error) => return Err(error),
            }
            tcp = TcpListener::bind(any)?;
        }
    }

    #[test]
    fn server_port_conflict() {
        let (tcp, occupied) = server_sockets(TcpListener::bind("127.0.0.1:0").unwrap()).unwrap();
        // The initial TCP listener's port is already in use for UDP.
        let (listener, udp) = server_sockets(tcp).unwrap();
        assert_ne!(udp.local_addr().unwrap(), occupied.local_addr().unwrap());
        assert_eq!(listener.local_addr().unwrap(), udp.local_addr().unwrap());
    }

    impl Server {
        fn start(ip: IpAddr) -> std::io::Result<Self> {
            let (listener, udp) = server_sockets(TcpListener::bind(SocketAddr::new(ip, 0))?)?;
            let addr = listener.local_addr()?;
            let log = Arc::new(Mutex::new((Vec::new(), Vec::new())));
            let stop = Arc::new(AtomicBool::new(false));
            // Not a receive with a timeout: Windows documents the state of
            // a socket as indeterminate after one that timed out, and a
            // datagram that arrived then was seen to be lost (one question
            // of two never reached this server, on the arm64 runner).
            udp.set_nonblocking(true)?;
            listener.set_nonblocking(true)?;

            let datagrams = {
                let (log, stop) = (log.clone(), stop.clone());
                std::thread::spawn(move || {
                    let mut buf = [0u8; 1500];
                    while !stop.load(Ordering::Acquire) {
                        let Ok((len, from)) = udp.recv_from(&mut buf) else {
                            std::thread::sleep(Duration::from_millis(1));
                            continue;
                        };
                        if len < 17 {
                            continue;
                        }
                        for msg in zone(&buf[..len], false, &log) {
                            let _ = udp.send_to(&msg, from);
                        }
                        if let Some(msg) = late(&buf[..len]) {
                            let udp = udp.try_clone().unwrap();
                            std::thread::spawn(move || {
                                std::thread::sleep(SLOW);
                                let _ = udp.send_to(&msg, from);
                            });
                        }
                    }
                })
            };
            let streams = {
                let (log, stop) = (log.clone(), stop.clone());
                std::thread::spawn(move || {
                    while !stop.load(Ordering::Acquire) {
                        let Ok((mut stream, _)) = listener.accept() else {
                            std::thread::sleep(Duration::from_millis(2));
                            continue;
                        };
                        stream.set_nonblocking(false).unwrap();
                        stream
                            .set_read_timeout(Some(Duration::from_secs(5)))
                            .unwrap();
                        let mut prefix = [0u8; 2];
                        if stream.read_exact(&mut prefix).is_err() {
                            continue;
                        }
                        let mut query = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
                        if stream.read_exact(&mut query).is_err() || query.len() < 17 {
                            continue;
                        }
                        if let Some(msg) = zone(&query, true, &log).pop() {
                            // In two writes, so that the client reads it
                            // in pieces.
                            let mut framed = (msg.len() as u16).to_be_bytes().to_vec();
                            framed.extend_from_slice(&msg);
                            let _ = stream.write_all(&framed[..3]);
                            let _ = stream.flush();
                            std::thread::sleep(Duration::from_millis(5));
                            let _ = stream.write_all(&framed[3..]);
                        }
                    }
                })
            };
            Ok(Self {
                addr,
                log,
                stop,
                threads: vec![datagrams, streams],
            })
        }

        /// A configuration that asks this server, and gives it time: the
        /// tests run on loaded machines and under emulators.
        fn config(&self) -> Config {
            Config::new(&[self.addr])
                .unwrap()
                .with_timeout(Duration::from_secs(20))
        }

        /// The questions asked since the last call.
        fn asked(&self) -> Vec<(String, u16, bool)> {
            let mut log = self.log.lock().unwrap();
            log.1.clear();
            std::mem::take(&mut log.0)
        }

        /// The same, with more of each question.
        fn asked_in_full(&self) -> Vec<Asked> {
            let mut log = self.log.lock().unwrap();
            log.0.clear();
            std::mem::take(&mut log.1)
        }
    }

    impl Drop for Server {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            for thread in self.threads.drain(..) {
                let _ = thread.join();
            }
        }
    }

    fn server() -> Server {
        Server::start(IpAddr::V4(Ipv4Addr::LOCALHOST)).expect("no server on 127.0.0.1")
    }

    fn lookup(config: &Config, host: &str, version: IpVersion) -> oscall::Result<Vec<IpAddr>> {
        let mut addrs = [NO_ADDR; 64];
        let count = config.resolve(host, 853, version, &mut addrs)?;
        assert!(addrs[..count].iter().all(|addr| addr.port() == 853));
        Ok(addrs[..count].iter().map(SocketAddr::ip).collect())
    }

    fn kind(result: oscall::Result<Vec<IpAddr>>) -> ErrorKind {
        result.unwrap_err().kind()
    }

    /// The names of the questions, in order, without their types.
    fn names(asked: &[(String, u16, bool)]) -> Vec<&str> {
        let mut names: Vec<&str> = asked.iter().map(|(name, _, _)| name.as_str()).collect();
        names.dedup();
        names
    }

    #[test]
    fn addresses() {
        let server = server();
        let config = server.config();
        // IPv6 first, each kind in the server's order.
        assert_eq!(
            lookup(&config, "host.test", IpVersion::Any).unwrap(),
            [ip("2001:db8::1"), ip("192.0.2.1"), ip("192.0.2.2")]
        );
        let mut asked = server.asked();
        asked.sort();
        assert_eq!(
            asked,
            [
                ("host.test.".to_owned(), A, false),
                ("host.test.".to_owned(), AAAA, false)
            ]
        );
        // One kind is one question.
        assert_eq!(
            lookup(&config, "host.test", IpVersion::V4).unwrap(),
            [ip("192.0.2.1"), ip("192.0.2.2")]
        );
        assert_eq!(server.asked(), [("host.test.".to_owned(), A, false)]);
        assert_eq!(
            lookup(&config, "HOST.Test.", IpVersion::V6).unwrap(),
            [ip("2001:db8::1")]
        );
        assert_eq!(server.asked(), [("host.test.".to_owned(), AAAA, false)]);

        // A name with addresses of one kind.
        assert_eq!(
            lookup(&config, "v4only.test", IpVersion::Any).unwrap(),
            [ip("192.0.2.4")]
        );
        assert_eq!(
            lookup(&config, "v6only.test", IpVersion::Any).unwrap(),
            [ip("2001:db8::6")]
        );
        assert_eq!(
            kind(lookup(&config, "v4only.test", IpVersion::V6)),
            ErrorKind::NotFound
        );
        assert_eq!(
            kind(lookup(&config, "v6only.test", IpVersion::V4)),
            ErrorKind::NotFound
        );
        // A name that does not exist.
        assert_eq!(
            kind(lookup(&config, "missing.test", IpVersion::Any)),
            ErrorKind::NotFound
        );

        // Fewer places than addresses: the first ones.
        let mut addrs = [NO_ADDR; 2];
        let count = config
            .resolve("host.test", 1, IpVersion::Any, &mut addrs)
            .unwrap();
        assert_eq!(count, 2);
        // Nowhere to write is not "no such name".
        assert_eq!(
            config.resolve("host.test", 1, IpVersion::Any, &mut []),
            Ok(0)
        );
        let error = config
            .resolve("missing.test", 1, IpVersion::Any, &mut [])
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::NotFound);

        // An address is nobody's question.
        server.asked();
        assert_eq!(
            lookup(&config, "192.0.2.77", IpVersion::Any).unwrap(),
            [ip("192.0.2.77")]
        );
        assert_eq!(
            kind(lookup(&config, "not a name", IpVersion::Any)),
            ErrorKind::InvalidInput
        );
        assert!(server.asked().is_empty());
    }

    /// The sort list orders the addresses of IPv4 by the first network
    /// each is in, and leaves those of IPv6 first.
    #[test]
    fn sortlist() {
        let server = server();
        let all = [
            ip("2001:db8::1"),
            ip("192.0.2.1"),
            ip("198.51.100.2"),
            ip("10.1.2.3"),
            ip("192.0.2.4"),
            ip("198.51.100.5"),
        ];
        assert_eq!(
            lookup(&server.config(), "networks.test", IpVersion::Any).unwrap(),
            all
        );
        // As `resolv.conf` has it; the server is on a port of its own.
        let file = Config::from_resolv_conf(b"sortlist 10.0.0.0 198.51.100.0/255.255.255.0\n");
        let networks: Vec<_> = file.sortlist().collect();
        let config = server.config().with_sortlist(&networks).unwrap();
        assert_eq!(
            lookup(&config, "networks.test", IpVersion::Any).unwrap(),
            [all[0], all[3], all[2], all[5], all[1], all[4]]
        );
        assert_eq!(
            lookup(&config, "networks.test", IpVersion::V4).unwrap(),
            [all[3], all[2], all[5], all[1], all[4]]
        );
        // Fewer places: the first ones the server gave, sorted.
        let mut addrs = [NO_ADDR; 3];
        let count = config
            .resolve("networks.test", 1, IpVersion::V4, &mut addrs)
            .unwrap();
        assert_eq!(count, 3);
        assert_eq!(addrs.map(|addr| addr.ip()), [all[3], all[2], all[1]]);

        #[cfg(feature = "alloc")]
        {
            let mut cache = net::dns::Cache::new(config, 2);
            server.asked();
            for _ in 0..2 {
                let mut cached = [NO_ADDR; 3];
                assert_eq!(
                    cache.resolve("networks.test", 1, IpVersion::V4, &mut cached),
                    Ok(count)
                );
                assert_eq!(cached, addrs);
            }
            assert_eq!(server.asked().len(), 1);
        }
    }

    #[test]
    fn aliases() {
        let server = server();
        let config = server.config();
        // The chain is followed, and what it does not lead to is left.
        assert_eq!(
            lookup(&config, "alias.test", IpVersion::V4).unwrap(),
            [ip("192.0.2.7")]
        );
        // An alias with nothing at its end is a name without addresses.
        assert_eq!(
            kind(lookup(&config, "alias.test", IpVersion::V6)),
            ErrorKind::NotFound
        );
        assert_eq!(
            lookup(&config, "alias.test", IpVersion::Any).unwrap(),
            [ip("192.0.2.7")]
        );
    }

    #[test]
    fn search_list() {
        let server = server();
        let config = server
            .config()
            .with_search(&["sub.test", "other.test"])
            .unwrap();
        // Fewer dots than `ndots`: the list first, and the first domain
        // that knows the name ends the search.
        assert_eq!(
            lookup(&config, "short", IpVersion::Any).unwrap(),
            [ip("192.0.2.9")]
        );
        assert_eq!(names(&server.asked()), ["short.sub.test."]);
        assert_eq!(
            lookup(&config, "second", IpVersion::Any).unwrap(),
            [ip("192.0.2.11")]
        );
        assert_eq!(
            names(&server.asked()),
            ["second.sub.test.", "second.other.test."]
        );
        // As many dots: alone first, then the list.
        assert_eq!(
            lookup(&config, "dotted.name", IpVersion::Any).unwrap(),
            [ip("192.0.2.10")]
        );
        assert_eq!(
            names(&server.asked()),
            ["dotted.name.", "dotted.name.sub.test."]
        );
        assert_eq!(
            lookup(&config, "host.test", IpVersion::V4).unwrap().len(),
            2
        );
        assert_eq!(names(&server.asked()), ["host.test."]);
        // A last dot: alone, and that is all.
        assert_eq!(
            kind(lookup(&config, "short.", IpVersion::Any)),
            ErrorKind::NotFound
        );
        assert_eq!(names(&server.asked()), ["short."]);
        // Nowhere: everything was tried, the name alone last.
        assert_eq!(
            kind(lookup(&config, "nowhere", IpVersion::V4)),
            ErrorKind::NotFound
        );
        assert_eq!(
            names(&server.asked()),
            ["nowhere.sub.test.", "nowhere.other.test.", "nowhere."]
        );
        // More dots are wanted: a name with one is completed first.
        let config = config.with_ndots(2);
        assert_eq!(
            lookup(&config, "dotted.name", IpVersion::Any).unwrap(),
            [ip("192.0.2.10")]
        );
        assert_eq!(names(&server.asked()), ["dotted.name.sub.test."]);
        // A domain that would make the name too long is not asked for.
        let long = ["abcdefgh"; 28].join(".");
        assert_eq!(
            kind(lookup(&config, &long, IpVersion::V4)),
            ErrorKind::NotFound
        );
        assert_eq!(names(&server.asked()), [format!("{long}.")]);
    }

    /// A response too long for a datagram comes over TCP.
    #[test]
    fn truncated() {
        let server = server();
        let config = server.config();
        let found = lookup(&config, "big.test", IpVersion::V4).unwrap();
        let expected: Vec<IpAddr> = (0..40u8).map(|i| IpAddr::from([198, 51, 0, i])).collect();
        assert_eq!(found, expected);
        assert_eq!(
            server.asked(),
            [
                ("big.test.".to_owned(), A, false),
                ("big.test.".to_owned(), A, true)
            ]
        );
        assert_eq!(
            lookup(&config, "big.test", IpVersion::Any).unwrap(),
            expected
        );

        // More than the client holds on its stack: with the heap it is
        // read all the same, and the caller's buffer is what cuts it.
        let huge = lookup(&config, "huge.test", IpVersion::V4);
        if cfg!(feature = "alloc") {
            let huge = huge.unwrap();
            assert_eq!(huge.len(), 64);
            assert_eq!(huge[63], IpAddr::from([198, 51, 0, 63]));
        } else {
            assert_eq!(kind(huge), ErrorKind::MessageTooLong);
        }

        // A server that cuts its answer and then has nothing to say over
        // TCP has not answered.
        let config = config.with_attempts(1);
        assert_eq!(
            kind(lookup(&config, "nostream.test", IpVersion::V4)),
            ErrorKind::Other
        );
    }

    /// What is not the answer is not taken for it.
    #[test]
    fn noise_and_lies() {
        let server = server();
        let config = server.config().with_attempts(1);
        assert_eq!(
            lookup(&config, "noisy.test", IpVersion::Any).unwrap(),
            [ip("192.0.2.42")]
        );
        // A server that fails, or answers nonsense, is no answer.
        for name in ["failure.test", "broken.test", "badlength.test"] {
            assert_eq!(
                kind(lookup(&config, name, IpVersion::V4)),
                ErrorKind::Other,
                "{name}"
            );
        }
        // It was asked once: one attempt, one server.
        server.asked();
        let _ = lookup(&config, "failure.test", IpVersion::V4);
        assert_eq!(server.asked().len(), 1);
        let config = config.with_attempts(3);
        let _ = lookup(&config, "failure.test", IpVersion::V4);
        assert_eq!(server.asked().len(), 3);
    }

    /// A server that says nothing is waited for, for the time set, and
    /// asked again as many times as set.
    #[test]
    fn silence() {
        let server = server();
        let timeout = Duration::from_millis(150);
        let config = server.config().with_timeout(timeout).with_attempts(2);
        let start = Instant::now();
        assert_eq!(
            kind(lookup(&config, "silent.test", IpVersion::V4)),
            ErrorKind::TimedOut
        );
        let elapsed = start.elapsed();
        assert!(elapsed >= 2 * timeout, "{elapsed:?}");
        assert!(elapsed < Duration::from_secs(30), "{elapsed:?}");
        assert_eq!(server.asked().len(), 2);
        // The search list is not gone through for a name nobody answers
        // for.
        let config = config.with_search(&["sub.test"]).unwrap();
        assert_eq!(
            kind(lookup(&config, "silent.test", IpVersion::V4)),
            ErrorKind::TimedOut
        );
        assert_eq!(names(&server.asked()), ["silent.test."]);
    }

    /// The servers are asked in turn: one that is not there, or says
    /// nothing, or fails, gives way to the next.
    #[test]
    fn several_servers() {
        let good = server();
        let quiet = server();
        // A port nobody listens on: it was just closed.
        let closed = UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();

        let config = Config::new(&[closed, good.addr])
            .unwrap()
            .with_timeout(Duration::from_millis(500));
        assert_eq!(
            lookup(&config, "v4only.test", IpVersion::Any).unwrap(),
            [ip("192.0.2.4")]
        );

        assert_eq!(good.asked().len(), 2);

        // Two that say nothing cost their time each, each time round.
        let config = Config::new(&[quiet.addr, good.addr])
            .unwrap()
            .with_timeout(Duration::from_millis(500));
        let start = Instant::now();
        assert_eq!(
            kind(lookup(&config, "silent.test", IpVersion::V4)),
            ErrorKind::TimedOut
        );
        assert!(start.elapsed() >= Duration::from_millis(4 * 500));
        assert_eq!((quiet.asked().len(), good.asked().len()), (2, 2));

        // A server that fails, then one that does too: the second was
        // asked.
        let config = Config::new(&[quiet.addr, good.addr]).unwrap();
        assert_eq!(
            kind(lookup(&config, "failure.test", IpVersion::V4)),
            ErrorKind::Other
        );
        assert_eq!((quiet.asked().len(), good.asked().len()), (2, 2));

        // Nobody at all: what the system said of it, or silence where it
        // says nothing.
        let config = Config::new(&[closed])
            .unwrap()
            .with_timeout(Duration::from_millis(300))
            .with_attempts(1);
        let error = kind(lookup(&config, "host.test", IpVersion::V4));
        assert!(
            matches!(
                error,
                ErrorKind::ConnectionRefused | ErrorKind::ConnectionReset | ErrorKind::TimedOut
            ),
            "{error:?}"
        );
    }

    #[test]
    fn reverse() {
        let server = server();
        let config = server.config();
        let mut buf = [0u8; 64];
        assert_eq!(config.reverse(ip("192.0.2.1"), &mut buf), Ok("host.test"));
        assert_eq!(
            server.asked(),
            [("1.2.0.192.in-addr.arpa.".to_owned(), PTR, false)]
        );
        assert_eq!(config.reverse(ip("2001:db8::1"), &mut buf), Ok("six.test"));
        let error = config.reverse(ip("192.0.2.1"), &mut buf[..8]).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::BufferTooSmall);
        assert_eq!(
            config.reverse(ip("192.0.2.1"), &mut buf[..9]),
            Ok("host.test")
        );
        // No name, no such address, and a name that is not a host's.
        for addr in ["192.0.2.8", "192.0.2.250", "192.0.2.9", "2001:db8::2"] {
            let error = config.reverse(ip(addr), &mut buf).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::NotFound, "{addr}");
        }
    }

    /// A server reached over IPv6, where the machine has it.
    #[test]
    fn server_on_ipv6() {
        let server = match Server::start(IpAddr::V6(Ipv6Addr::LOCALHOST)) {
            Ok(server) => server,
            Err(error) => {
                eprintln!("no IPv6 loopback here: {error}");
                return;
            }
        };
        let config = server.config();
        assert_eq!(
            lookup(&config, "host.test", IpVersion::Any).unwrap(),
            [ip("2001:db8::1"), ip("192.0.2.1"), ip("192.0.2.2")]
        );
        assert_eq!(
            lookup(&config, "big.test", IpVersion::V4).unwrap().len(),
            40
        );
    }

    /// Several lookups at once share nothing.
    #[test]
    fn concurrent() {
        let server = server();
        let config = server.config();
        std::thread::scope(|scope| {
            for i in 0..8 {
                let config = &config;
                scope.spawn(move || {
                    for _ in 0..10 {
                        if i % 2 == 0 {
                            assert_eq!(
                                lookup(config, "host.test", IpVersion::Any).unwrap().len(),
                                3
                            );
                        } else {
                            assert_eq!(
                                lookup(config, "big.test", IpVersion::V4).unwrap().len(),
                                40
                            );
                        }
                    }
                });
            }
        });
    }

    /// The records of a response, by type.
    #[test]
    fn records() {
        let server = server();
        let config = server.config();

        let response = config.query("mx.test", RecordType::MX).unwrap();
        assert_eq!(response.record_type(), RecordType::MX);
        assert_eq!(response.name().to_string(), "mx.test");
        assert!(!response.authenticated());
        let found: Vec<(u16, String)> = response
            .answers()
            .map(|record| {
                assert_eq!(record.ttl(), 60);
                assert_eq!(record.record_type(), RecordType::MX);
                assert_eq!(record.name().to_string(), "mx.test");
                match record.data() {
                    RecordData::Mx {
                        preference,
                        exchange,
                    } => (*preference, exchange.to_string()),
                    other => panic!("{other:?}"),
                }
            })
            .collect();
        assert_eq!(
            found,
            [(20, "mail2.test".to_owned()), (10, "mail1.test".to_owned())]
        );
        assert!(format!("{response:?}").contains("mail1.test"));

        // Through an alias: the answers are those of where it leads, and
        // the answer section has the rest.
        let response = config.query("mxalias.test", RecordType::MX).unwrap();
        let answers: Vec<String> = response
            .answers()
            .map(|record| format!("{} {:?}", record.name(), record.data()))
            .collect();
        assert_eq!(
            answers,
            [r#"mx.test Mx { preference: 10, exchange: "mail1.test" }"#]
        );
        assert_eq!(response.answer_section().count(), 3);

        let response = config.query("txt.test", RecordType::TXT).unwrap();
        let texts: Vec<Vec<Vec<u8>>> = response
            .answers()
            .map(|record| match record.data() {
                RecordData::Txt(text) => text.strings().map(<[u8]>::to_vec).collect(),
                other => panic!("{other:?}"),
            })
            .collect();
        assert_eq!(
            texts,
            [
                vec![b"v=spf1 -all".to_vec()],
                vec![b"one".to_vec(), b"".to_vec(), b"two".to_vec()]
            ]
        );

        let response = config.query("_sip._tcp.test", RecordType::SRV).unwrap();
        let srv = response.answers().next().unwrap();
        match srv.data() {
            RecordData::Srv {
                priority,
                weight,
                port,
                target,
            } => {
                assert_eq!((*priority, *weight, *port), (1, 2, 5060));
                assert_eq!(target.to_string(), "sip.test");
                assert!(target.is_host_name());
                assert_eq!(
                    target.labels().collect::<Vec<_>>(),
                    [&b"sip"[..], &b"test"[..]]
                );
            }
            other => panic!("{other:?}"),
        }

        let response = config.query("caa.test", RecordType::CAA).unwrap();
        assert_eq!(
            *response.answers().next().unwrap().data(),
            RecordData::Caa {
                flags: 128,
                tag: b"issue",
                value: b"ca.example"
            }
        );
        let response = config.query("test", RecordType::NS).unwrap();
        assert!(matches!(
            response.answers().next().unwrap().data(),
            RecordData::Ns(name) if name.to_string() == "ns1.test"
        ));
        let response = config.query("test.", RecordType::SOA).unwrap();
        match response.answers().next().unwrap().data() {
            RecordData::Soa(soa) => {
                assert_eq!(soa.primary.to_string(), "ns1.test");
                assert_eq!(soa.mailbox.to_string(), "admin.test");
                assert_eq!(
                    (soa.serial, soa.refresh, soa.retry, soa.expire, soa.minimum),
                    (2026, 3600, 600, 86400, 300)
                );
            }
            other => panic!("{other:?}"),
        }
        let response = config.query("unknown.test", RecordType::new(99)).unwrap();
        assert_eq!(format!("{:?}", response.record_type()), "TYPE99");
        assert_eq!(
            *response.answers().next().unwrap().data(),
            RecordData::Other(&[1, 2, 3])
        );
        // The message as it came.
        assert_eq!(response.as_bytes()[2] & 0x80, 0x80);

        // The search list, for any type.
        let with_search = config.clone().with_search(&["sub.test"]).unwrap();
        server.asked();
        let response = with_search.query("short", RecordType::TXT).unwrap();
        assert_eq!(response.name().to_string(), "short.sub.test");
        assert_eq!(names(&server.asked()), ["short.sub.test."]);

        // No such name, no record of the type, and a record that is not
        // what its type says.
        for (name, rtype) in [
            ("missing.test", RecordType::MX),
            ("mx.test", RecordType::TXT),
            ("nodata.test", RecordType::MX),
        ] {
            let error = config.query(name, rtype).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::NotFound, "{name}");
        }
        let config = config.with_attempts(1);
        let error = config.query("badmx.test", RecordType::MX).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Other);
        let error = config.query("not a name", RecordType::MX).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
    }

    /// EDNS: a longer datagram, and a server that does not know it.
    #[test]
    fn edns() {
        let server = server();
        let config = server.config();
        // Without, cut and asked again over TCP.
        assert_eq!(
            lookup(&config, "edns.test", IpVersion::V4).unwrap().len(),
            40
        );
        assert_eq!(
            server.asked(),
            [
                ("edns.test.".to_owned(), A, false),
                ("edns.test.".to_owned(), A, true)
            ]
        );
        // With, the datagram holds it all.
        let config = config.with_edns(true).with_attempts(1);
        assert_eq!(
            lookup(&config, "edns.test", IpVersion::V4).unwrap().len(),
            40
        );
        let asked = server.asked_in_full();
        assert_eq!(asked.len(), 1);
        assert!(asked[0].edns && !asked[0].ad);
        // A server that answers that it does not understand is asked
        // without.
        for tcp in [false, true] {
            let config = config.clone().with_use_tcp(tcp);
            assert_eq!(
                lookup(&config, "old.test", IpVersion::V4).unwrap(),
                [ip("192.0.2.5")]
            );
            let asked: Vec<bool> = server
                .asked_in_full()
                .iter()
                .map(|asked| asked.edns)
                .collect();
            assert_eq!(asked, [true, false]);
        }
    }

    /// The `AD` bit: asked for, and believed, with `trust_ad` only.
    #[test]
    fn trust_ad() {
        let server = server();
        let config = server.config();
        let response = config.query("secure.test", RecordType::A).unwrap();
        assert!(!response.authenticated());
        assert!(!server.asked_in_full()[0].ad);
        let config = config.with_trust_ad(true);
        let response = config.query("secure.test", RecordType::A).unwrap();
        assert!(response.authenticated());
        assert!(server.asked_in_full()[0].ad);
        let response = config.query("host.test", RecordType::A).unwrap();
        assert!(!response.authenticated());
    }

    /// `use-vc`, `no-aaaa`, `single-request`, `rotate`.
    #[test]
    fn options() {
        let server = server();
        let config = server.config();

        let tcp = config.clone().with_use_tcp(true);
        assert_eq!(lookup(&tcp, "host.test", IpVersion::Any).unwrap().len(), 3);
        let mut asked = server.asked();
        asked.sort();
        assert_eq!(
            asked,
            [
                ("host.test.".to_owned(), A, true),
                ("host.test.".to_owned(), AAAA, true)
            ]
        );
        assert_eq!(tcp.reverse(ip("192.0.2.1"), &mut [0; 64]), Ok("host.test"));
        assert_eq!(server.asked().len(), 1);

        let no_aaaa = config.clone().with_no_aaaa(true);
        assert_eq!(
            lookup(&no_aaaa, "host.test", IpVersion::Any).unwrap(),
            [ip("192.0.2.1"), ip("192.0.2.2")]
        );
        assert_eq!(server.asked(), [("host.test.".to_owned(), A, false)]);
        assert_eq!(
            kind(lookup(&no_aaaa, "host.test", IpVersion::V6)),
            ErrorKind::NotFound
        );
        assert!(server.asked().is_empty());
        // A query asks what it is asked.
        assert!(no_aaaa.query("host.test", RecordType::AAAA).is_ok());
        server.asked();

        // One question after the other: `A` once `AAAA` has its answer,
        // which comes late.
        let single = config.clone().with_single_request(true);
        assert_eq!(
            lookup(&single, "slow.test", IpVersion::Any).unwrap(),
            [ip("192.0.2.6")]
        );
        let asked = server.asked_in_full();
        assert_eq!(asked.len(), 2);
        assert_eq!((asked[0].qtype, asked[1].qtype), (AAAA, A));
        assert!(asked.iter().all(|asked| asked.name == "slow.test."));
        assert!(asked[1].at - asked[0].at >= SLOW);
        // Together, the answer of `A` waits for that of `AAAA` all the
        // same.
        assert_eq!(
            lookup(&config, "slow.test", IpVersion::Any).unwrap(),
            [ip("192.0.2.6")]
        );
        assert_eq!(server.asked().len(), 2);

        // Each lookup starts with a server drawn at random.
        let other = self::server();
        let rotate = Config::new(&[server.addr, other.addr])
            .unwrap()
            .with_timeout(Duration::from_secs(20))
            .with_rotate(true);
        for _ in 0..64 {
            lookup(&rotate, "host.test", IpVersion::V4).unwrap();
        }
        let (first, second) = (server.asked().len(), other.asked().len());
        assert_eq!(first + second, 64);
        assert!(first > 0 && second > 0, "{first} {second}");
        let fixed = rotate.with_rotate(false);
        lookup(&fixed, "host.test", IpVersion::V4).unwrap();
        assert_eq!((server.asked().len(), other.asked().len()), (1, 0));
    }

    /// A query that does not block, waited for with `poll`: through a
    /// server that is not there, and over TCP.
    #[test]
    fn query_without_waiting() {
        use oscall::event::{self, PollEntry};
        use oscall::time::Clock;

        let server = server();
        let closed = UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let config = Config::new(&[closed, server.addr])
            .unwrap()
            .with_timeout(Duration::from_secs(5));
        let mut query = Query::new(&config, "big.test", RecordType::A).unwrap();
        assert!(query.socket().is_none() && query.deadline().is_none());
        assert!(format!("{query:?}").contains("big.test"));
        let mut sockets = 0;
        let response = loop {
            if let Some(response) = query.advance().unwrap() {
                break response;
            }
            sockets += usize::from(query.previous_socket().is_some());
            let socket = query.socket().unwrap();
            let left = query
                .deadline()
                .unwrap()
                .saturating_sub(Clock::Monotonic.now().unwrap());
            event::poll(&mut [PollEntry::new(&socket, query.interest())], Some(left)).unwrap();
        };
        assert_eq!(response.answers().count(), 40);
        // The datagram to the first server, then the second's, then TCP.
        assert!(sockets >= 1, "{sockets}");
        assert_eq!(query.advance().unwrap_err().kind(), ErrorKind::InvalidInput);
        assert!(query.socket().is_none());

        for (name, expected) in [
            ("missing.test", ErrorKind::NotFound),
            #[cfg(not(feature = "alloc"))]
            ("huge.test", ErrorKind::MessageTooLong),
        ] {
            let config = server.config().with_use_tcp(true);
            let mut query = Query::new(&config, name, RecordType::A).unwrap();
            loop {
                let previous = query.socket().map(|socket| socket.as_raw());
                match query.advance() {
                    Ok(Some(response)) => panic!("{response:?}"),
                    Ok(None) => {
                        let socket = query.socket().unwrap();
                        event::poll(&mut [PollEntry::new(&socket, query.interest())], None)
                            .unwrap();
                    }
                    Err(error) => {
                        assert_eq!(error.kind(), expected);
                        assert!(query.socket().is_none() && query.deadline().is_none());
                        assert_eq!(
                            query.previous_socket().map(|socket| socket.as_raw()),
                            previous
                        );
                        break;
                    }
                }
            }
        }
        assert!(Query::new(&config, "not a name", RecordType::A).is_err());
    }

    /// Several queries in one poller, each socket deregistered before the
    /// query closes it.
    #[test]
    #[cfg(feature = "alloc")]
    fn queries_in_a_poller() {
        use oscall::event::{Event, Mode, Poller};

        let server = server();
        let config = server.config().with_search(&["sub.test"]).unwrap();
        let poller = Poller::new().unwrap();
        let mut queries: Vec<Option<Query>> = [
            ("host.test", RecordType::AAAA),
            ("big.test", RecordType::A),
            ("mx.test", RecordType::MX),
            ("short", RecordType::A),
        ]
        .iter()
        .map(|(name, rtype)| Some(Query::new(&config, name, *rtype).unwrap()))
        .collect();
        let mut answers = vec![0; queries.len()];
        let mut left = queries.len();
        // Each query is advanced once, to start.
        let mut ready: Vec<usize> = (0..queries.len()).collect();
        let mut events = [Event::EMPTY; 8];
        while left > 0 {
            for token in ready.drain(..) {
                let Some(query) = queries[token].as_mut() else {
                    continue;
                };
                let registered = query.socket().map(|socket| socket.as_raw());
                let result = query.advance().unwrap();
                match query.previous_socket() {
                    Some(previous) => {
                        assert_eq!(Some(previous.as_raw()), registered);
                        poller.deregister(&previous).unwrap();
                    }
                    // A socket is never closed while registered.
                    None => assert!(registered.is_none() || query.socket().is_some()),
                }
                match result {
                    Some(response) => {
                        answers[token] = response.answers().count();
                        queries[token] = None;
                        left -= 1;
                    }
                    None => {
                        let socket = query.socket().unwrap();
                        let interest = query.interest();
                        if query.previous_socket().is_none() && registered.is_some() {
                            poller
                                .modify(&socket, token, interest, Mode::LEVEL)
                                .unwrap();
                        } else {
                            poller
                                .register(&socket, token, interest, Mode::LEVEL)
                                .unwrap();
                        }
                    }
                }
            }
            if left == 0 {
                break;
            }
            let count = poller
                .wait(&mut events, Some(Duration::from_secs(20)))
                .unwrap();
            assert!(count > 0, "nothing answered");
            ready.extend(events[..count].iter().map(Event::token));
            ready.sort();
            ready.dedup();
        }
        assert_eq!(answers, [1, 40, 2, 1]);
    }

    /// A cached answer for a later search domain does not settle the
    /// earlier names, nor can a second domain supply a missing family.
    #[test]
    #[cfg(feature = "alloc")]
    fn cache_search_list() {
        let server = server();
        let config = server
            .config()
            .with_search(&["sub.test", "other.test"])
            .unwrap();
        let mut cache = net::dns::Cache::new(config, 8);
        let mut addrs = [NO_ADDR; 4];
        for _ in 0..2 {
            let count = cache
                .resolve("short", 80, IpVersion::Any, &mut addrs)
                .unwrap();
            assert_eq!(count, 1);
            assert_eq!(addrs[0].ip(), ip("192.0.2.9"));
            assert_eq!(names(&server.asked()), ["short.sub.test."]);
        }
        // An explicit request for IPv6 can continue to the next domain.
        assert_eq!(cache.resolve("short", 80, IpVersion::V6, &mut addrs), Ok(1));
        assert_eq!(addrs[0].ip(), ip("2001:db8::d"));
        assert_eq!(
            names(&server.asked()),
            ["short.sub.test.", "short.other.test."]
        );

        // The miss at the first domain has no SOA, so it must be checked
        // again. Only the successful second answer is still in the cache.
        let answer = cache.query("second", RecordType::A).unwrap();
        assert_eq!(answer.name().to_string(), "second.other.test");
        assert_eq!(
            names(&server.asked()),
            ["second.sub.test.", "second.other.test."]
        );
        assert_eq!(
            cache.resolve("second", 80, IpVersion::V4, &mut addrs),
            Ok(1)
        );
        assert_eq!(addrs[0].ip(), ip("192.0.2.11"));
        assert_eq!(names(&server.asked()), ["second.sub.test."]);
        cache.query("SECOND.other.test.", RecordType::A).unwrap();
        assert!(server.asked().is_empty());
    }

    /// A cache the test keeps: what is asked twice is asked once, but for
    /// what may not be kept.
    #[test]
    #[cfg(feature = "alloc")]
    fn cache() {
        use oscall::net::dns::Cache;

        let server = server();
        let mut cache = Cache::new(server.config(), 3);
        assert!(cache.is_empty());
        let mut addrs = [NO_ADDR; 8];
        for _ in 0..3 {
            let count = cache
                .resolve("host.test", 80, IpVersion::Any, &mut addrs)
                .unwrap();
            assert_eq!(
                addrs[..count]
                    .iter()
                    .map(SocketAddr::ip)
                    .collect::<Vec<_>>(),
                [ip("2001:db8::1"), ip("192.0.2.1"), ip("192.0.2.2")]
            );
        }
        assert_eq!(server.asked().len(), 2);
        assert_eq!(cache.len(), 2);
        // The case of letters does not count.
        let response = cache.query("HOST.test", RecordType::A).unwrap();
        assert_eq!(response.answers().count(), 2);
        assert!(server.asked().is_empty());
        assert_eq!(cache.resolve("host.test", 1, IpVersion::V4, &mut []), Ok(0));

        // That a name has no record of a type is kept as long as its
        // zone says; that it does not exist, without a `SOA`, is not.
        for _ in 0..2 {
            let error = cache.query("nodata.test", RecordType::MX).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::NotFound);
        }
        assert_eq!(server.asked().len(), 1);
        for _ in 0..2 {
            let error = cache
                .resolve("missing.test", 1, IpVersion::V4, &mut addrs)
                .unwrap_err();
            assert_eq!(error.kind(), ErrorKind::NotFound);
        }
        assert_eq!(server.asked().len(), 2);
        // A time to live of zero.
        for _ in 0..2 {
            cache.query("ttl0.test", RecordType::A).unwrap();
        }
        assert_eq!(server.asked().len(), 2);
        for _ in 0..2 {
            let response = cache.query("ttlhigh.test", RecordType::A).unwrap();
            // The record says what the server sent.
            assert_eq!(response.answers().next().unwrap().ttl(), 0x8000_0000);
        }
        assert_eq!(server.asked().len(), 2);

        // Full: the one that expires first goes, and comes back.
        assert_eq!(cache.len(), 3);
        cache.query("mx.test", RecordType::MX).unwrap();
        assert_eq!(cache.len(), 3);
        server.asked();
        cache.query("mx.test", RecordType::MX).unwrap();
        assert!(server.asked().is_empty());
        cache.clear();
        cache.query("mx.test", RecordType::MX).unwrap();
        assert_eq!(server.asked().len(), 1);
        assert!(format!("{cache:?}").contains("capacity: 3"));
        // Errors are not kept, and an address is nobody's question.
        let mut quiet = Cache::new(server.config().with_attempts(1), 4);
        for _ in 0..2 {
            let error = quiet.query("failure.test", RecordType::A).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::Other);
        }
        assert_eq!(server.asked().len(), 2);
        assert_eq!(
            quiet.resolve("192.0.2.9", 1, IpVersion::Any, &mut addrs),
            Ok(1)
        );
        assert!(quiet.is_empty());
        assert_eq!(quiet.config().attempts(), 1);
    }
}
