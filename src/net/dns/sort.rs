//! The order in which to try the addresses of a name: destination address
//! selection, RFC 6724 section 6.
//!
//! Each address is given the source address the system would send to it
//! from, which is what connecting a datagram socket finds out without
//! sending anything; an address the system has no route to has none.
//! Then the rules of the RFC compare them two by two:
//!
//! 1. an address the system can send to before one it cannot;
//! 2. one whose source has its scope before one whose source has not;
//! 5. one whose source has its label in the policy table before one whose
//!    source has not;
//! 6. the one of higher precedence in the policy table;
//! 8. the one of smaller scope;
//! 9. of two IPv6 addresses, the one that shares the longer prefix with
//!    its source, counted up to 64 bits;
//! 10. otherwise the order they came in.
//!
//! Rules 3, 4 and 7 (deprecated sources, home addresses, native transport)
//! need what the system knows of its addresses and tunnels, and are left
//! out. The policy table is the default one of the RFC: the system's own
//! (`/etc/gai.conf`) is not read.

use core::cmp::Ordering;
use core::net::{IpAddr, SocketAddr};

use crate::net::{self, Family, Protocol, Type};

/// The default policy table: a prefix, its length in bits, a precedence
/// and a label.
const POLICY: [([u8; 16], u8, u8, u8); 9] = [
    ([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], 128, 50, 0),
    ([0; 16], 0, 40, 1),
    (
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 0, 0],
        96,
        35,
        4,
    ),
    (
        [0x20, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        16,
        30,
        2,
    ),
    (
        [0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        32,
        5,
        5,
    ),
    (
        [0xfc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        7,
        3,
        13,
    ),
    ([0; 16], 96, 1, 3),
    (
        [0xfe, 0xc0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        10,
        1,
        11,
    ),
    (
        [0x3f, 0xfe, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        16,
        1,
        12,
    ),
];

/// The scopes the rules compare (RFC 4007): link-local, site-local and
/// global. A multicast address says its own.
const SCOPE_LINK: u8 = 2;
const SCOPE_SITE: u8 = 5;
const SCOPE_GLOBAL: u8 = 14;

/// IPv4 addresses are compared as the IPv6 addresses that map them.
fn octets(addr: IpAddr) -> [u8; 16] {
    match addr {
        IpAddr::V4(addr) => addr.to_ipv6_mapped().octets(),
        IpAddr::V6(addr) => addr.octets(),
    }
}

/// How many leading bits `a` and `b` share.
fn common_prefix(a: &[u8; 16], b: &[u8; 16]) -> u32 {
    let mut bits = 0;
    for (a, b) in a.iter().zip(b) {
        let differ = a ^ b;
        bits += differ.leading_zeros();
        if differ != 0 {
            break;
        }
    }
    bits
}

/// The precedence and the label of `addr`: those of the longest prefix of
/// the table that holds it.
fn policy(addr: IpAddr) -> (u8, u8) {
    let addr = octets(addr);
    let mut best = (0, 0, 0);
    for (prefix, len, precedence, label) in POLICY {
        if common_prefix(&addr, &prefix) >= u32::from(len) && len >= best.0 {
            best = (len, precedence, label);
        }
    }
    (best.1, best.2)
}

fn scope(addr: IpAddr) -> u8 {
    match addr {
        // Loopback and link-local addresses are of the link (RFC 6724,
        // section 3.2), and so is the unspecified address.
        IpAddr::V4(addr) => {
            let [a, b, ..] = addr.octets();
            if a == 127 || (a == 169 && b == 254) || addr.is_unspecified() {
                SCOPE_LINK
            } else {
                SCOPE_GLOBAL
            }
        }
        IpAddr::V6(addr) => {
            let octets = addr.octets();
            if octets[0] == 0xff {
                octets[1] & 0xf
            } else if addr.is_loopback() || addr.is_unspecified() {
                SCOPE_LINK
            } else if octets[0] == 0xfe && octets[1] & 0xc0 == 0x80 {
                SCOPE_LINK
            } else if octets[0] == 0xfe && octets[1] & 0xc0 == 0xc0 {
                SCOPE_SITE
            } else {
                SCOPE_GLOBAL
            }
        }
    }
}

/// Whether `a` (with its source) is to be tried after `b`: the rules
/// above, in their order. `Equal` leaves them as they came.
fn compare(a: IpAddr, a_source: Option<IpAddr>, b: IpAddr, b_source: Option<IpAddr>) -> Ordering {
    // Rule 1: what the system cannot send to comes last.
    let (a_source, b_source) = match (a_source, b_source) {
        (Some(a_source), Some(b_source)) => (a_source, b_source),
        (Some(_), None) => return Ordering::Less,
        (None, Some(_)) => return Ordering::Greater,
        (None, None) => return Ordering::Equal,
    };
    // `true` sorts after `false`: each key says what puts an address
    // behind.
    let rule2 = |dest, source| scope(dest) != scope(source);
    let rule5 = |dest, source| policy(dest).1 != policy(source).1;
    rule2(a, a_source)
        .cmp(&rule2(b, b_source))
        .then_with(|| rule5(a, a_source).cmp(&rule5(b, b_source)))
        // Rule 6: the higher precedence first.
        .then_with(|| policy(b).0.cmp(&policy(a).0))
        // Rule 8: the smaller scope first.
        .then_with(|| scope(a).cmp(&scope(b)))
        // Rule 9, between two IPv6 addresses.
        .then_with(|| match (a, b) {
            (IpAddr::V6(_), IpAddr::V6(_)) => {
                let shared = |dest, source| common_prefix(&octets(dest), &octets(source)).min(64);
                shared(b, b_source).cmp(&shared(a, a_source))
            }
            _ => Ordering::Equal,
        })
}

/// Sorts `addrs`, whose source addresses are `sources` (`None` where the
/// system has no route), by moving both: an insertion, which keeps the
/// order of equals and needs nothing of the comparison to end.
pub(crate) fn sort_with(addrs: &mut [SocketAddr], sources: &mut [Option<IpAddr>]) {
    let len = addrs.len().min(sources.len());
    for i in 1..len {
        let mut j = i;
        while j > 0
            && compare(addrs[j].ip(), sources[j], addrs[j - 1].ip(), sources[j - 1])
                == Ordering::Less
        {
            addrs.swap(j, j - 1);
            sources.swap(j, j - 1);
            j -= 1;
        }
    }
}

/// The address the system would send to `addr` from: what connecting a
/// datagram socket finds out, without sending anything. `None` when it
/// has no route.
pub(crate) fn source(addr: &SocketAddr) -> Option<IpAddr> {
    let family = if addr.is_ipv4() {
        Family::Ipv4
    } else {
        Family::Ipv6
    };
    // Port 0 is not one to connect to: any other does for a route.
    let mut addr = *addr;
    if addr.port() == 0 {
        addr.set_port(9);
    }
    let socket = net::socket(family, Type::Datagram, Protocol::Default).ok()?;
    net::connect(&socket, &addr.into()).ok()?;
    let local = net::local_addr(&socket).ok()?.as_ip()?;
    Some(local.ip())
}

/// How many addresses are sorted without the heap: the first ones of a
/// longer list, and the rest stays behind them, in its order.
const ON_STACK: usize = 64;

pub(crate) fn sort(addrs: &mut [SocketAddr]) {
    if addrs.len() < 2 {
        return;
    }
    #[cfg(feature = "alloc")]
    if addrs.len() > ON_STACK {
        let mut sources = alloc::vec::Vec::new();
        if sources.try_reserve_exact(addrs.len()).is_ok() {
            sources.extend(addrs.iter().map(source));
            sort_with(addrs, &mut sources);
            return;
        }
    }
    let len = addrs.len().min(ON_STACK);
    let addrs = &mut addrs[..len];
    let mut sources = [None; ON_STACK];
    for (slot, addr) in sources.iter_mut().zip(addrs.iter()) {
        *slot = source(addr);
    }
    sort_with(addrs, &mut sources[..addrs.len()]);
}

#[cfg(test)]
mod tests {
    use super::*;

    extern crate std;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    /// Sorts `dests`, each with its source (`""` for none), and gives the
    /// destinations in their new order.
    fn sorted(dests: &[(&str, &str)]) -> std::vec::Vec<IpAddr> {
        let mut addrs: std::vec::Vec<SocketAddr> = dests
            .iter()
            .map(|(dest, _)| SocketAddr::new(ip(dest), 1))
            .collect();
        let mut sources: std::vec::Vec<Option<IpAddr>> = dests
            .iter()
            .map(|(_, source)| (!source.is_empty()).then(|| ip(source)))
            .collect();
        sort_with(&mut addrs, &mut sources);
        addrs.iter().map(SocketAddr::ip).collect()
    }

    #[test]
    fn table() {
        assert_eq!(policy(ip("::1")), (50, 0));
        assert_eq!(policy(ip("2001:0:4136::1")), (5, 5));
        assert_eq!(policy(ip("2001:db8::1")), (40, 1));
        assert_eq!(policy(ip("2a00::1")), (40, 1));
        assert_eq!(policy(ip("192.0.2.1")), (35, 4));
        assert_eq!(policy(ip("2002:c000:201::1")), (30, 2));
        assert_eq!(policy(ip("fd00::1")), (3, 13));
        assert_eq!(policy(ip("::192.0.2.1")), (1, 3));
        assert_eq!(policy(ip("fec0::1")), (1, 11));
        assert_eq!(policy(ip("3ffe::1")), (1, 12));
        assert_eq!(scope(ip("fe80::1")), SCOPE_LINK);
        assert_eq!(scope(ip("::1")), SCOPE_LINK);
        assert_eq!(scope(ip("fec0::1")), SCOPE_SITE);
        assert_eq!(scope(ip("ff05::1")), 5);
        assert_eq!(scope(ip("169.254.1.1")), SCOPE_LINK);
        assert_eq!(scope(ip("127.0.0.1")), SCOPE_LINK);
        assert_eq!(scope(ip("198.51.100.1")), SCOPE_GLOBAL);
        assert_eq!(common_prefix(&[0; 16], &[0; 16]), 128);
        assert_eq!(
            common_prefix(&octets(ip("2001:db8::")), &octets(ip("2001:db9::"))),
            31
        );
    }

    /// The examples of RFC 6724, section 10.2.
    #[test]
    fn examples() {
        // Prefer matching scope.
        assert_eq!(
            sorted(&[
                ("198.51.100.121", "198.51.100.117"),
                ("2001:db8:1::1", "fe80::1")
            ]),
            [ip("198.51.100.121"), ip("2001:db8:1::1")]
        );
        // Prefer matching scope.
        assert_eq!(
            sorted(&[
                ("2001:db8:1::1", "2001:db8:1::2"),
                ("198.51.100.121", "169.254.13.78")
            ]),
            [ip("2001:db8:1::1"), ip("198.51.100.121")]
        );
        // Prefer higher precedence.
        assert_eq!(
            sorted(&[
                ("198.51.100.121", "198.51.100.117"),
                ("2001:db8:1::1", "2001:db8:1::2")
            ]),
            [ip("2001:db8:1::1"), ip("198.51.100.121")]
        );
        // Prefer smaller scope.
        assert_eq!(
            sorted(&[("2001:db8:1::1", "2001:db8:1::2"), ("fe80::1", "fe80::2")]),
            [ip("fe80::1"), ip("2001:db8:1::1")]
        );
        // Longest matching prefix.
        assert_eq!(
            sorted(&[
                ("2001:db8:1::1", "2001:db8:1::2"),
                ("2001:db8:3ffe::1", "2001:db8:3f44::2")
            ]),
            [ip("2001:db8:1::1"), ip("2001:db8:3ffe::1")]
        );
        // Prefer matching label.
        assert_eq!(
            sorted(&[
                ("2002:c633:6401::1", "2002:c633:6401::2"),
                ("2001:db8:1::1", "2002:c633:6401::2")
            ]),
            [ip("2002:c633:6401::1"), ip("2001:db8:1::1")]
        );
        // Prefer higher precedence.
        assert_eq!(
            sorted(&[
                ("2002:c633:6401::1", "2002:c633:6401::d5e3:7953:13eb:22e8"),
                ("2001:db8:1::1", "2001:db8:1::2"),
            ]),
            [ip("2001:db8:1::1"), ip("2002:c633:6401::1")]
        );
        // What cannot be reached goes last, and equals keep their order.
        assert_eq!(
            sorted(&[
                ("2001:db8::1", ""),
                ("192.0.2.1", "192.0.2.100"),
                ("192.0.2.2", "192.0.2.100"),
                ("::1", ""),
            ]),
            [
                ip("192.0.2.1"),
                ip("192.0.2.2"),
                ip("2001:db8::1"),
                ip("::1")
            ]
        );
        // Loopback before anything when there is a way to it.
        assert_eq!(
            sorted(&[("127.0.0.1", "127.0.0.1"), ("::1", "::1")]),
            [ip("::1"), ip("127.0.0.1")]
        );
        assert!(sorted(&[]).is_empty());
    }
}
