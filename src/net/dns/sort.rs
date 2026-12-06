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
//! 3. one whose source is not deprecated before one whose source is;
//! 4. one whose source is a home address (Mobile IPv6) before one whose
//!    source is not;
//! 5. one whose source has its label in the policy table before one whose
//!    source has not;
//! 6. the one of higher precedence in the policy table;
//! 7. one reached without a tunnel before one reached through one;
//! 8. the one of smaller scope;
//! 9. of two IPv6 addresses, the one that shares the longer prefix with
//!    its source, counted up to 64 bits;
//! 10. otherwise the order they came in.
//!
//! Rules 3, 4 and 7 need what the system knows of its addresses and of
//! its interfaces: on Linux the kernel says it over netlink, and the
//! policy table is that of `/etc/gai.conf` where the file has one
//! (`label`, `precedence` and `scopev4` lines, as glibc reads them).
//! Elsewhere the table is the default one of the RFC, and the three rules
//! find no difference.

use core::cmp::Ordering;
use core::net::{IpAddr, SocketAddr};

use crate::net::{self, Family, Protocol, Type};

/// The most entries of each table of a policy: more than any `gai.conf`
/// has.
const MAX_ENTRIES: usize = 32;

/// An entry of a table: a prefix (of IPv6; one of IPv4 is mapped), its
/// length in bits, and the value of the addresses it holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Entry {
    prefix: [u8; 16],
    len: u8,
    value: u32,
}

/// A table: the value of an address is that of the longest prefix that
/// holds it, the first of those of the same length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Table {
    entries: [Entry; MAX_ENTRIES],
    count: u8,
}

const NO_ENTRY: Entry = Entry {
    prefix: [0; 16],
    len: 0,
    value: 0,
};

#[cfg_attr(
    not(any(target_os = "linux", target_os = "fullrust")),
    allow(dead_code)
)]
impl Table {
    const EMPTY: Self = Self {
        entries: [NO_ENTRY; MAX_ENTRIES],
        count: 0,
    };

    /// A table of `entries`, which fit.
    const fn of(entries: &[([u8; 16], u8, u32)]) -> Self {
        let mut table = Self::EMPTY;
        let mut i = 0;
        while i < entries.len() {
            let (prefix, len, value) = entries[i];
            table.entries[i] = Entry { prefix, len, value };
            i += 1;
        }
        table.count = entries.len() as u8;
        table
    }

    fn entries(&self) -> &[Entry] {
        &self.entries[..usize::from(self.count)]
    }

    fn push(&mut self, prefix: [u8; 16], len: u8, value: u32) {
        if let Some(slot) = self.entries.get_mut(usize::from(self.count)) {
            *slot = Entry { prefix, len, value };
            self.count += 1;
        }
    }

    fn lookup(&self, addr: &[u8; 16]) -> Option<u32> {
        let mut best: Option<&Entry> = None;
        for entry in self.entries() {
            if common_prefix(addr, &entry.prefix) >= u32::from(entry.len)
                && best.is_none_or(|best| entry.len > best.len)
            {
                best = Some(entry);
            }
        }
        best.map(|entry| entry.value)
    }

    /// Adds `::/0` with `value` if no entry holds every address, as glibc
    /// does to the tables of a `gai.conf`.
    fn complete(&mut self, value: u32) {
        if !self.entries().iter().any(|entry| entry.len == 0) {
            self.push([0; 16], 0, value);
        }
    }
}

const V4_MAPPED: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 0, 0];

/// The prefixes of the default policy table of the RFC.
const LOOPBACK: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
const SIX_TO_FOUR: [u8; 16] = [0x20, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
const TEREDO: [u8; 16] = [0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
const ULA: [u8; 16] = [0xfc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
const SITE: [u8; 16] = [0xfe, 0xc0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
const SIX_BONE: [u8; 16] = [0x3f, 0xfe, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

/// What the sort follows: the policy table of RFC 6724 (precedences and
/// labels), and the scopes of IPv4 addresses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Policy {
    precedences: Table,
    labels: Table,
    /// Empty for the scopes of RFC 6724 (section 3.2), which are what
    /// glibc has without a `scopev4` line too.
    scopes: Table,
}

/// Which tables a `gai.conf` replaced so far.
#[cfg_attr(
    not(any(target_os = "linux", target_os = "fullrust")),
    allow(dead_code)
)]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Replaced {
    precedences: bool,
    labels: bool,
    scopes: bool,
}

#[cfg_attr(
    not(any(target_os = "linux", target_os = "fullrust")),
    allow(dead_code)
)]
impl Policy {
    /// The default policy table of the RFC.
    pub(crate) const DEFAULT: Self = Self {
        precedences: Table::of(&[
            (LOOPBACK, 128, 50),
            ([0; 16], 0, 40),
            (V4_MAPPED, 96, 35),
            (SIX_TO_FOUR, 16, 30),
            (TEREDO, 32, 5),
            (ULA, 7, 3),
            ([0; 16], 96, 1),
            (SITE, 10, 1),
            (SIX_BONE, 16, 1),
        ]),
        labels: Table::of(&[
            (LOOPBACK, 128, 0),
            ([0; 16], 0, 1),
            (V4_MAPPED, 96, 4),
            (SIX_TO_FOUR, 16, 2),
            (TEREDO, 32, 5),
            (ULA, 7, 13),
            ([0; 16], 96, 3),
            (SITE, 10, 11),
            (SIX_BONE, 16, 12),
        ]),
        scopes: Table::EMPTY,
    };

    /// Applies a line of `gai.conf`, as glibc reads it: `label`,
    /// `precedence` (a prefix of IPv6 with an optional `/` and length,
    /// then a number) and `scopev4` (a prefix of IPv4, or of IPv6 that
    /// maps them, then a scope). The first line of a kind replaces the
    /// table of that kind; `reload`, comments (`#`) and what cannot be
    /// read are left out. [`finish`](Self::finish) completes the tables.
    pub(crate) fn gai_line(&mut self, line: &[u8], replaced: &mut Replaced) {
        let end = line
            .iter()
            .position(|&byte| byte == b'#')
            .unwrap_or(line.len());
        let mut words = line[..end]
            .split(|byte| byte.is_ascii_whitespace())
            .filter(|word| !word.is_empty());
        let (Some(kind), Some(prefix), Some(value)) = (words.next(), words.next(), words.next())
        else {
            return;
        };
        let Some(value) = core::str::from_utf8(value)
            .ok()
            .and_then(|value| value.parse::<u32>().ok())
        else {
            return;
        };
        let Some(text) = core::str::from_utf8(prefix).ok() else {
            return;
        };
        let (addr, len) = match text.split_once('/') {
            Some((addr, len)) => (addr, len.parse::<u8>().ok()),
            None => (text, None),
        };
        let (table, replaced, prefix, len) = match kind {
            b"label" | b"precedence" => {
                let Ok(addr) = addr.parse::<core::net::Ipv6Addr>() else {
                    return;
                };
                let len = match len {
                    Some(len) if len <= 128 => len,
                    None if !text.contains('/') => 128,
                    _ => return,
                };
                if kind == b"label" {
                    (&mut self.labels, &mut replaced.labels, addr.octets(), len)
                } else {
                    (
                        &mut self.precedences,
                        &mut replaced.precedences,
                        addr.octets(),
                        len,
                    )
                }
            }
            b"scopev4" => {
                let (prefix, len) = if let Ok(addr) = addr.parse::<core::net::Ipv6Addr>() {
                    let len = match len {
                        None if !text.contains('/') => 128,
                        Some(len) if (96..=128).contains(&len) => len,
                        _ => return,
                    };
                    if addr.to_ipv4_mapped().is_none() {
                        return;
                    }
                    (addr.octets(), len)
                } else if let Ok(addr) = addr.parse::<core::net::Ipv4Addr>() {
                    let len = match len {
                        None if !text.contains('/') => 32,
                        Some(len) if len <= 32 => len,
                        _ => return,
                    };
                    (addr.to_ipv6_mapped().octets(), len + 96)
                } else {
                    return;
                };
                (&mut self.scopes, &mut replaced.scopes, prefix, len)
            }
            _ => return,
        };
        if !*replaced {
            *replaced = true;
            *table = Table::EMPTY;
        }
        table.push(prefix, len, value);
    }

    /// Completes the tables a `gai.conf` gave, as glibc does: an entry
    /// for every address, where none holds them all (`::/0` of label 1 and
    /// of precedence 40, and the global scope for IPv4).
    pub(crate) fn finish(&mut self, replaced: &Replaced) {
        if replaced.labels {
            self.labels.complete(1);
        }
        if replaced.precedences {
            self.precedences.complete(40);
        }
        if replaced.scopes {
            // `::ffff:0.0.0.0/96`: every address of IPv4.
            if !self.scopes.entries().iter().any(|entry| entry.len == 96) {
                self.scopes.push(V4_MAPPED, 96, u32::from(SCOPE_GLOBAL));
            }
        }
    }

    /// The precedence and the label of `addr`.
    fn policy(&self, addr: IpAddr) -> (u32, u32) {
        let addr = octets(addr);
        (
            self.precedences.lookup(&addr).unwrap_or(0),
            self.labels.lookup(&addr).unwrap_or(0),
        )
    }

    fn scope(&self, addr: IpAddr) -> u32 {
        match addr {
            IpAddr::V4(v4) if self.scopes.count != 0 => self
                .scopes
                .lookup(&v4.to_ipv6_mapped().octets())
                .unwrap_or(u32::from(SCOPE_GLOBAL)),
            _ => u32::from(scope(addr)),
        }
    }
}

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
            } else if addr.is_loopback()
                || addr.is_unspecified()
                || (octets[0] == 0xfe && octets[1] & 0xc0 == 0x80)
            {
                SCOPE_LINK
            } else if octets[0] == 0xfe && octets[1] & 0xc0 == 0xc0 {
                SCOPE_SITE
            } else {
                SCOPE_GLOBAL
            }
        }
    }
}

/// The source address the system would send to a destination from, and
/// what the system says of it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(
    not(any(target_os = "linux", target_os = "fullrust")),
    allow(dead_code)
)]
pub(crate) struct Source {
    /// `None` where the system has no route.
    pub(crate) addr: Option<IpAddr>,
    /// The address is deprecated: its preferred lifetime is over.
    pub(crate) deprecated: bool,
    /// The address is a home address (Mobile IPv6).
    pub(crate) home: bool,
    /// The address is on an interface that encapsulates (a tunnel).
    pub(crate) tunnel: bool,
    /// The index of the interface of the address, 0 until known.
    pub(crate) interface: u32,
}

impl Source {
    #[cfg(test)]
    fn of(addr: Option<IpAddr>) -> Self {
        Self {
            addr,
            ..Self::default()
        }
    }
}

/// Whether `a` (with its source) is to be tried after `b`: the rules
/// above, in their order. `Equal` leaves them as they came.
fn compare(
    policy: &Policy,
    a: IpAddr,
    a_source: &Source,
    b: IpAddr,
    b_source: &Source,
) -> Ordering {
    // Rule 1: what the system cannot send to comes last.
    let (a_addr, b_addr) = match (a_source.addr, b_source.addr) {
        (Some(a_addr), Some(b_addr)) => (a_addr, b_addr),
        (Some(_), None) => return Ordering::Less,
        (None, Some(_)) => return Ordering::Greater,
        (None, None) => return Ordering::Equal,
    };
    // `true` sorts after `false`: each key says what puts an address
    // behind.
    let rule2 = |dest, source| policy.scope(dest) != policy.scope(source);
    let rule5 = |dest, source| policy.policy(dest).1 != policy.policy(source).1;
    rule2(a, a_addr)
        .cmp(&rule2(b, b_addr))
        // Rule 3: a deprecated source puts behind.
        .then_with(|| a_source.deprecated.cmp(&b_source.deprecated))
        // Rule 4: a home address puts ahead.
        .then_with(|| b_source.home.cmp(&a_source.home))
        .then_with(|| rule5(a, a_addr).cmp(&rule5(b, b_addr)))
        // Rule 6: the higher precedence first.
        .then_with(|| policy.policy(b).0.cmp(&policy.policy(a).0))
        // Rule 7: a tunnel puts behind.
        .then_with(|| a_source.tunnel.cmp(&b_source.tunnel))
        // Rule 8: the smaller scope first.
        .then_with(|| policy.scope(a).cmp(&policy.scope(b)))
        // Rule 9, between two IPv6 addresses.
        .then_with(|| match (a, b) {
            (IpAddr::V6(_), IpAddr::V6(_)) => {
                let shared = |dest, source| common_prefix(&octets(dest), &octets(source)).min(64);
                shared(b, b_addr).cmp(&shared(a, a_addr))
            }
            _ => Ordering::Equal,
        })
}

/// Sorts `addrs`, whose sources are `sources`, by moving both: an
/// insertion, which keeps the order of equals and needs nothing of the
/// comparison to end.
pub(crate) fn sort_with(policy: &Policy, addrs: &mut [SocketAddr], sources: &mut [Source]) {
    let len = addrs.len().min(sources.len());
    for i in 1..len {
        let mut j = i;
        while j > 0
            && compare(
                policy,
                addrs[j].ip(),
                &sources[j],
                addrs[j - 1].ip(),
                &sources[j - 1],
            ) == Ordering::Less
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

/// Finds the sources of `addrs`, what the system says of them and its
/// policy, and sorts.
fn sort_found(addrs: &mut [SocketAddr], sources: &mut [Source]) {
    for (slot, addr) in sources.iter_mut().zip(addrs.iter()) {
        *slot = Source {
            addr: source(addr),
            ..Source::default()
        };
    }
    #[cfg(any(target_os = "linux", target_os = "fullrust"))]
    let policy = {
        crate::sys::resolve::source_states(sources);
        crate::sys::resolve::policy()
    };
    #[cfg(not(any(target_os = "linux", target_os = "fullrust")))]
    let policy = Policy::DEFAULT;
    sort_with(&policy, addrs, sources);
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
            sources.resize(addrs.len(), Source::default());
            sort_found(addrs, &mut sources);
            return;
        }
    }
    let len = addrs.len().min(ON_STACK);
    let mut sources = [Source::default(); ON_STACK];
    sort_found(&mut addrs[..len], &mut sources[..len]);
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
        let mut sources: std::vec::Vec<Source> = dests
            .iter()
            .map(|(_, source)| Source::of((!source.is_empty()).then(|| ip(source))))
            .collect();
        sort_with(&Policy::DEFAULT, &mut addrs, &mut sources);
        addrs.iter().map(SocketAddr::ip).collect()
    }

    #[test]
    fn table() {
        assert_eq!(Policy::DEFAULT.policy(ip("::1")), (50, 0));
        assert_eq!(Policy::DEFAULT.policy(ip("2001:0:4136::1")), (5, 5));
        assert_eq!(Policy::DEFAULT.policy(ip("2001:db8::1")), (40, 1));
        assert_eq!(Policy::DEFAULT.policy(ip("2a00::1")), (40, 1));
        assert_eq!(Policy::DEFAULT.policy(ip("192.0.2.1")), (35, 4));
        assert_eq!(Policy::DEFAULT.policy(ip("2002:c000:201::1")), (30, 2));
        assert_eq!(Policy::DEFAULT.policy(ip("fd00::1")), (3, 13));
        assert_eq!(Policy::DEFAULT.policy(ip("::192.0.2.1")), (1, 3));
        assert_eq!(Policy::DEFAULT.policy(ip("fec0::1")), (1, 11));
        assert_eq!(Policy::DEFAULT.policy(ip("3ffe::1")), (1, 12));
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

    /// Sorts `dests` with `policy`, each with its source and what the
    /// system says of it.
    fn sorted_with(policy: &Policy, dests: &[(&str, Source)]) -> std::vec::Vec<IpAddr> {
        let mut addrs: std::vec::Vec<SocketAddr> = dests
            .iter()
            .map(|(dest, _)| SocketAddr::new(ip(dest), 1))
            .collect();
        let mut sources: std::vec::Vec<Source> = dests.iter().map(|(_, source)| *source).collect();
        sort_with(policy, &mut addrs, &mut sources);
        addrs.iter().map(SocketAddr::ip).collect()
    }

    fn gai(text: &str) -> Policy {
        let mut policy = Policy::DEFAULT;
        let mut replaced = Replaced::default();
        for line in text.lines() {
            policy.gai_line(line.as_bytes(), &mut replaced);
        }
        policy.finish(&replaced);
        policy
    }

    /// Rules 3, 4 and 7: what the system says of the sources.
    #[test]
    fn states() {
        let from = |addr: &str| Source::of(Some(ip(addr)));
        let deprecated = |addr: &str| Source {
            deprecated: true,
            ..from(addr)
        };
        let home = |addr: &str| Source {
            home: true,
            ..from(addr)
        };
        let tunnel = |addr: &str| Source {
            tunnel: true,
            ..from(addr)
        };
        let policy = &Policy::DEFAULT;
        let (a, b) = ("2001:db8:1::1", "2001:db8:2::1");
        // Rule 3, before rule 9 (which would put `b` first).
        assert_eq!(
            sorted_with(
                policy,
                &[(b, deprecated("2001:db8:2::2")), (a, from("2001:db8:3::2"))]
            ),
            [ip(a), ip(b)]
        );
        // Before rule 6: IPv4 before IPv6 from a deprecated source.
        assert_eq!(
            sorted_with(
                policy,
                &[
                    (a, deprecated("2001:db8:1::2")),
                    ("198.51.100.1", from("198.51.100.2"))
                ]
            ),
            [ip("198.51.100.1"), ip(a)]
        );
        // Rule 4.
        assert_eq!(
            sorted_with(
                policy,
                &[(b, from("2001:db8:2::2")), (a, home("2001:db8:3::2"))]
            ),
            [ip(a), ip(b)]
        );
        // Rule 7, after rule 6: a tunnel is better than IPv4, and worse
        // than IPv6 of the same precedence.
        assert_eq!(
            sorted_with(
                policy,
                &[
                    ("198.51.100.1", from("198.51.100.2")),
                    (b, tunnel("2001:db8:2::2")),
                    (a, from("2001:db8:3::2"))
                ]
            ),
            [ip(a), ip(b), ip("198.51.100.1")]
        );
        // Rule 2 before all.
        assert_eq!(
            sorted_with(
                policy,
                &[(b, from("fe80::1")), (a, deprecated("2001:db8:3::2"))]
            ),
            [ip(a), ip(b)]
        );
    }

    /// `gai.conf`, as glibc reads it.
    #[test]
    fn gai_conf() {
        // Nothing, or nothing that counts: the default.
        assert_eq!(gai(""), Policy::DEFAULT);
        assert_eq!(
            gai("# label ::/0 7\n\
                 reload yes\n\
                 label\n\
                 label ::/0\n\
                 label ::/0 x\n\
                 label ::/129 1\n\
                 label ::/x 1\n\
                 label 1.2.3.4/8 1\n\
                 precedence ::1/ 1\n\
                 scopev4 ::/96 2\n\
                 scopev4 1.2.3.4/33 2\n\
                 scopev4 ::ffff:1.2.3.4/95 2\n\
                 other ::/0 1\n"),
            Policy::DEFAULT
        );

        // The line that prefers IPv4: a table of one entry, completed
        // with `::/0`, and the labels left as they are.
        let policy = gai("precedence  ::ffff:0:0/96  100  # IPv4 first\n");
        assert_eq!(policy.policy(ip("192.0.2.1")), (100, 4));
        assert_eq!(policy.policy(ip("2001:db8::1")), (40, 1));
        assert_eq!(policy.policy(ip("::1")), (40, 0));
        assert_eq!(policy.labels, Policy::DEFAULT.labels);
        assert_eq!(
            sorted_with(
                &policy,
                &[
                    ("2001:db8:1::1", Source::of(Some(ip("2001:db8:1::2")))),
                    ("198.51.100.121", Source::of(Some(ip("198.51.100.117"))))
                ]
            ),
            [ip("198.51.100.121"), ip("2001:db8:1::1")]
        );

        // Tables replaced whole, with an address alone for 128 bits, the
        // longest prefix winning, the first of two the same.
        let policy = gai("label ::1 9\n\
                          label ::/0 2\n\
                          label 2001:db8::/32 3\n\
                          label 2001:db8::/32 4\n\
                          precedence 2001:db8:1::/48 60\n\
                          precedence ::/0 10\n");
        assert_eq!(policy.policy(ip("::1")), (10, 9));
        assert_eq!(policy.policy(ip("::2")), (10, 2));
        assert_eq!(policy.policy(ip("2001:db8:1::1")), (60, 3));
        assert_eq!(policy.policy(ip("2001:db8:2::1")), (10, 3));
        assert_eq!(policy.policy(ip("192.0.2.1")), (10, 2));

        // Scopes of IPv4, in either form, completed with the global
        // scope; IPv6 keeps its own.
        let policy = gai("scopev4 10.0.0.0/8 5\n\
                          scopev4 ::ffff:127.0.0.0/104 2\n\
                          scopev4 192.0.2.7 3\n");
        assert_eq!(policy.scope(ip("10.1.2.3")), 5);
        assert_eq!(policy.scope(ip("127.0.0.1")), 2);
        assert_eq!(policy.scope(ip("192.0.2.7")), 3);
        assert_eq!(policy.scope(ip("192.0.2.8")), 14);
        assert_eq!(policy.scope(ip("169.254.1.1")), 14);
        assert_eq!(policy.scope(ip("fe80::1")), 2);
        assert_eq!(Policy::DEFAULT.scope(ip("169.254.1.1")), 2);
        let policy = gai("scopev4 0.0.0.0/0 5\n");
        assert_eq!(policy.scope(ip("192.0.2.8")), 5);

        // More entries than fit: the first ones.
        let mut text = std::string::String::new();
        for i in 0..40 {
            text.push_str(&std::format!("label 2001:db8:{i:x}::/48 {i}\n"));
        }
        let policy = gai(&text);
        assert_eq!(policy.policy(ip("2001:db8:1f::1")).1, 31);
        assert_eq!(policy.policy(ip("2001:db8:20::1")).1, 0);
    }
}
