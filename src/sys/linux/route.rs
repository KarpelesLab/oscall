//! What the resolver asks the kernel of its addresses, interfaces and
//! routes, over the `NETLINK_ROUTE` socket of `net.rs`
//! (`linux/rtnetlink.h`, `linux/if_addr.h`, `linux/if_arp.h`): the state
//! of each address for the rules of RFC 6724, and the gateways of the
//! default routes for `myhostname`.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::net::{AF_INET, AF_INET6, attribute, netlink_dump};
use crate::Result;

const RTM_NEWLINK: u16 = 16;
const RTM_GETLINK: u16 = 18;
const RTM_NEWADDR: u16 = 20;
const RTM_GETADDR: u16 = 22;
const RTM_NEWROUTE: u16 = 24;
const RTM_GETROUTE: u16 = 26;
/// `sizeof(struct ifinfomsg)`, `sizeof(struct ifaddrmsg)` and
/// `sizeof(struct rtmsg)`.
const IFINFOMSG: usize = 16;
const IFADDRMSG: usize = 8;
const RTMSG: usize = 12;

const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
/// The flags of an address in 32 bits, where those of `ifaddrmsg` are 8.
const IFA_FLAGS: u16 = 8;
pub(crate) const IFA_F_HOMEADDRESS: u32 = 0x10;
pub(crate) const IFA_F_DEPRECATED: u32 = 0x20;

const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;
const RTA_PRIORITY: u16 = 6;
const RTA_MULTIPATH: u16 = 9;
const RTA_TABLE: u16 = 15;
const RTA_VIA: u16 = 18;
const RT_TABLE_MAIN: u32 = 254;
const RTN_UNICAST: u8 = 1;
/// `sizeof(struct rtnexthop)`: a length, flags, hops, and the index of
/// the interface.
const RTNEXTHOP: usize = 8;

/// The types of interfaces (`ARPHRD_*`) whose packets the kernel
/// encapsulates in others: IP in IP (`ipip`), IPv6 in IPv6 (`ip6tnl`),
/// IPv6 in IPv4 (`sit`, 6to4 and 6in4), and GRE over either.
const TUNNELS: [u16; 5] = [768, 769, 776, 778, 823];

fn u16_at(bytes: &[u8], at: usize) -> u16 {
    u16::from_ne_bytes([bytes[at], bytes[at + 1]])
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

/// An address of the family `family`, as the bytes of an attribute.
fn ip(family: u16, bytes: &[u8]) -> Option<IpAddr> {
    if family == AF_INET {
        Some(IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(bytes).ok()?)))
    } else if family == AF_INET6 {
        Some(IpAddr::V6(Ipv6Addr::from(
            <[u8; 16]>::try_from(bytes).ok()?,
        )))
    } else {
        None
    }
}

/// Calls `f` with each address of the machine, the index of its
/// interface, and its flags (`IFA_F_*`).
pub(crate) fn addresses(f: &mut dyn FnMut(IpAddr, u32, u32)) -> Result<()> {
    netlink_dump(RTM_GETADDR, IFADDRMSG, &mut |ty, payload| {
        // `struct ifaddrmsg`: the family, the prefix length, flags and
        // scope (a byte each), then the index.
        if ty != RTM_NEWADDR || payload.len() < IFADDRMSG {
            return;
        }
        let attrs = &payload[IFADDRMSG..];
        // As in `net.rs`: `IFA_LOCAL` is the interface's own where there
        // is one.
        let Some(addr) = attribute(attrs, IFA_LOCAL)
            .or_else(|| attribute(attrs, IFA_ADDRESS))
            .and_then(|bytes| ip(u16::from(payload[0]), bytes))
        else {
            return;
        };
        let flags = attribute(attrs, IFA_FLAGS)
            .and_then(|bytes| u32_at(bytes, 0))
            .unwrap_or(u32::from(payload[2]));
        let index = u32_at(payload, 4).unwrap_or(0);
        f(addr, index, flags);
    })
}

/// Calls `f` with the index of each interface and whether it is a tunnel.
pub(crate) fn tunnels(f: &mut dyn FnMut(u32, bool)) -> Result<()> {
    netlink_dump(RTM_GETLINK, IFINFOMSG, &mut |ty, payload| {
        // `struct ifinfomsg`: the family and padding, the type (16 bits),
        // then the index.
        if ty != RTM_NEWLINK || payload.len() < IFINFOMSG {
            return;
        }
        let kind = u16_at(payload, 2);
        f(u32_at(payload, 4).unwrap_or(0), TUNNELS.contains(&kind));
    })
}

/// A gateway of a default route: its address, the index of the
/// interface it is reached on, and the metric of the route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Gateway {
    pub(crate) addr: IpAddr,
    pub(crate) interface: u32,
    pub(crate) metric: u32,
}

/// The gateway an attribute names: `RTA_GATEWAY`, of the route's family,
/// or `RTA_VIA` (`struct rtvia`: a family, then the address), which may be
/// of the other.
fn gateway(family: u16, attrs: &[u8]) -> Option<IpAddr> {
    if let Some(bytes) = attribute(attrs, RTA_GATEWAY) {
        return ip(family, bytes);
    }
    let via = attribute(attrs, RTA_VIA)?;
    ip(u16_at(via.get(..2)?, 0), via.get(2..)?)
}

/// Calls `f` with each gateway of the default routes of the main table,
/// as `systemd`'s `_gateway` has them: unicast routes to everywhere
/// (`0.0.0.0/0`, `::/0`), with a next hop or several.
pub(crate) fn gateways(f: &mut dyn FnMut(Gateway)) -> Result<()> {
    netlink_dump(RTM_GETROUTE, RTMSG, &mut |ty, payload| {
        // `struct rtmsg`: the family, the lengths of the destination and
        // the source, the type of service, the table, the protocol, the
        // scope, the type (a byte each), and flags.
        if ty != RTM_NEWROUTE || payload.len() < RTMSG {
            return;
        }
        let family = u16::from(payload[0]);
        let attrs = &payload[RTMSG..];
        let table = attribute(attrs, RTA_TABLE)
            .and_then(|bytes| u32_at(bytes, 0))
            .unwrap_or(u32::from(payload[4]));
        if payload[1] != 0 || payload[7] != RTN_UNICAST || table != RT_TABLE_MAIN {
            return;
        }
        let metric = attribute(attrs, RTA_PRIORITY)
            .and_then(|bytes| u32_at(bytes, 0))
            .unwrap_or(0);
        if let Some(addr) = gateway(family, attrs) {
            let interface = attribute(attrs, RTA_OIF)
                .and_then(|bytes| u32_at(bytes, 0))
                .unwrap_or(0);
            f(Gateway {
                addr,
                interface,
                metric,
            });
        }
        // Several next hops: `struct rtnexthop`s, each followed by its
        // own attributes, aligned to four bytes.
        let mut hops = attribute(attrs, RTA_MULTIPATH).unwrap_or_default();
        while hops.len() >= RTNEXTHOP {
            let len = usize::from(u16_at(hops, 0));
            if len < RTNEXTHOP || len > hops.len() {
                return;
            }
            if let Some(addr) = gateway(family, &hops[RTNEXTHOP..len]) {
                f(Gateway {
                    addr,
                    interface: u32_at(hops, 4).unwrap_or(0),
                    metric,
                });
            }
            hops = &hops[len.next_multiple_of(4).min(hops.len())..];
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    extern crate std;
    use std::vec::Vec;

    /// The default routes of IPv4 with a gateway, as `/proc/net/route`
    /// (the main table) has them: the gateway and the metric.
    fn proc_gateways() -> Option<Vec<(IpAddr, u32)>> {
        let text = std::fs::read_to_string("/proc/net/route").ok()?;
        let hex = |word: &str| u32::from_str_radix(word, 16).ok();
        Some(
            text.lines()
                .skip(1)
                .filter_map(|line| {
                    let words: Vec<&str> = line.split_ascii_whitespace().collect();
                    let (dest, gateway) = (hex(words.get(1)?)?, hex(words.get(2)?)?);
                    let (flags, mask) = (hex(words.get(3)?)?, hex(words.get(7)?)?);
                    let metric = words.get(6)?.parse().ok()?;
                    // `RTF_UP | RTF_GATEWAY`; the address in the order of
                    // the machine.
                    (dest == 0 && mask == 0 && flags & 3 == 3).then(|| {
                        let addr = Ipv4Addr::from(gateway.to_ne_bytes());
                        (IpAddr::V4(addr), metric)
                    })
                })
                .collect(),
        )
    }

    #[test]
    fn gateways_of_ipv4() {
        let Some(mut expected) = proc_gateways() else {
            return;
        };
        let mut found = Vec::new();
        gateways(&mut |gateway| {
            assert_ne!(gateway.interface, 0, "{gateway:?}");
            if gateway.addr.is_ipv4() {
                found.push((gateway.addr, gateway.metric));
            }
        })
        .unwrap();
        found.sort();
        expected.sort();
        assert_eq!(found, expected);
    }

    #[test]
    fn addresses_and_tunnels() {
        let mut loopback = None;
        addresses(&mut |addr, interface, flags| {
            if addr == Ipv4Addr::LOCALHOST {
                loopback = Some((interface, flags));
            }
        })
        .unwrap();
        // A machine with no loopback, in some sandboxes, has nothing to
        // say of it.
        let Some((interface, flags)) = loopback else {
            return;
        };
        assert_ne!(interface, 0);
        assert_eq!(flags & IFA_F_DEPRECATED, 0);
        let mut seen = None;
        tunnels(&mut |index, tunnel| {
            if index == interface {
                seen = Some(tunnel);
            }
        })
        .unwrap();
        assert_eq!(seen, Some(false));
    }
}
