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
/// `sizeof(struct ifinfomsg)` and `sizeof(struct ifaddrmsg)`.
const IFINFOMSG: usize = 16;
const IFADDRMSG: usize = 8;

const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
/// The flags of an address in 32 bits, where those of `ifaddrmsg` are 8.
const IFA_FLAGS: u16 = 8;
pub(crate) const IFA_F_HOMEADDRESS: u32 = 0x10;
pub(crate) const IFA_F_DEPRECATED: u32 = 0x20;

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
