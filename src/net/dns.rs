//! A DNS client: asking name servers for the addresses of a name, the
//! name of an address, and the records of any type.
//!
//! This is the same code on every system, written on the sockets of this
//! crate: what it does on one it does on all. A [`Config`] says which
//! servers to ask and how; [`Config::resolve`], [`Config::reverse`] and
//! [`Config::query`] ask them, and wait, and a [`Query`] asks without
//! waiting. Nothing is read from the system here: a `Config` is made
//! from addresses ([`Config::new`]) or from the text of a `resolv.conf`
//! ([`Config::from_resolv_conf`]), and [`resolve`](super::resolve) is the
//! function that asks the way the system is set up to.
//!
//! ```no_run
//! use core::net::SocketAddr;
//! use oscall::net::{IpVersion, dns};
//!
//! # fn main() -> oscall::Result<()> {
//! let server: SocketAddr = "192.0.2.53:53".parse().unwrap();
//! let config = dns::Config::new(&[server])?;
//! let mut addrs = [SocketAddr::from(([0, 0, 0, 0], 0)); 8];
//! let count = config.resolve("www.example.com", 443, IpVersion::Any, &mut addrs)?;
//! for addr in &addrs[..count] {
//!     // connect...
//! #   let _ = addr;
//! }
//!
//! // Records of other types.
//! let response = config.query("example.com", dns::RecordType::MX)?;
//! for record in response.answers() {
//!     if let dns::RecordData::Mx { preference, exchange } = record.data() {
//!         // `exchange` takes the mail, in the order of `preference`...
//! #       let _ = (preference, exchange);
//!     }
//! }
//! # Ok(())
//! # }
//! ```
//!
//! # What it does
//!
//! - It is a *stub* resolver: it asks servers that do the work (recursive
//!   ones), with one question per message, and believes what they say.
//! - A question goes out as a datagram (UDP), from a socket of its own and
//!   so from a port the system picked, with an identifier from the
//!   system's random generator. An answer is taken only from the address
//!   that was asked, with that identifier and that question, and only
//!   once the whole message is read: a response whose records are not
//!   what their types say is a server that failed.
//! - A response the server had to cut to fit a datagram is asked again
//!   over TCP, of the same server; [`Config::use_tcp`] asks over TCP
//!   from the start.
//! - With [`Config::edns`], the query says that datagrams of 1232 bytes
//!   are welcome (EDNS, RFC 6891), which keeps most answers off TCP; a
//!   server that does not know EDNS is asked again without it.
//! - For [`IpVersion::Any`] the two questions (`AAAA` and `A`) are sent
//!   together and their answers awaited together, unless
//!   [`Config::single_request`] says one after the other.
//! - The servers are asked in turn, each for [`Config::timeout`]; a server
//!   that does not answer, answers that it failed (`SERVFAIL`, `REFUSED`
//!   and the like), or sends something malformed, gives its turn to the
//!   next, and the list is gone through [`Config::attempts`] times. With
//!   [`Config::rotate`] each question starts with a server picked at
//!   random.
//! - A name is completed from the search list as the C libraries do: a
//!   name with fewer dots than [`Config::ndots`] is tried with each domain
//!   of the list first and alone last, one with as many is tried alone
//!   first, and one that ends with a dot is tried alone and that is all.
//!   The first that has records of the type asked for wins. A lookup that
//!   fails for want of an answer is not continued with the next domain.
//! - Aliases (`CNAME`) are followed within the response, which is where a
//!   recursive server puts the whole chain.
//! - No memory is allocated. A response is read into 4 KiB on the stack,
//!   which is all UDP can bring; over TCP a longer one is read into
//!   memory from the heap with the `alloc` feature, and fails with
//!   [`MessageTooLong`](ErrorKind::MessageTooLong) without it.
//!
//! # Without waiting
//!
//! A [`Query`] is a question in progress: it says which socket to wait
//! on, for what and until when, and [`Query::advance`] does what can be
//! done without waiting. The program waits how it likes:
//! [`event::poll`](crate::event::poll), or a
//! [`Poller`](crate::event::Poller) among its other sockets.
//!
//! # What it does not do
//!
//! - **Validate** (DNSSEC): it believes the server, as every stub does.
//!   What protects an answer is the unpredictable port and identifier,
//!   and the path to the server. Validating needs the cryptography of
//!   signatures, which a crate without dependencies would have to carry
//!   itself. What a server says of its own validation (the `AD` bit) is
//!   only passed on when [`Config::trust_ad`] says the path to it is
//!   trusted.
//! - **Encrypt**: no DNS over TLS or HTTPS, which need TLS, for the same
//!   reason.
//! - **Cache**: every call asks. A [`Cache`] (with the `alloc` feature)
//!   is one a program keeps and passes.
//! - **Internationalised names** (IDNA): a name is letters, digits, `-`
//!   and `_` between dots. [`to_ascii`] converts a name in another script
//!   to its `xn--` form, as UTS #46 has it, and [`to_unicode`] back.
//! - **Other name services**: multicast DNS (`.local`), LLMNR, NetBIOS.
//!   See [`resolve`](super::resolve) for what that means on Linux.
//! - Of `resolv.conf`: the options other than those [`Config`] has
//!   (`inet6`, `no-reload`, `debug`...), and name servers given
//!   with the name of an interface (`fe80::1%eth0`; a number, `fe80::1%2`,
//!   is taken). The variables `LOCALDOMAIN` and `RES_OPTIONS` are read by
//!   [`net::linux::dns_config`](super::linux::dns_config), not here.
//!
//! # Errors
//!
//! - [`NotFound`](ErrorKind::NotFound): a server answered, and the name
//!   does not exist or has no record of the kind asked for.
//! - [`TimedOut`](ErrorKind::TimedOut): no server answered in time.
//! - The system's own error when no server could be reached and that is
//!   why ([`NetworkUnreachable`](ErrorKind::NetworkUnreachable),
//!   [`ConnectionRefused`](ErrorKind::ConnectionRefused) for a port
//!   nothing listens on...).
//! - [`Other`](ErrorKind::Other): the servers answered, all with a
//!   failure or with something that is not an answer.
//! - [`InvalidInput`](ErrorKind::InvalidInput): the name is not one.
//! - [`Unsupported`](ErrorKind::Unsupported) on WebAssembly, which cannot
//!   create a socket.

#[cfg(feature = "alloc")]
mod cache;
pub(crate) mod conf;
mod exchange;
mod idna;
pub(crate) mod message;
mod record;
pub(crate) mod sort;
#[cfg(any(target_os = "linux", target_os = "fullrust"))]
pub(crate) mod varlink;

use core::net::{IpAddr, Ipv4Addr, SocketAddr};
use core::time::Duration;

#[cfg(feature = "alloc")]
pub use self::cache::Cache;
use self::exchange::{Buf, Exchange, Retired};
pub use self::idna::{to_ascii, to_unicode};
use self::message::{Answer, Name, TYPE_A, TYPE_AAAA, TYPE_PTR};
pub use self::record::{DomainName, Record, RecordData, RecordType, Response, Soa, Txt};
use super::{BorrowedSocket, IpVersion};
use crate::event::{Interest, PollEntry};
use crate::{ErrorKind, Result};

/// The most name servers a [`Config`] holds: what the C libraries read of
/// a `resolv.conf`.
pub const MAX_SERVERS: usize = 3;
/// The most domains of a search list, and the room for their text.
const MAX_SEARCH: usize = 6;
const SEARCH_TEXT: usize = 256;
/// The most networks of a sort list: what glibc reads of a `resolv.conf`.
pub const MAX_SORTLIST: usize = 10;

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_ATTEMPTS: u8 = 2;
const MAX_ATTEMPTS: u8 = 5;
const DEFAULT_NDOTS: u8 = 1;
const MAX_NDOTS: u8 = 15;

/// The options of a [`Config`] that are on or off.
const ROTATE: u8 = 1;
const EDNS: u8 = 2;
const SINGLE_REQUEST: u8 = 4;
const USE_TCP: u8 = 8;
const NO_AAAA: u8 = 16;
const TRUST_AD: u8 = 32;
const NO_TLD_QUERY: u8 = 64;

/// Which name servers to ask, and how: see [the module](self).
#[derive(Clone)]
pub struct Config {
    servers: [SocketAddr; MAX_SERVERS],
    server_count: u8,
    /// The domains of the search list, each followed by a NUL.
    search: [u8; SEARCH_TEXT],
    search_len: u16,
    /// Networks and their masks, as `u32`s in the order of the address.
    sortlist: [(u32, u32); MAX_SORTLIST],
    sortlist_len: u8,
    ndots: u8,
    attempts: u8,
    timeout: Duration,
    options: u8,
}

impl Config {
    /// No server, no search list, and the defaults.
    pub(crate) fn empty() -> Self {
        Self {
            servers: [SocketAddr::new(IpAddr::V4(core::net::Ipv4Addr::LOCALHOST), 53); MAX_SERVERS],
            server_count: 0,
            search: [0; SEARCH_TEXT],
            search_len: 0,
            sortlist: [(0, 0); MAX_SORTLIST],
            sortlist_len: 0,
            ndots: DEFAULT_NDOTS,
            attempts: DEFAULT_ATTEMPTS,
            timeout: DEFAULT_TIMEOUT,
            options: 0,
        }
    }

    /// A configuration that asks `servers`, in that order: one to
    /// [`MAX_SERVERS`] addresses, each with its port (53 is where name
    /// servers listen). No search list, and the defaults a `resolv.conf`
    /// has: 5 seconds for each server, the list gone through twice, one
    /// dot, and every option off.
    ///
    /// Fails with [`InvalidInput`](ErrorKind::InvalidInput) for no server
    /// or too many.
    pub fn new(servers: &[SocketAddr]) -> Result<Self> {
        if servers.is_empty() || servers.len() > MAX_SERVERS {
            return Err(ErrorKind::InvalidInput.into());
        }
        let mut config = Self::empty();
        config.servers[..servers.len()].copy_from_slice(servers);
        config.server_count = servers.len() as u8;
        Ok(config)
    }

    /// The configuration the text of a `resolv.conf` describes, as
    /// `resolv.conf(5)` has it: its `nameserver` lines (the first three,
    /// on port 53), its last `search` or `domain` line (six domains and
    /// 255 characters at most; what is beyond is left out), the networks
    /// of its `sortlist` lines (see [`sortlist`](Self::sortlist)), and of
    /// its `options` lines what [`with_options`](Self::with_options)
    /// takes. Anything else is ignored, as is a line that cannot be read.
    ///
    /// A text that names no server gives one that asks `127.0.0.1`, which
    /// is what the C libraries do with a file that is empty or missing.
    #[must_use]
    pub fn from_resolv_conf(text: &[u8]) -> Self {
        let mut config = Self::empty();
        for line in text.split(|&byte| byte == b'\n') {
            conf::resolv_line(line, &mut config);
        }
        config.or_local()
    }

    /// With the server every C library falls back on, if there is none.
    pub(crate) fn or_local(mut self) -> Self {
        if self.server_count == 0 {
            self.server_count = 1;
        }
        self
    }

    /// Adds a network to the sort list, if there is room.
    pub(crate) fn push_sortlist(&mut self, net: Ipv4Addr, mask: Ipv4Addr) {
        if let Some(slot) = self.sortlist.get_mut(usize::from(self.sortlist_len)) {
            *slot = (net.to_bits() & mask.to_bits(), mask.to_bits());
            self.sortlist_len += 1;
        }
    }

    /// Adds a server, if there is room.
    pub(crate) fn push_server(&mut self, server: SocketAddr) {
        if let Some(slot) = self.servers.get_mut(usize::from(self.server_count)) {
            *slot = server;
            self.server_count += 1;
        }
    }

    /// Replaces the search list by `domains`, as far as they fit and are
    /// names.
    pub(crate) fn replace_search<'a>(&mut self, domains: impl Iterator<Item = &'a [u8]>) {
        self.search_len = 0;
        for domain in domains.take(MAX_SEARCH) {
            let domain = domain.strip_suffix(b".").unwrap_or(domain);
            if Name::from_text(domain).is_none() {
                continue;
            }
            let start = usize::from(self.search_len);
            let end = start + domain.len();
            // The last byte stays out: 255 characters, as glibc counts.
            let Some(slot) = self.search.get_mut(start..end + 1) else {
                break;
            };
            slot[..domain.len()].copy_from_slice(domain);
            slot[domain.len()] = 0;
            self.search_len = (end + 1) as u16;
        }
    }

    /// The servers, in the order they are asked.
    #[must_use]
    pub fn servers(&self) -> &[SocketAddr] {
        &self.servers[..usize::from(self.server_count)]
    }

    /// The domains a name is completed with, in order.
    pub fn search(&self) -> impl Iterator<Item = &str> {
        self.search[..usize::from(self.search_len)]
            .split(|&byte| byte == 0)
            .filter(|domain| !domain.is_empty())
            // What `replace_search` stored was checked to be a name, which
            // is ASCII.
            .filter_map(|domain| core::str::from_utf8(domain).ok())
    }

    /// Sets the search list: six domains at most, and 255 characters in
    /// all with one between two domains.
    ///
    /// Fails with [`InvalidInput`](ErrorKind::InvalidInput) if there are
    /// more, or if one is not a name.
    pub fn with_search(mut self, domains: &[&str]) -> Result<Self> {
        let room = domains.iter().map(|domain| domain.len() + 1).sum::<usize>();
        let named = domains
            .iter()
            .all(|domain| Name::from_text(domain.as_bytes()).is_some());
        if domains.len() > MAX_SEARCH || room > SEARCH_TEXT || !named {
            return Err(ErrorKind::InvalidInput.into());
        }
        self.replace_search(domains.iter().map(|domain| domain.as_bytes()));
        Ok(self)
    }

    /// Applies `options`, the words of an `options` line of `resolv.conf`
    /// (or the value of the variable `RES_OPTIONS`, which is the same):
    /// `ndots:` (15 at most), `timeout:` (in seconds, 30 at most),
    /// `attempts:` (5 at most), `rotate`, `edns0`, `single-request` and
    /// `single-request-reopen`, `use-vc`, `no-aaaa`, `trust-ad` and
    /// `no-tld-query`, which set what the methods of the same names say.
    /// A word it does not know is left out, as the C libraries do
    /// (`inet6`, gone from glibc; `no-reload`, which means nothing where
    /// the file is read at every call; `debug`...).
    #[must_use]
    pub fn with_options(mut self, options: &str) -> Self {
        conf::options(conf::split(options.as_bytes()), &mut self);
        self
    }

    /// The networks of the sort list, each with its mask (`sortlist` in
    /// `resolv.conf`): the IPv4 addresses [`resolve`](Self::resolve)
    /// finds are put in the order of the first network each is in, and
    /// those in none after them, each group in the order the server gave.
    /// IPv6 addresses are left as they are. Empty unless set.
    ///
    /// Of the C libraries, glibc applies it to `gethostbyname`; its
    /// `getaddrinfo` and musl ignore it. The order of [`sort`] keeps the
    /// one of addresses it does not tell apart, and so keeps what this
    /// did between IPv4 addresses reached from the same source.
    pub fn sortlist(&self) -> impl Iterator<Item = (Ipv4Addr, Ipv4Addr)> + '_ {
        self.sortlist[..usize::from(self.sortlist_len)]
            .iter()
            .map(|&(net, mask)| (Ipv4Addr::from_bits(net), Ipv4Addr::from_bits(mask)))
    }

    /// Sets [`sortlist`](Self::sortlist): networks and their masks, ten
    /// at most. The bits of a network outside its mask are cleared.
    ///
    /// Fails with [`InvalidInput`](ErrorKind::InvalidInput) for more.
    pub fn with_sortlist(mut self, networks: &[(Ipv4Addr, Ipv4Addr)]) -> Result<Self> {
        if networks.len() > MAX_SORTLIST {
            return Err(ErrorKind::InvalidInput.into());
        }
        self.sortlist_len = 0;
        for &(net, mask) in networks {
            self.push_sortlist(net, mask);
        }
        Ok(self)
    }

    /// The place in the sort list of the first network `addr` is in.
    fn sortlist_rank(&self, addr: &SocketAddr) -> usize {
        let IpAddr::V4(addr) = addr.ip() else {
            return 0;
        };
        let list = &self.sortlist[..usize::from(self.sortlist_len)];
        list.iter()
            .position(|&(net, mask)| addr.to_bits() & mask == net)
            .unwrap_or(list.len())
    }

    /// How many dots make a name one to try as it is before the search
    /// list is tried: 1 unless set.
    #[must_use]
    pub fn ndots(&self) -> u8 {
        self.ndots
    }

    /// Sets [`ndots`](Self::ndots): 15 at most, as in `resolv.conf`.
    #[must_use]
    pub fn with_ndots(mut self, ndots: u8) -> Self {
        self.ndots = ndots.min(MAX_NDOTS);
        self
    }

    /// How long one server is waited for: 5 seconds unless set.
    #[must_use]
    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    /// Sets [`timeout`](Self::timeout): from a millisecond to 30 seconds.
    /// (`resolv.conf` counts in seconds; a program that asks a server it
    /// knows to be near may want less.)
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout.clamp(Duration::from_millis(1), MAX_TIMEOUT);
        self
    }

    /// How many times the list of servers is gone through before a lookup
    /// gives up: twice unless set.
    #[must_use]
    pub fn attempts(&self) -> u8 {
        self.attempts
    }

    /// Sets [`attempts`](Self::attempts): from 1 to 5.
    #[must_use]
    pub fn with_attempts(mut self, attempts: u8) -> Self {
        self.attempts = attempts.clamp(1, MAX_ATTEMPTS);
        self
    }

    fn option(&self, bit: u8) -> bool {
        self.options & bit != 0
    }

    fn with_option(mut self, bit: u8, on: bool) -> Self {
        if on {
            self.options |= bit;
        } else {
            self.options &= !bit;
        }
        self
    }

    /// Whether each question starts with a server picked at random rather
    /// than with the first (`options rotate`), which spreads the load
    /// over the servers. The C libraries go round the list from one
    /// lookup to the next, which is state kept between calls: oscall
    /// keeps none, and draws.
    #[must_use]
    pub fn rotate(&self) -> bool {
        self.option(ROTATE)
    }

    /// Sets [`rotate`](Self::rotate).
    #[must_use]
    pub fn with_rotate(self, rotate: bool) -> Self {
        self.with_option(ROTATE, rotate)
    }

    /// Whether queries say that datagrams of 1232 bytes are welcome (EDNS,
    /// `options edns0`), where 512 is the limit without, past which an
    /// answer comes over TCP. A server that answers that it does not
    /// understand the query, without saying it knows EDNS, is asked again
    /// without it.
    #[must_use]
    pub fn edns(&self) -> bool {
        self.option(EDNS)
    }

    /// Sets [`edns`](Self::edns).
    #[must_use]
    pub fn with_edns(self, edns: bool) -> Self {
        self.with_option(EDNS, edns)
    }

    /// Whether the two questions of [`IpVersion::Any`] are asked one after
    /// the other, the second once the first has its answer, rather than
    /// together (`options single-request`, for the firewalls and the
    /// routers that lose one of two datagrams sent at once from one
    /// port). Each question has a socket of its own anyway, which is what
    /// `single-request-reopen` asks for: the option sets this too.
    #[must_use]
    pub fn single_request(&self) -> bool {
        self.option(SINGLE_REQUEST)
    }

    /// Sets [`single_request`](Self::single_request).
    #[must_use]
    pub fn with_single_request(self, single: bool) -> Self {
        self.with_option(SINGLE_REQUEST, single)
    }

    /// Whether questions are asked over TCP from the start (`options
    /// use-vc`), rather than as datagrams.
    #[must_use]
    pub fn use_tcp(&self) -> bool {
        self.option(USE_TCP)
    }

    /// Sets [`use_tcp`](Self::use_tcp).
    #[must_use]
    pub fn with_use_tcp(self, tcp: bool) -> Self {
        self.with_option(USE_TCP, tcp)
    }

    /// Whether [`resolve`](Self::resolve) leaves IPv6 out (`options
    /// no-aaaa`): no `AAAA` question is asked, [`IpVersion::Any`] is
    /// [`IpVersion::V4`], and [`IpVersion::V6`] finds nothing. A
    /// [`query`](Self::query) asks what it is asked.
    #[must_use]
    pub fn no_aaaa(&self) -> bool {
        self.option(NO_AAAA)
    }

    /// Sets [`no_aaaa`](Self::no_aaaa).
    #[must_use]
    pub fn with_no_aaaa(self, no_aaaa: bool) -> Self {
        self.with_option(NO_AAAA, no_aaaa)
    }

    /// Whether the servers are trusted to validate (`options trust-ad`):
    /// queries then carry the `AD` bit, which asks the server to say
    /// whether it validated the answer with DNSSEC, and
    /// [`Response::authenticated`] passes on what it says. Without it,
    /// that is always `false`: the bit means something only when the
    /// server, and the path to it, are trusted (a server on the machine,
    /// or a network that is).
    #[must_use]
    pub fn trust_ad(&self) -> bool {
        self.option(TRUST_AD)
    }

    /// Sets [`trust_ad`](Self::trust_ad).
    #[must_use]
    pub fn with_trust_ad(self, trust: bool) -> Self {
        self.with_option(TRUST_AD, trust)
    }

    /// Whether a name of one label (`intranet`, not `intranet.`) is only
    /// tried with the domains of the search list, never alone, where it
    /// would be a top-level domain (`options no-tld-query`). With no
    /// search list, such a name is then not found.
    #[must_use]
    pub fn no_tld_query(&self) -> bool {
        self.option(NO_TLD_QUERY)
    }

    /// Sets [`no_tld_query`](Self::no_tld_query).
    #[must_use]
    pub fn with_no_tld_query(self, no_tld_query: bool) -> Self {
        self.with_option(NO_TLD_QUERY, no_tld_query)
    }

    /// Asks the servers for the addresses of `host`, writes them to
    /// `addrs` with `port`, and returns how many were written: those of
    /// IPv6 first, each kind in the order the server gave, but for what
    /// the [`sortlist`](Self::sortlist) changes ([`sort`] puts them in the
    /// order to try them in). Addresses that do not fit in `addrs` are
    /// left out.
    ///
    /// A `host` that is an address already (`192.0.2.1`, `2001:db8::1`)
    /// is returned as it is, and no server is asked. Otherwise it must be
    /// a name: labels of letters, digits, `-` and `_`, 63 characters at
    /// most each, with dots between them, 253 characters in all; a last
    /// dot says the name is complete and keeps the search list away.
    /// Anything else fails with [`InvalidInput`](ErrorKind::InvalidInput).
    ///
    /// See [the module](self) for the errors, and for what is and is not
    /// done.
    pub fn resolve(
        &self,
        host: &str,
        port: u16,
        version: IpVersion,
        addrs: &mut [SocketAddr],
    ) -> Result<usize> {
        if let Some(count) = literal(host, port, version, addrs)? {
            return Ok(count);
        }
        let mut candidates = Candidates::new(self, host)?;
        let version = match version {
            IpVersion::V6 if self.no_aaaa() => return Err(ErrorKind::NotFound.into()),
            _ if self.no_aaaa() => IpVersion::V4,
            version => version,
        };
        while let Some(name) = candidates.next(self) {
            if let Some(count) = self.addresses(name, port, version, addrs)? {
                return Ok(count);
            }
        }
        Err(ErrorKind::NotFound.into())
    }

    /// Asks for the addresses of `name`, as [`resolve`](Self::resolve)
    /// writes them. `None` when the name has none: with nowhere to write,
    /// a name that has some is `Some(0)`.
    fn addresses(
        &self,
        name: Name,
        port: u16,
        version: IpVersion,
        addrs: &mut [SocketAddr],
    ) -> Result<Option<usize>> {
        let (first, second) = match version {
            IpVersion::V6 => (TYPE_AAAA, None),
            IpVersion::V4 => (TYPE_A, None),
            IpVersion::Any => (TYPE_AAAA, Some(TYPE_A)),
        };
        let mut exchanges = [
            Some(Exchange::new(self, name.clone(), first)?),
            match second {
                Some(qtype) => Some(Exchange::new(self, name, qtype)?),
                None => None,
            },
        ];
        if self.single_request() {
            run(&mut exchanges[..1])?;
            run(&mut exchanges[1..])?;
        } else {
            run(&mut exchanges)?;
        }
        let (mut count, mut found) = (0, false);
        for exchange in exchanges.iter().flatten() {
            let Some(header) = exchange.answer() else {
                continue;
            };
            if header.rcode != message::RCODE_OK {
                continue;
            }
            let msg = exchange.buf.as_slice();
            let answer = message::addresses(msg, header, &exchange.name, exchange.qtype, |addr| {
                if let Some(slot) = addrs.get_mut(count) {
                    *slot = SocketAddr::new(addr, port);
                    count += 1;
                }
            });
            found |= matches!(answer, Some(Answer::Found(_)));
        }
        // The addresses of IPv4 come last, together: an insertion keeps
        // the order of those in the same network.
        let written = &mut addrs[..count];
        for i in 1..written.len() {
            let mut j = i;
            while j > 0 && self.sortlist_rank(&written[j]) < self.sortlist_rank(&written[j - 1]) {
                written.swap(j, j - 1);
                j -= 1;
            }
        }
        Ok(found.then_some(count))
    }

    /// Asks the servers for the name of `addr` (its `PTR` record, under
    /// `in-addr.arpa` or `ip6.arpa`), writes it to `buf` without a last
    /// dot, and returns it. An address may have several names: this is
    /// the first the server gave.
    ///
    /// A name that is not a host name (see [`resolve`](Self::resolve) for
    /// what is) is not returned: the call fails with
    /// [`NotFound`](ErrorKind::NotFound), as it does for an address with
    /// no name. If `buf` is too small for the name it fails with
    /// [`BufferTooSmall`](ErrorKind::BufferTooSmall); 253 bytes hold any.
    ///
    /// Nothing says the name leads back to the address: whoever runs the
    /// servers for the address writes what they like there.
    pub fn reverse<'a>(&self, addr: IpAddr, buf: &'a mut [u8]) -> Result<&'a str> {
        let name = Name::reverse(addr);
        let mut exchanges = [Some(Exchange::new(self, name.clone(), TYPE_PTR)?)];
        run(&mut exchanges)?;
        let exchange = exchanges[0].as_ref().ok_or(ErrorKind::Other)?;
        let header = exchange.answer().ok_or(ErrorKind::Other)?;
        if header.rcode != message::RCODE_OK {
            return Err(ErrorKind::NotFound.into());
        }
        let found = message::pointer(exchange.buf.as_slice(), header, &name)
            .flatten()
            .ok_or(ErrorKind::NotFound)?;
        let mut text = [0u8; message::MAX_NAME];
        let len = found.to_text(&mut text).ok_or(ErrorKind::NotFound)?;
        let out = buf.get_mut(..len).ok_or(ErrorKind::BufferTooSmall)?;
        out.copy_from_slice(&text[..len]);
        core::str::from_utf8(out).map_err(|_| ErrorKind::Other.into())
    }

    /// Asks the servers for the records of type `rtype` of `name`, and
    /// returns the response that has some: [`Response::answers`] are
    /// those.
    ///
    /// `name` is completed from the search list as for
    /// [`resolve`](Self::resolve), and is a name as it takes them, except
    /// that an address is a name like any other here (`1.2.0.192` is a
    /// name of four labels). Fails with [`NotFound`](ErrorKind::NotFound)
    /// when the name does not exist or has no record of the type, and
    /// otherwise as [the module](self) says.
    ///
    /// This is a [`Query`] that is waited for.
    pub fn query(&self, name: &str, rtype: RecordType) -> Result<Response> {
        wait_for(&mut Query::new(self, name, rtype)?)
    }
}

impl core::fmt::Debug for Config {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        struct Search<'a>(&'a Config);
        impl core::fmt::Debug for Search<'_> {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.debug_list().entries(self.0.search()).finish()
            }
        }
        struct Sortlist<'a>(&'a Config);
        impl core::fmt::Debug for Sortlist<'_> {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.debug_list().entries(self.0.sortlist()).finish()
            }
        }
        f.debug_struct("Config")
            .field("servers", &self.servers())
            .field("search", &Search(self))
            .field("sortlist", &Sortlist(self))
            .field("ndots", &self.ndots)
            .field("timeout", &self.timeout)
            .field("attempts", &self.attempts)
            .field("rotate", &self.rotate())
            .field("edns", &self.edns())
            .field("single_request", &self.single_request())
            .field("use_tcp", &self.use_tcp())
            .field("no_aaaa", &self.no_aaaa())
            .field("trust_ad", &self.trust_ad())
            .field("no_tld_query", &self.no_tld_query())
            .finish()
    }
}

/// The names a name given is tried as, in order: alone, and completed by
/// each domain of the search list, as [the module](self) says.
#[derive(Clone)]
struct Candidates {
    alone: Name,
    complete: bool,
    alone_first: bool,
    /// Whether the name is never asked alone: one label, with
    /// `no-tld-query`.
    never_alone: bool,
    /// The place of the next: 0 for the name alone first, then those of
    /// the domains, then the name alone last.
    next: usize,
}

impl Candidates {
    fn new(config: &Config, host: &str) -> Result<Self> {
        let host = host.as_bytes();
        let alone = Name::from_text(host).ok_or(ErrorKind::InvalidInput)?;
        let complete = host.ends_with(b".");
        let dots = host.iter().filter(|&&byte| byte == b'.').count() - usize::from(complete);
        Ok(Self {
            alone,
            complete,
            alone_first: complete || dots >= usize::from(config.ndots),
            never_alone: !complete && dots == 0 && config.no_tld_query(),
            next: 0,
        })
    }

    fn next(&mut self, config: &Config) -> Option<Name> {
        loop {
            let place = self.next;
            self.next += 1;
            if place == 0 {
                if self.alone_first && !self.never_alone {
                    return Some(self.alone.clone());
                }
                continue;
            }
            if self.complete {
                return None;
            }
            match config.search().nth(place - 1) {
                Some(domain) => {
                    let mut name = self.alone.clone();
                    // A name the domain makes too long is not asked for.
                    if name.push_text(domain.as_bytes()).is_some() {
                        return Some(name);
                    }
                }
                None => {
                    let last = place == config.search().count() + 1;
                    let alone = last && !self.alone_first && !self.never_alone;
                    return alone.then(|| self.alone.clone());
                }
            }
        }
    }
}

/// Waits until one of `entries` is ready or `deadline` passes, on the
/// monotonic clock.
fn wait(entries: &mut [PollEntry<'_>], deadline: Duration) -> Result<()> {
    let left = deadline.saturating_sub(exchange::now()?);
    if left.is_zero() {
        return Ok(());
    }
    match crate::event::poll(entries, Some(left)) {
        // A signal handler ran: the caller looks again.
        Err(error) if error.kind() == ErrorKind::Interrupted => Ok(()),
        Err(error) => Err(error),
        Ok(_) => Ok(()),
    }
}

/// Takes `query` to its end.
fn wait_for(query: &mut Query) -> Result<Response> {
    loop {
        if let Some(response) = query.advance()? {
            return Ok(response);
        }
        let (Some(socket), Some(deadline)) = (query.exchange.owned_socket(), query.deadline())
        else {
            return Err(ErrorKind::Other.into());
        };
        wait(&mut [PollEntry::new(socket, query.interest())], deadline)?;
    }
}

/// Takes `exchanges` (one or two) to their end together, waiting on their
/// sockets. The first error is the result.
fn run(exchanges: &mut [Option<Exchange>]) -> Result<()> {
    let mut retired = Retired::default();
    loop {
        let mut deadline = None;
        for exchange in exchanges.iter_mut().flatten() {
            if !exchange.advance(&mut retired)? {
                let next = exchange.deadline();
                deadline = Some(deadline.map_or(next, |deadline: Duration| deadline.min(next)));
            }
        }
        let Some(deadline) = deadline else {
            return Ok(());
        };
        let mut waiting = exchanges
            .iter()
            .flatten()
            .filter_map(|exchange| Some((exchange.owned_socket()?, exchange.interest())));
        let Some((socket, interest)) = waiting.next() else {
            continue;
        };
        let mut entries = [PollEntry::new(socket, interest); 2];
        let mut count = 1;
        if let Some((socket, interest)) = waiting.next() {
            entries[1] = PollEntry::new(socket, interest);
            count = 2;
        }
        wait(&mut entries[..count], deadline)?;
    }
}

/// A question asked of the servers of a [`Config`], without waiting: the
/// same as [`Config::query`], which is this and a wait.
///
/// [`new`](Self::new) sends nothing. Call [`advance`](Self::advance),
/// which sends the question, and then again whenever [`socket`](Self::socket)
/// is ready for [`interest`](Self::interest) or the
/// [`deadline`](Self::deadline) has passed, until it gives the response
/// or an error. Calling it at other times does no harm.
///
/// The socket changes as the query goes: from one server to the next,
/// from UDP to TCP. After a call that changed it, the socket that was
/// waited on before is [`previous_socket`](Self::previous_socket), still
/// open until the next call: one registered with a
/// [`Poller`](crate::event::Poller) is deregistered then.
///
/// ```no_run
/// use oscall::event::{self, PollEntry};
/// use oscall::net::dns::{Config, Query, RecordType};
/// use oscall::time::Clock;
///
/// # fn main() -> oscall::Result<()> {
/// let config = Config::new(&["192.0.2.53:53".parse().unwrap()])?;
/// let mut query = Query::new(&config, "_imaps._tcp.example.com", RecordType::SRV)?;
/// let response = loop {
///     if let Some(response) = query.advance()? {
///         break response;
///     }
///     // Here, anything else the program waits for, in the same poll.
///     let (Some(socket), Some(deadline)) = (query.socket(), query.deadline()) else {
///         unreachable!()
///     };
///     let left = deadline.saturating_sub(Clock::Monotonic.now()?);
///     event::poll(&mut [PollEntry::new(&socket, query.interest())], Some(left))?;
/// };
/// for record in response.answers() {
///     println!("{:?}", record.data());
/// }
/// # Ok(())
/// # }
/// ```
pub struct Query {
    config: Config,
    candidates: Candidates,
    exchange: Exchange,
    retired: Retired,
    over: bool,
    /// For how long the answer that the name has no record of the type
    /// may be kept, so far: `None` once a name said nothing of it.
    negative_ttl: Option<u32>,
}

impl Query {
    /// A query for the records of type `rtype` of `name`, as
    /// [`Config::query`] asks: nothing is sent yet.
    ///
    /// Fails with [`InvalidInput`](ErrorKind::InvalidInput) when `name`
    /// is not a name, and with [`NotFound`](ErrorKind::NotFound) when
    /// there is no name to ask ([`Config::no_tld_query`] without a search
    /// list).
    pub fn new(config: &Config, name: &str, rtype: RecordType) -> Result<Self> {
        let mut candidates = Candidates::new(config, name)?;
        let first = candidates.next(config).ok_or(ErrorKind::NotFound)?;
        Ok(Self {
            config: config.clone(),
            candidates,
            exchange: Exchange::new(config, first, rtype.code())?,
            retired: Retired::default(),
            over: false,
            negative_ttl: Some(u32::MAX),
        })
    }

    /// Does what can be done without waiting: sends, receives, goes to the
    /// next server or the next name of the search list. `Ok(None)` while
    /// the response is still to come; the response, or an error, at the
    /// end (see [`Config::query`]).
    ///
    /// Once it has given one or the other it fails with
    /// [`InvalidInput`](ErrorKind::InvalidInput).
    pub fn advance(&mut self) -> Result<Option<Response>> {
        self.retired.begin(self.exchange.owned_socket().is_some());
        if self.over {
            return Err(ErrorKind::InvalidInput.into());
        }
        let result = self.step();
        if !matches!(result, Ok(None)) {
            self.over = true;
        }
        result
    }

    fn step(&mut self) -> Result<Option<Response>> {
        loop {
            if !self.exchange.advance(&mut self.retired)? {
                return Ok(None);
            }
            let exchange = &mut self.exchange;
            let header = *exchange.answer().ok_or(ErrorKind::Other)?;
            if header.rcode == message::RCODE_OK {
                let found = message::walk(
                    exchange.buf.as_slice(),
                    &header,
                    &exchange.name,
                    exchange.qtype,
                    |_| Some(()),
                );
                if let Some((Answer::Found(_), _)) = found {
                    let buf = core::mem::replace(&mut exchange.buf, Buf::new());
                    return Ok(Some(Response::new(
                        buf,
                        header,
                        exchange.name.clone(),
                        exchange.qtype,
                        exchange.trust_ad(),
                    )));
                }
            }
            // No such name, or no record of the type: the next name. How
            // long that may be remembered is what the zone says, of each
            // name tried (RFC 2308).
            let ttl = message::negative_ttl(exchange.buf.as_slice(), &header);
            self.negative_ttl = self.negative_ttl.zip(ttl).map(|(a, b)| a.min(b));
            let Some(name) = self.candidates.next(&self.config) else {
                return Err(ErrorKind::NotFound.into());
            };
            let qtype = self.exchange.qtype;
            self.exchange = Exchange::new(&self.config, name, qtype)?;
        }
    }

    /// The socket to wait on; `None` before the first
    /// [`advance`](Self::advance) and after the last.
    pub fn socket(&self) -> Option<BorrowedSocket<'_>> {
        self.exchange.socket()
    }

    /// What to wait for on [`socket`](Self::socket): to read, or to write
    /// while a TCP connection is made.
    pub fn interest(&self) -> Interest {
        self.exchange.interest()
    }

    /// When to call [`advance`](Self::advance) whatever the socket says,
    /// as a time of [`Clock::Monotonic`](crate::time::Clock::Monotonic);
    /// `None` when there is no socket.
    pub fn deadline(&self) -> Option<Duration> {
        self.exchange.socket().map(|_| self.exchange.deadline())
    }

    /// After [`NotFound`](ErrorKind::NotFound), the seconds for which
    /// that may be kept, as the zones said.
    #[cfg(feature = "alloc")]
    pub(crate) fn negative_ttl(&self) -> Option<u32> {
        self.negative_ttl
    }

    /// The socket the query waited on before the last call to
    /// [`advance`](Self::advance), if that call put it aside: it stays
    /// open until the next call.
    pub fn previous_socket(&self) -> Option<BorrowedSocket<'_>> {
        self.retired.socket()
    }
}

impl core::fmt::Debug for Query {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Query")
            .field("name", &DomainName::new(self.exchange.name.clone()))
            .field("record_type", &RecordType::new(self.exchange.qtype))
            .field("socket", &self.socket())
            .finish_non_exhaustive()
    }
}

/// The answer for a `host` that is an address already. `None` if it is
/// not one.
pub(crate) fn literal(
    host: &str,
    port: u16,
    version: IpVersion,
    addrs: &mut [SocketAddr],
) -> Result<Option<usize>> {
    let Ok(addr) = host.parse::<IpAddr>() else {
        return Ok(None);
    };
    let wanted = match version {
        IpVersion::Any => true,
        IpVersion::V4 => addr.is_ipv4(),
        IpVersion::V6 => addr.is_ipv6(),
    };
    if !wanted {
        return Err(ErrorKind::NotFound.into());
    }
    Ok(Some(match addrs.first_mut() {
        Some(slot) => {
            *slot = SocketAddr::new(addr, port);
            1
        }
        None => 0,
    }))
}

/// Whether `host` is a name as [`Config::resolve`] takes one.
pub(crate) fn is_name(host: &str) -> bool {
    Name::from_text(host.as_bytes()).is_some()
}

/// Puts `addrs` in the order to try them in: destination address
/// selection as RFC 6724 has it, which is what the system resolvers of
/// macOS and Windows do with what they return, and what
/// [`resolve`](super::resolve) does on Linux.
///
/// Each address costs a datagram socket, connected to it and closed: that
/// sends nothing, and tells the source address the system would use, or
/// that it has no route. With that, the rules of the RFC are applied:
/// what cannot be reached goes last (rule 1); a source of the
/// destination's scope (2), one that is not deprecated (3), a home
/// address (4) and a source of the destination's label (5) are
/// preferred; then the higher precedence (6), a destination reached
/// without a tunnel (7), the smaller scope (8), and between two IPv6
/// addresses the longer prefix shared with the source, up to 64 bits (9).
/// Addresses the rules do not tell apart keep their order.
///
/// What rules 3, 4 and 7 need is what the system knows of its addresses
/// and interfaces. On Linux the kernel tells it (over netlink: the flags
/// `IFA_F_DEPRECATED` and `IFA_F_HOMEADDRESS` of the source address, and
/// whether its interface is one the kernel encapsulates in: `sit`,
/// `ipip`, `ip6tnl`, GRE; a tunnel of a program, through a `tun`
/// device, is not known as one), and the policy table, and the scopes of
/// IPv4 addresses, are those of `/etc/gai.conf` where it has `label`,
/// `precedence` or `scopev4` lines, read as glibc reads them (the first
/// line of a kind replaces the default table of that kind, and a table
/// with no entry for every address gets one). Elsewhere the table is the
/// RFC's default and the three rules tell nothing apart: macOS and
/// Windows apply them in their own resolvers, to what those return.
///
/// The first 64 addresses are sorted without the heap; with the `alloc`
/// feature a longer list is sorted whole, and without it the rest stays
/// behind them in its order.
///
/// On WebAssembly nothing can be reached, and the order stays.
pub fn sort(addrs: &mut [SocketAddr]) {
    sort::sort(addrs);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literals() {
        let mut addrs = [SocketAddr::from(([0, 0, 0, 0], 0)); 2];
        assert_eq!(
            literal("192.0.2.7", 80, IpVersion::Any, &mut addrs),
            Ok(Some(1))
        );
        assert_eq!(addrs[0], "192.0.2.7:80".parse().unwrap());
        assert_eq!(literal("::1", 443, IpVersion::V6, &mut addrs), Ok(Some(1)));
        assert_eq!(addrs[0], "[::1]:443".parse().unwrap());
        assert_eq!(literal("::1", 443, IpVersion::Any, &mut []), Ok(Some(0)));
        for (host, version) in [("::1", IpVersion::V4), ("192.0.2.7", IpVersion::V6)] {
            let error = literal(host, 1, version, &mut addrs).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::NotFound);
        }
        for name in [
            "localhost",
            "192.0.2",
            "192.0.2.256",
            "1.2.3.4.5",
            "::g",
            "",
        ] {
            assert_eq!(
                literal(name, 1, IpVersion::Any, &mut addrs),
                Ok(None),
                "{name}"
            );
        }
        assert!(is_name("192.0.2.256"));
        assert!(!is_name("::g"));
    }

    #[test]
    fn candidates() {
        let config = Config::new(&["192.0.2.1:53".parse().unwrap()])
            .unwrap()
            .with_search(&["a.example", "b.example"])
            .unwrap();
        let names = |config: &Config, host: &str| -> std::vec::Vec<std::string::String> {
            let mut candidates = Candidates::new(config, host).unwrap();
            core::iter::from_fn(|| candidates.next(config))
                .map(|name| {
                    let mut text = [0u8; 256];
                    let len = name.to_text(&mut text).unwrap();
                    std::string::String::from_utf8(text[..len].to_vec()).unwrap()
                })
                .collect()
        };
        assert_eq!(
            names(&config, "host"),
            ["host.a.example", "host.b.example", "host"]
        );
        assert_eq!(
            names(&config, "a.host"),
            ["a.host", "a.host.a.example", "a.host.b.example"]
        );
        assert_eq!(names(&config, "host."), ["host"]);
        let config = config.with_ndots(2);
        assert_eq!(
            names(&config, "a.host"),
            ["a.host.a.example", "a.host.b.example", "a.host"]
        );
        let no_tld = config.clone().with_no_tld_query(true);
        assert_eq!(names(&no_tld, "host"), ["host.a.example", "host.b.example"]);
        assert_eq!(names(&no_tld, "host."), ["host"]);
        assert_eq!(
            names(&no_tld.clone().with_ndots(0), "host"),
            ["host.a.example", "host.b.example"]
        );
        assert_eq!(
            names(&no_tld, "a.host"),
            ["a.host.a.example", "a.host.b.example", "a.host"]
        );
        let config = config.with_search(&[]).unwrap();
        assert_eq!(names(&config, "host"), ["host"]);
        assert!(names(&config.clone().with_no_tld_query(true), "host").is_empty());
        assert!(Candidates::new(&config, "not a name").is_err());
    }

    extern crate std;
}
