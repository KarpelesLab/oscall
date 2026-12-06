//! The text files a resolver reads on Linux, a line at a time:
//! `resolv.conf`, `hosts` and `nsswitch.conf`. Nothing here opens a file.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use core::time::Duration;

use super::Config;

const DNS_PORT: u16 = 53;

/// The words of a line, without what follows a comment character.
fn words<'a>(line: &'a [u8], comments: &[u8]) -> impl Iterator<Item = &'a [u8]> + use<'a> {
    let end = line
        .iter()
        .position(|byte| comments.contains(byte))
        .unwrap_or(line.len());
    line[..end]
        .split(|byte| byte.is_ascii_whitespace())
        .filter(|word| !word.is_empty())
}

/// An address as these files write one: with, for IPv6, an optional `%`
/// and the number of an interface. The name of an interface is not
/// taken: `None`.
fn address(word: &[u8]) -> Option<(IpAddr, u32)> {
    let text = core::str::from_utf8(word).ok()?;
    match text.split_once('%') {
        None => Some((text.parse().ok()?, 0)),
        Some((addr, scope)) => Some((
            IpAddr::V6(addr.parse::<Ipv6Addr>().ok()?),
            scope.parse().ok()?,
        )),
    }
}

/// A number after a prefix, as the options have it (`ndots:2`).
fn option(word: &[u8], prefix: &[u8]) -> Option<u8> {
    let digits = core::str::from_utf8(word.strip_prefix(prefix)?).ok()?;
    // Any number is taken, and brought to what the option allows.
    Some(digits.parse::<u32>().ok()?.min(255) as u8)
}

/// Applies a line of `resolv.conf` to `config`. A comment starts a line,
/// with `#` or `;`.
pub(crate) fn resolv_line(line: &[u8], config: &mut Config) {
    let trimmed = line.trim_ascii_start();
    if trimmed.starts_with(b"#") || trimmed.starts_with(b";") {
        return;
    }
    let mut words = words(line, b"");
    match words.next() {
        Some(b"nameserver") => {
            if let Some((addr, scope)) = words.next().and_then(address) {
                config.push_server(match addr {
                    IpAddr::V4(_) => SocketAddr::new(addr, DNS_PORT),
                    IpAddr::V6(addr) => SocketAddr::V6(SocketAddrV6::new(addr, DNS_PORT, 0, scope)),
                });
            }
        }
        // The last of the two kinds of line wins; `domain` is a search
        // list of one.
        Some(b"search") => config.replace_search(words),
        Some(b"domain") => config.replace_search(words.take(1)),
        Some(b"options") => options(words, config),
        // The networks of every `sortlist` line add up, as in glibc.
        Some(b"sortlist") => {
            for (net, mask) in words.filter_map(sortlist_pair) {
                config.push_sortlist(net, mask);
            }
        }
        _ => {}
    }
}

/// Applies the words of an `options` line, or of the variable
/// `RES_OPTIONS`, to `config`: those it does not know are left out.
pub(crate) fn options<'a>(words: impl Iterator<Item = &'a [u8]>, config: &mut Config) {
    for word in words {
        if let Some(ndots) = option(word, b"ndots:") {
            *config = config.clone().with_ndots(ndots);
        } else if let Some(seconds) = option(word, b"timeout:") {
            // Zero is not a time to wait: glibc makes it one too.
            let seconds = u64::from(seconds.max(1));
            *config = config.clone().with_timeout(Duration::from_secs(seconds));
        } else if let Some(attempts) = option(word, b"attempts:") {
            *config = config.clone().with_attempts(attempts);
        } else {
            let set = |config: &mut Config, with: fn(Config, bool) -> Config| {
                *config = with(config.clone(), true);
            };
            match word {
                b"rotate" => set(config, Config::with_rotate),
                b"edns0" => set(config, Config::with_edns),
                b"single-request" | b"single-request-reopen" => {
                    set(config, Config::with_single_request);
                }
                b"use-vc" => set(config, Config::with_use_tcp),
                b"no-aaaa" => set(config, Config::with_no_aaaa),
                b"trust-ad" => set(config, Config::with_trust_ad),
                b"no-tld-query" => set(config, Config::with_no_tld_query),
                _ => {}
            }
        }
    }
}

/// The words of `text` (the value of `RES_OPTIONS` or `LOCALDOMAIN`).
pub(crate) fn split(text: &[u8]) -> impl Iterator<Item = &[u8]> {
    words(text, b"")
}

/// A network of a `sortlist` line and its mask: `130.155.160.0/255.255.240.0`
/// (`&` may stand for `/`). Without a mask, or with one that is not an
/// address, the mask of the network's class, as the C libraries have it.
fn sortlist_pair(word: &[u8]) -> Option<(Ipv4Addr, Ipv4Addr)> {
    let at = word.iter().position(|&byte| byte == b'/' || byte == b'&');
    let (net, mask) = match at {
        Some(at) => (&word[..at], Some(&word[at + 1..])),
        None => (word, None),
    };
    let net: Ipv4Addr = core::str::from_utf8(net).ok()?.parse().ok()?;
    let mask = mask
        .and_then(|mask| core::str::from_utf8(mask).ok()?.parse::<Ipv4Addr>().ok())
        .unwrap_or_else(|| {
            let first = net.octets()[0];
            Ipv4Addr::from(if first & 0x80 == 0 {
                0xff00_0000
            } else if first & 0xc0 == 0x80 {
                0xffff_0000
            } else {
                0xffff_ff00
            })
        });
    Some((net & mask, mask))
}

/// A service as a line of `services` has it: a name, a port and a
/// protocol (`http 80/tcp`), and the other names of the service.
pub(crate) type Service<'a, I> = (&'a [u8], u16, &'a [u8], I);

/// A line of `services`. `None` for a line that says nothing: empty, a
/// comment, or not a service.
pub(crate) fn services_line(line: &[u8]) -> Option<Service<'_, impl Iterator<Item = &[u8]>>> {
    let mut words = words(line, b"#");
    let name = words.next()?;
    let entry = words.next()?;
    let slash = entry.iter().position(|&byte| byte == b'/')?;
    let port = core::str::from_utf8(&entry[..slash]).ok()?.parse().ok()?;
    let protocol = &entry[slash + 1..];
    if protocol.is_empty() {
        return None;
    }
    Some((name, port, protocol, words))
}

/// A line of `hosts`: an address, and the names it has. `None` for a line
/// that says nothing: empty, a comment, or not an address. The number of
/// an interface after `%` is not kept.
#[cfg_attr(
    not(any(target_os = "linux", target_os = "fullrust")),
    allow(dead_code)
)]
pub(crate) fn hosts_line(line: &[u8]) -> Option<(IpAddr, impl Iterator<Item = &[u8]>)> {
    let mut words = words(line, b"#");
    let (addr, _) = address(words.next()?)?;
    Some((addr, words))
}

/// Whether a name of `hosts` is the name asked for: the case of letters
/// does not count, nor does a last dot.
#[cfg_attr(
    not(any(target_os = "linux", target_os = "fullrust")),
    allow(dead_code)
)]
pub(crate) fn same_host(a: &[u8], b: &[u8]) -> bool {
    let a = a.strip_suffix(b".").unwrap_or(a);
    let b = b.strip_suffix(b".").unwrap_or(b);
    a.eq_ignore_ascii_case(b)
}

/// Whether `host` is `localhost` or a name under it, which are this
/// machine whatever any file or server says (RFC 6761).
#[cfg_attr(
    not(any(target_os = "linux", target_os = "fullrust")),
    allow(dead_code)
)]
pub(crate) fn is_localhost(host: &[u8]) -> bool {
    let host = host.strip_suffix(b".").unwrap_or(host);
    let dot = host.len().checked_sub(b".localhost".len());
    host.eq_ignore_ascii_case(b"localhost")
        || dot.is_some_and(|dot| host[dot..].eq_ignore_ascii_case(b".localhost"))
}

/// A source of names `nsswitch.conf` may name for `hosts`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(
    not(any(target_os = "linux", target_os = "fullrust")),
    allow(dead_code)
)]
pub(crate) enum Source {
    /// `/etc/hosts`.
    Files,
    /// The name servers of `resolv.conf`.
    Dns,
    /// The name of the machine, and its addresses (`nss-myhostname`).
    MyHostname,
    /// `systemd-resolved`, over varlink (`nss-resolve`).
    Resolve,
    /// Another (`mdns4_minimal`, `mymachines`, `ldap`, `wins`...), which
    /// is not asked: it is as if it were not installed.
    Other,
}

/// What a source says, as `nsswitch.conf(5)` names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(
    not(any(target_os = "linux", target_os = "fullrust")),
    allow(dead_code)
)]
pub(crate) enum Status {
    Success = 0,
    NotFound = 1,
    Unavailable = 2,
    TryAgain = 3,
}

/// The most sources of a `hosts` line that are kept.
#[cfg_attr(
    not(any(target_os = "linux", target_os = "fullrust")),
    allow(dead_code)
)]
const MAX_SOURCES: usize = 8;

/// The `hosts` line of `nsswitch.conf`: the sources, in order, each with
/// the statuses after which the lookup ends there (a bit for each).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(
    not(any(target_os = "linux", target_os = "fullrust")),
    allow(dead_code)
)]
pub(crate) struct Switch {
    sources: [(Source, u8); MAX_SOURCES],
    count: usize,
}

/// By default, only success ends a lookup.
#[cfg_attr(
    not(any(target_os = "linux", target_os = "fullrust")),
    allow(dead_code)
)]
const RETURN_ON_SUCCESS: u8 = 1 << Status::Success as u8;

#[cfg_attr(
    not(any(target_os = "linux", target_os = "fullrust")),
    allow(dead_code)
)]
impl Switch {
    /// What a lookup does without a `hosts` line: `files dns`, which is
    /// what musl does always and the files of nearly every distribution
    /// say. (glibc's own default is `dns [!UNAVAIL=return] files`.)
    pub(crate) const DEFAULT: Self = {
        let mut sources = [(Source::Other, RETURN_ON_SUCCESS); MAX_SOURCES];
        sources[0].0 = Source::Files;
        sources[1].0 = Source::Dns;
        Self { sources, count: 2 }
    };

    /// The sources, each with whether `status` ends the lookup there.
    pub(crate) fn sources(&self) -> impl Iterator<Item = (Source, impl Fn(Status) -> bool)> {
        self.sources[..self.count].iter().map(|&(source, ends)| {
            (source, move |status: Status| {
                ends & (1 << status as u8) != 0
            })
        })
    }
}

#[cfg_attr(
    not(any(target_os = "linux", target_os = "fullrust")),
    allow(dead_code)
)]
fn status(word: &[u8]) -> Option<Status> {
    [
        (&b"success"[..], Status::Success),
        (b"notfound", Status::NotFound),
        (b"unavail", Status::Unavailable),
        (b"tryagain", Status::TryAgain),
    ]
    .into_iter()
    .find_map(|(name, status)| word.eq_ignore_ascii_case(name).then_some(status))
}

/// Applies the actions between brackets (`!UNAVAIL=return NOTFOUND =
/// continue`) to the statuses that end a lookup, `ends`. What cannot be
/// read is left out.
#[cfg_attr(
    not(any(target_os = "linux", target_os = "fullrust")),
    allow(dead_code)
)]
fn actions(text: &[u8], ends: &mut u8) {
    let mut rest = text;
    loop {
        rest = rest.trim_ascii_start();
        let Some(eq) = rest.iter().position(|&byte| byte == b'=') else {
            return;
        };
        let what = rest[..eq].trim_ascii();
        let after = rest[eq + 1..].trim_ascii_start();
        let len = after
            .iter()
            .position(u8::is_ascii_whitespace)
            .unwrap_or(after.len());
        let action = &after[..len];
        rest = &after[len..];
        let (negated, what) = match what.strip_prefix(b"!") {
            Some(what) => (true, what),
            None => (false, what),
        };
        let Some(status) = status(what) else {
            continue;
        };
        let bits = if negated {
            !(1u8 << status as u8) & 0xf
        } else {
            1 << status as u8
        };
        // `merge` is for groups, and continues here.
        if action.eq_ignore_ascii_case(b"return") {
            *ends |= bits;
        } else if action.eq_ignore_ascii_case(b"continue") || action.eq_ignore_ascii_case(b"merge")
        {
            *ends &= !bits;
        }
    }
}

/// The `hosts` line of `nsswitch.conf`, if `line` is one (`hosts:`, then
/// sources and actions; `#` starts a comment). A source after the first
/// eight is left out.
#[cfg_attr(
    not(any(target_os = "linux", target_os = "fullrust")),
    allow(dead_code)
)]
pub(crate) fn hosts_switch(line: &[u8]) -> Option<Switch> {
    switch(line, b"hosts")
}

/// The line of `database` in `nsswitch.conf`, if `line` is one: as
/// [`hosts_switch`] reads the `hosts` line.
#[cfg_attr(
    not(any(target_os = "linux", target_os = "fullrust")),
    allow(dead_code)
)]
pub(crate) fn switch(line: &[u8], database: &[u8]) -> Option<Switch> {
    let end = line
        .iter()
        .position(|&byte| byte == b'#')
        .unwrap_or(line.len());
    let line = line[..end].trim_ascii();
    let colon = line.iter().position(|&byte| byte == b':')?;
    if !line[..colon].trim_ascii().eq_ignore_ascii_case(database) {
        return None;
    }
    let mut switch = Switch {
        sources: [(Source::Other, RETURN_ON_SUCCESS); MAX_SOURCES],
        count: 0,
    };
    let mut rest = &line[colon + 1..];
    loop {
        rest = rest.trim_ascii_start();
        match rest.first() {
            None => break,
            Some(b'[') => {
                let close = rest
                    .iter()
                    .position(|&byte| byte == b']')
                    .unwrap_or(rest.len());
                if let Some(last) = switch.count.checked_sub(1) {
                    actions(&rest[1..close], &mut switch.sources[last].1);
                }
                rest = rest.get(close + 1..).unwrap_or_default();
            }
            Some(_) => {
                let len = rest
                    .iter()
                    .position(|&byte| byte.is_ascii_whitespace() || byte == b'[')
                    .unwrap_or(rest.len());
                let name = &rest[..len];
                let source = [
                    (&b"files"[..], Source::Files),
                    (b"dns", Source::Dns),
                    (b"myhostname", Source::MyHostname),
                    (b"resolve", Source::Resolve),
                ]
                .into_iter()
                .find_map(|(known, source)| name.eq_ignore_ascii_case(known).then_some(source))
                .unwrap_or(Source::Other);
                if let Some(slot) = switch.sources.get_mut(switch.count) {
                    *slot = (source, RETURN_ON_SUCCESS);
                    switch.count += 1;
                }
                rest = &rest[len..];
            }
        }
    }
    Some(switch)
}

#[cfg(test)]
mod tests {
    use super::*;

    extern crate std;
    use std::vec::Vec;

    #[test]
    fn resolv_conf() {
        let config = Config::from_resolv_conf(
            b"# a comment\n\
              ; another\n\
              nameserver 192.0.2.1\n\
              \tnameserver   2001:db8::53  \n\
              nameserver fe80::1%3\n\
              nameserver 192.0.2.4\n\
              domain ignored.example\n\
              search example.com sub.example.org.  \n\
              options ndots:2 rotate timeout:3 attempts:4 edns0\n\
              sortlist 130.155.160.0/255.255.240.0\n\
              nonsense\n",
        );
        let servers: Vec<_> = config.servers().to_vec();
        assert_eq!(
            servers,
            [
                "192.0.2.1:53".parse::<SocketAddr>().unwrap(),
                "[2001:db8::53]:53".parse().unwrap(),
                "[fe80::1%3]:53".parse().unwrap(),
            ]
        );
        assert!(config.search().eq(["example.com", "sub.example.org"]));
        assert_eq!(config.ndots(), 2);
        assert_eq!(config.timeout(), Duration::from_secs(3));
        assert_eq!(config.attempts(), 4);
        assert!(config.rotate() && config.edns());
        assert!(!config.single_request() && !config.use_tcp());
        assert!(!config.no_aaaa() && !config.trust_ad());
        let text = std::format!("{config:?}");
        assert!(text.contains("192.0.2.1:53") && text.contains("sub.example.org"));
        let net = |text: &str| text.parse::<Ipv4Addr>().unwrap();
        assert!(
            config
                .sortlist()
                .eq([(net("130.155.160.0"), net("255.255.240.0"))])
        );

        // Sort lists: masks given, or those of the classes; lines that add
        // up, to ten networks.
        let config = Config::from_resolv_conf(
            b"sortlist 10.1.2.3 172.16.0.0 192.168.1.0&255.255.255.128 nonsense\n\
              sortlist 198.51.100.7/255.255.0.0 203.0.113.0/24 1.2.3.4/x 300.0.0.0\n\
              sortlist 1.0.0.0 2.0.0.0 3.0.0.0 4.0.0.0 5.0.0.0\n",
        );
        let expected = [
            ("10.0.0.0", "255.0.0.0"),
            ("172.16.0.0", "255.255.0.0"),
            ("192.168.1.0", "255.255.255.128"),
            ("198.51.0.0", "255.255.0.0"),
            // `/24` is not an address: the mask of the class.
            ("203.0.113.0", "255.255.255.0"),
            ("1.0.0.0", "255.0.0.0"),
            ("1.0.0.0", "255.0.0.0"),
            ("2.0.0.0", "255.0.0.0"),
            ("3.0.0.0", "255.0.0.0"),
            ("4.0.0.0", "255.0.0.0"),
        ]
        .map(|(a, b)| (net(a), net(b)));
        assert!(config.sortlist().eq(expected));
        assert!(std::format!("{config:?}").contains("198.51.0.0"));
        let config = config.with_sortlist(&[]).unwrap();
        assert_eq!(config.sortlist().count(), 0);
        assert!(config.with_sortlist(&expected[..]).is_ok());
        let eleven = [(net("1.0.0.0"), net("255.0.0.0")); 11];
        assert!(Config::empty().with_sortlist(&eleven).is_err());
        let config = Config::empty()
            .with_sortlist(&[(net("192.0.2.77"), net("255.255.255.0"))])
            .unwrap();
        assert!(
            config
                .sortlist()
                .eq([(net("192.0.2.0"), net("255.255.255.0"))])
        );

        // Options as `RES_OPTIONS` has them, after the file's.
        let config = Config::from_resolv_conf(b"options ndots:3 attempts:4\n")
            .with_options("  ndots:0\tuse-vc inet6 timeout:7 ");
        assert_eq!(config.ndots(), 0);
        assert_eq!(config.attempts(), 4);
        assert_eq!(config.timeout(), Duration::from_secs(7));
        assert!(config.use_tcp() && !config.rotate());
        assert_eq!(config.clone().with_options("").ndots(), 0);

        // The other options, each on its own.
        for (option, set) in [
            (
                "single-request",
                Config::single_request as fn(&Config) -> bool,
            ),
            ("single-request-reopen", Config::single_request),
            ("use-vc", Config::use_tcp),
            ("no-aaaa", Config::no_aaaa),
            ("trust-ad", Config::trust_ad),
            ("rotate", Config::rotate),
            ("edns0", Config::edns),
            ("no-tld-query", Config::no_tld_query),
        ] {
            let text = std::format!("options inet6 {option} no-reload\n");
            let config = Config::from_resolv_conf(text.as_bytes());
            assert!(set(&config), "{option}");
            let others = [
                config.single_request(),
                config.use_tcp(),
                config.no_aaaa(),
                config.trust_ad(),
                config.rotate(),
                config.edns(),
                config.no_tld_query(),
            ];
            assert_eq!(others.iter().filter(|&&on| on).count(), 1, "{option}");
        }

        // Nothing: the defaults, and the server of the machine itself.
        for text in [&b""[..], b"\n\n# nameserver 192.0.2.1\n", b"nameserver\n"] {
            let config = Config::from_resolv_conf(text);
            assert_eq!(config.servers(), ["127.0.0.1:53".parse().unwrap()]);
            assert_eq!(config.search().count(), 0);
            assert_eq!(config.ndots(), 1);
            assert_eq!(config.timeout(), Duration::from_secs(5));
            assert_eq!(config.attempts(), 2);
        }

        // What cannot be read is left out, and the limits hold.
        let config = Config::from_resolv_conf(
            b"nameserver 192.0.2.300\n\
              nameserver fe80::1%eth0\n\
              nameserver 192.0.2.9 trailing\n\
              search a.example\n\
              domain b.example c.example\n\
              options ndots:99 timeout:0 attempts:0\n\
              options timeout:999 attempts:77 ndots:x\n",
        );
        assert_eq!(config.servers(), ["192.0.2.9:53".parse().unwrap()]);
        assert!(config.search().eq(["b.example"]));
        assert_eq!(config.ndots(), 15);
        assert_eq!(config.timeout(), Duration::from_secs(30));
        assert_eq!(config.attempts(), 5);

        // Six domains, and 255 characters.
        let config = Config::from_resolv_conf(b"search a.x b.x c.x d.x bad/name e.x f.x g.x h.x\n");
        assert!(config.search().eq(["a.x", "b.x", "c.x", "d.x", "e.x"]));
        let mut text = b"search".to_vec();
        for _ in 0..5 {
            text.push(b' ');
            text.extend_from_slice(&[b'a'; 60]);
        }
        let config = Config::from_resolv_conf(&text);
        assert_eq!(config.search().count(), 4);
    }

    #[test]
    fn config() {
        let server = "192.0.2.1:5353".parse().unwrap();
        assert!(Config::new(&[]).is_err());
        assert!(Config::new(&[server; 4]).is_err());
        let config = Config::new(&[server; 3]).unwrap();
        assert_eq!(config.servers(), [server; 3]);
        let config = config
            .with_ndots(200)
            .with_attempts(0)
            .with_timeout(Duration::ZERO)
            .with_search(&["example.com", "example.org."])
            .unwrap();
        assert_eq!(config.ndots(), 15);
        assert_eq!(config.attempts(), 1);
        assert_eq!(config.timeout(), Duration::from_millis(1));
        assert!(config.search().eq(["example.com", "example.org"]));
        assert!(config.clone().with_search(&["a"; 7]).is_err());
        assert!(config.clone().with_search(&["not a name"]).is_err());
        assert!(config.clone().with_search(&[""]).is_err());
        let config = config.with_search(&[]).unwrap();
        assert_eq!(config.search().count(), 0);
    }

    #[test]
    fn hosts() {
        let line = |text: &'static str| {
            hosts_line(text.as_bytes()).map(|(addr, names)| (addr, names.collect::<Vec<_>>()))
        };
        assert_eq!(
            line("127.0.0.1\tlocalhost localhost.localdomain  # this machine"),
            Some((
                "127.0.0.1".parse().unwrap(),
                [&b"localhost"[..], b"localhost.localdomain"].to_vec()
            ))
        );
        assert_eq!(
            line("  ::1 ip6-localhost"),
            Some(("::1".parse().unwrap(), [&b"ip6-localhost"[..]].to_vec()))
        );
        assert_eq!(
            line("fe80::1%2 router"),
            Some(("fe80::1".parse().unwrap(), [&b"router"[..]].to_vec()))
        );
        assert_eq!(
            line("192.0.2.1"),
            Some(("192.0.2.1".parse().unwrap(), Vec::new()))
        );
        for nothing in [
            "",
            "   ",
            "# 127.0.0.1 x",
            "localhost 127.0.0.1",
            "1.2.3 x",
            "\u{e9} x",
        ] {
            assert_eq!(line(nothing), None, "{nothing:?}");
        }
        assert!(same_host(b"LocalHost", b"localhost."));
        assert!(!same_host(b"localhost", b"localhost.example"));

        for name in ["localhost", "LOCALHOST.", "a.localhost", "a.b.LocalHost."] {
            assert!(is_localhost(name.as_bytes()), "{name}");
        }
        for name in [
            "",
            "localhost.example",
            "notlocalhost",
            "local",
            ".localhos",
        ] {
            assert!(!is_localhost(name.as_bytes()), "{name}");
        }
    }

    #[test]
    fn nsswitch() {
        let sources = |line: &str| -> Vec<(Source, [bool; 4])> {
            let switch = hosts_switch(line.as_bytes()).unwrap();
            switch
                .sources()
                .map(|(source, ends)| {
                    let statuses = [
                        Status::Success,
                        Status::NotFound,
                        Status::Unavailable,
                        Status::TryAgain,
                    ];
                    (source, statuses.map(&ends))
                })
                .collect()
        };
        const DEFAULT: [bool; 4] = [true, false, false, false];
        assert_eq!(
            sources("hosts: files dns"),
            [(Source::Files, DEFAULT), (Source::Dns, DEFAULT)]
        );
        assert_eq!(
            sources("hosts:files mymachines resolve [!UNAVAIL=return] myhostname dns # comment"),
            [
                (Source::Files, DEFAULT),
                (Source::Other, DEFAULT),
                (Source::Resolve, [true, true, false, true]),
                (Source::MyHostname, DEFAULT),
                (Source::Dns, DEFAULT),
            ]
        );
        assert_eq!(
            sources("  HOSTS : files mdns4_minimal[NOTFOUND = return  TRYAGAIN=return] DNS"),
            [
                (Source::Files, DEFAULT),
                (Source::Other, [true, true, false, true]),
                (Source::Dns, DEFAULT),
            ]
        );
        // Actions that continue, that mean nothing here, or that are not
        // actions; brackets before any source, or not closed.
        assert_eq!(
            sources(
                "hosts: [NOTFOUND=return] dns [SUCCESS=continue nonsense=return x] files [UNAVAIL=return"
            ),
            [
                (Source::Dns, [false, false, false, false]),
                (Source::Files, [true, false, true, false]),
            ]
        );
        assert_eq!(sources("hosts:"), []);
        assert_eq!(sources("hosts: a b c d e f g h i j").len(), 8);
        for other in ["passwd: files", "# hosts: dns", "", "hosts files"] {
            assert!(hosts_switch(other.as_bytes()).is_none(), "{other}");
        }
        assert_eq!(Switch::DEFAULT, hosts_switch(b"hosts: files dns").unwrap());

        // The lines of other databases.
        let services = switch(b"services: db files", b"services").unwrap();
        let sources: Vec<_> = services.sources().map(|(source, _)| source).collect();
        assert_eq!(sources, [Source::Other, Source::Files]);
        assert!(switch(b"hosts: files", b"services").is_none());
    }

    #[test]
    fn services() {
        let line = |text: &'static str| {
            services_line(text.as_bytes()).map(|(name, port, protocol, aliases)| {
                (name, port, protocol, aliases.collect::<Vec<_>>())
            })
        };
        assert_eq!(
            line("http\t\t80/tcp\t\twww www-http\t# World Wide Web HTTP"),
            Some((
                &b"http"[..],
                80,
                &b"tcp"[..],
                [&b"www"[..], b"www-http"].to_vec()
            ))
        );
        assert_eq!(
            line("  domain 53/udp"),
            Some((&b"domain"[..], 53, &b"udp"[..], Vec::new()))
        );
        assert_eq!(
            line("x 65535/sctp#comment"),
            Some((&b"x"[..], 65535, &b"sctp"[..], Vec::new()))
        );
        for nothing in [
            "",
            "# http 80/tcp",
            "http",
            "http 80",
            "http 80/",
            "http /tcp",
            "http 65536/tcp",
            "http -1/tcp",
            "http tcp/80",
        ] {
            assert!(line(nothing).is_none(), "{nothing:?}");
        }
    }
}
