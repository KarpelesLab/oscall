//! Asking `systemd-resolved` over varlink: JSON on a Unix-domain socket,
//! each message ended by a NUL (`io.systemd.Resolve`, the interface
//! `nss-resolve` uses). Only the two methods a resolver needs are
//! called, and only what they answer is read of the JSON.

use core::fmt::Write as _;
use core::net::IpAddr;
use core::time::Duration;

use super::conf::Status;
use crate::net::{self, Family, IpVersion, Protocol, RecvFlags, SendFlags, Type, UnixAddr};
use crate::{Error, ErrorKind};

/// Where `systemd-resolved` listens.
pub(crate) const SOCKET: &str = "/run/systemd/resolve/io.systemd.Resolve";

/// How long the service is waited for: it has timeouts of its own, and
/// this is for one that hangs.
const TIMEOUT: Duration = Duration::from_secs(30);
/// The longest answer read: with the heap, more than any name has; on
/// the stack, 8 KiB, which is some eighty addresses.
const STACK: usize = 8192;
#[cfg(feature = "alloc")]
const MAX_ANSWER: usize = 1 << 20;
/// How deep the JSON that is skipped may be.
const MAX_DEPTH: u32 = 32;

/// `AF_INET` and `AF_INET6` as the service writes them: Linux's numbers.
const AF_INET: u64 = 2;
const AF_INET6: u64 = 10;

/// What went wrong, with the status `nsswitch.conf` gives it.
pub(crate) type Failure = (Status, Error);

/// A reader of JSON that came from elsewhere: it never reads past its
/// bytes, and a recursion has a bound.
struct Json<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Json<'a> {
    fn peek(&mut self) -> Option<u8> {
        while let Some(byte) = self.bytes.get(self.pos) {
            if !byte.is_ascii_whitespace() {
                return Some(*byte);
            }
            self.pos += 1;
        }
        None
    }

    fn eat(&mut self, byte: u8) -> Option<()> {
        (self.peek()? == byte).then(|| self.pos += 1)
    }

    fn literal(&mut self, word: &[u8]) -> Option<()> {
        self.peek()?;
        let found = self.bytes.get(self.pos..self.pos + word.len())?;
        (found == word).then(|| self.pos += word.len())
    }

    /// A string, as it is written between its quotes: escapes are not
    /// undone.
    fn string(&mut self) -> Option<&'a [u8]> {
        self.eat(b'"')?;
        let start = self.pos;
        loop {
            match *self.bytes.get(self.pos)? {
                b'"' => break,
                b'\\' => self.pos += 2,
                _ => self.pos += 1,
            }
        }
        let text = self.bytes.get(start..self.pos)?;
        self.pos += 1;
        Some(text)
    }

    /// A number that is a whole one, not negative.
    fn whole(&mut self) -> Option<u64> {
        self.peek()?;
        let start = self.pos;
        let mut value = 0u64;
        while let Some(digit) = self
            .bytes
            .get(self.pos)
            .filter(|byte| byte.is_ascii_digit())
        {
            value = value
                .checked_mul(10)?
                .checked_add(u64::from(digit - b'0'))?;
            self.pos += 1;
        }
        let more = self
            .bytes
            .get(self.pos)
            .is_some_and(|byte| matches!(byte, b'.' | b'e' | b'E'));
        (self.pos > start && !more).then_some(value)
    }

    fn skip(&mut self, depth: u32) -> Option<()> {
        if depth > MAX_DEPTH {
            return None;
        }
        match self.peek()? {
            b'"' => self.string().map(drop),
            b'{' => self.object(&mut |_, json| json.skip(depth + 1)),
            b'[' => self.array(&mut |json| json.skip(depth + 1)),
            b't' => self.literal(b"true"),
            b'f' => self.literal(b"false"),
            b'n' => self.literal(b"null"),
            _ => {
                let start = self.pos;
                while self.bytes.get(self.pos).is_some_and(|byte| {
                    matches!(byte, b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9')
                }) {
                    self.pos += 1;
                }
                (self.pos > start).then_some(())
            }
        }
    }

    /// Gives `member` each key of an object, the reader before its value,
    /// which `member` must read or skip.
    fn object(&mut self, member: &mut dyn FnMut(&'a [u8], &mut Self) -> Option<()>) -> Option<()> {
        self.eat(b'{')?;
        if self.eat(b'}').is_some() {
            return Some(());
        }
        loop {
            let key = self.string()?;
            self.eat(b':')?;
            member(key, self)?;
            if self.eat(b',').is_none() {
                return self.eat(b'}');
            }
        }
    }

    /// Gives `item` the reader before each value of an array.
    fn array(&mut self, item: &mut dyn FnMut(&mut Self) -> Option<()>) -> Option<()> {
        self.eat(b'[')?;
        if self.eat(b']').is_some() {
            return Some(());
        }
        loop {
            item(self)?;
            if self.eat(b',').is_none() {
                return self.eat(b']');
            }
        }
    }
}

/// Text written into a buffer.
struct Text<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl core::fmt::Write for Text<'_> {
    fn write_str(&mut self, text: &str) -> core::fmt::Result {
        let slot = self
            .buf
            .get_mut(self.len..self.len + text.len())
            .ok_or(core::fmt::Error)?;
        slot.copy_from_slice(text.as_bytes());
        self.len += text.len();
        Ok(())
    }
}

fn unavailable(error: Error) -> Failure {
    (Status::Unavailable, error)
}

/// Sends `request` to the service at `path` and gives its answer, the
/// JSON before the NUL, to `read`.
fn call<T>(
    path: &str,
    request: &[u8],
    read: impl FnOnce(&[u8]) -> T,
) -> core::result::Result<T, Failure> {
    let addr = UnixAddr::new(path).map_err(unavailable)?;
    let socket = net::socket(Family::Unix, Type::Stream, Protocol::Default).map_err(unavailable)?;
    // No service, or one that does not accept: as if it were not there.
    net::connect(&socket, &addr.into()).map_err(unavailable)?;
    let failed = |error: Error| (Status::TryAgain, error);
    net::set_send_timeout(&socket, Some(TIMEOUT)).map_err(failed)?;
    net::set_recv_timeout(&socket, Some(TIMEOUT)).map_err(failed)?;
    let mut rest = request;
    while !rest.is_empty() {
        match net::send(&socket, rest, SendFlags::empty()) {
            Ok(sent) => rest = &rest[sent..],
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) => return Err(failed(error)),
        }
    }

    let mut stack = [0u8; STACK];
    #[cfg(feature = "alloc")]
    let mut heap = alloc::vec::Vec::new();
    let mut filled = 0;
    loop {
        #[cfg(feature = "alloc")]
        let buf: &mut [u8] = if filled < STACK {
            &mut stack
        } else {
            if heap.is_empty() {
                heap.extend_from_slice(&stack);
            }
            if filled == heap.len() {
                if heap.len() >= MAX_ANSWER || heap.try_reserve(heap.len()).is_err() {
                    return Err(failed(ErrorKind::MessageTooLong.into()));
                }
                heap.resize(heap.len() * 2, 0);
            }
            &mut heap
        };
        #[cfg(not(feature = "alloc"))]
        let buf: &mut [u8] = &mut stack;
        let Some(space) = buf.get_mut(filled..).filter(|space| !space.is_empty()) else {
            return Err(failed(ErrorKind::MessageTooLong.into()));
        };
        let received = match net::recv(&socket, space, RecvFlags::empty()) {
            Ok(0) => return Err(failed(ErrorKind::ConnectionReset.into())),
            Ok(received) => received,
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => return Err(failed(error)),
        };
        let end = space[..received].iter().position(|&byte| byte == 0);
        filled += received;
        if let Some(end) = end {
            let len = filled - received + end;
            return Ok(read(&buf[..len]));
        }
    }
}

/// What the answer's `error` says, when it has one.
fn error_of(name: &[u8]) -> Failure {
    match name {
        b"io.systemd.Resolve.NoSuchResourceRecord" => {
            (Status::NotFound, ErrorKind::NotFound.into())
        }
        b"io.systemd.Resolve.QueryTimedOut"
        | b"io.systemd.Resolve.MaxAttemptsReached"
        | b"io.systemd.Resolve.NoNameServers"
        | b"io.systemd.Resolve.NetworkDown" => (Status::TryAgain, ErrorKind::TimedOut.into()),
        // The method is not there: an older service.
        b"org.varlink.service.MethodNotFound" | b"org.varlink.service.InterfaceNotFound" => {
            (Status::Unavailable, ErrorKind::Unsupported.into())
        }
        _ => (Status::TryAgain, ErrorKind::Other.into()),
    }
}

/// Reads an answer: its `error`, or gives `parameters` to `read`.
fn answer(
    json: &[u8],
    read: &mut dyn FnMut(&mut Json<'_>) -> Option<()>,
) -> core::result::Result<(), Failure> {
    let mut json = Json {
        bytes: json,
        pos: 0,
    };
    let mut error = None;
    let malformed = || (Status::TryAgain, Error::from(ErrorKind::Other));
    json.object(&mut |key, json| match key {
        b"error" => {
            error = Some(json.string()?);
            Some(())
        }
        b"parameters" => read(json),
        _ => json.skip(0),
    })
    .ok_or_else(malformed)?;
    match error {
        Some(name) => Err(error_of(name)),
        None => Ok(()),
    }
}

/// Asks the service at `path` for the addresses of `name`, and gives
/// each, with the index of its interface, to `found`.
pub(crate) fn hostname(
    path: &str,
    name: &str,
    version: IpVersion,
    found: &mut dyn FnMut(IpAddr, u32),
) -> core::result::Result<(), Failure> {
    let mut request = [0u8; 512];
    let mut text = Text {
        buf: &mut request,
        len: 0,
    };
    let family = match version {
        IpVersion::V4 => ",\"family\":2",
        IpVersion::V6 => ",\"family\":10",
        _ => "",
    };
    // A name was checked to be letters, digits, `-`, `_` and dots: nothing
    // in it is to be escaped.
    write!(
        text,
        "{{\"method\":\"io.systemd.Resolve.ResolveHostname\",\"parameters\":{{\"name\":\"{name}\"{family}}}}}\0"
    )
    .map_err(|_| (Status::NotFound, Error::from(ErrorKind::InvalidInput)))?;
    let len = text.len;
    call(path, &request[..len], |json| {
        answer(json, &mut |json| {
            json.object(&mut |key, json| {
                if key != b"addresses" {
                    return json.skip(0);
                }
                json.array(&mut |json| {
                    let (mut family, mut ifindex, mut octets, mut len) = (0, 0, [0u8; 16], 0);
                    json.object(&mut |key, json| {
                        match key {
                            b"family" => family = json.whole()?,
                            b"ifindex" => ifindex = json.whole()?,
                            b"address" => json.array(&mut |json| {
                                *octets.get_mut(len)? = u8::try_from(json.whole()?).ok()?;
                                len += 1;
                                Some(())
                            })?,
                            _ => json.skip(0)?,
                        }
                        Some(())
                    })?;
                    let addr = match (family, len) {
                        (AF_INET, 4) => IpAddr::from([octets[0], octets[1], octets[2], octets[3]]),
                        (AF_INET6, 16) => IpAddr::from(octets),
                        // A family that is not one: not an address.
                        _ => return Some(()),
                    };
                    found(addr, u32::try_from(ifindex).unwrap_or(0));
                    Some(())
                })
            })
        })
    })?
}

/// Asks the service at `path` for the names of `addr`, and gives each
/// to `found` until it says to stop.
pub(crate) fn address(
    path: &str,
    addr: IpAddr,
    found: &mut dyn FnMut(&[u8]) -> bool,
) -> core::result::Result<(), Failure> {
    let mut request = [0u8; 256];
    let mut text = Text {
        buf: &mut request,
        len: 0,
    };
    let mut bytes = [0u8; 16];
    let (family, octets) = match addr {
        IpAddr::V4(addr) => {
            bytes[..4].copy_from_slice(&addr.octets());
            (AF_INET, &bytes[..4])
        }
        IpAddr::V6(addr) => {
            bytes = addr.octets();
            (AF_INET6, &bytes[..])
        }
    };
    let wrote = (|| {
        write!(
            text,
            "{{\"method\":\"io.systemd.Resolve.ResolveAddress\",\"parameters\":{{\"family\":{family},\"address\":["
        )?;
        for (i, octet) in octets.iter().enumerate() {
            write!(text, "{}{octet}", if i == 0 { "" } else { "," })?;
        }
        text.write_str("]}}\0")
    })();
    wrote.map_err(|_| (Status::TryAgain, Error::from(ErrorKind::Other)))?;
    let len = text.len;
    let mut more = true;
    call(path, &request[..len], |json| {
        answer(json, &mut |json| {
            json.object(&mut |key, json| {
                if key != b"names" {
                    return json.skip(0);
                }
                json.array(&mut |json| {
                    json.object(&mut |key, json| {
                        if key != b"name" {
                            return json.skip(0);
                        }
                        let name = json.string()?;
                        // A name with an escape is not a host name.
                        if more && !name.contains(&b'\\') {
                            more = found(name);
                        }
                        Some(())
                    })
                })
            })
        })
    })?
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    extern crate std;

    use std::io::{Read, Write};
    use std::os::unix::net::UnixListener;
    use std::string::String;
    use std::vec::Vec;

    use super::*;

    #[test]
    fn json() {
        let read = |text: &str| {
            let mut json = Json {
                bytes: text.as_bytes(),
                pos: 0,
            };
            json.skip(0).map(|()| json.pos)
        };
        assert_eq!(
            read(r#" {"a": [1, -2.5e3, "x\"y", true, false, null, {}], "b": {"c": []}} "#),
            Some(66)
        );
        for bad in ["", "{", "[1,]", "{\"a\" 1}", "\"open", "tru", "{1:2}"] {
            assert_eq!(read(bad), None, "{bad:?}");
        }
        let deep = "[".repeat(100) + &"]".repeat(100);
        assert_eq!(read(&deep), None);
        let mut json = Json {
            bytes: b"12 1.5 99999999999999999999",
            pos: 0,
        };
        assert_eq!(json.whole(), Some(12));
        assert_eq!(json.whole(), None);
        // Noise: nothing reads past the end, nothing loops.
        let mut state = 0x1234_5678_9abc_def1u64;
        for _ in 0..20_000 {
            let len = (state % 40) as usize;
            let bytes: Vec<u8> = (0..len)
                .map(|_| {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    b"{}[]\":,0123 -truefalsnl\\a"[(state % 25) as usize]
                })
                .collect();
            let _ = answer(&bytes, &mut |json| json.skip(0));
        }
    }

    /// A service on a socket of the test's own, that answers `reply` to
    /// one call, and gives back what it was sent.
    fn service(reply: &'static str) -> (String, std::thread::JoinHandle<Vec<u8>>) {
        let dir = std::env::temp_dir().join(std::format!(
            "oscall-varlink-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::create_dir(&dir);
        let path = dir.join(std::format!("{}", reply.len()));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        let thread = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut asked = Vec::new();
            let mut byte = [0u8];
            while stream.read_exact(&mut byte).is_ok() && byte[0] != 0 {
                asked.push(byte[0]);
            }
            // In pieces, as a stream may bring it.
            let (a, b) = reply.as_bytes().split_at(reply.len() / 2);
            stream.write_all(a).unwrap();
            stream.flush().unwrap();
            std::thread::sleep(Duration::from_millis(5));
            stream.write_all(b).unwrap();
            stream.write_all(b"\0").unwrap();
            asked
        });
        (path.to_str().unwrap().into(), thread)
    }

    #[test]
    fn hostnames() {
        let (path, asked) = service(
            r#"{"parameters":{"addresses":[{"ifindex":2,"family":10,"address":[32,1,13,184,0,0,0,0,0,0,0,0,0,0,0,1]},{"family":2,"address":[192,0,2,1],"ifindex":0},{"family":7,"address":[1]}],"name":"host.example","flags":1048577}}"#,
        );
        let mut found = Vec::new();
        hostname(
            &path,
            "host.example",
            IpVersion::Any,
            &mut |addr, ifindex| found.push((addr, ifindex)),
        )
        .unwrap();
        assert_eq!(
            found,
            [
                ("2001:db8::1".parse().unwrap(), 2),
                ("192.0.2.1".parse().unwrap(), 0)
            ]
        );
        assert_eq!(
            String::from_utf8(asked.join().unwrap()).unwrap(),
            r#"{"method":"io.systemd.Resolve.ResolveHostname","parameters":{"name":"host.example"}}"#
        );

        let (path, asked) = service(
            r#"{"error":"io.systemd.Resolve.NoSuchResourceRecord","parameters":{"rcode":3}}"#,
        );
        let error = hostname(
            &path,
            "missing.example",
            IpVersion::V6,
            &mut |_, _| panic!(),
        )
        .unwrap_err();
        assert_eq!(error.0, Status::NotFound);
        assert!(
            String::from_utf8(asked.join().unwrap())
                .unwrap()
                .contains(r#""family":10}"#)
        );

        let (path, asked) = service(r#"{"error":"io.systemd.Resolve.QueryTimedOut"}"#);
        let error = hostname(&path, "slow.example", IpVersion::V4, &mut |_, _| {}).unwrap_err();
        assert_eq!(
            (error.0, error.1.kind()),
            (Status::TryAgain, ErrorKind::TimedOut)
        );
        asked.join().unwrap();

        let (path, asked) = service(r#"{"parameters": "#);
        let error = hostname(&path, "broken.example", IpVersion::V4, &mut |_, _| {}).unwrap_err();
        assert_eq!(error.0, Status::TryAgain);
        asked.join().unwrap();

        // No service: not available.
        let error = hostname(
            "/nonexistent/oscall/socket",
            "a.example",
            IpVersion::Any,
            &mut |_, _| {},
        )
        .unwrap_err();
        assert_eq!(error.0, Status::Unavailable);
    }

    #[test]
    fn addresses() {
        let (path, asked) = service(
            r#"{"parameters":{"names":[{"ifindex":1,"name":"one.example"},{"name":"bad\"name"},{"name":"two.example"}],"flags":0}}"#,
        );
        let mut names = Vec::new();
        address(&path, "127.0.0.2".parse().unwrap(), &mut |name| {
            names.push(name.to_vec());
            true
        })
        .unwrap();
        assert_eq!(names, [b"one.example".to_vec(), b"two.example".to_vec()]);
        assert_eq!(
            String::from_utf8(asked.join().unwrap()).unwrap(),
            r#"{"method":"io.systemd.Resolve.ResolveAddress","parameters":{"family":2,"address":[127,0,0,2]}}"#
        );
        let (path, asked) = service(r#"{"parameters":{"names":[{"name":"a"},{"name":"b"}]}}"#);
        let mut count = 0;
        address(&path, "::1".parse().unwrap(), &mut |_| {
            count += 1;
            false
        })
        .unwrap();
        assert_eq!(count, 1);
        assert!(
            String::from_utf8(asked.join().unwrap())
                .unwrap()
                .contains(r#""family":10,"address":[0,0,"#)
        );
    }
}
