//! A cache of answers, which a program keeps: no state is kept by the
//! crate between calls.

use alloc::vec::Vec;
use core::net::{IpAddr, SocketAddr};
use core::time::Duration;

use super::exchange::{Buf, now};
use super::message::{Header, Name};
use super::{Config, Query, RecordData, RecordType, Response, literal};
use crate::net::IpVersion;
use crate::{ErrorKind, Result};

/// The longest an answer is kept, whatever its time to live: a day.
const MAX_TTL: u32 = 86_400;

/// What is kept of a response: the message, and what was read of it.
struct Kept {
    msg: Vec<u8>,
    header: Header,
    name: Name,
    authentic: bool,
}

struct Entry {
    /// The name as it was given, in small letters, and the type.
    key: Vec<u8>,
    rtype: u16,
    /// On the monotonic clock.
    expires: Duration,
    /// `None`: the name has no record of the type.
    kept: Option<Kept>,
}

/// A [`Config`] with a cache of the answers its servers gave: a resolver
/// a program creates and keeps, and that forgets everything when it is
/// dropped. oscall itself keeps nothing between calls.
///
/// An answer is kept for as long as its records say (the least time to
/// live among them, and a day at most), and that a name does not exist or
/// has no record of a type for as long as the zone's `SOA` says (RFC
/// 2308), and not at all when the response has none. Errors (a server
/// that does not answer, or fails) are not kept. When the cache is full,
/// what has expired goes first, then what would expire soonest.
///
/// The key is the name as given, without regard to the case of letters,
/// and the type: the search list of the configuration is applied to it
/// as [`Config::query`] does.
///
/// It needs the `alloc` feature: each answer kept takes memory from the
/// heap, its message and some 300 bytes.
///
/// ```no_run
/// use oscall::net::IpVersion;
/// use oscall::net::dns::{Cache, Config};
/// # fn main() -> oscall::Result<()> {
/// let config = Config::new(&["192.0.2.53:53".parse().unwrap()])?;
/// let mut cache = Cache::new(config, 256);
/// let mut addrs = [core::net::SocketAddr::from(([0, 0, 0, 0], 0)); 8];
/// // The second time, nothing is asked.
/// cache.resolve("www.example.com", 443, IpVersion::Any, &mut addrs)?;
/// cache.resolve("www.example.com", 443, IpVersion::Any, &mut addrs)?;
/// # Ok(())
/// # }
/// ```
pub struct Cache {
    config: Config,
    entries: Vec<Entry>,
    capacity: usize,
}

impl Cache {
    /// A cache in front of `config`'s servers, of `capacity` answers at
    /// most (one at least).
    #[must_use]
    pub fn new(config: Config, capacity: usize) -> Self {
        Self {
            config,
            entries: Vec::new(),
            capacity: capacity.max(1),
        }
    }

    /// The configuration of the servers asked.
    #[must_use]
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// How many answers are kept, expired or not.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether no answer is kept.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Forgets every answer.
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// As [`Config::query`], from the cache when it has the answer and it
    /// has not expired.
    pub fn query(&mut self, name: &str, rtype: RecordType) -> Result<Response> {
        let key = name.as_bytes().to_ascii_lowercase();
        let now = now()?;
        let found = self
            .entries
            .iter()
            .position(|entry| entry.rtype == rtype.code() && entry.key == key);
        if let Some(index) = found {
            let entry = &self.entries[index];
            if entry.expires > now {
                let Some(kept) = &entry.kept else {
                    return Err(ErrorKind::NotFound.into());
                };
                let buf = Buf::from_message(&kept.msg)?;
                return Ok(Response::new(
                    buf,
                    kept.header,
                    kept.name.clone(),
                    rtype.code(),
                    kept.authentic,
                ));
            }
            self.entries.swap_remove(index);
        }

        let mut query = Query::new(&self.config, name, rtype)?;
        let result = super::wait_for(&mut query);
        let (ttl, kept) = match &result {
            Ok(response) => {
                let ttl = response
                    .answer_section()
                    .map(|record| record.ttl())
                    .min()
                    .unwrap_or(0);
                let (header, name, authentic) = response.parts();
                let mut msg = Vec::new();
                msg.try_reserve_exact(response.as_bytes().len())
                    .map_err(|_| ErrorKind::OutOfMemory)?;
                msg.extend_from_slice(response.as_bytes());
                let kept = Kept {
                    msg,
                    header: *header,
                    name: name.clone(),
                    authentic,
                };
                (ttl, Some(kept))
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {
                (query.negative_ttl().unwrap_or(0), None)
            }
            Err(_) => (0, None),
        };
        if ttl > 0 {
            self.keep(Entry {
                key,
                rtype: rtype.code(),
                expires: now.saturating_add(Duration::from_secs(u64::from(ttl.min(MAX_TTL)))),
                kept,
            });
        }
        result
    }

    /// Makes room, and keeps `entry`.
    fn keep(&mut self, entry: Entry) {
        if self.entries.len() >= self.capacity {
            // What has expired is first, being soonest.
            let soonest = self
                .entries
                .iter()
                .enumerate()
                .min_by_key(|(_, entry)| entry.expires)
                .map(|(index, _)| index);
            if let Some(index) = soonest {
                self.entries.swap_remove(index);
            }
        }
        if self.entries.try_reserve(1).is_ok() {
            self.entries.push(entry);
        }
    }

    /// As [`Config::resolve`], from the cache when it has the answers. The
    /// addresses of each kind are looked up, and kept, apart: each name of
    /// the search list is tried for each kind, and the first that has
    /// addresses of the kind gives them.
    pub fn resolve(
        &mut self,
        host: &str,
        port: u16,
        version: IpVersion,
        addrs: &mut [SocketAddr],
    ) -> Result<usize> {
        if let Some(count) = literal(host, port, version, addrs)? {
            return Ok(count);
        }
        let no_aaaa = self.config.no_aaaa();
        let types: &[RecordType] = match version {
            IpVersion::V6 if no_aaaa => return Err(ErrorKind::NotFound.into()),
            IpVersion::V4 => &[RecordType::A],
            _ if no_aaaa => &[RecordType::A],
            IpVersion::V6 => &[RecordType::AAAA],
            IpVersion::Any => &[RecordType::AAAA, RecordType::A],
        };
        let (mut count, mut found) = (0, false);
        for &rtype in types {
            let response = match self.query(host, rtype) {
                Ok(response) => response,
                Err(error) if error.kind() == ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            };
            for record in response.answers() {
                let addr = match record.data() {
                    RecordData::A(addr) => IpAddr::V4(*addr),
                    RecordData::Aaaa(addr) => IpAddr::V6(*addr),
                    _ => continue,
                };
                found = true;
                if let Some(slot) = addrs.get_mut(count) {
                    *slot = SocketAddr::new(addr, port);
                    count += 1;
                }
            }
        }
        if found {
            Ok(count)
        } else {
            Err(ErrorKind::NotFound.into())
        }
    }
}

impl core::fmt::Debug for Cache {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Cache")
            .field("config", &self.config)
            .field("len", &self.entries.len())
            .field("capacity", &self.capacity)
            .finish()
    }
}
