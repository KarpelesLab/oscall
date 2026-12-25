//! A cache of answers, which a program keeps: no state is kept by the
//! crate between calls.

use alloc::vec::Vec;
use core::net::{IpAddr, SocketAddr};
use core::time::Duration;

use super::exchange::{Buf, Exchange, now};
use super::message::{self, Header, Name};
use super::{Candidates, Config, RecordData, RecordType, Response, literal};
use crate::net::IpVersion;
use crate::{ErrorKind, Result};

/// The longest an answer is kept, whatever its time to live: a day.
const MAX_TTL: u32 = 86_400;

/// What is kept of a response: the message, and what was read of it.
struct Kept {
    msg: Vec<u8>,
    header: Header,
}

struct Entry {
    /// The name as asked of the server, including any search domain.
    name: Name,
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
/// live among them, and a day at most; one with the top bit set is zero,
/// as RFC 2181 has it), and that a name does not exist or has no record
/// of a type for as long as the zone's `SOA` says (RFC 2308), and not at
/// all when the response has none. Errors (a server that does not
/// answer, or fails) are not kept. When the cache is full, what has
/// expired goes first, then what would expire soonest.
///
/// Each name tried in the search list is kept separately, by its full
/// name (without regard to the case of letters) and the type. An earlier
/// name is tried again as soon as its negative answer expires, even if
/// the answer for a later name is still in the cache.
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
        let mut candidates = Candidates::new(&self.config, name)?;
        while let Some(name) = candidates.next(&self.config) {
            let [answer, _] = self.lookup(&name, &[rtype.code()])?;
            if let Some(response) = answer {
                return Ok(response);
            }
        }
        Err(ErrorKind::NotFound.into())
    }

    /// Looks up one or two types for a single name. Only the questions
    /// still unanswered go to the servers.
    fn lookup(&mut self, name: &Name, types: &[u16]) -> Result<[Option<Response>; 2]> {
        let now = now()?;
        let mut answers = [None, None];
        let mut exchanges = [None, None];
        for (index, &rtype) in types.iter().enumerate() {
            let found = self
                .entries
                .iter()
                .position(|entry| entry.rtype == rtype && entry.name.matches(name));
            if let Some(at) = found {
                let entry = &self.entries[at];
                if entry.expires > now {
                    if let Some(kept) = &entry.kept {
                        answers[index] = Some(Response::new(
                            Buf::from_message(&kept.msg)?,
                            kept.header,
                            entry.name.clone(),
                            rtype,
                            self.config.trust_ad(),
                        ));
                    }
                    continue;
                }
                self.entries.swap_remove(at);
            }
            exchanges[index] = Some(Exchange::new(&self.config, name.clone(), rtype)?);
        }

        self.config.ask(&mut exchanges)?;
        for (slot, exchange) in answers.iter_mut().zip(exchanges.iter_mut()) {
            let Some(exchange) = exchange else { continue };
            *slot = exchange.take_response()?;
            let header = *exchange.answer().ok_or(ErrorKind::Other)?;
            let ttl = match slot {
                Some(response) => response
                    .answer_section()
                    .map(|record| message::keep_for(record.ttl()))
                    .min(),
                None => message::negative_ttl(exchange.buf.as_slice(), &header),
            };
            let Some(ttl) = ttl.filter(|&ttl| ttl > 0) else {
                continue;
            };
            let kept = if let Some(response) = slot {
                let mut msg = Vec::new();
                msg.try_reserve_exact(response.as_bytes().len())
                    .map_err(|_| ErrorKind::OutOfMemory)?;
                msg.extend_from_slice(response.as_bytes());
                Some(Kept { msg, header })
            } else {
                None
            };
            self.keep(Entry {
                name: name.clone(),
                rtype: exchange.qtype,
                expires: now.saturating_add(Duration::from_secs(u64::from(ttl.min(MAX_TTL)))),
                kept,
            });
        }
        Ok(answers)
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

    /// As [`Config::resolve`], from the cache when it has the answers.
    /// For [`IpVersion::Any`], both kinds of addresses come from the first
    /// name in the search that has either kind.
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
        let mut candidates = Candidates::new(&self.config, host)?;
        let types = self.config.address_types(version)?;
        while let Some(name) = candidates.next(&self.config) {
            let answers = self.lookup(&name, types)?;
            if answers.iter().all(Option::is_none) {
                continue;
            }
            let mut count = 0;
            for response in answers.iter().flatten() {
                for record in response.answers() {
                    let addr = match record.data() {
                        RecordData::A(addr) => IpAddr::V4(*addr),
                        RecordData::Aaaa(addr) => IpAddr::V6(*addr),
                        _ => continue,
                    };
                    if let Some(slot) = addrs.get_mut(count) {
                        *slot = SocketAddr::new(addr, port);
                        count += 1;
                    }
                }
            }
            self.config.apply_sortlist(&mut addrs[..count]);
            return Ok(count);
        }
        Err(ErrorKind::NotFound.into())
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
