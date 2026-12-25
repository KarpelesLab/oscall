//! DNS messages (RFC 1035): writing a query, and reading a response that
//! came from the network and may be anything.
//!
//! Nothing here indexes a slice with a number the message gave: every
//! read goes through `get`, every loop has a bound that does not depend on
//! the message telling the truth, and a message that lies about itself is
//! `None`.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The longest name, in the form it travels in: labels, each after its
/// length, and the empty label of the root.
pub(crate) const MAX_NAME: usize = 255;
const MAX_LABEL: usize = 63;
/// The longest message without EDNS, and the room for a query.
pub(crate) const MAX_UDP: usize = 512;
const HEADER: usize = 12;
/// The size of datagram said to be welcome with EDNS: the one the DNS
/// flag day of 2020 settled on, which crosses the paths of IPv6 without
/// fragments.
pub(crate) const EDNS_PAYLOAD: u16 = 1232;

pub(crate) const TYPE_A: u16 = 1;
pub(crate) const TYPE_NS: u16 = 2;
pub(crate) const TYPE_CNAME: u16 = 5;
pub(crate) const TYPE_SOA: u16 = 6;
pub(crate) const TYPE_PTR: u16 = 12;
pub(crate) const TYPE_MX: u16 = 15;
pub(crate) const TYPE_TXT: u16 = 16;
pub(crate) const TYPE_AAAA: u16 = 28;
pub(crate) const TYPE_SRV: u16 = 33;
pub(crate) const TYPE_OPT: u16 = 41;
pub(crate) const TYPE_CAA: u16 = 257;
const CLASS_IN: u16 = 1;

/// How many aliases are followed inside one response. A response holds
/// fewer records than that many times over, so the bound costs nothing
/// that is not a loop.
const MAX_ALIASES: usize = 16;
/// How many times a name may send its reader elsewhere in the message. A
/// name has at most 127 labels, and a pointer that is not followed by a
/// label is a pointer to a pointer: nobody writes those.
const MAX_JUMPS: usize = 127;

pub(crate) const RCODE_OK: u16 = 0;
pub(crate) const RCODE_FORMAT_ERROR: u16 = 1;
pub(crate) const RCODE_NAME_ERROR: u16 = 3;

const FLAG_RESPONSE: u16 = 0x8000;
const FLAG_TRUNCATED: u16 = 0x0200;
const FLAG_RECURSION: u16 = 0x0100;
const FLAG_AUTHENTIC: u16 = 0x0020;

/// A domain name as it travels, without compression.
#[derive(Clone)]
pub(crate) struct Name {
    bytes: [u8; MAX_NAME],
    len: usize,
}

/// Whether a byte is one of a host name: a letter, a digit, `-` or `_`.
pub(crate) fn host_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')
}

impl Name {
    pub(crate) const fn root() -> Self {
        let mut bytes = [0; MAX_NAME];
        bytes[0] = 0;
        Self { bytes, len: 1 }
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    /// Adds a label before the root, which stays the last byte.
    pub(crate) fn push_label(&mut self, label: &[u8]) -> Option<()> {
        if label.is_empty() || label.len() > MAX_LABEL {
            return None;
        }
        let start = self.len - 1;
        let end = start + 1 + label.len();
        // One more byte for the root.
        let slot = self.bytes.get_mut(start..end + 1)?;
        slot[0] = label.len() as u8;
        slot[1..=label.len()].copy_from_slice(label);
        slot[label.len() + 1] = 0;
        self.len = end + 1;
        Some(())
    }

    /// Adds the labels of `text`, a name written with dots, which one dot
    /// may end. `None` for an empty label, a label or a name that is too
    /// long, or a byte no host name has: only letters, digits, `-` and `_`
    /// are taken.
    pub(crate) fn push_text(&mut self, text: &[u8]) -> Option<()> {
        let text = text.strip_suffix(b".").unwrap_or(text);
        if text.is_empty() {
            return None;
        }
        for label in text.split(|&byte| byte == b'.') {
            if !label.iter().all(|&byte| host_byte(byte)) {
                return None;
            }
            self.push_label(label)?;
        }
        Some(())
    }

    /// The name `text` writes.
    pub(crate) fn from_text(text: &[u8]) -> Option<Self> {
        let mut name = Self::root();
        name.push_text(text)?;
        Some(name)
    }

    /// The name under which the names that point to `addr` are kept:
    /// `4.3.2.1.in-addr.arpa`, or the 32 hexadecimal digits of an IPv6
    /// address under `ip6.arpa`.
    pub(crate) fn reverse(addr: IpAddr) -> Self {
        let mut name = Self::root();
        // The pushes cannot fail: the labels are short, and the longest
        // name of the kind has 74 bytes.
        match addr {
            IpAddr::V4(addr) => {
                for octet in addr.octets().iter().rev() {
                    let digits = [
                        b'0' + octet / 100,
                        b'0' + octet / 10 % 10,
                        b'0' + octet % 10,
                    ];
                    let skip = match *octet {
                        0..10 => 2,
                        10..100 => 1,
                        _ => 0,
                    };
                    let _ = name.push_label(&digits[skip..]);
                }
                let _ = name.push_text(b"in-addr.arpa");
            }
            IpAddr::V6(addr) => {
                const HEX: &[u8; 16] = b"0123456789abcdef";
                for octet in addr.octets().iter().rev() {
                    let _ = name.push_label(&[HEX[usize::from(octet & 15)]]);
                    let _ = name.push_label(&[HEX[usize::from(octet >> 4)]]);
                }
                let _ = name.push_text(b"ip6.arpa");
            }
        }
        name
    }

    /// Names compare without regard to the case of ASCII letters. (A
    /// length is at most 63, below every letter: comparing the bytes that
    /// way compares the labels.)
    pub(crate) fn matches(&self, other: &Self) -> bool {
        self.as_bytes().eq_ignore_ascii_case(other.as_bytes())
    }

    /// The labels, from the first to the last before the root.
    pub(crate) fn labels(&self) -> impl Iterator<Item = &[u8]> {
        let mut rest = self.as_bytes();
        core::iter::from_fn(move || {
            let (&count, tail) = rest.split_first()?;
            let (label, tail) = tail.split_at_checked(usize::from(count))?;
            rest = tail;
            (count != 0).then_some(label)
        })
    }

    /// Writes the name with dots into `out`, without a last dot, and
    /// returns its length. `None` if it does not fit, is the root, or has
    /// a byte no host name has: what a server says is not printed blindly.
    pub(crate) fn to_text(&self, out: &mut [u8]) -> Option<usize> {
        let mut len = 0;
        for label in self.labels() {
            if !label.iter().all(|&byte| host_byte(byte)) {
                return None;
            }
            if len != 0 {
                *out.get_mut(len)? = b'.';
                len += 1;
            }
            out.get_mut(len..len + label.len())?.copy_from_slice(label);
            len += label.len();
        }
        (len != 0).then_some(len)
    }

    /// Reads the name that starts at `pos` of `msg`, following the
    /// pointers that compress it, and returns it with the position after
    /// it in the place it started at.
    pub(crate) fn read(msg: &[u8], pos: usize) -> Option<(Self, usize)> {
        let mut name = Self::root();
        let mut at = pos;
        // Where the name ends where it started: after its first pointer.
        let mut after = None;
        let mut jumps = 0;
        loop {
            let count = usize::from(*msg.get(at)?);
            match count {
                0 => return Some((name, after.unwrap_or(at + 1))),
                1..=MAX_LABEL => {
                    let label = msg.get(at + 1..at + 1 + count)?;
                    name.push_label(label)?;
                    at += 1 + count;
                }
                // The two top bits set: the rest, and the next byte, are
                // where the name goes on.
                0xc0.. => {
                    let low = usize::from(*msg.get(at + 1)?);
                    after.get_or_insert(at + 2);
                    jumps += 1;
                    if jumps > MAX_JUMPS {
                        return None;
                    }
                    at = (count & 0x3f) << 8 | low;
                }
                // `01` and `10` are reserved.
                _ => return None,
            }
        }
    }
}

impl core::fmt::Debug for Name {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Name({:?})", self.as_bytes())
    }
}

/// How a query is written.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct QueryFlags {
    /// With an `OPT` record (EDNS, RFC 6891), which says that datagrams
    /// of [`EDNS_PAYLOAD`] bytes are welcome.
    pub(crate) edns: bool,
    /// With the `AD` bit, which asks the server to say whether it
    /// validated the answer (RFC 6840, section 5.7).
    pub(crate) authentic: bool,
}

/// Writes a query for the records of type `qtype` of `name` to `buf`:
/// one question, recursion desired. Returns its length.
pub(crate) fn write_query(
    buf: &mut [u8; MAX_UDP],
    id: u16,
    name: &Name,
    qtype: u16,
    flags: QueryFlags,
) -> usize {
    let name = name.as_bytes();
    let mut len = HEADER + name.len() + 4;
    buf[..2].copy_from_slice(&id.to_be_bytes());
    // A standard query (`QR` 0, `OPCODE` 0), `RD` set.
    let mut bits = FLAG_RECURSION;
    if flags.authentic {
        bits |= FLAG_AUTHENTIC;
    }
    buf[2..4].copy_from_slice(&bits.to_be_bytes());
    // One question, and an additional record for EDNS.
    let additional = u8::from(flags.edns);
    buf[4..HEADER].copy_from_slice(&[0, 1, 0, 0, 0, 0, 0, additional]);
    buf[HEADER..HEADER + name.len()].copy_from_slice(name);
    buf[HEADER + name.len()..len - 2].copy_from_slice(&qtype.to_be_bytes());
    buf[len - 2..len].copy_from_slice(&CLASS_IN.to_be_bytes());
    if flags.edns {
        // The root, `OPT`, the size of datagram in place of the class, a
        // time to live of zeros (no extended code, version 0, no `DO`),
        // and no data.
        let payload = EDNS_PAYLOAD.to_be_bytes();
        let opt = [
            0,
            0,
            TYPE_OPT as u8,
            payload[0],
            payload[1],
            0,
            0,
            0,
            0,
            0,
            0,
        ];
        buf[len..len + opt.len()].copy_from_slice(&opt);
        len += opt.len();
    }
    len
}

fn u16_at(msg: &[u8], pos: usize) -> Option<u16> {
    let bytes = msg.get(pos..pos + 2)?;
    Some(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn u32_at(msg: &[u8], pos: usize) -> Option<u32> {
    let bytes = msg.get(pos..pos + 4)?;
    Some(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// What the header and the question of a response say.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Header {
    /// With the high bits an `OPT` record gives, once [`check`] has read
    /// it.
    pub(crate) rcode: u16,
    /// The message was cut to fit a datagram.
    pub(crate) truncated: bool,
    /// The server says it validated the answer (`AD`).
    pub(crate) authentic: bool,
    /// Whether the response has an `OPT` record: known once [`check`]
    /// has read it.
    pub(crate) edns: bool,
    /// The number of records of each section: answer, authority and
    /// additional.
    counts: [u16; 3],
    /// Where each section starts: that of the answers when the header is
    /// read, the others once [`check`] has read the message.
    starts: [usize; 3],
}

impl Header {
    /// Forgets the records the message has, for a message that is not to
    /// be read further.
    pub(crate) fn forget_records(&mut self) {
        self.counts = [0; 3];
    }
}

/// Reads the header of `msg` as the response to the query `id` for the
/// records `qtype` of `name`. `None` if it is not that: another
/// identifier, a query, another question, or not a message at all.
pub(crate) fn parse_header(msg: &[u8], id: u16, name: &Name, qtype: u16) -> Option<Header> {
    if u16_at(msg, 0)? != id {
        return None;
    }
    let flags = u16_at(msg, 2)?;
    // `QR` must say response, and `OPCODE` standard query.
    if flags & FLAG_RESPONSE == 0 || flags & 0x7800 != 0 {
        return None;
    }
    if u16_at(msg, 4)? != 1 {
        return None;
    }
    let counts = [u16_at(msg, 6)?, u16_at(msg, 8)?, u16_at(msg, 10)?];
    let (question, pos) = Name::read(msg, HEADER)?;
    if !question.matches(name) || u16_at(msg, pos)? != qtype || u16_at(msg, pos + 2)? != CLASS_IN {
        return None;
    }
    Some(Header {
        rcode: flags & 0xf,
        truncated: flags & FLAG_TRUNCATED != 0,
        authentic: flags & FLAG_AUTHENTIC != 0,
        edns: false,
        counts,
        starts: [pos + 4; 3],
    })
}

/// Reads the whole of a response whose header is read: every record of
/// every section is where its lengths say, the data of every record of a
/// type [`Data`] knows is what the type says, and an `OPT` record gives
/// the code its high bits. `None` if the message is malformed: a response
/// that cannot be read whole is not believed in part.
///
/// A message may end with bytes no count speaks of: they are not read.
pub(crate) fn check(msg: &[u8], header: &mut Header) -> Option<()> {
    let mut pos = header.starts[0];
    for section in 0..3 {
        header.starts[section] = pos;
        for _ in 0..header.counts[section] {
            let (name, at) = Name::read(msg, pos)?;
            let record = record_at(msg, name, at)?;
            pos = record.data_at + record.data.len();
            if record.rtype == TYPE_OPT {
                // One, of the root, among the additional records
                // (RFC 6891, section 6.1.1).
                if section != 2 || header.edns || record.name.as_bytes() != [0] {
                    return None;
                }
                header.edns = true;
                header.rcode |= ((record.ttl >> 24) as u16) << 4;
                continue;
            }
            if record.class == CLASS_IN {
                Data::parse(msg, record.rtype, record.data_at, record.data)?;
            }
        }
    }
    Some(())
}

/// A record of a section.
pub(crate) struct Record<'a> {
    pub(crate) name: Name,
    pub(crate) rtype: u16,
    pub(crate) class: u16,
    pub(crate) ttl: u32,
    /// Where its data starts in the message, for the names in it.
    pub(crate) data_at: usize,
    pub(crate) data: &'a [u8],
}

/// The record whose name is `name` and whose type follows at `at`.
fn record_at(msg: &[u8], name: Name, at: usize) -> Option<Record<'_>> {
    let rtype = u16_at(msg, at)?;
    let class = u16_at(msg, at + 2)?;
    let ttl = u32_at(msg, at + 4)?;
    let len = usize::from(u16_at(msg, at + 8)?);
    let data_at = at + 10;
    let data = msg.get(data_at..data_at + len)?;
    Some(Record {
        name,
        rtype,
        class,
        ttl,
        data_at,
        data,
    })
}

/// The sections of a message whose records are read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Section {
    Answer = 0,
    Authority = 1,
}

/// The records of a section, until the count or the message runs out: of
/// the answers always, of the authority section once [`check`] has found
/// where it starts. An item is `None` when the message is malformed from
/// there on.
pub(crate) fn section<'a>(
    msg: &'a [u8],
    header: &Header,
    section: Section,
) -> impl Iterator<Item = Option<Record<'a>>> + use<'a> {
    let mut pos = header.starts[section as usize];
    let mut left = header.counts[section as usize];
    let mut broken = false;
    core::iter::from_fn(move || {
        if left == 0 || broken {
            return None;
        }
        left -= 1;
        let record = Name::read(msg, pos).and_then(|(name, at)| record_at(msg, name, at));
        match &record {
            Some(record) => pos = record.data_at + record.data.len(),
            None => broken = true,
        }
        Some(record)
    })
}

/// The data of a record, read. (Names are held whole, on the stack.)
#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub(crate) enum Data<'a> {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    /// `CNAME`, `NS` and `PTR`: a name.
    Name(Name),
    Mx(u16, Name),
    /// Priority, weight and port, and the target.
    Srv([u16; 3], Name),
    /// The primary server, the mailbox, and the five numbers.
    Soa(Name, Name, [u32; 5]),
    /// `TXT`: one string or more, each after its length.
    Txt(&'a [u8]),
    /// Flags, tag and value.
    Caa(u8, &'a [u8], &'a [u8]),
    Other(&'a [u8]),
}

impl<'a> Data<'a> {
    /// Reads the data of a record of type `rtype`, which is `data`, at
    /// `at` in `msg` (where the names it has may point). `None` if it is
    /// not what the type says.
    pub(crate) fn parse(msg: &'a [u8], rtype: u16, at: usize, data: &'a [u8]) -> Option<Self> {
        let end = at + data.len();
        // A name of the data, at `pos`: it must end inside the data.
        let name = |pos: usize| -> Option<(Name, usize)> {
            if pos >= end {
                return None;
            }
            let (name, after) = Name::read(msg, pos)?;
            (after <= end).then_some((name, after))
        };
        Some(match rtype {
            TYPE_A => Self::A(Ipv4Addr::from(<[u8; 4]>::try_from(data).ok()?)),
            TYPE_AAAA => Self::Aaaa(Ipv6Addr::from(<[u8; 16]>::try_from(data).ok()?)),
            TYPE_CNAME | TYPE_NS | TYPE_PTR => {
                // The name must be the whole of the data.
                let (to, after) = name(at)?;
                (after == end).then_some(Self::Name(to))?
            }
            TYPE_MX => {
                let (to, after) = name(at + 2)?;
                (after == end).then_some(Self::Mx(u16_at(data, 0)?, to))?
            }
            TYPE_SRV => {
                let (to, after) = name(at + 6)?;
                let numbers = [u16_at(data, 0)?, u16_at(data, 2)?, u16_at(data, 4)?];
                (after == end).then_some(Self::Srv(numbers, to))?
            }
            TYPE_SOA => {
                let (primary, after) = name(at)?;
                let (mailbox, after) = name(after)?;
                // Five numbers of four bytes, and nothing after.
                if end.checked_sub(after)? != 20 {
                    return None;
                }
                let numbers = msg.get(after..end)?;
                let mut values = [0; 5];
                for (i, value) in values.iter_mut().enumerate() {
                    *value = u32_at(numbers, 4 * i)?;
                }
                Self::Soa(primary, mailbox, values)
            }
            TYPE_TXT => {
                // One string or more, each after its length, to the end
                // exactly.
                if data.is_empty() {
                    return None;
                }
                let mut rest = data;
                while let [len, tail @ ..] = rest {
                    rest = tail.get(usize::from(*len)..)?;
                }
                Self::Txt(data)
            }
            TYPE_CAA => {
                // Flags, the length of the tag, the tag (letters and
                // digits, not empty: RFC 8659), and the value to the end.
                let (&flags, rest) = data.split_first()?;
                let (&len, rest) = rest.split_first()?;
                let (tag, value) = rest.split_at_checked(usize::from(len))?;
                if tag.is_empty() || !tag.iter().all(u8::is_ascii_alphanumeric) {
                    return None;
                }
                Self::Caa(flags, tag, value)
            }
            _ => Self::Other(data),
        })
    }
}

/// What a response holds for a question.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Answer {
    /// Records of the type asked for, as many as this.
    Found(usize),
    /// The name exists, or is an alias, and has no record of the type.
    Nothing,
}

/// Finds in the answers of `msg` the records `qtype` of `name`, following
/// the aliases (`CNAME`) the same message resolves, and gives each to
/// `found`. Returns what was found, and the name the records found are of:
/// `name`, or where its aliases lead. `None` if the message is malformed.
pub(crate) fn walk(
    msg: &[u8],
    header: &Header,
    name: &Name,
    qtype: u16,
    mut found: impl FnMut(&Record<'_>) -> Option<()>,
) -> Option<(Answer, Name)> {
    let mut target = name.clone();
    let mut count = 0;
    for _ in 0..MAX_ALIASES {
        let mut alias = None;
        for record in section(msg, header, Section::Answer) {
            let record = record?;
            if record.class != CLASS_IN || !record.name.matches(&target) {
                continue;
            }
            if record.rtype == qtype {
                found(&record)?;
                count += 1;
            } else if record.rtype == TYPE_CNAME && alias.is_none() {
                let Data::Name(to) = Data::parse(msg, TYPE_CNAME, record.data_at, record.data)?
                else {
                    return None;
                };
                alias = Some(to);
            }
        }
        match alias {
            Some(to) if count == 0 => target = to,
            _ => break,
        }
    }
    let answer = if count == 0 {
        Answer::Nothing
    } else {
        Answer::Found(count)
    };
    Some((answer, target))
}

/// For how many seconds a record may be kept, by its time to live: one
/// with the top bit set is zero (RFC 2181, section 8).
#[cfg(feature = "alloc")]
pub(crate) fn keep_for(ttl: u32) -> u32 {
    if ttl > i32::MAX as u32 { 0 } else { ttl }
}

/// For how many seconds the answer of `msg`, that a name does not exist
/// or has no record of a type, may be kept: the least of the time to live
/// of the zone's `SOA`, in the authority section, and of its minimum (RFC
/// 2308, section 5), either zero when its top bit is set. `None` without
/// a `SOA`: then it is not kept.
#[cfg(feature = "alloc")]
pub(crate) fn negative_ttl(msg: &[u8], header: &Header) -> Option<u32> {
    section(msg, header, Section::Authority)
        .map_while(|record| record)
        .filter(|record| record.rtype == TYPE_SOA && record.class == CLASS_IN)
        .find_map(
            |record| match Data::parse(msg, TYPE_SOA, record.data_at, record.data)? {
                Data::Soa(_, _, numbers) => Some(keep_for(record.ttl).min(keep_for(numbers[4]))),
                _ => None,
            },
        )
}

/// Gives `found` the addresses `msg` has for `name`: its `A` records or
/// its `AAAA` records, as `qtype` says. `None` if the message is
/// malformed.
pub(crate) fn addresses(
    msg: &[u8],
    header: &Header,
    name: &Name,
    qtype: u16,
    mut found: impl FnMut(IpAddr),
) -> Option<Answer> {
    let (answer, _) = walk(msg, header, name, qtype, |record| {
        found(
            match Data::parse(msg, qtype, record.data_at, record.data)? {
                Data::A(addr) => IpAddr::V4(addr),
                Data::Aaaa(addr) => IpAddr::V6(addr),
                _ => return None,
            },
        );
        Some(())
    })?;
    Some(answer)
}

/// The first name `msg` gives as what `name`, a name of
/// [`Name::reverse`], points to. `None` if the message is malformed.
pub(crate) fn pointer(msg: &[u8], header: &Header, name: &Name) -> Option<Option<Name>> {
    let mut first = None;
    walk(msg, header, name, TYPE_PTR, |record| {
        let Data::Name(to) = Data::parse(msg, TYPE_PTR, record.data_at, record.data)? else {
            return None;
        };
        first.get_or_insert(to);
        Some(())
    })?;
    Some(first)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    extern crate std;
    use std::vec::Vec;

    pub(crate) fn name(text: &str) -> Name {
        Name::from_text(text.as_bytes()).unwrap()
    }

    /// A response under construction: a header, one question, and what
    /// the test appends.
    pub(crate) struct Builder(pub(crate) Vec<u8>);

    impl Builder {
        pub(crate) fn new(id: u16, flags: u16, question: &Name, qtype: u16, answers: u16) -> Self {
            let mut msg = Vec::new();
            msg.extend_from_slice(&id.to_be_bytes());
            msg.extend_from_slice(&flags.to_be_bytes());
            msg.extend_from_slice(&1u16.to_be_bytes());
            msg.extend_from_slice(&answers.to_be_bytes());
            msg.extend_from_slice(&[0; 4]);
            msg.extend_from_slice(question.as_bytes());
            msg.extend_from_slice(&qtype.to_be_bytes());
            msg.extend_from_slice(&CLASS_IN.to_be_bytes());
            Self(msg)
        }

        /// A record whose name is written out.
        pub(crate) fn record(mut self, name: &Name, rtype: u16, data: &[u8]) -> Self {
            self.0.extend_from_slice(name.as_bytes());
            self.raw_record(rtype, data)
        }

        /// A record whose name is a pointer to `offset`.
        pub(crate) fn pointed(mut self, offset: u16, rtype: u16, data: &[u8]) -> Self {
            self.0.extend_from_slice(&(0xc000 | offset).to_be_bytes());
            self.raw_record(rtype, data)
        }

        fn raw_record(mut self, rtype: u16, data: &[u8]) -> Self {
            self.0.extend_from_slice(&rtype.to_be_bytes());
            self.0.extend_from_slice(&CLASS_IN.to_be_bytes());
            self.0.extend_from_slice(&300u32.to_be_bytes());
            self.0.extend_from_slice(&(data.len() as u16).to_be_bytes());
            self.0.extend_from_slice(data);
            self
        }

        /// Says how many records of the answer, authority and additional
        /// sections follow the question.
        pub(crate) fn counts(mut self, counts: [u16; 3]) -> Self {
            for (i, count) in counts.iter().enumerate() {
                self.0[6 + 2 * i..8 + 2 * i].copy_from_slice(&count.to_be_bytes());
            }
            self
        }

        /// Appends bytes as they are.
        pub(crate) fn raw(mut self, bytes: &[u8]) -> Self {
            self.0.extend_from_slice(bytes);
            self
        }
    }

    const RESPONSE: u16 = 0x8180;
    /// An `OPT` record, as a response to a query with one has it.
    pub(crate) const OPT_RECORD: [u8; 11] = [0, 0, 41, 4, 0xd0, 0, 0, 0, 0, 0, 0];

    fn collect(msg: &[u8], id: u16, question: &Name, qtype: u16) -> Option<(Answer, Vec<IpAddr>)> {
        let header = parse_header(msg, id, question, qtype)?;
        let mut found = Vec::new();
        let answer = addresses(msg, &header, question, qtype, |addr| found.push(addr))?;
        Some((answer, found))
    }

    #[test]
    fn names() {
        let host = name("www.Example.com");
        assert_eq!(host.as_bytes(), b"\x03www\x07Example\x03com\0");
        assert!(host.matches(&name("WWW.example.COM.")));
        assert!(!host.matches(&name("www.example.org")));
        assert!(!host.matches(&name("ww.wexample.com")));
        let mut text = [0u8; 64];
        let len = host.to_text(&mut text).unwrap();
        assert_eq!(&text[..len], b"www.Example.com");
        assert_eq!(host.to_text(&mut text[..14]), None);
        assert_eq!(Name::root().to_text(&mut text), None);

        for bad in [
            "",
            ".",
            "a..b",
            ".a",
            "a b",
            "a/b",
            "h\u{e9}llo",
            "a\0b",
            "a,b",
        ] {
            assert!(Name::from_text(bad.as_bytes()).is_none(), "{bad:?}");
        }
        // 63 bytes are a label, 64 are not; 253 are a name, more are not.
        let label = [b'a'; 64];
        assert!(Name::from_text(&label[..63]).is_some());
        assert!(Name::from_text(&label).is_none());
        let mut long = Vec::new();
        for _ in 0..4 {
            long.extend_from_slice(&label[..62]);
            long.push(b'.');
        }
        // Four labels of 62: 252 bytes with their lengths, and the root.
        assert_eq!(Name::from_text(&long).unwrap().as_bytes().len(), 253);
        long.extend_from_slice(b"a.");
        assert_eq!(Name::from_text(&long).unwrap().as_bytes().len(), 255);
        long.extend_from_slice(b"a.");
        assert!(Name::from_text(&long).is_none());

        assert_eq!(
            Name::reverse("192.0.2.10".parse().unwrap()).as_bytes(),
            name("10.2.0.192.in-addr.arpa").as_bytes()
        );
        assert_eq!(
            Name::reverse("2001:db8::567:89ab".parse().unwrap()).as_bytes(),
            name("b.a.9.8.7.6.5.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa")
                .as_bytes()
        );
    }

    #[test]
    fn queries() {
        let mut buf = [0u8; MAX_UDP];
        let host = name("example.com");
        let len = write_query(&mut buf, 0xbeef, &host, TYPE_AAAA, QueryFlags::default());
        assert_eq!(
            buf[..len],
            *b"\xbe\xef\x01\x00\0\x01\0\0\0\0\0\0\x07example\x03com\0\0\x1c\0\x01"
        );
        // The longest name there is fits.
        let label = [b'a'; 63];
        let mut long = Name::root();
        for _ in 0..3 {
            long.push_label(&label).unwrap();
        }
        long.push_label(&label[..61]).unwrap();
        assert_eq!(long.as_bytes().len(), MAX_NAME);
        assert!(long.push_label(b"a").is_none());
        assert_eq!(
            write_query(&mut buf, 1, &long, TYPE_A, QueryFlags::default()),
            12 + 255 + 4
        );
        // A query is not its own response.
        assert_eq!(parse_header(&buf[..len], 0xbeef, &host, TYPE_AAAA), None);
    }

    /// A time to live with the top bit set is zero (RFC 2181, section
    /// 8), in a record and in the minimum of a `SOA`.
    #[test]
    #[cfg(feature = "alloc")]
    fn times_to_live() {
        assert_eq!(keep_for(0), 0);
        assert_eq!(keep_for(300), 300);
        assert_eq!(keep_for(0x7fff_ffff), 0x7fff_ffff);
        assert_eq!(keep_for(0x8000_0000), 0);
        assert_eq!(keep_for(u32::MAX), 0);

        let host = name("missing.example.com");
        let negative = |ttl: u32, minimum: u32| {
            let mut soa = name("ns.example.com").as_bytes().to_vec();
            soa.extend_from_slice(name("admin.example.com").as_bytes());
            for value in [1, 3600, 600, 86400, minimum] {
                soa.extend_from_slice(&value.to_be_bytes());
            }
            let mut msg = Builder::new(7, RESPONSE, &host, TYPE_A, 0)
                .record(&name("example.com"), TYPE_SOA, &soa)
                .counts([0, 1, 0])
                .0;
            let at = msg.len() - soa.len() - 6;
            msg[at..at + 4].copy_from_slice(&ttl.to_be_bytes());
            let mut header = parse_header(&msg, 7, &host, TYPE_A).unwrap();
            check(&msg, &mut header).unwrap();
            negative_ttl(&msg, &header)
        };
        assert_eq!(negative(300, 60), Some(60));
        assert_eq!(negative(30, 60), Some(30));
        assert_eq!(negative(300, 0x8000_0000), Some(0));
        assert_eq!(negative(0xffff_ffff, 60), Some(0));
    }

    #[test]
    fn responses() {
        let host = name("www.example.com");
        let msg = Builder::new(7, RESPONSE, &host, TYPE_A, 2)
            .pointed(12, TYPE_A, &[192, 0, 2, 1])
            .record(&name("WWW.EXAMPLE.COM"), TYPE_A, &[192, 0, 2, 2])
            .0;
        let (answer, found) = collect(&msg, 7, &host, TYPE_A).unwrap();
        assert_eq!(answer, Answer::Found(2));
        assert_eq!(
            found,
            [
                "192.0.2.1".parse::<IpAddr>().unwrap(),
                "192.0.2.2".parse().unwrap()
            ]
        );
        // Not the response to another identifier, name or type.
        assert!(collect(&msg, 8, &host, TYPE_A).is_none());
        assert!(collect(&msg, 7, &name("example.com"), TYPE_A).is_none());
        assert!(collect(&msg, 7, &host, TYPE_AAAA).is_none());

        let header = parse_header(&msg, 7, &host, TYPE_A).unwrap();
        assert_eq!((header.rcode, header.truncated), (RCODE_OK, false));
        let cut = Builder::new(7, RESPONSE | 0x0200 | 3, &host, TYPE_A, 0).0;
        let header = parse_header(&cut, 7, &host, TYPE_A).unwrap();
        assert_eq!((header.rcode, header.truncated), (RCODE_NAME_ERROR, true));

        // Records of other names, other types and other classes are not
        // answers.
        let mut msg = Builder::new(7, RESPONSE, &host, TYPE_AAAA, 4)
            .record(&name("other.example.com"), TYPE_AAAA, &[1; 16])
            .pointed(12, TYPE_A, &[192, 0, 2, 1])
            .pointed(12, TYPE_AAAA, &[2; 16])
            .pointed(12, TYPE_AAAA, &[3; 16])
            .0;
        let class = msg.len() - 16 - 8;
        msg[class..class + 2].copy_from_slice(&3u16.to_be_bytes());
        let (answer, found) = collect(&msg, 7, &host, TYPE_AAAA).unwrap();
        assert_eq!(answer, Answer::Found(1));
        assert_eq!(found, [IpAddr::V6(Ipv6Addr::from([2; 16]))]);

        let empty = Builder::new(7, RESPONSE, &host, TYPE_A, 0).0;
        assert_eq!(
            collect(&empty, 7, &host, TYPE_A).unwrap().0,
            Answer::Nothing
        );
    }

    #[test]
    fn aliases() {
        let host = name("www.example.com");
        let (one, two) = (name("one.example.net"), name("two.example.org"));
        // In the order a server sends them, and in the other.
        for reversed in [false, true] {
            let mut records = [
                (host.clone(), TYPE_CNAME, one.as_bytes().to_vec()),
                (one.clone(), TYPE_CNAME, two.as_bytes().to_vec()),
                (two.clone(), TYPE_A, [192, 0, 2, 9].to_vec()),
                (two.clone(), TYPE_A, [192, 0, 2, 8].to_vec()),
                // Of a name nothing leads to.
                (name("three.example.org"), TYPE_A, [192, 0, 2, 7].to_vec()),
            ];
            if reversed {
                records.reverse();
            }
            let mut msg = Builder::new(1, RESPONSE, &host, TYPE_A, 5);
            for (owner, rtype, data) in &records {
                msg = msg.record(owner, *rtype, data);
            }
            let (answer, mut found) = collect(&msg.0, 1, &host, TYPE_A).unwrap();
            assert_eq!(answer, Answer::Found(2));
            found.sort();
            assert_eq!(
                found,
                [
                    "192.0.2.8".parse::<IpAddr>().unwrap(),
                    "192.0.2.9".parse().unwrap()
                ]
            );
        }

        // An alias to a name the message says nothing of.
        let msg = Builder::new(1, RESPONSE, &host, TYPE_A, 1)
            .record(&host, TYPE_CNAME, one.as_bytes())
            .0;
        assert_eq!(collect(&msg, 1, &host, TYPE_A).unwrap().0, Answer::Nothing);

        // Aliases in a circle end.
        let msg = Builder::new(1, RESPONSE, &host, TYPE_A, 2)
            .record(&host, TYPE_CNAME, one.as_bytes())
            .record(&one, TYPE_CNAME, host.as_bytes())
            .0;
        assert_eq!(collect(&msg, 1, &host, TYPE_A).unwrap().0, Answer::Nothing);
        let msg = Builder::new(1, RESPONSE, &host, TYPE_A, 1)
            .record(&host, TYPE_CNAME, host.as_bytes())
            .0;
        assert_eq!(collect(&msg, 1, &host, TYPE_A).unwrap().0, Answer::Nothing);

        // An alias whose data is not exactly a name.
        let mut data = one.as_bytes().to_vec();
        data.push(0);
        let msg = Builder::new(1, RESPONSE, &host, TYPE_A, 1)
            .record(&host, TYPE_CNAME, &data)
            .0;
        assert!(collect(&msg, 1, &host, TYPE_A).is_none());
    }

    #[test]
    fn pointers() {
        let addr = Name::reverse("192.0.2.10".parse().unwrap());
        let host = name("host.example.com");
        let msg = Builder::new(3, RESPONSE, &addr, TYPE_PTR, 2)
            .pointed(12, TYPE_PTR, host.as_bytes())
            .pointed(12, TYPE_PTR, name("other.example.com").as_bytes())
            .0;
        let header = parse_header(&msg, 3, &addr, TYPE_PTR).unwrap();
        let found = pointer(&msg, &header, &addr).unwrap().unwrap();
        assert!(found.matches(&host));

        let msg = Builder::new(3, RESPONSE, &addr, TYPE_PTR, 0).0;
        let header = parse_header(&msg, 3, &addr, TYPE_PTR).unwrap();
        assert!(pointer(&msg, &header, &addr).unwrap().is_none());

        // A name with a byte no host name has is read, and not printed.
        let msg = Builder::new(3, RESPONSE, &addr, TYPE_PTR, 1)
            .pointed(12, TYPE_PTR, b"\x04a b\n\x03com\0")
            .0;
        let header = parse_header(&msg, 3, &addr, TYPE_PTR).unwrap();
        let found = pointer(&msg, &header, &addr).unwrap().unwrap();
        assert_eq!(found.to_text(&mut [0u8; 64]), None);
    }

    /// Messages that lie: none of them is read past its end, loops, or
    /// panics.
    #[test]
    fn malformed() {
        let host = name("www.example.com");
        let good = Builder::new(7, RESPONSE, &host, TYPE_A, 2)
            .pointed(12, TYPE_A, &[192, 0, 2, 1])
            .record(&host, TYPE_A, &[192, 0, 2, 2])
            .0;
        assert!(collect(&good, 7, &host, TYPE_A).is_some());

        // Cut anywhere: either it is not a response, or it is malformed,
        // or (cut between the header and the records) it promises records
        // it does not have.
        for len in 0..good.len() {
            assert!(collect(&good[..len], 7, &host, TYPE_A).is_none(), "{len}");
        }
        // More records promised than there are.
        let mut more = good.clone();
        more[6..8].copy_from_slice(&u16::MAX.to_be_bytes());
        assert!(collect(&more, 7, &host, TYPE_A).is_none());
        // Fewer: the rest is not read.
        let mut fewer = good.clone();
        fewer[6..8].copy_from_slice(&1u16.to_be_bytes());
        assert_eq!(
            collect(&fewer, 7, &host, TYPE_A).unwrap().0,
            Answer::Found(1)
        );

        // An address of the wrong length.
        let msg = Builder::new(7, RESPONSE, &host, TYPE_A, 1)
            .pointed(12, TYPE_A, &[192, 0, 2])
            .0;
        assert!(collect(&msg, 7, &host, TYPE_A).is_none());
        let msg = Builder::new(7, RESPONSE, &host, TYPE_AAAA, 1)
            .pointed(12, TYPE_AAAA, &[0; 4])
            .0;
        assert!(collect(&msg, 7, &host, TYPE_AAAA).is_none());
        // A length of data that runs past the end.
        let mut msg = Builder::new(7, RESPONSE, &host, TYPE_A, 1)
            .pointed(12, TYPE_A, &[192, 0, 2, 1])
            .0;
        let len = msg.len() - 6;
        msg[len..len + 2].copy_from_slice(&500u16.to_be_bytes());
        assert!(collect(&msg, 7, &host, TYPE_A).is_none());

        // Pointers: to itself, to each other, past the end, forward into
        // a loop, and a chain longer than any name.
        for target in [0xc000u16 | 33, 0xc000 | 35, 0xc000 | 0x3fff] {
            let mut msg = Builder::new(7, RESPONSE, &host, TYPE_A, 1).0;
            assert_eq!(msg.len(), 33);
            msg.extend_from_slice(&target.to_be_bytes());
            msg.extend_from_slice(&(0xc000u16 | 33).to_be_bytes());
            msg.extend_from_slice(&[0; 16]);
            assert!(collect(&msg, 7, &host, TYPE_A).is_none(), "{target:#x}");
        }
        let mut msg = Builder::new(7, RESPONSE, &host, TYPE_A, 1).0;
        let start = msg.len() as u16;
        for i in 0..200u16 {
            msg.extend_from_slice(&(0xc000 | (start + 2 * i + 2)).to_be_bytes());
        }
        msg.extend_from_slice(&[0; 16]);
        assert!(collect(&msg, 7, &host, TYPE_A).is_none());
        // A name that loops through a label grows past any name.
        let mut msg = Builder::new(7, RESPONSE, &host, TYPE_A, 1).0;
        let start = msg.len() as u16;
        msg.extend_from_slice(b"\x01a");
        msg.extend_from_slice(&(0xc000 | start).to_be_bytes());
        msg.extend_from_slice(&[0; 16]);
        assert!(collect(&msg, 7, &host, TYPE_A).is_none());
        // The question itself may be the lie.
        let mut msg = good.clone();
        msg[12] = 0xc0;
        msg[13] = 12;
        assert!(collect(&msg, 7, &host, TYPE_A).is_none());
        // Reserved label types.
        for kind in [0x40u8, 0x80] {
            let mut msg = good.clone();
            msg[12] = kind | 3;
            assert!(collect(&msg, 7, &host, TYPE_A).is_none());
        }
        // Two questions, or none.
        for count in [0u16, 2] {
            let mut msg = good.clone();
            msg[4..6].copy_from_slice(&count.to_be_bytes());
            assert!(collect(&msg, 7, &host, TYPE_A).is_none());
        }
    }

    /// Bytes that mean nothing: a generator with a fixed seed, over
    /// messages that start like a response, so that the reader gets past
    /// the header often enough, and over mutations of a good one.
    #[test]
    fn noise() {
        let host = name("www.example.com");
        let good = Builder::new(7, RESPONSE, &host, TYPE_A, 3)
            .pointed(12, TYPE_CNAME, name("a.example.net").as_bytes())
            .record(&name("a.example.net"), TYPE_A, &[192, 0, 2, 1])
            .pointed(12, TYPE_A, &[192, 0, 2, 2])
            .0;
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let prefix = Builder::new(7, RESPONSE, &host, TYPE_A, 0).0;
        for round in 0..20_000 {
            let mut msg = if round % 2 == 0 {
                let mut msg = prefix.clone();
                let answers = (next() % 40) as u16;
                msg[6..8].copy_from_slice(&answers.to_be_bytes());
                for _ in 0..next() % 120 {
                    // Bytes that are often pointers, lengths and types.
                    msg.push(match next() % 8 {
                        0 => 0xc0,
                        1 => 12,
                        2 => 0,
                        3 => (next() % 64) as u8,
                        4 => 1,
                        5 => 5,
                        _ => next() as u8,
                    });
                }
                msg
            } else {
                good.clone()
            };
            if round % 2 == 1 {
                for _ in 0..1 + next() % 4 {
                    let at = (next() % msg.len() as u64) as usize;
                    msg[at] = next() as u8;
                }
                msg.truncate(msg.len() - (next() % 8) as usize);
            }
            for qtype in [TYPE_A, TYPE_AAAA] {
                let _ = collect(&msg, 7, &host, qtype);
            }
            if let Some(header) = parse_header(&msg, 7, &host, TYPE_PTR) {
                let _ = pointer(&msg, &header, &host);
            }
            // Every type of data, read from wherever.
            if let Some(mut header) = parse_header(&msg, 7, &host, TYPE_A) {
                let _ = check(&msg, &mut header);
            }
            let at = (next() % msg.len().max(1) as u64) as usize;
            let len = (next() % 40) as usize;
            if let Some(data) = msg.get(at..at + len) {
                for rtype in [
                    TYPE_A, TYPE_NS, TYPE_CNAME, TYPE_SOA, TYPE_PTR, TYPE_MX, TYPE_TXT, TYPE_AAAA,
                    TYPE_SRV, TYPE_CAA, 99,
                ] {
                    let _ = Data::parse(&msg, rtype, at, data);
                }
            }
        }
    }

    #[test]
    fn edns_queries() {
        let mut buf = [0u8; MAX_UDP];
        let host = name("example.com");
        let flags = QueryFlags {
            edns: true,
            authentic: true,
        };
        let len = write_query(&mut buf, 0xbeef, &host, TYPE_TXT, flags);
        assert_eq!(
            buf[..len],
            *b"\xbe\xef\x01\x20\0\x01\0\0\0\0\0\x01\x07example\x03com\0\0\x10\0\x01\
               \0\0\x29\x04\xd0\0\0\0\0\0\0"
        );
        assert_eq!(buf[len - 11..len], OPT_RECORD);
    }

    /// The whole message is read: the sections after the answers, and an
    /// `OPT` record.
    #[test]
    fn checks() {
        let host = name("www.example.com");
        let good = || {
            Builder::new(7, RESPONSE | 0x0020, &host, TYPE_A, 1)
                .pointed(12, TYPE_A, &[192, 0, 2, 1])
                .pointed(12, TYPE_NS, name("ns.example.com").as_bytes())
                .raw(&OPT_RECORD)
                .counts([1, 1, 1])
        };
        let msg = good().0;
        let mut header = parse_header(&msg, 7, &host, TYPE_A).unwrap();
        assert!(header.authentic && !header.edns);
        check(&msg, &mut header).unwrap();
        assert!(header.edns);
        assert_eq!(header.rcode, RCODE_OK);
        let authority: Vec<_> = section(&msg, &header, Section::Authority)
            .map(|record| record.unwrap().rtype)
            .collect();
        assert_eq!(authority, [TYPE_NS]);

        // An extended code: `BADVERS`, 16, is 1 in the high bits.
        let mut msg = good().0;
        let ttl = msg.len() - 6;
        msg[ttl] = 1;
        let mut header = parse_header(&msg, 7, &host, TYPE_A).unwrap();
        check(&msg, &mut header).unwrap();
        assert_eq!(header.rcode, 16);

        // Cut anywhere after the question, it is malformed.
        let msg = good().0;
        for len in 33..msg.len() {
            let mut header = parse_header(&msg[..len], 7, &host, TYPE_A).unwrap();
            assert!(check(&msg[..len], &mut header).is_none(), "{len}");
        }
        // Two `OPT` records, one among the answers, one with a name.
        for msg in [
            good().raw(&OPT_RECORD).counts([1, 1, 2]).0,
            Builder::new(7, RESPONSE, &host, TYPE_A, 1)
                .raw(&OPT_RECORD)
                .0,
            good().pointed(12, TYPE_OPT, &[]).counts([1, 1, 2]).0,
        ] {
            let mut header = parse_header(&msg, 7, &host, TYPE_A).unwrap();
            assert!(check(&msg, &mut header).is_none());
        }
        // Data of a known type that is not what the type says, in the
        // authority section; the same of another class is not read.
        let bad = |class: u16| {
            let mut msg = Builder::new(7, RESPONSE, &host, TYPE_A, 0)
                .pointed(12, TYPE_MX, &[0])
                .counts([0, 1, 0])
                .0;
            let at = msg.len() - 1 - 8;
            msg[at..at + 2].copy_from_slice(&class.to_be_bytes());
            let mut header = parse_header(&msg, 7, &host, TYPE_A).unwrap();
            check(&msg, &mut header)
        };
        assert!(bad(CLASS_IN).is_none());
        assert!(bad(3).is_some());
    }

    /// The data of each type, well formed and not.
    #[test]
    fn data() {
        let parse = |rtype: u16, data: &[u8]| -> Option<std::string::String> {
            // The data after a header and the name `a.b`, which the data
            // may point to at 12.
            let mut msg = std::vec![0u8; 12];
            msg.extend_from_slice(b"\x01a\x01b\0");
            let at = msg.len();
            msg.extend_from_slice(data);
            Data::parse(&msg, rtype, at, &msg[at..]).map(|data| std::format!("{data:?}"))
        };
        let ab = b"\xc0\x0c";
        assert_eq!(parse(TYPE_A, &[192, 0, 2, 1]).unwrap(), "A(192.0.2.1)");
        assert!(parse(TYPE_A, &[192, 0, 2]).is_none());
        assert!(parse(TYPE_AAAA, &[0; 15]).is_none());
        assert!(parse(TYPE_AAAA, &[0; 16]).is_some());
        for rtype in [TYPE_CNAME, TYPE_NS, TYPE_PTR] {
            assert!(parse(rtype, ab).is_some());
            assert!(parse(rtype, b"\x01c\0").is_some());
            assert!(parse(rtype, b"\x01c\0\0").is_none());
            assert!(parse(rtype, b"\x01c").is_none());
            assert!(parse(rtype, b"").is_none());
        }
        let mx = parse(TYPE_MX, b"\0\x0a\xc0\x0c").unwrap();
        assert!(mx.starts_with("Mx(10, "), "{mx}");
        assert!(parse(TYPE_MX, b"\0\x0a").is_none());
        assert!(parse(TYPE_MX, b"\0").is_none());
        assert!(parse(TYPE_MX, b"\0\x0a\xc0\x0c\0").is_none());
        let srv = parse(TYPE_SRV, b"\0\x01\0\x02\x01\xbb\xc0\x0c").unwrap();
        assert!(srv.starts_with("Srv([1, 2, 443], "), "{srv}");
        assert!(parse(TYPE_SRV, b"\0\x01\0\x02\x01\xbb").is_none());
        assert!(parse(TYPE_SRV, b"\0\x01\0\x02\xc0\x0c").is_none());
        let mut soa = ab.to_vec();
        soa.extend_from_slice(b"\x01h\xc0\x0c");
        soa.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 5]);
        let text = parse(TYPE_SOA, &soa).unwrap();
        assert!(text.ends_with("[1, 2, 3, 4, 5])"), "{text}");
        assert!(parse(TYPE_SOA, &soa[..soa.len() - 1]).is_none());
        soa.push(0);
        assert!(parse(TYPE_SOA, &soa).is_none());
        assert!(parse(TYPE_TXT, b"\x02hi\0\x03you").is_some());
        assert!(parse(TYPE_TXT, b"\0").is_some());
        assert!(parse(TYPE_TXT, b"").is_none());
        assert!(parse(TYPE_TXT, b"\x03hi").is_none());
        assert_eq!(
            parse(TYPE_CAA, b"\x80\x05issueca.example").unwrap(),
            "Caa(128, [105, 115, 115, 117, 101], [99, 97, 46, 101, 120, 97, 109, 112, 108, 101])"
        );
        assert!(parse(TYPE_CAA, b"\0\x00x").is_none());
        assert!(parse(TYPE_CAA, b"\0\x05iss").is_none());
        assert!(parse(TYPE_CAA, b"\0\x02i-").is_none());
        assert!(parse(TYPE_CAA, b"\0").is_none());
        assert_eq!(parse(99, b"\x01\x02").unwrap(), "Other([1, 2])");
        assert_eq!(parse(99, b"").unwrap(), "Other([])");
    }
}
