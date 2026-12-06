//! The records of a response, as a program reads them: [`Response`],
//! [`Record`] and [`RecordData`].

use core::fmt;
use core::net::{Ipv4Addr, Ipv6Addr};

use super::exchange::Buf;
use super::message::{self, Data, Header, Name, Section};

/// The type of a record: the number that says what its data is.
///
/// The types this crate reads have a constant; any other is
/// [`new`](Self::new), and its data comes as
/// [`RecordData::Other`].
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RecordType(u16);

impl RecordType {
    /// An IPv4 address.
    pub const A: Self = Self(message::TYPE_A);
    /// A name server of the zone.
    pub const NS: Self = Self(message::TYPE_NS);
    /// The name this one is an alias of.
    pub const CNAME: Self = Self(message::TYPE_CNAME);
    /// The start of a zone of authority.
    pub const SOA: Self = Self(message::TYPE_SOA);
    /// The name an address, or another name, points to.
    pub const PTR: Self = Self(message::TYPE_PTR);
    /// A mail exchanger.
    pub const MX: Self = Self(message::TYPE_MX);
    /// Text.
    pub const TXT: Self = Self(message::TYPE_TXT);
    /// An IPv6 address.
    pub const AAAA: Self = Self(message::TYPE_AAAA);
    /// The location of a service (RFC 2782).
    pub const SRV: Self = Self(message::TYPE_SRV);
    /// Which certification authorities may issue certificates for the
    /// name (RFC 8659).
    pub const CAA: Self = Self(message::TYPE_CAA);

    /// The type numbered `code`.
    #[must_use]
    pub const fn new(code: u16) -> Self {
        Self(code)
    }

    /// The number of the type.
    #[must_use]
    pub const fn code(self) -> u16 {
        self.0
    }
}

impl fmt::Debug for RecordType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match *self {
            Self::A => "A",
            Self::NS => "NS",
            Self::CNAME => "CNAME",
            Self::SOA => "SOA",
            Self::PTR => "PTR",
            Self::MX => "MX",
            Self::TXT => "TXT",
            Self::AAAA => "AAAA",
            Self::SRV => "SRV",
            Self::CAA => "CAA",
            // As RFC 3597 writes the others.
            Self(code) => return write!(f, "TYPE{code}"),
        };
        f.write_str(name)
    }
}

/// A domain name that came in a response.
///
/// What a server sends is any bytes, 63 to a label: [`Display`] writes a
/// name with dots between its labels and without a last dot (the root is
/// `.`), and writes a dot or a backslash inside a label after a
/// backslash, and a byte that is not printable ASCII as a backslash and
/// three decimal digits, as zone files do. [`labels`](Self::labels) gives
/// the bytes. Two names are equal when they differ only in the case of
/// ASCII letters.
///
/// [`Display`]: fmt::Display
#[derive(Clone)]
pub struct DomainName(Name);

impl DomainName {
    pub(crate) fn new(name: Name) -> Self {
        Self(name)
    }

    /// The labels, from the first (the host) to the last (the top-level
    /// domain); none for the root.
    pub fn labels(&self) -> impl Iterator<Item = &[u8]> {
        self.0.labels()
    }

    /// Whether the name is a host name as [`resolve`](crate::net::resolve)
    /// takes them: labels of letters, digits, `-` and `_`.
    #[must_use]
    pub fn is_host_name(&self) -> bool {
        let mut labels = self.labels().peekable();
        labels.peek().is_some()
            && labels.all(|label| label.iter().all(|&byte| message::host_byte(byte)))
    }
}

impl PartialEq for DomainName {
    fn eq(&self, other: &Self) -> bool {
        self.0.matches(&other.0)
    }
}

impl Eq for DomainName {}

impl fmt::Display for DomainName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut first = true;
        for label in self.labels() {
            if !first {
                f.write_str(".")?;
            }
            first = false;
            for &byte in label {
                match byte {
                    b'.' | b'\\' => write!(f, "\\{}", byte as char)?,
                    0x21..=0x7e => write!(f, "{}", byte as char)?,
                    _ => write!(f, "\\{byte:03}")?,
                }
            }
        }
        if first {
            f.write_str(".")?;
        }
        Ok(())
    }
}

impl fmt::Debug for DomainName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "\"{self}\"")
    }
}

/// The start of a zone of authority (`SOA`): where the zone comes from,
/// and the times secondary servers and caches go by.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Soa {
    /// The primary name server of the zone.
    pub primary: DomainName,
    /// The mailbox of whoever is responsible for it, its `@` as the
    /// first dot.
    pub mailbox: DomainName,
    /// The version of the zone.
    pub serial: u32,
    /// Seconds between two checks of a secondary server.
    pub refresh: u32,
    /// Seconds before a secondary tries again after a check that failed.
    pub retry: u32,
    /// Seconds after which a secondary that could not check stops
    /// answering.
    pub expire: u32,
    /// Seconds for which a cache may keep that a name or a record does
    /// not exist (RFC 2308).
    pub minimum: u32,
}

/// The text of a `TXT` record: one string or more, each of 255 bytes at
/// most, which mean what the publisher says (SPF, DKIM, verification
/// tokens: most read them joined).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Txt<'a>(&'a [u8]);

impl<'a> Txt<'a> {
    /// The strings, in order.
    pub fn strings(&self) -> impl Iterator<Item = &'a [u8]> + use<'a> {
        let mut rest = self.0;
        core::iter::from_fn(move || {
            let (&len, tail) = rest.split_first()?;
            let (string, tail) = tail.split_at_checked(usize::from(len))?;
            rest = tail;
            Some(string)
        })
    }
}

impl fmt::Debug for Txt<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list()
            .entries(self.strings().map(|string| string.escape_ascii()))
            .finish()
    }
}

/// The data of a record, read as its type says.
///
/// The names are held whole: a value is as large as two names, about
/// 530 bytes, and needs no heap.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
#[allow(clippy::large_enum_variant)]
pub enum RecordData<'a> {
    /// [`RecordType::A`].
    A(Ipv4Addr),
    /// [`RecordType::AAAA`].
    Aaaa(Ipv6Addr),
    /// [`RecordType::CNAME`]: the name this one is an alias of.
    Cname(DomainName),
    /// [`RecordType::NS`].
    Ns(DomainName),
    /// [`RecordType::PTR`].
    Ptr(DomainName),
    /// [`RecordType::MX`]: the lower preference is tried first.
    Mx {
        /// The order of the exchangers.
        preference: u16,
        /// The host that takes the mail.
        exchange: DomainName,
    },
    /// [`RecordType::SRV`]: the lower priority is tried first, and among
    /// one priority the weights say how often each.
    Srv {
        /// The order of the targets.
        priority: u16,
        /// The share of the target among those of its priority.
        weight: u16,
        /// The port of the service.
        port: u16,
        /// The host of the service; `.` when there is no service.
        target: DomainName,
    },
    /// [`RecordType::SOA`].
    Soa(Soa),
    /// [`RecordType::TXT`].
    Txt(Txt<'a>),
    /// [`RecordType::CAA`].
    Caa {
        /// The flags: 128 says that a certification authority that does
        /// not know the tag must not issue.
        flags: u8,
        /// What the value is about (`issue`, `issuewild`, `iodef`...).
        tag: &'a [u8],
        /// The value.
        value: &'a [u8],
    },
    /// A record of another type, as it came.
    Other(&'a [u8]),
}

impl<'a> RecordData<'a> {
    fn new(data: Data<'a>, rtype: u16) -> Self {
        match data {
            Data::A(addr) => Self::A(addr),
            Data::Aaaa(addr) => Self::Aaaa(addr),
            Data::Name(name) => {
                let name = DomainName(name);
                match rtype {
                    message::TYPE_CNAME => Self::Cname(name),
                    message::TYPE_NS => Self::Ns(name),
                    _ => Self::Ptr(name),
                }
            }
            Data::Mx(preference, exchange) => Self::Mx {
                preference,
                exchange: DomainName(exchange),
            },
            Data::Srv([priority, weight, port], target) => Self::Srv {
                priority,
                weight,
                port,
                target: DomainName(target),
            },
            Data::Soa(primary, mailbox, [serial, refresh, retry, expire, minimum]) => {
                Self::Soa(Soa {
                    primary: DomainName(primary),
                    mailbox: DomainName(mailbox),
                    serial,
                    refresh,
                    retry,
                    expire,
                    minimum,
                })
            }
            Data::Txt(text) => Self::Txt(Txt(text)),
            Data::Caa(flags, tag, value) => Self::Caa { flags, tag, value },
            Data::Other(data) => Self::Other(data),
        }
    }
}

/// A record of a response.
#[derive(Clone, Debug)]
pub struct Record<'a> {
    name: DomainName,
    rtype: RecordType,
    ttl: u32,
    data: RecordData<'a>,
}

impl<'a> Record<'a> {
    /// The name the record is of.
    pub fn name(&self) -> &DomainName {
        &self.name
    }

    /// The type of the record.
    pub fn record_type(&self) -> RecordType {
        self.rtype
    }

    /// For how many seconds the record may be kept.
    pub fn ttl(&self) -> u32 {
        self.ttl
    }

    /// The data.
    pub fn data(&self) -> &RecordData<'a> {
        &self.data
    }
}

/// What a server answered to a question: the records of a name that
/// exists, of every type the response has (see [`answers`](Self::answers)
/// for those that answer the question).
///
/// The whole message was read when it came: a response whose records are
/// not what their types say was not taken for one. It is held on the
/// stack (4 KiB) or, when longer, which only comes over TCP, in memory
/// from the heap.
pub struct Response {
    buf: Buf,
    header: Header,
    name: Name,
    qtype: u16,
    authentic: bool,
}

impl Response {
    /// `header` is that of the message in `buf`, read whole.
    pub(crate) fn new(buf: Buf, header: Header, name: Name, qtype: u16, trust_ad: bool) -> Self {
        Self {
            buf,
            header,
            name,
            qtype,
            authentic: trust_ad && header.authentic,
        }
    }

    #[cfg(feature = "alloc")]
    pub(crate) fn parts(&self) -> (&Header, &Name, bool) {
        (&self.header, &self.name, self.authentic)
    }

    /// The name that was asked: the one given, or the one the search list
    /// made of it.
    pub fn name(&self) -> DomainName {
        DomainName(self.name.clone())
    }

    /// The type that was asked for.
    pub fn record_type(&self) -> RecordType {
        RecordType(self.qtype)
    }

    /// Whether the server says it validated the answer with DNSSEC (the
    /// `AD` bit), which is only believed when the configuration says so:
    /// see [`Config::trust_ad`](super::Config::trust_ad). Always `false`
    /// otherwise.
    pub fn authenticated(&self) -> bool {
        self.authentic
    }

    /// The message as it came.
    pub fn as_bytes(&self) -> &[u8] {
        self.buf.as_slice()
    }

    fn records(&self, section: Section) -> impl Iterator<Item = Record<'_>> {
        let msg = self.buf.as_slice();
        message::section(msg, &self.header, section)
            .map_while(|record| record)
            .filter(|record| record.class == 1)
            .filter_map(move |record| {
                let data = Data::parse(msg, record.rtype, record.data_at, record.data)?;
                Some(Record {
                    data: RecordData::new(data, record.rtype),
                    name: DomainName(record.name),
                    rtype: RecordType(record.rtype),
                    ttl: record.ttl,
                })
            })
    }

    /// The records that answer the question: those of the type asked for,
    /// of the name asked or of the name its aliases (`CNAME`) in the
    /// response lead to.
    pub fn answers(&self) -> impl Iterator<Item = Record<'_>> {
        let msg = self.buf.as_slice();
        // The message was read whole: the walk does not fail.
        let target = message::walk(msg, &self.header, &self.name, self.qtype, |_| Some(()))
            .map(|(_, target)| target);
        let qtype = self.qtype;
        self.records(Section::Answer).filter(move |record| {
            record.rtype.0 == qtype && target.as_ref().is_some_and(|to| record.name.0.matches(to))
        })
    }

    /// Every record of the answer section, aliases included, in the
    /// server's order.
    pub fn answer_section(&self) -> impl Iterator<Item = Record<'_>> {
        self.records(Section::Answer)
    }

    /// The records of the authority section: the `SOA` of the zone when
    /// the name has no record of the type, or the name servers of the
    /// zone.
    pub fn authority_section(&self) -> impl Iterator<Item = Record<'_>> {
        self.records(Section::Authority)
    }
}

impl fmt::Debug for Response {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        struct Records<'a>(&'a Response, Section);
        impl fmt::Debug for Records<'_> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_list().entries(self.0.records(self.1)).finish()
            }
        }
        f.debug_struct("Response")
            .field("name", &self.name())
            .field("record_type", &self.record_type())
            .field("authenticated", &self.authentic)
            .field("answer_section", &Records(self, Section::Answer))
            .field("authority_section", &Records(self, Section::Authority))
            .finish()
    }
}
