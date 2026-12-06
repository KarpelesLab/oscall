//! Names in other scripts than ASCII (IDNA): Punycode (RFC 3492), and as
//! much of the mapping of UTS #46 as needs no table of its own.

use super::message::{Name, host_byte};
use crate::{ErrorKind, Result};

const BASE: u32 = 36;
const T_MIN: u32 = 1;
const T_MAX: u32 = 26;
const SKEW: u32 = 38;
const DAMP: u32 = 700;
const INITIAL_BIAS: u32 = 72;
const INITIAL_N: u32 = 128;
/// The most characters of a label: an A-label has 63 bytes at most, and
/// each character takes one at least.
const MAX_CHARS: usize = 63;
const PREFIX: &[u8] = b"xn--";

/// The bias after a character is coded (RFC 3492, section 6.1).
fn adapt(delta: u32, count: u32, first: bool) -> u32 {
    let mut delta = if first { delta / DAMP } else { delta / 2 };
    delta += delta / count;
    let mut k = 0;
    while delta > ((BASE - T_MIN) * T_MAX) / 2 {
        delta /= BASE - T_MIN;
        k += BASE;
    }
    k + (BASE - T_MIN + 1) * delta / (delta + SKEW)
}

fn threshold(k: u32, bias: u32) -> u32 {
    k.saturating_sub(bias).clamp(T_MIN, T_MAX)
}

fn digit(value: u32) -> u8 {
    match value {
        0..26 => b'a' + value as u8,
        _ => b'0' + (value - 26) as u8,
    }
}

fn value(digit: u8) -> Option<u32> {
    match digit {
        b'a'..=b'z' => Some(u32::from(digit - b'a')),
        b'A'..=b'Z' => Some(u32::from(digit - b'A')),
        b'0'..=b'9' => Some(u32::from(digit - b'0') + 26),
        _ => None,
    }
}

/// Bytes written into a buffer that may be too small.
struct Out<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl Out<'_> {
    fn push(&mut self, bytes: &[u8]) -> Result<()> {
        let slot = self
            .buf
            .get_mut(self.len..self.len + bytes.len())
            .ok_or(ErrorKind::BufferTooSmall)?;
        slot.copy_from_slice(bytes);
        self.len += bytes.len();
        Ok(())
    }
}

/// Codes `chars` (RFC 3492, section 6.3), after what `out` has.
fn encode(chars: &[char], out: &mut Out<'_>) -> Result<()> {
    let overflow = || -> crate::Error { ErrorKind::InvalidInput.into() };
    let mut basic = 0;
    for &c in chars.iter().filter(|c| c.is_ascii()) {
        out.push(&[c as u8])?;
        basic += 1;
    }
    if basic > 0 {
        out.push(b"-")?;
    }
    let (mut n, mut delta, mut bias) = (INITIAL_N, 0u32, INITIAL_BIAS);
    let mut done = basic;
    while (done as usize) < chars.len() {
        let next = chars
            .iter()
            .map(|&c| u32::from(c))
            .filter(|&c| c >= n)
            .min()
            .ok_or_else(overflow)?;
        delta = (next - n)
            .checked_mul(done + 1)
            .and_then(|step| delta.checked_add(step))
            .ok_or_else(overflow)?;
        n = next;
        for &c in chars {
            let c = u32::from(c);
            if c < n {
                delta = delta.checked_add(1).ok_or_else(overflow)?;
            }
            if c == n {
                let mut q = delta;
                let mut k = BASE;
                loop {
                    let t = threshold(k, bias);
                    if q < t {
                        break;
                    }
                    out.push(&[digit(t + (q - t) % (BASE - t))])?;
                    q = (q - t) / (BASE - t);
                    k += BASE;
                }
                out.push(&[digit(q)])?;
                bias = adapt(delta, done + 1, done == basic);
                delta = 0;
                done += 1;
            }
        }
        delta = delta.checked_add(1).ok_or_else(overflow)?;
        n += 1;
    }
    Ok(())
}

/// Decodes the Punycode `code` (without its prefix) into `chars`, and
/// returns how many there are (RFC 3492, section 6.2).
fn decode(code: &[u8], chars: &mut [char; MAX_CHARS]) -> Option<usize> {
    let (basic, rest) = match code.iter().rposition(|&byte| byte == b'-') {
        Some(at) => (&code[..at], &code[at + 1..]),
        None => (&code[..0], code),
    };
    let mut len = 0;
    for &byte in basic {
        if !byte.is_ascii() {
            return None;
        }
        *chars.get_mut(len)? = char::from(byte);
        len += 1;
    }
    let (mut n, mut i, mut bias) = (INITIAL_N, 0u32, INITIAL_BIAS);
    let mut digits = rest.iter();
    while digits.len() > 0 {
        let old = i;
        let mut weight = 1u32;
        let mut k = BASE;
        loop {
            let d = value(*digits.next()?)?;
            i = i.checked_add(d.checked_mul(weight)?)?;
            let t = threshold(k, bias);
            if d < t {
                break;
            }
            weight = weight.checked_mul(BASE - t)?;
            k += BASE;
        }
        let count = len as u32 + 1;
        bias = adapt(i - old, count, old == 0);
        n = n.checked_add(i / count)?;
        i %= count;
        let c = char::from_u32(n)?;
        // What is coded is not ASCII.
        if c.is_ascii() || len == MAX_CHARS {
            return None;
        }
        let at = i as usize;
        chars.copy_within(at..len, at + 1);
        chars[at] = c;
        len += 1;
        i += 1;
    }
    Some(len)
}

/// Whether `chars` may be a label in another script than ASCII: letters
/// and digits, and `-` but not at the ends nor as the third and fourth
/// characters (which say what kind of label it is: `xn--`).
fn valid(chars: &[char]) -> bool {
    !chars.is_empty()
        && chars.iter().all(|&c| c.is_alphanumeric() || c == '-')
        && chars.first() != Some(&'-')
        && chars.last() != Some(&'-')
        && !(chars.get(2) == Some(&'-') && chars.get(3) == Some(&'-'))
}

/// The labels of `name`: the dots of UTS #46 are dots (`.`, and the full
/// stops of East Asian scripts: U+3002, U+FF0E, U+FF61).
fn labels(name: &str) -> impl Iterator<Item = &str> {
    name.split(['.', '\u{3002}', '\u{ff0e}', '\u{ff61}'])
}

/// Converts `name`, a domain name whose labels may be in any script, to
/// the form DNS knows (its A-labels: `bücher.example` is
/// `xn--bcher-kva.example`), writes it to `buf` and returns it. A label
/// in ASCII is left as it is but for its case, so a name in ASCII comes
/// back in small letters.
///
/// Each label is mapped as UTS #46 does, as far as the standard library
/// knows how: letters are lowercased (`char::to_lowercase`), the full
/// width forms of ASCII are ASCII, and the full stops of East Asian
/// scripts are dots. It is then taken if every character is a letter or
/// a digit (`char::is_alphanumeric`), or `-` but not at its ends, and is
/// coded with Punycode (RFC 3492) after `xn--`. A label in ASCII that
/// starts with `xn--` must be valid Punycode. The result must be a name
/// as [`resolve`](crate::net::resolve) takes them: 63 bytes to a label,
/// 253 in all; one last dot is kept.
///
/// Not done, because each needs tables of Unicode the standard library
/// does not have and this crate would have to carry: normalisation (a
/// name is to be given in NFC, as text nearly always is), the other
/// mappings of UTS #46 (compatibility forms such as ligatures or circled
/// letters are coded as they are, where a browser would map them first),
/// and the rules of IDNA2008 on characters that depend on their context
/// (joiners) and on the direction of scripts (RFC 5893). Combining marks
/// that are not letters are refused, where IDNA2008 takes those that
/// follow a letter. For the names people type, in NFC, the result is the
/// one a browser gives.
///
/// Fails with [`InvalidInput`](ErrorKind::InvalidInput) for a name that
/// cannot be converted, and with
/// [`BufferTooSmall`](ErrorKind::BufferTooSmall) if `buf` is too small:
/// 253 bytes hold any result, and one more its last dot.
pub fn to_ascii<'a>(name: &str, buf: &'a mut [u8]) -> Result<&'a str> {
    let mut out = Out { buf, len: 0 };
    let mut labels = labels(name).peekable();
    let mut first = true;
    while let Some(label) = labels.next() {
        if label.is_empty() && labels.peek().is_none() && !first {
            // The last dot.
            out.push(b".")?;
            break;
        }
        if !first {
            out.push(b".")?;
        }
        first = false;
        let mut chars = ['\0'; MAX_CHARS];
        let mut count = 0;
        for c in label.chars() {
            // The full width forms of ASCII.
            let c = match c {
                '\u{ff01}'..='\u{ff5e}' => char::from_u32(u32::from(c) - 0xfee0).unwrap_or(c),
                c => c,
            };
            if !(c.is_alphanumeric() || c == '-' || c == '_') {
                return Err(ErrorKind::InvalidInput.into());
            }
            for lower in c.to_lowercase() {
                *chars.get_mut(count).ok_or(ErrorKind::InvalidInput)? = lower;
                count += 1;
            }
        }
        let chars = &chars[..count];
        if chars.is_empty() {
            return Err(ErrorKind::InvalidInput.into());
        }
        if chars.iter().all(char::is_ascii) {
            let start = out.len;
            for &c in chars {
                out.push(&[c as u8])?;
            }
            let ascii = &out.buf[start..out.len];
            if ascii.len() >= PREFIX.len() && ascii[..PREFIX.len()].eq_ignore_ascii_case(PREFIX) {
                let mut decoded = ['\0'; MAX_CHARS];
                let len =
                    decode(&ascii[PREFIX.len()..], &mut decoded).ok_or(ErrorKind::InvalidInput)?;
                if !valid(&decoded[..len]) {
                    return Err(ErrorKind::InvalidInput.into());
                }
            }
            continue;
        }
        if !valid(chars) {
            return Err(ErrorKind::InvalidInput.into());
        }
        out.push(PREFIX)?;
        encode(chars, &mut out)?;
    }
    let len = out.len;
    let result = &out.buf[..len];
    if Name::from_text(result).is_none() {
        return Err(ErrorKind::InvalidInput.into());
    }
    core::str::from_utf8(result).map_err(|_| ErrorKind::Other.into())
}

/// Converts the A-labels of `name` (`xn--` and Punycode) to the
/// characters they stand for, writes the name to `buf` and returns it:
/// what to show of a name that came from DNS. Other labels are left as
/// they are.
///
/// A label must decode to letters, digits and `-`, as [`to_ascii`]
/// takes them. Characters that look like others are not looked for: what
/// to show of a name that mixes scripts is the program's business.
///
/// Fails with [`InvalidInput`](ErrorKind::InvalidInput) when a label
/// that starts with `xn--` is not valid Punycode or does not decode to
/// such characters, or when `name` is not a
/// name as [`resolve`](crate::net::resolve) takes them, and with
/// [`BufferTooSmall`](ErrorKind::BufferTooSmall) if `buf` is too small.
pub fn to_unicode<'a>(name: &str, buf: &'a mut [u8]) -> Result<&'a str> {
    if Name::from_text(name.as_bytes()).is_none() {
        return Err(ErrorKind::InvalidInput.into());
    }
    let mut out = Out { buf, len: 0 };
    let name = name
        .strip_suffix('.')
        .map_or((name, false), |name| (name, true));
    for (i, label) in name.0.split('.').enumerate() {
        if i > 0 {
            out.push(b".")?;
        }
        let bytes = label.as_bytes();
        if bytes.len() >= PREFIX.len() && bytes[..PREFIX.len()].eq_ignore_ascii_case(PREFIX) {
            let mut chars = ['\0'; MAX_CHARS];
            let len = decode(&bytes[PREFIX.len()..], &mut chars).ok_or(ErrorKind::InvalidInput)?;
            if !valid(&chars[..len]) {
                return Err(ErrorKind::InvalidInput.into());
            }
            for c in &chars[..len] {
                out.push(c.encode_utf8(&mut [0; 4]).as_bytes())?;
            }
        } else {
            debug_assert!(bytes.iter().all(|&byte| host_byte(byte)));
            out.push(bytes)?;
        }
    }
    if name.1 {
        out.push(b".")?;
    }
    let len = out.len;
    core::str::from_utf8(&out.buf[..len]).map_err(|_| ErrorKind::Other.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ascii(name: &str) -> Result<std::string::String> {
        let mut buf = [0u8; 256];
        to_ascii(name, &mut buf).map(std::string::String::from)
    }

    fn unicode(name: &str) -> Result<std::string::String> {
        let mut buf = [0u8; 1024];
        to_unicode(name, &mut buf).map(std::string::String::from)
    }

    extern crate std;

    /// The samples of RFC 3492, section 7.1, and names of the kind
    /// people type.
    #[test]
    fn samples() {
        for (text, code) in [
            // (A) Arabic (Egyptian).
            (
                "\u{644}\u{64a}\u{647}\u{645}\u{627}\u{628}\u{62a}\u{643}\u{644}\u{645}\u{648}\u{634}\u{639}\u{631}\u{628}\u{64a}\u{61f}",
                "",
            ),
            // (B) Chinese (simplified).
            (
                "\u{4ed6}\u{4eec}\u{4e3a}\u{4ec0}\u{4e48}\u{4e0d}\u{8bf4}\u{4e2d}\u{6587}",
                "xn--ihqwcrb4cv8a8dqg056pqjye",
            ),
            // (L) Japanese, with ASCII.
            (
                "3\u{5e74}b\u{7d44}\u{91d1}\u{516b}\u{5148}\u{751f}",
                "xn--3b-ww4c5e180e575a65lsy2b",
            ),
            // (H) Korean.
            (
                "\u{c138}\u{acc4}\u{c758}\u{baa8}\u{b4e0}\u{c0ac}\u{b78c}\u{b4e4}\u{c774}\u{d55c}\u{ad6d}\u{c5b4}\u{b97c}\u{c774}\u{d574}\u{d55c}\u{b2e4}\u{ba74}\u{c5bc}\u{b9c8}\u{b098}\u{c88b}\u{c744}\u{ae4c}",
                "xn--989aomsvi5e83db1d2a355cv1e0vak1dwrv93d5xbh15a0dt30a5jpsd879ccm6fea98c",
            ),
            ("b\u{fc}cher", "xn--bcher-kva"),
            ("m\u{fc}nchen", "xn--mnchen-3ya"),
            ("\u{4f8b}\u{3048}", "xn--r8jz45g"),
            (
                "\u{3b5}\u{3bb}\u{3bb}\u{3b7}\u{3bd}\u{3b9}\u{3ba}\u{3ac}",
                "xn--hxargifdar",
            ),
            ("stra\u{df}e", "xn--strae-oqa"),
        ] {
            if code.is_empty() {
                // The question mark of (A) is not a letter.
                assert_eq!(ascii(text).unwrap_err().kind(), ErrorKind::InvalidInput);
                continue;
            }
            // Punycode itself, whatever the length.
            let chars: std::vec::Vec<char> = text.chars().collect();
            let mut buf = [0u8; 128];
            let mut out = Out {
                buf: &mut buf,
                len: 0,
            };
            encode(&chars, &mut out).unwrap();
            let len = out.len;
            assert_eq!(&buf[..len], &code.as_bytes()[4..]);
            let mut decoded = ['\0'; MAX_CHARS];
            let count = decode(&buf[..len], &mut decoded).unwrap();
            assert_eq!(decoded[..count], chars[..]);
            if code.len() > 63 {
                // (H) is too long for a label.
                assert_eq!(ascii(text).unwrap_err().kind(), ErrorKind::InvalidInput);
                continue;
            }
            assert_eq!(ascii(text).unwrap(), code, "{text}");
            assert_eq!(unicode(code).unwrap(), text, "{code}");
            let upper = code.to_ascii_uppercase();
            assert_eq!(unicode(&upper).unwrap().to_lowercase(), text, "{upper}");
        }
    }

    #[test]
    fn names() {
        assert_eq!(
            ascii("B\u{dc}cher.Example").unwrap(),
            "xn--bcher-kva.example"
        );
        assert_eq!(
            ascii("b\u{fc}cher.example.").unwrap(),
            "xn--bcher-kva.example."
        );
        assert_eq!(ascii("www.example.com").unwrap(), "www.example.com");
        assert_eq!(ascii("_sip._tcp.Example").unwrap(), "_sip._tcp.example");
        // The full stops of East Asian scripts, and full width letters.
        assert_eq!(
            ascii("\u{4f8b}\u{3048}\u{3002}\u{ff34}\u{ff25}\u{ff33}\u{ff34}").unwrap(),
            "xn--r8jz45g.test"
        );
        assert_eq!(ascii("a\u{ff0e}b\u{ff61}c").unwrap(), "a.b.c");
        // An A-label given is checked.
        assert_eq!(
            ascii("xn--bcher-kva.example").unwrap(),
            "xn--bcher-kva.example"
        );
        assert_eq!(
            unicode("xn--bcher-kva.example.").unwrap(),
            "b\u{fc}cher.example."
        );
        assert_eq!(unicode("www.example").unwrap(), "www.example");

        for bad in [
            "",
            ".",
            "a..b",
            ".a",
            "a b",
            "-b\u{fc}cher",
            "b\u{fc}cher-",
            "\u{2603}.example",
            "smile\u{1f600}",
            "a\u{301}",
            "xn--ab\u{e9}",
            "xn--a.example",
            "xn--zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
        ] {
            assert_eq!(
                ascii(bad).map_err(|e| e.kind()),
                Err(ErrorKind::InvalidInput),
                "{bad:?}"
            );
        }
        // Too long once coded.
        let long = "\u{e9}".repeat(60);
        assert!(ascii(&long).is_err());
        let long = ["b\u{fc}cher"; 20].join(".");
        assert!(ascii(&long).is_err());
        for bad in [
            "xn--a",
            "xn--bcher-kv\u{e9}",
            "a b",
            "xn--99999999999a",
            "xn---",
        ] {
            assert!(unicode(bad).is_err(), "{bad:?}");
        }
        // Small buffers.
        let mut buf = [0u8; 8];
        let error = to_ascii("b\u{fc}cher", &mut buf).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::BufferTooSmall);
        let error = to_unicode("xn--bcher-kva", &mut buf[..5]).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::BufferTooSmall);
    }

    /// Whatever comes, nothing panics, and what is coded decodes back.
    #[test]
    fn round_trips() {
        let mut state = 0x2545_f491_4f6c_dd1du64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..5_000 {
            let len = 1 + next() % 12;
            let label: std::string::String = (0..len)
                .filter_map(|_| {
                    let c = match next() % 4 {
                        0 => (b'a' + (next() % 26) as u8) as u32,
                        1 => 0xe0 + (next() % 0x20) as u32,
                        2 => 0x4e00 + (next() % 0x5000) as u32,
                        _ => (next() % 0x11_0000) as u32,
                    };
                    char::from_u32(c)
                })
                .collect();
            let Ok(code) = ascii(&label) else {
                continue;
            };
            let back = unicode(&code).unwrap();
            assert_eq!(ascii(&back).unwrap(), code, "{label:?}");
            // Noise decodes or fails.
            let noise: std::string::String = (0..next() % 20)
                .map(|_| char::from(b"abz09-xn"[(next() % 8) as usize]))
                .collect();
            let _ = unicode(&std::format!("xn--{noise}"));
        }
    }
}
