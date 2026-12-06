//! Names in other scripts than ASCII (IDNA): the processing of UTS #46
//! (its mapping, normalisation to NFC, and the checks of IDNA2008 on
//! hyphens, marks, joiners and the direction of scripts), and Punycode
//! (RFC 3492). The tables of Unicode are generated (`tables.rs`).

mod tables;

use self::tables::{
    BIDI, CLASSES, COMPOSITIONS, DECOMPOSITIONS, MAPPED, MAPPING, MAX_DECOMPOSITION, PROPERTIES,
};
use super::message::Name;
use crate::{ErrorKind, Result};

const BASE: u32 = 36;
const T_MIN: u32 = 1;
const T_MAX: u32 = 26;
const SKEW: u32 = 38;
const DAMP: u32 = 700;
const INITIAL_BIAS: u32 = 72;
const INITIAL_N: u32 = 128;
/// The most bytes of a label.
const MAX_LABEL: usize = 63;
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
/// returns how many there are (RFC 3492, section 6.2). `None` when it is
/// not Punycode, or does not fit.
fn decode(code: &[u8], chars: &mut [char]) -> Option<usize> {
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
        if c.is_ascii() || len == chars.len() {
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

/// What the mapping table of UTS #46 says of a character.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Status {
    /// It stays, and may be in a label (`valid`, and `deviation`: this is
    /// the nontransitional processing).
    Valid,
    /// It stays, and the label is refused.
    Disallowed,
    /// It is taken out.
    Ignored,
    /// It is replaced by another.
    To(char),
    /// It is replaced by several.
    Text(&'static str),
}

/// The kinds of a range of `MAPPING`.
const KIND_VALID: u64 = 0;
const KIND_DISALLOWED: u64 = 1;
const KIND_IGNORED: u64 = 2;
const KIND_MAPPED: u64 = 3;
const KIND_OFFSET: u64 = 4;

/// The entry of a table of ranges, each the first character above
/// `shift` bits and a value below, that holds `c`.
fn range<T: Copy + Into<u64>>(table: &[T], shift: u32, c: char) -> u64 {
    let c = u64::from(u32::from(c));
    let at = table.partition_point(|&entry| entry.into() >> shift <= c);
    // The first range starts at 0, so there is always one.
    table
        .get(at.wrapping_sub(1))
        .map_or(0, |&entry| entry.into())
}

fn status(c: char) -> Status {
    let entry = range(&MAPPING, 43, c);
    let start = (entry >> 43) as u32;
    let payload = entry & ((1 << 40) - 1);
    // The distance is kept as 32 bits of two's complement.
    let shifted = || char::from_u32(u32::from(c).wrapping_add(payload as u32));
    match (entry >> 40) & 7 {
        KIND_VALID => Status::Valid,
        KIND_DISALLOWED => Status::Disallowed,
        KIND_IGNORED => Status::Ignored,
        KIND_MAPPED => {
            let at = (payload >> 8) as usize;
            let len = (payload & 0xff) as usize;
            MAPPED
                .get(at..at + len)
                .map_or(Status::Disallowed, Status::Text)
        }
        KIND_OFFSET => shifted().map_or(Status::Disallowed, Status::To),
        // One in two is mapped, from the first; the others are valid.
        _ if (u32::from(c) - start).is_multiple_of(2) => {
            shifted().map_or(Status::Disallowed, Status::To)
        }
        _ => Status::Valid,
    }
}

/// What `c` is mapped to: itself, nothing, or other characters.
fn map(c: char) -> impl Iterator<Item = char> {
    let (one, text) = match status(c) {
        Status::Valid | Status::Disallowed => (Some(c), ""),
        Status::Ignored => (None, ""),
        Status::To(to) => (Some(to), ""),
        Status::Text(text) => (None, text),
    };
    one.into_iter().chain(text.chars())
}

fn properties(c: char) -> u64 {
    range(&PROPERTIES, 10, c)
}

/// The canonical combining class.
fn combining_class(c: char) -> u8 {
    let at = (properties(c) & 0x3f) as usize;
    CLASSES.get(at).copied().unwrap_or(0)
}

/// The class of a virama, which a joiner may follow (RFC 5892,
/// appendix A).
const VIRAMA: u8 = 9;

/// The joining types (RFC 5892, appendix A.1), and none.
const JOIN_LEFT: u64 = 1;
const JOIN_DUAL: u64 = 2;
const JOIN_RIGHT: u64 = 3;
const JOIN_TRANSPARENT: u64 = 4;

fn joining(c: char) -> u64 {
    (properties(c) >> 6) & 7
}

/// Whether `c` is a mark (General_Category M).
fn is_mark(c: char) -> bool {
    (properties(c) >> 9) & 1 != 0
}

/// The bidirectional classes RFC 5893 names, as `BIDI` has them.
const L: u64 = 0;
const R: u64 = 1;
const AL: u64 = 2;
const AN: u64 = 3;
const EN: u64 = 4;
const ES: u64 = 5;
const CS: u64 = 6;
const ET: u64 = 7;
const ON: u64 = 8;
const BN: u64 = 9;
const NSM: u64 = 10;

fn bidi(c: char) -> u64 {
    range(&BIDI, 4, c) & 0xf
}

/// The syllables of Hangul, which are decomposed and composed by
/// arithmetic (Unicode, section 3.12).
const S_BASE: u32 = 0xac00;
const L_BASE: u32 = 0x1100;
const V_BASE: u32 = 0x1161;
const T_BASE: u32 = 0x11a7;
const L_COUNT: u32 = 19;
const V_COUNT: u32 = 21;
const T_COUNT: u32 = 28;
const N_COUNT: u32 = V_COUNT * T_COUNT;
const S_COUNT: u32 = L_COUNT * N_COUNT;

/// The one or two characters `c` decomposes to in one step, if it does
/// (canonically).
fn decomposition(c: char) -> Option<(char, Option<char>)> {
    let code = u64::from(u32::from(c));
    let at = DECOMPOSITIONS
        .binary_search_by_key(&code, |&entry| entry >> 43)
        .ok()?;
    let entry = DECOMPOSITIONS[at];
    let first = char::from_u32(((entry >> 22) & 0x1f_ffff) as u32)?;
    let second = ((entry >> 1) & 0x1f_ffff) as u32;
    Some((first, char::from_u32(second).filter(|_| second != 0)))
}

/// The primary composite of `a` and `b`, if there is one.
fn compose(a: char, b: char) -> Option<char> {
    let (a, b) = (u32::from(a), u32::from(b));
    if let (Some(l), Some(v)) = (a.checked_sub(L_BASE), b.checked_sub(V_BASE))
        && l < L_COUNT
        && v < V_COUNT
    {
        return char::from_u32(S_BASE + (l * V_COUNT + v) * T_COUNT);
    }
    if let (Some(s), Some(t)) = (a.checked_sub(S_BASE), b.checked_sub(T_BASE))
        && s < S_COUNT
        && s.is_multiple_of(T_COUNT)
        && (1..T_COUNT).contains(&t)
    {
        return char::from_u32(a + t);
    }
    let pair = |entry: u64| {
        (
            ((entry >> 22) & 0x1f_ffff) as u32,
            ((entry >> 1) & 0x1f_ffff) as u32,
        )
    };
    let at = COMPOSITIONS
        .binary_search_by(|&at| pair(DECOMPOSITIONS[usize::from(at)]).cmp(&(a, b)))
        .ok()?;
    char::from_u32((DECOMPOSITIONS[usize::from(COMPOSITIONS[at])] >> 43) as u32)
}

/// The most characters a label is worked on with: what a label of 63
/// characters, the most an A-label holds, decomposes to at most. A label
/// that does not fit here could not fit there.
const WORK: usize = MAX_LABEL * MAX_DECOMPOSITION;

/// Characters on the stack.
#[derive(Clone)]
struct Chars {
    chars: [char; WORK],
    len: usize,
}

impl Chars {
    const fn new() -> Self {
        Self {
            chars: ['\0'; WORK],
            len: 0,
        }
    }

    fn as_slice(&self) -> &[char] {
        &self.chars[..self.len]
    }

    /// Fails for a label that is too long to be one.
    fn push(&mut self, c: char) -> Result<()> {
        *self
            .chars
            .get_mut(self.len)
            .ok_or(ErrorKind::InvalidInput)? = c;
        self.len += 1;
        Ok(())
    }

    /// Adds the canonical decomposition of `c`, in canonical order.
    fn decompose(&mut self, c: char) -> Result<()> {
        let code = u32::from(c);
        if let Some(s) = code.checked_sub(S_BASE)
            && s < S_COUNT
        {
            let jamo = |code| char::from_u32(code).ok_or(ErrorKind::InvalidInput);
            self.push(jamo(L_BASE + s / N_COUNT)?)?;
            self.push(jamo(V_BASE + s % N_COUNT / T_COUNT)?)?;
            if !s.is_multiple_of(T_COUNT) {
                self.push(jamo(T_BASE + s % T_COUNT)?)?;
            }
            return Ok(());
        }
        if let Some((first, second)) = decomposition(c) {
            self.decompose(first)?;
            if let Some(second) = second {
                self.decompose(second)?;
            }
            return Ok(());
        }
        self.push(c)?;
        // A mark goes before those of a higher class that precede it.
        let class = combining_class(c);
        if class != 0 {
            let mut at = self.len - 1;
            while at > 0 && combining_class(self.chars[at - 1]) > class {
                self.chars.swap(at - 1, at);
                at -= 1;
            }
        }
        Ok(())
    }

    /// `chars` in Normalization Form C: decomposed, in canonical order,
    /// and composed again.
    fn nfc(chars: &[char]) -> Result<Self> {
        let mut out = Self::new();
        for &c in chars {
            out.decompose(c)?;
        }
        let mut starter: Option<usize> = None;
        let mut written = 0;
        for read in 0..out.len {
            let c = out.chars[read];
            let class = combining_class(c);
            if let Some(at) = starter {
                // Between the starter and `c` there are marks only, in
                // order: `c` is blocked by the last if its class is not
                // lower.
                let adjacent = written == at + 1;
                let blocked = !adjacent && combining_class(out.chars[written - 1]) >= class;
                if !blocked
                    && (class != 0 || adjacent)
                    && let Some(composed) = compose(out.chars[at], c)
                {
                    out.chars[at] = composed;
                    continue;
                }
            }
            if class == 0 {
                starter = Some(written);
            }
            out.chars[written] = c;
            written += 1;
        }
        out.len = written;
        Ok(out)
    }
}

/// What a lookup takes of the rules of UTS #46 that are choices.
#[derive(Clone, Copy)]
struct Rules {
    /// Whether a label in ASCII is checked for hyphens (CheckHyphens): one
    /// in another script always is.
    hyphens: bool,
    /// Whether `_` may be in a label in ASCII, as it is in the names of
    /// services (`_sip._tcp`), beyond UseSTD3ASCIIRules.
    underscore: bool,
    /// Whether a last dot may end the name (VerifyDnsLength refuses the
    /// empty label after it).
    root: bool,
}

/// The rules for host names.
const HOST: Rules = Rules {
    hyphens: false,
    underscore: true,
    root: true,
};

const ZWNJ: char = '\u{200c}';
const ZWJ: char = '\u{200d}';

/// Whether `label`, mapped and normalised, may be a label: the validity
/// criteria of UTS #46 (section 4.1) but the bidirectional rule, which
/// depends on the other labels.
fn check(label: &[char], rules: Rules) -> bool {
    let (Some(&first), Some(&last)) = (label.first(), label.last()) else {
        return true;
    };
    let ascii = label.iter().all(char::is_ascii);
    let hyphens =
        first == '-' || last == '-' || (label.get(2) == Some(&'-') && label.get(3) == Some(&'-'));
    if hyphens && (rules.hyphens || !ascii) {
        return false;
    }
    if is_mark(first) {
        return false;
    }
    let allowed = |c: char| match c {
        'a'..='z' | '0'..='9' | '-' => true,
        '_' => ascii && rules.underscore,
        c if c.is_ascii() => false,
        c => status(c) == Status::Valid,
    };
    if !label.iter().all(|&c| allowed(c)) {
        return false;
    }
    // The joiners (RFC 5892, appendix A.1 and A.2): after a virama, or
    // for the one that does not join, between characters that join it
    // on either side, with transparent ones between.
    label.iter().enumerate().all(|(at, &c)| {
        if c != ZWNJ && c != ZWJ {
            return true;
        }
        if at > 0 && combining_class(label[at - 1]) == VIRAMA {
            return true;
        }
        let joins = |c: Option<&char>, side: u64| {
            c.is_some_and(|&c| joining(c) == JOIN_DUAL || joining(c) == side)
        };
        let before = label[..at]
            .iter()
            .rev()
            .find(|&&c| joining(c) != JOIN_TRANSPARENT);
        let after = label[at + 1..]
            .iter()
            .find(|&&c| joining(c) != JOIN_TRANSPARENT);
        c == ZWNJ && joins(before, JOIN_LEFT) && joins(after, JOIN_RIGHT)
    })
}

/// Whether `label` has characters written from right to left, which
/// makes the name one the bidirectional rule applies to.
fn right_to_left(label: &[char]) -> bool {
    label.iter().any(|&c| matches!(bidi(c), R | AL | AN))
}

/// The bidirectional rule (RFC 5893, section 2), for a label of a name
/// that has characters written from right to left.
fn bidi_rule(label: &[char]) -> bool {
    let Some(&first) = label.first() else {
        return true;
    };
    let mut classes = label.iter().map(|&c| bidi(c));
    let last = label.iter().rev().map(|&c| bidi(c)).find(|&b| b != NSM);
    match bidi(first) {
        R | AL => {
            let (mut en, mut an) = (false, false);
            classes.all(|class| {
                en |= class == EN;
                an |= class == AN;
                matches!(class, R | AL | AN | EN | ES | CS | ET | ON | BN | NSM)
            }) && matches!(last, Some(R | AL | EN | AN))
                && !(en && an)
        }
        L => {
            classes.all(|class| matches!(class, L | EN | ES | CS | ET | ON | BN | NSM))
                && matches!(last, Some(L | EN))
        }
        _ => false,
    }
}

/// The label of `mapped` characters as it is to be: normalised, decoded
/// from Punycode if it is an A-label, and checked.
fn prepare(mapped: &[char], rules: Rules) -> Result<Chars> {
    let invalid = || -> crate::Error { ErrorKind::InvalidInput.into() };
    let label = Chars::nfc(mapped)?;
    let chars = label.as_slice();
    if chars.len() < PREFIX.len() || chars[..PREFIX.len()] != ['x', 'n', '-', '-'] {
        return if check(chars, rules) {
            Ok(label)
        } else {
            Err(invalid())
        };
    }
    let mut code = [0u8; WORK];
    let rest = &chars[PREFIX.len()..];
    for (byte, &c) in code.iter_mut().zip(rest) {
        *byte = u8::try_from(c)
            .ok()
            .filter(u8::is_ascii)
            .ok_or_else(invalid)?;
    }
    let mut decoded = Chars::new();
    decoded.len = decode(&code[..rest.len()], &mut decoded.chars).ok_or_else(invalid)?;
    let chars = decoded.as_slice();
    // An A-label is of another script, and in NFC already.
    if chars.iter().all(char::is_ascii) || Chars::nfc(chars)?.as_slice() != chars {
        return Err(invalid());
    }
    if !check(chars, rules) {
        return Err(invalid());
    }
    Ok(decoded)
}

/// Calls `f` with each label of `name`, mapped, normalised and checked,
/// and whether it is the last. An empty label is the caller's to judge.
fn each_label(
    name: &str,
    rules: Rules,
    mut f: impl FnMut(&[char], bool) -> Result<()>,
) -> Result<()> {
    let mut mapped = Chars::new();
    for c in name.chars().flat_map(map) {
        // The full stops of other scripts are mapped to `.`.
        if c == '.' {
            f(prepare(mapped.as_slice(), rules)?.as_slice(), false)?;
            mapped.len = 0;
        } else {
            mapped.push(c)?;
        }
    }
    f(prepare(mapped.as_slice(), rules)?.as_slice(), true)
}

/// The processing of UTS #46 (section 4), nontransitional, with the
/// joiners and the bidirectional rule checked: `f` is called with each
/// label, and the bidirectional rule is checked once the labels are all
/// known.
fn process(name: &str, rules: Rules, mut f: impl FnMut(&[char], bool) -> Result<()>) -> Result<()> {
    let mut bidi = false;
    each_label(name, rules, |label, last| {
        bidi |= right_to_left(label);
        f(label, last)
    })?;
    if bidi {
        each_label(name, rules, |label, _| {
            if bidi_rule(label) {
                Ok(())
            } else {
                Err(ErrorKind::InvalidInput.into())
            }
        })?;
    }
    Ok(())
}

/// Converts `name`, a domain name whose labels may be in any script, to
/// the form DNS knows (its A-labels: `bücher.example` is
/// `xn--bcher-kva.example`), writes it to `buf` and returns it. A label
/// in ASCII is left as it is but for its case, so a name in ASCII comes
/// back in small letters.
///
/// This is the `ToASCII` of UTS #46 (Unicode 16.0), as a browser does
/// it for a host: each character is mapped (letters to small letters,
/// compatibility forms such as full width letters, ligatures or circled
/// letters to what they stand for, the full stops of East Asian scripts
/// to dots; some, such as soft hyphens, are taken out), the name is put
/// in Normalization Form C, and each label is checked: its characters
/// must be ones IDNA allows; one in another script than ASCII must not
/// start with a mark, nor with or end with `-`, nor have `-` as its third
/// and fourth characters; joiners must be where RFC 5892 allows them;
/// and if a label has characters written from right to left, every label
/// must follow the bidirectional rule of RFC 5893. A label in another
/// script is then coded with Punycode (RFC 3492) after `xn--`; a label
/// given as `xn--` must decode to one that passes the same checks. The
/// processing is the nontransitional one (`ß` stays `ß`, as IDNA2008
/// has it), and the characters of ASCII are those of a host name
/// (UseSTD3ASCIIRules): letters, digits and `-`, and `_` in a label all
/// in ASCII, which the names of services have. A label in ASCII is not
/// checked for hyphens, which names such as `r3---sn-abc.example` have.
///
/// The result must be a name as [`resolve`](crate::net::resolve) takes
/// them: 63 bytes to a label, 253 in all; one last dot is kept. The
/// characters a name is to show are those [`to_unicode`] gives for it.
///
/// Fails with [`InvalidInput`](ErrorKind::InvalidInput) for a name that
/// cannot be converted, and with
/// [`BufferTooSmall`](ErrorKind::BufferTooSmall) if `buf` is too small:
/// 253 bytes hold any result, and one more its last dot.
pub fn to_ascii<'a>(name: &str, buf: &'a mut [u8]) -> Result<&'a str> {
    to_ascii_with(name, buf, HOST)
}

fn to_ascii_with<'a>(name: &str, buf: &'a mut [u8], rules: Rules) -> Result<&'a str> {
    let mut out = Out { buf, len: 0 };
    let mut count = 0;
    process(name, rules, |label, last| {
        if label.is_empty() {
            // Only the root is empty: after a last dot.
            if !last || count == 0 || !rules.root {
                return Err(ErrorKind::InvalidInput.into());
            }
            return out.push(b".");
        }
        if count > 0 {
            out.push(b".")?;
        }
        count += 1;
        let mut code = [0u8; MAX_LABEL];
        let mut coded = Out {
            buf: &mut code,
            len: 0,
        };
        let fits = if label.iter().all(char::is_ascii) {
            label.iter().try_for_each(|&c| coded.push(&[c as u8]))
        } else {
            coded.push(PREFIX).and_then(|()| encode(label, &mut coded))
        };
        // A label longer than 63 bytes is not one.
        fits.map_err(|_| crate::Error::from(ErrorKind::InvalidInput))?;
        let len = coded.len;
        out.push(&code[..len])
    })?;
    let len = out.len;
    let result = &out.buf[..len];
    if Name::from_text(result).is_none() {
        return Err(ErrorKind::InvalidInput.into());
    }
    core::str::from_utf8(result).map_err(|_| ErrorKind::Other.into())
}

/// Converts the A-labels of `name` (`xn--` and Punycode) to the
/// characters they stand for, writes the name to `buf` and returns it:
/// what to show of a name that came from DNS. A label in ASCII comes back
/// in small letters, and is otherwise left as it is.
///
/// This is the `ToUnicode` of UTS #46, for a name as
/// [`resolve`](crate::net::resolve) takes them: an A-label must decode to
/// a label in Normalization Form C that passes the checks [`to_ascii`]
/// makes, and the bidirectional rule holds for the whole name if it has
/// characters written from right to left. Characters that look like
/// others are not looked for: what to show of a name that mixes scripts
/// is the program's business.
///
/// Fails with [`InvalidInput`](ErrorKind::InvalidInput) when a label
/// that starts with `xn--` is not valid Punycode or does not decode to a
/// label that passes, or when `name` is not a name as
/// [`resolve`](crate::net::resolve) takes them, and with
/// [`BufferTooSmall`](ErrorKind::BufferTooSmall) if `buf` is too small.
pub fn to_unicode<'a>(name: &str, buf: &'a mut [u8]) -> Result<&'a str> {
    if Name::from_text(name.as_bytes()).is_none() {
        return Err(ErrorKind::InvalidInput.into());
    }
    to_unicode_with(name, buf, HOST)
}

fn to_unicode_with<'a>(name: &str, buf: &'a mut [u8], rules: Rules) -> Result<&'a str> {
    let mut out = Out { buf, len: 0 };
    let mut first = true;
    process(name, rules, |label, last| {
        // Only the root is empty, as for `to_ascii`.
        if label.is_empty() && (!last || first) {
            return Err(ErrorKind::InvalidInput.into());
        }
        if !first {
            out.push(b".")?;
        }
        first = false;
        for c in label {
            out.push(c.encode_utf8(&mut [0; 4]).as_bytes())?;
        }
        Ok(())
    })?;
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
                "xn--egbpdaj6bu4bxfgehfvwxn",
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
            let mut decoded = ['\0'; 63];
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
        assert_eq!(unicode("WWW.Example").unwrap(), "www.example");

        // The mapping of UTS #46, and normalisation.
        for (name, code) in [
            // Compatibility forms: a ligature, circled and Roman numerals.
            ("\u{fb01}x.example", "fix.example"),
            ("\u{2460}\u{216b}", "1xii"),
            // Taken out: a soft hyphen.
            ("ab\u{ad}c", "abc"),
            // A letter and a mark that make one.
            ("a\u{301}", "xn--1ca"),
            ("\u{e1}", "xn--1ca"),
            // Hangul, from its jamo.
            ("\u{1112}\u{1161}\u{11ab}", "xn--6q8b"),
            // Nontransitional: `ß` and `ς` stay.
            ("fa\u{df}.de", "xn--fa-hia.de"),
            ("\u{3c3}\u{3bf}\u{3c2}", "xn--0xagb"),
            // Symbols are valid in UTS #46.
            ("\u{2603}.example", "xn--n3h.example"),
            // A joiner where it may be: after a virama.
            ("\u{915}\u{94d}\u{200d}\u{937}", "xn--11b2ezcw70k"),
            // Right to left, with digits of its own.
            ("\u{5d0}\u{5d1}1.example", "xn--1-zhcd.example"),
            // Hyphens in a label in ASCII.
            ("r3---sn-abc.example", "r3---sn-abc.example"),
        ] {
            assert_eq!(ascii(name).as_deref(), Ok(code), "{name:?}");
            let back = unicode(code).unwrap();
            assert_eq!(ascii(&back).as_deref(), Ok(code), "{back:?}");
        }

        for bad in [
            "",
            ".",
            "a..b",
            ".a",
            "a b",
            "-b\u{fc}cher",
            "b\u{fc}cher-",
            // Not valid in IDNA, or not in a host name.
            "a(b)",
            "\u{2474}",
            "\u{e000}",
            "a\u{fffd}",
            // A mark first.
            "\u{301}a",
            // Joiners where they may not be.
            "a\u{200d}b",
            "a\u{200c}b",
            // Right to left: a digit first, and a mix of directions.
            "1\u{5d0}",
            "\u{5d0}a",
            "\u{5d0}.1a",
            // Hyphens in a label in another script.
            "\u{e9}a--b",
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

    /// Unicode's conformance tests (part of `IdnaTestV2.txt`), with every
    /// check of UTS #46 on: the result of `ToASCII` (nontransitional) and
    /// of `ToUnicode`, or that it fails.
    #[test]
    fn conformance() {
        use std::string::String;

        const RULES: Rules = Rules {
            hyphens: true,
            underscore: false,
            root: false,
        };
        /// A column, its escapes undone; `None` for a surrogate, which a
        /// `str` cannot hold.
        fn text(column: &str) -> Option<String> {
            if column == "\"\"" {
                return Some(String::new());
            }
            let mut out = String::new();
            let mut rest = column;
            while let Some(at) = rest.find('\\') {
                out.push_str(&rest[..at]);
                let escape = &rest[at..];
                let (hex, len) = if let Some(braced) = escape.strip_prefix("\\x{") {
                    let end = braced.find('}').unwrap();
                    (&braced[..end], end + 4)
                } else {
                    (&escape[2..6], 6)
                };
                out.push(char::from_u32(u32::from_str_radix(hex, 16).unwrap())?);
                rest = &escape[len..];
            }
            out.push_str(rest);
            Some(out)
        }
        let mut count = 0;
        for line in include_str!("../../../tests/data/idna-test.txt").lines() {
            if line.starts_with('#') || line.trim().is_empty() {
                continue;
            }
            let columns: std::vec::Vec<&str> = line.split(';').map(str::trim).collect();
            let Some(source) = text(columns[0]) else {
                continue;
            };
            let or = |column: &str, default: &str| {
                if column.is_empty() {
                    String::from(default)
                } else {
                    String::from(column)
                }
            };
            let unicode = or(columns[1], columns[0]);
            let unicode_status = or(columns[2], "[]");
            let ascii = or(columns[3], &unicode);
            let ascii_status = or(columns[4], &unicode_status);
            let (Some(unicode), Some(ascii)) = (text(&unicode), text(&ascii)) else {
                continue;
            };

            let mut buf = [0u8; 1024];
            let got = to_ascii_with(&source, &mut buf, RULES).map_err(|e| e.kind());
            if ascii_status == "[]" {
                assert_eq!(got, Ok(&*ascii), "ToASCII {line}");
            } else {
                assert!(got.is_err(), "ToASCII {line}: {got:?}");
            }
            let got = to_unicode_with(&source, &mut buf, RULES).map_err(|e| e.kind());
            if unicode_status == "[]" {
                assert_eq!(got, Ok(&*unicode), "ToUnicode {line}");
            } else {
                assert!(got.is_err(), "ToUnicode {line}: {got:?}");
            }
            count += 1;
        }
        assert!(count > 200, "{count}");
    }
}
