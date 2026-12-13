//! Streaming readers for the local passwd and group formats.

use super::{Group, Key, User};
use crate::fs::{self, OpenOptions};
use crate::{ErrorKind, OwnedHandle, Result, io};

/// A cursor over local users. Each cursor has its own open file and
/// read buffer. Blank lines, comments, malformed records and NIS
/// directives are skipped.
#[derive(Debug)]
pub struct Users(Reader);

impl Users {
    /// Opens `/etc/passwd` at the beginning.
    pub fn open() -> Result<Self> {
        fs::open("/etc/passwd", &OpenOptions::new().read(true)).map(Self::from_handle)
    }

    /// Reads passwd records from the current position of `file`.
    pub fn from_handle(file: OwnedHandle) -> Self {
        Self(Reader::new(file))
    }

    /// Returns the next entry, or `None` at EOF. The name, GECOS, home
    /// and shell share `buf`. A record that does not fit is consumed and
    /// gives [`ErrorKind::BufferTooSmall`].
    pub fn next<'a>(&mut self, buf: &'a mut [u8]) -> Result<Option<User<'a>>> {
        self.0.user(None, buf)
    }
}

/// A cursor over local groups. It skips the same kinds of lines as [`Users`].
#[derive(Debug)]
pub struct Groups(Reader);

impl Groups {
    /// Opens `/etc/group` at the beginning.
    pub fn open() -> Result<Self> {
        fs::open("/etc/group", &OpenOptions::new().read(true)).map(Self::from_handle)
    }

    /// Reads group records from the current position of `file`.
    pub fn from_handle(file: OwnedHandle) -> Self {
        Self(Reader::new(file))
    }

    /// Returns the next entry, or `None` at EOF. The group and member
    /// names share `buf`. A record that does not fit is consumed and
    /// gives [`ErrorKind::BufferTooSmall`].
    pub fn next<'a>(&mut self, buf: &'a mut [u8]) -> Result<Option<Group<'a>>> {
        self.0.group(None, buf)
    }
}

#[cfg(not(target_os = "macos"))]
pub(super) fn user<'a>(key: Key<'_>, buf: &'a mut [u8]) -> Result<User<'a>> {
    Users::open()?
        .0
        .user(Some(key), buf)?
        .ok_or(ErrorKind::NotFound.into())
}

#[cfg(not(target_os = "macos"))]
pub(super) fn group<'a>(key: Key<'_>, buf: &'a mut [u8]) -> Result<Group<'a>> {
    Groups::open()?
        .0
        .group(Some(key), buf)?
        .ok_or(ErrorKind::NotFound.into())
}

#[cfg(not(target_os = "macos"))]
pub(super) fn groups_for(name: &[u8], primary: u32, ids: &mut [u32]) -> Result<usize> {
    Groups::open()?.0.memberships(name, primary, ids)
}

struct Reader {
    file: OwnedHandle,
    bytes: [u8; 1024],
    pos: usize,
    len: usize,
}

impl core::fmt::Debug for Reader {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Reader")
            .field("file", &self.file)
            .finish_non_exhaustive()
    }
}

impl Reader {
    fn new(file: OwnedHandle) -> Self {
        Self {
            file,
            bytes: [0; 1024],
            pos: 0,
            len: 0,
        }
    }

    fn byte(&mut self) -> Result<Option<u8>> {
        if self.pos == self.len {
            self.len = loop {
                match io::read(&self.file, &mut self.bytes) {
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    result => break result?,
                }
            };
            self.pos = 0;
            if self.len == 0 {
                return Ok(None);
            }
        }
        let b = self.bytes[self.pos];
        self.pos += 1;
        Ok(Some(b))
    }

    // Consume a whole line, even if it spans several reads, accepting
    // LF, CRLF and a missing final line feed.
    fn line(&mut self, mut push: impl FnMut(u8)) -> Result<bool> {
        let mut any = false;
        let mut cr = false;
        while let Some(b) = self.byte()? {
            if b == b'\n' {
                return Ok(true);
            }
            any = true;
            if cr {
                push(b'\r');
            }
            cr = b == b'\r';
            if !cr {
                push(b);
            }
        }
        Ok(any)
    }

    fn user<'a>(&mut self, key: Option<Key<'_>>, buf: &'a mut [u8]) -> Result<Option<User<'a>>> {
        loop {
            let mut row = Row::new(key);
            let mut gid = Id::default();
            let (mut gecos_end, mut home_end) = (0, 0);
            if !self.line(|b| {
                let col = row.column;
                if row.push(b) {
                    match col {
                        0 | 4..=6 => row.copy(buf, b),
                        3 => gid.push(b),
                        _ => {}
                    }
                } else if b == b':' {
                    match col {
                        4 => gecos_end = row.size,
                        5 => home_end = row.size,
                        _ => {}
                    }
                }
            })? {
                return Ok(None);
            }
            if let Some(uid) = row.matching_id(6)
                && let Some(gid) = gid.value()
            {
                let text = buf.get(..row.size).ok_or(ErrorKind::BufferTooSmall)?;
                return Ok(Some(User {
                    name: &text[..row.name_len],
                    uid,
                    gid,
                    gecos: &text[row.name_len..gecos_end],
                    home: &text[gecos_end..home_end],
                    shell: &text[home_end..],
                }));
            }
        }
    }

    fn group<'a>(&mut self, key: Option<Key<'_>>, buf: &'a mut [u8]) -> Result<Option<Group<'a>>> {
        loop {
            let mut row = Row::new(key);
            if !self.line(|b| {
                if row.push(b) {
                    match row.column {
                        0 => row.copy(buf, b),
                        3 => row.copy(buf, if b == b',' { 0 } else { b }),
                        _ => {}
                    }
                }
            })? {
                return Ok(None);
            }
            if let Some(gid) = row.matching_id(3) {
                let text = buf.get(..row.size).ok_or(ErrorKind::BufferTooSmall)?;
                let (name, names) = text.split_at(row.name_len);
                return Ok(Some(Group { name, gid, names }));
            }
        }
    }

    // Compare each member in the stream so even a very large group
    // needs no scratch space beyond the output identifiers.
    #[cfg(not(target_os = "macos"))]
    fn memberships(&mut self, name: &[u8], primary: u32, ids: &mut [u32]) -> Result<usize> {
        ids[0] = primary;
        let mut count = 1;
        loop {
            let mut row = Row::new(None);
            let mut member = Some(0usize);
            let mut found = false;
            if !self.line(|b| {
                if row.push(b) && row.column == 3 {
                    if b == b',' {
                        found |= member == Some(name.len());
                        member = Some(0);
                    } else {
                        member = member.filter(|&n| name.get(n) == Some(&b)).map(|n| n + 1);
                    }
                }
            })? {
                return Ok(count);
            }
            if let Some(gid) = row.matching_id(3)
                && (found || member == Some(name.len()))
                && !ids[..count].contains(&gid)
            {
                *ids.get_mut(count).ok_or(ErrorKind::BufferTooSmall)? = gid;
                count += 1;
            }
        }
    }
}

#[derive(Default)]
struct Id {
    number: u32,
    present: bool,
    invalid: bool,
    #[cfg(target_os = "macos")]
    negative: bool,
}

impl Id {
    fn push(&mut self, b: u8) {
        // Darwin's local files use signed decimals for some system
        // accounts (e.g. -2 for nobody), even though uid_t is unsigned.
        #[cfg(target_os = "macos")]
        if b == b'-' && !self.present && !self.negative {
            self.negative = true;
            return;
        }
        let digit = b.wrapping_sub(b'0');
        if digit < 10
            && let Some(n) = self
                .number
                .checked_mul(10)
                .and_then(|n| n.checked_add(u32::from(digit)))
        {
            self.number = n;
            self.present = true;
        } else {
            self.invalid = true;
        }
    }

    fn value(&self) -> Option<u32> {
        if !self.present || self.invalid {
            return None;
        }
        #[cfg(target_os = "macos")]
        if self.negative {
            return (self.number <= i32::MIN.unsigned_abs()).then_some(self.number.wrapping_neg());
        }
        Some(self.number)
    }
}

/// Common fields of both formats. Match names and IDs independently of
/// the output buffer, so an unrelated long entry never blocks a lookup.
struct Row<'a> {
    key: Option<Key<'a>>,
    column: usize,
    name_len: usize,
    id: Id,
    skip: bool,
    size: usize,
}

impl<'a> Row<'a> {
    fn new(key: Option<Key<'a>>) -> Self {
        Self {
            key,
            column: 0,
            name_len: 0,
            id: Id::default(),
            skip: false,
            size: 0,
        }
    }

    fn push(&mut self, b: u8) -> bool {
        if self.skip {
            return false;
        }
        if b == b':' {
            self.column = self.column.saturating_add(1);
            return false;
        }
        if b == 0 || b == b'\r' {
            self.skip = true;
            return false;
        }
        match self.column {
            0 => {
                if self.name_len == 0 && matches!(b, b'#' | b'+' | b'-' | b' ' | b'\t') {
                    self.skip = true;
                }
                if let Some(Key::Name(name)) = self.key
                    && name.get(self.name_len) != Some(&b)
                {
                    self.skip = true;
                }
                self.name_len = self.name_len.saturating_add(1);
            }
            // Column 1 is never copied into the caller's buffer.
            1 => return false,
            2 => self.id.push(b),
            _ => {}
        }
        !self.skip
    }

    fn matching_id(&self, last: usize) -> Option<u32> {
        if self.skip || self.column != last || self.name_len == 0 {
            return None;
        }
        let id = self.id.value()?;
        match self.key {
            Some(Key::Name(name)) if self.name_len != name.len() => None,
            Some(Key::Id(expected)) if id != expected => None,
            _ => Some(id),
        }
    }

    fn copy(&mut self, buf: &mut [u8], b: u8) {
        if let Some(out) = buf.get_mut(self.size) {
            *out = b;
        }
        self.size = self.size.saturating_add(1);
    }
}

#[cfg(all(test, not(target_os = "macos")))]
mod tests {
    use super::*;

    fn reader(records: &[u8]) -> Reader {
        let (read, write) = io::pipe().unwrap();
        assert_eq!(io::write(&write, records).unwrap(), records.len());
        Reader::new(read)
    }

    #[test]
    fn memberships_require_full_names_and_remove_repeated_ids() {
        let groups = b"a::1:ann\nb::2:anna,an\nc::3:anne,ann,bob\nd::3:ann\ne::5:other,ann";
        let mut ids = [0; 3];
        assert_eq!(reader(groups).memberships(b"ann", 1, &mut ids).unwrap(), 3);
        assert_eq!(ids, [1, 3, 5]);
        assert_eq!(
            reader(groups)
                .memberships(b"ann", 1, &mut ids[..2])
                .unwrap_err()
                .kind(),
            ErrorKind::BufferTooSmall
        );
    }

    #[test]
    fn lookup_ignores_unrelated_long_entries_and_prefixes() {
        let users = b"another::10:12:verbose field::\nan::5:4:::\nann::6:7:::";
        let mut buf = [0; 3];
        for key in [Key::Name(b"ann"), Key::Id(6)] {
            let user = reader(users).user(Some(key), &mut buf).unwrap().unwrap();
            assert_eq!(user.name, b"ann");
            assert_eq!(user.uid, 6);
        }
    }
}
