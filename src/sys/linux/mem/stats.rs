//! `mem::linux`: the memory of the system as `sysinfo` counts it and as
//! `/proc/meminfo` does, and that of the process as `/proc/self/statm`
//! does.

use core::mem::MaybeUninit;

use crate::mem::linux::{MemInfo, ProcessMemory, SystemMemory};
use crate::sys::syscall;
use crate::{AsHandle, ErrorKind, OwnedHandle, Result};

const AT_FDCWD: i32 = -100;
const O_RDONLY: usize = 0;
/// The same on every architecture.
const O_CLOEXEC: usize = 0o2000000;

/// `struct sysinfo` (`include/uapi/linux/sysinfo.h`): `long`s, which are
/// the size of a pointer on the six architectures, and a tail that pads
/// the structure to 64 bytes where they are 32 bits wide.
#[repr(C)]
struct SysInfo {
    uptime: isize,
    loads: [usize; 3],
    totalram: usize,
    freeram: usize,
    sharedram: usize,
    bufferram: usize,
    totalswap: usize,
    freeswap: usize,
    procs: u16,
    pad: u16,
    totalhigh: usize,
    freehigh: usize,
    mem_unit: u32,
    _f: [u8; 20 - 2 * size_of::<usize>() - size_of::<u32>()],
}

const _: () = assert!(size_of::<SysInfo>() == if size_of::<usize>() == 8 { 112 } else { 64 });

fn sysinfo() -> Result<SysInfo> {
    let mut info = MaybeUninit::<SysInfo>::zeroed();
    // SAFETY: the kernel fills the structure it is given, which is its own
    // `struct sysinfo` for this architecture.
    unsafe { syscall!(SYSINFO, info.as_mut_ptr()) }?;
    // SAFETY: zeroes are a value of the structure, and the kernel wrote
    // one over them.
    Ok(unsafe { info.assume_init() })
}

pub(crate) fn system_memory() -> Result<SystemMemory> {
    let info = sysinfo()?;
    // The counts are in units of `mem_unit` bytes: 1 where they fit a
    // `long` as bytes, the size of a page otherwise.
    let unit = u64::from(info.mem_unit);
    let bytes = |count: usize| (count as u64).saturating_mul(unit);
    Ok(SystemMemory {
        total: bytes(info.totalram),
        free: bytes(info.freeram),
        shared: bytes(info.sharedram),
        buffers: bytes(info.bufferram),
        swap_total: bytes(info.totalswap),
        swap_free: bytes(info.freeswap),
        high_total: bytes(info.totalhigh),
        high_free: bytes(info.freehigh),
    })
}

pub(crate) fn physical_memory() -> Result<u64> {
    let info = sysinfo()?;
    Ok((info.totalram as u64).saturating_mul(u64::from(info.mem_unit)))
}

/// The numbers of a line of `/proc/self/statm`: seven, separated by a
/// space. `None` for anything else.
fn parse_statm(line: &[u8]) -> Option<[u64; 7]> {
    let mut fields = line
        .strip_suffix(b"\n")
        .unwrap_or(line)
        .split(|&byte| byte == b' ');
    let mut numbers = [0u64; 7];
    for number in &mut numbers {
        let field = fields.next().filter(|field| !field.is_empty())?;
        for &byte in field {
            let digit = byte.checked_sub(b'0').filter(|&digit| digit < 10)?;
            *number = number.checked_mul(10)?.checked_add(u64::from(digit))?;
        }
    }
    Some(numbers)
}

/// Opens a file of procfs to read it.
fn open(path: &core::ffi::CStr) -> Result<OwnedHandle> {
    // SAFETY: the path is a C string.
    let fd = unsafe { syscall!(OPENAT, AT_FDCWD, path.as_ptr(), O_RDONLY | O_CLOEXEC, 0) }?;
    // SAFETY: the descriptor was just opened.
    Ok(unsafe { OwnedHandle::from_raw(fd as i32) })
}

pub(crate) fn process_memory() -> Result<ProcessMemory> {
    let file = open(c"/proc/self/statm")?;
    // Seven numbers of at most twenty digits: the kernel writes the line
    // whole to a buffer that holds it, and a second read finds the end.
    let mut buf = [0u8; 160];
    let mut len = 0;
    while len < buf.len() {
        match crate::sys::io::read(file.as_handle(), &mut buf[len..])? {
            0 => break,
            read => len += read,
        }
    }
    let [size, resident, shared, text, _lib, data, _dirty] =
        parse_statm(&buf[..len]).ok_or(ErrorKind::Other)?;
    // The file counts pages.
    let page = crate::sys::mem::page_size() as u64;
    let bytes = |pages: u64| pages.saturating_mul(page);
    Ok(ProcessMemory {
        virtual_size: bytes(size),
        resident: bytes(resident),
        shared: bytes(shared),
        text: bytes(text),
        data: bytes(data),
    })
}

/// The lines of `/proc/meminfo` that are read, as they come.
#[derive(Default)]
struct MemInfoLines {
    total: Option<u64>,
    free: Option<u64>,
    available: Option<u64>,
    buffers: Option<u64>,
    cached: Option<u64>,
    swap_total: Option<u64>,
    swap_free: Option<u64>,
}

impl MemInfoLines {
    /// Takes one line, without its end: `Name:` and spaces, a number,
    /// and ` kB`. A line of another name is skipped whatever it holds;
    /// `None` for a line of a name that is read and is not that.
    fn line(&mut self, line: &[u8]) -> Option<()> {
        let Some(colon) = line.iter().position(|&byte| byte == b':') else {
            return Some(());
        };
        let slot = match &line[..colon] {
            b"MemTotal" => &mut self.total,
            b"MemFree" => &mut self.free,
            b"MemAvailable" => &mut self.available,
            b"Buffers" => &mut self.buffers,
            b"Cached" => &mut self.cached,
            b"SwapTotal" => &mut self.swap_total,
            b"SwapFree" => &mut self.swap_free,
            _ => return Some(()),
        };
        let value = line[colon + 1..].trim_ascii_start();
        let digits = value
            .strip_suffix(b" kB")
            .filter(|digits| !digits.is_empty())?;
        let mut kib = 0u64;
        for &byte in digits {
            let digit = byte.checked_sub(b'0').filter(|&digit| digit < 10)?;
            kib = kib.checked_mul(10)?.checked_add(u64::from(digit))?;
        }
        *slot = Some(kib.saturating_mul(1024));
        Some(())
    }

    /// Takes the whole lines `text` starts with, and tells how many
    /// bytes they are.
    fn lines(&mut self, text: &[u8]) -> Option<usize> {
        let mut done = 0;
        while let Some(end) = text[done..].iter().position(|&byte| byte == b'\n') {
            self.line(&text[done..done + end])?;
            done += end + 1;
        }
        Some(done)
    }

    /// The answer, once the file is read: `None` when a line every
    /// kernel writes was not there.
    fn finish(self) -> Option<MemInfo> {
        Some(MemInfo {
            total: self.total?,
            free: self.free?,
            available: self.available,
            buffers: self.buffers?,
            cached: self.cached?,
            swap_total: self.swap_total?,
            swap_free: self.swap_free?,
        })
    }
}

pub(crate) fn meminfo() -> Result<MemInfo> {
    let file = open(c"/proc/meminfo")?;
    // The file is some fifty lines of twenty-eight bytes, which change
    // with the kernel: it is read a buffer at a time, the kernel handing
    // out one text over the reads of one descriptor, and what follows the
    // last whole line of a buffer is kept for the next.
    let mut buf = [0u8; 4096];
    let mut len = 0;
    let mut lines = MemInfoLines::default();
    loop {
        // A line that fills the buffer is not one of this file.
        let room = buf.get_mut(len..).filter(|room| !room.is_empty());
        let read = crate::sys::io::read(file.as_handle(), room.ok_or(ErrorKind::Other)?)?;
        if read == 0 {
            break;
        }
        len += read;
        let done = lines.lines(&buf[..len]).ok_or(ErrorKind::Other)?;
        buf.copy_within(done..len, 0);
        len -= done;
    }
    // The kernel ends its last line; one that is not ended is taken too.
    lines.line(&buf[..len]).ok_or(ErrorKind::Other)?;
    lines.finish().ok_or_else(|| ErrorKind::Other.into())
}

#[cfg(test)]
mod tests {
    use super::{MemInfoLines, parse_statm};
    use crate::mem::linux::MemInfo;

    /// What `meminfo` does with a file, read `step` bytes at a time.
    fn parse_meminfo(text: &[u8], step: usize) -> Option<MemInfo> {
        let mut lines = MemInfoLines::default();
        let mut held = [0u8; 512];
        let mut len = 0;
        for chunk in text.chunks(step) {
            held.get_mut(len..len + chunk.len())?.copy_from_slice(chunk);
            len += chunk.len();
            let done = lines.lines(&held[..len])?;
            held.copy_within(done..len, 0);
            len -= done;
        }
        lines.line(&held[..len])?;
        lines.finish()
    }

    #[test]
    fn meminfo() {
        // The head of the file of a Linux 6.x, and lines further down.
        let text = b"MemTotal:       32734012 kB\n\
            MemFree:         1203456 kB\n\
            MemAvailable:   20480000 kB\n\
            Buffers:          512000 kB\n\
            Cached:         18000000 kB\n\
            SwapCached:          128 kB\n\
            Active:          9000000 kB\n\
            SwapTotal:       8388604 kB\n\
            SwapFree:        8388000 kB\n\
            Zswap:                 0 kB\n\
            HugePages_Total:       0\n\
            Hugepagesize:       2048 kB\n";
        let expected = MemInfo {
            total: 32_734_012 << 10,
            free: 1_203_456 << 10,
            available: Some(20_480_000 << 10),
            buffers: 512_000 << 10,
            cached: 18_000_000 << 10,
            swap_total: 8_388_604 << 10,
            swap_free: 8_388_000 << 10,
        };
        // Whole, and cut anywhere by the reads.
        for step in [1, 7, 28, 29, 64, text.len()] {
            assert_eq!(parse_meminfo(text, step), Some(expected), "{step}");
        }

        // Before Linux 3.14 there is no MemAvailable; a last line that
        // is not ended is read, and a name is matched whole.
        let old = b"MemTotal: 4 kB\nMemFree: 3 kB\nBuffers: 1 kB\nCached: 2 kB\n\
            SwapCached: 9 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB";
        let memory = parse_meminfo(old, 64).unwrap();
        assert_eq!(memory.available, None);
        assert_eq!((memory.total, memory.free), (4096, 3072));
        assert_eq!((memory.buffers, memory.cached), (1024, 2048));
        assert_eq!((memory.swap_total, memory.swap_free), (0, 0));

        // A line that is missing; one that is read and is no amount: no
        // number, no unit, a number that is none or does not fit.
        let line = |line: &[u8]| MemInfoLines::default().line(line);
        assert_eq!(parse_meminfo(b"", 64), None);
        assert_eq!(parse_meminfo(b"MemTotal: 4 kB\nMemFree: 3 kB\n", 64), None);
        assert_eq!(line(b"MemTotal:"), None);
        assert_eq!(line(b"MemTotal:  kB"), None);
        assert_eq!(line(b"MemTotal: 4"), None);
        assert_eq!(line(b"MemTotal: 4 MB"), None);
        assert_eq!(line(b"MemTotal: -4 kB"), None);
        assert_eq!(line(b"MemTotal: 4x kB"), None);
        assert_eq!(line(b"MemTotal: 18446744073709551616 kB"), None);
        // An amount too large for bytes is the largest there is.
        let mut lines = MemInfoLines::default();
        assert_eq!(lines.line(b"MemTotal: 18446744073709551615 kB"), Some(()));
        assert_eq!(lines.total, Some(u64::MAX));
        // What is not read may be anything.
        assert_eq!(line(b"HugePages_Total:       0"), Some(()));
        assert_eq!(line(b"Whatever: x y z"), Some(()));
        assert_eq!(line(b"no colon"), Some(()));
        assert_eq!(line(b""), Some(()));
    }

    #[test]
    fn statm() {
        assert_eq!(
            parse_statm(b"2084 257 233 6 0 113 0\n"),
            Some([2084, 257, 233, 6, 0, 113, 0])
        );
        assert_eq!(
            parse_statm(b"1 2 3 4 5 6 18446744073709551615"),
            Some([1, 2, 3, 4, 5, 6, u64::MAX])
        );
        // Too few numbers, a number that is none, one that does not fit.
        assert_eq!(parse_statm(b""), None);
        assert_eq!(parse_statm(b"1 2 3 4 5 6\n"), None);
        assert_eq!(parse_statm(b"1 2  3 4 5 6 7\n"), None);
        assert_eq!(parse_statm(b"1 2 x 4 5 6 7\n"), None);
        assert_eq!(parse_statm(b"1 2 3 4 5 6 18446744073709551616\n"), None);
    }
}
