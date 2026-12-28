//! `mem::linux`: the memory of the system as `sysinfo` counts it, and that
//! of the process as `/proc/self/statm` does.

use core::mem::MaybeUninit;

use crate::mem::linux::{ProcessMemory, SystemMemory};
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

pub(crate) fn process_memory() -> Result<ProcessMemory> {
    let path = c"/proc/self/statm";
    // SAFETY: the path is a C string.
    let fd = unsafe { syscall!(OPENAT, AT_FDCWD, path.as_ptr(), O_RDONLY | O_CLOEXEC, 0) }?;
    // SAFETY: the descriptor was just opened.
    let file = unsafe { OwnedHandle::from_raw(fd as i32) };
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

#[cfg(test)]
mod tests {
    use super::parse_statm;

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
