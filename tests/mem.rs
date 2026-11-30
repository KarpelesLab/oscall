//! Memory: page sizes, mappings, protection, reservations.

mod common;

use std::fs::{File, OpenOptions};
use std::path::Path;

use oscall::mem::{self, Advice, Mapping, Protection, Sharing};
use oscall::{BorrowedHandle, ErrorKind};

/// WebAssembly cannot map memory: there, every test checks that the
/// functions it is about say so, and stops.
const SUPPORTED: bool = !cfg!(target_family = "wasm");

const RW: Protection = Protection::READ_WRITE;

/// The bytes of a mapping, copied out.
fn bytes(ptr: *const u8, len: usize) -> Vec<u8> {
    // SAFETY: the tests only call this on readable mappings of that length
    // that nothing modifies meanwhile.
    unsafe { std::slice::from_raw_parts(ptr, len) }.to_vec()
}

/// Content that differs from page to page and from zero.
fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8 + 1).collect()
}

/// Creates a file holding `content`, open for reading and writing.
fn file_with(path: &Path, content: &[u8]) -> File {
    std::fs::write(path, content).unwrap();
    OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap()
}

#[test]
fn sizes() {
    let page = mem::page_size();
    let granularity = mem::allocation_granularity();
    assert!(page.is_power_of_two());
    assert!(page >= 4096);
    assert!(granularity.is_power_of_two());
    assert!(granularity.is_multiple_of(page));
    // Asked twice, the same answer.
    assert_eq!(mem::page_size(), page);
    assert_eq!(mem::allocation_granularity(), granularity);

    if cfg!(any(windows, target_family = "wasm")) {
        assert_eq!(granularity, 65536);
    } else {
        assert_eq!(granularity, page);
    }
    if cfg!(target_family = "wasm") {
        assert_eq!(page, 65536);
    }
    if cfg!(any(target_arch = "x86", target_arch = "x86_64")) {
        assert_eq!(page, 4096);
    }
}

#[test]
fn anonymous() {
    // A null length is refused the same way everywhere.
    let err = mem::map_anonymous(0, RW).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput);

    let page = mem::page_size();
    let len = 3 * page;
    if !SUPPORTED {
        let err = mem::map_anonymous(len, RW).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Unsupported);
        let ptr = std::ptr::null_mut();
        // SAFETY: nothing is unmapped on this platform.
        let err = unsafe { mem::unmap(ptr, len) }.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Unsupported);
        return;
    }

    let ptr = mem::map_anonymous(len, RW).unwrap();
    assert!(!ptr.is_null());
    assert!(ptr.addr().is_multiple_of(mem::allocation_granularity()));
    assert!(bytes(ptr, len).iter().all(|&b| b == 0));
    let content = pattern(len);
    // SAFETY: the mapping is `len` writable bytes that only this test knows.
    unsafe { ptr.copy_from_nonoverlapping(content.as_ptr(), len) };
    assert_eq!(bytes(ptr, len), content);

    // A second mapping is elsewhere, and its own.
    let other = mem::map_anonymous(len, RW).unwrap();
    assert_ne!(other, ptr);
    assert!(bytes(other, len).iter().all(|&b| b == 0));

    // SAFETY: both are whole mappings made above, not used afterwards.
    unsafe {
        // What is not a range is refused before the system is asked.
        let err = mem::unmap(ptr, 0).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        let err = mem::unmap(ptr.wrapping_add(1), len).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert_eq!(bytes(ptr, len), content);

        mem::unmap(ptr, len).unwrap();
        mem::unmap(other, len).unwrap();
    }

    // A length that is not a whole number of pages extends to the next one.
    let ptr = mem::map_anonymous(page + 1, RW).unwrap();
    // SAFETY: the mapping is two writable pages.
    unsafe {
        ptr.add(2 * page - 1).write(9);
        assert_eq!(ptr.add(2 * page - 1).read(), 9);
        mem::unmap(ptr, page + 1).unwrap();
    }
}

#[test]
fn protection() {
    let page = mem::page_size();
    let len = 2 * page;
    if !SUPPORTED {
        let ptr = std::ptr::null_mut();
        // SAFETY: nothing is done on this platform.
        let err = unsafe { mem::protect(ptr, len, Protection::READ) }.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Unsupported);
        return;
    }

    let ptr = mem::map_anonymous(len, RW).unwrap();
    let content = pattern(len);
    // SAFETY: the mapping is `len` bytes that only this test knows, and is
    // only accessed in the ways its protection allows at that point.
    unsafe {
        ptr.copy_from_nonoverlapping(content.as_ptr(), len);

        mem::protect(ptr, len, Protection::READ).unwrap();
        assert_eq!(bytes(ptr, len), content);

        // One page of the two, then none: the contents survive.
        mem::protect(ptr.add(page), page, Protection::NONE).unwrap();
        assert_eq!(bytes(ptr, page), content[..page]);
        mem::protect(ptr, len, Protection::NONE).unwrap();

        mem::protect(ptr, len, RW).unwrap();
        assert_eq!(bytes(ptr, len), content);
        ptr.write(0xAA);
        assert_eq!(ptr.read(), 0xAA);

        // Executable pages can be read, when reading is asked for.
        mem::protect(ptr, len, Protection::READ_EXECUTE).unwrap();
        assert_eq!(bytes(ptr.add(1), len - 1), content[1..]);

        // The length is rounded up to the page: one byte is one page.
        mem::protect(ptr, 1, RW).unwrap();
        ptr.add(page - 1).write(0xBB);
        assert_eq!(ptr.add(page - 1).read(), 0xBB);

        let err = mem::protect(ptr, 0, RW).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        let err = mem::protect(ptr.add(1), page, RW).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);

        mem::unmap(ptr, len).unwrap();
    }

    // A mapping can be made with any protection.
    for protection in [
        Protection::NONE,
        Protection::READ,
        Protection::WRITE,
        Protection::READ_EXECUTE,
    ] {
        let ptr = mem::map_anonymous(len, protection).unwrap();
        if protection.contains(Protection::READ) {
            assert!(bytes(ptr, len).iter().all(|&b| b == 0));
        }
        // SAFETY: a whole mapping made above, not used afterwards.
        unsafe { mem::unmap(ptr, len) }.unwrap();
    }
}

#[test]
fn flags() {
    assert!(Protection::NONE.is_empty());
    assert_eq!(Protection::NONE, Protection::empty());
    assert_eq!(Protection::READ | Protection::WRITE, RW);
    assert_eq!(
        Protection::READ | Protection::EXECUTE,
        Protection::READ_EXECUTE
    );
    assert!(RW.contains(Protection::WRITE));
    assert!(!RW.contains(Protection::EXECUTE));
    assert_eq!(format!("{:?}", Protection::READ), "Protection(READ)");
}

#[test]
fn file_shared() {
    let dir = common::tmp_dir("mem-file-shared");
    let path = dir.join("file");
    let granularity = mem::allocation_granularity();
    // Two units of offset and a partial page.
    let len = 2 * granularity + 100;
    let content = pattern(len);
    let file = file_with(&path, &content);
    let handle = common::handle_of(&file);

    // Refused before the system is asked, on every platform.
    let err = mem::map_file(&handle, 0, 0, RW, Sharing::Shared).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
    let err = mem::map_file(&handle, 1, 100, RW, Sharing::Shared).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
    if granularity > 4096 {
        let err = mem::map_file(&handle, 4096, 100, RW, Sharing::Shared).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
    }

    if !SUPPORTED {
        let err = mem::map_file(&handle, 0, len, RW, Sharing::Shared).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Unsupported);
        let ptr = std::ptr::null();
        let err = mem::flush(ptr, len, &handle).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Unsupported);
        return;
    }

    // The mapping is the file.
    let ptr = mem::map_file(&handle, 0, len, RW, Sharing::Shared).unwrap();
    assert!(ptr.addr().is_multiple_of(granularity));
    assert_eq!(bytes(ptr, len), std::fs::read(&path).unwrap());

    // A part of it, from an offset, read-only.
    let tail = len - granularity;
    let part = mem::map_file(
        &handle,
        granularity as u64,
        tail,
        Protection::READ,
        Sharing::Shared,
    )
    .unwrap();
    assert_eq!(bytes(part, tail), content[granularity..]);

    // Writing to the mapping writes to the file, and to its other mappings.
    let mut expected = content.clone();
    for at in [0, granularity + 5, len - 1] {
        expected[at] = 0;
        // SAFETY: inside the writable mapping.
        unsafe { ptr.add(at).write(0) };
    }
    assert_eq!(bytes(part, tail), expected[granularity..]);
    mem::flush(ptr, len, &handle).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), expected);

    // A range of pages can be flushed, but not what is not a range.
    mem::flush(ptr, 1, &handle).unwrap();
    let err = mem::flush(ptr, 0, &handle).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
    let err = mem::flush(ptr.wrapping_add(1), 1, &handle).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput);

    // What the file is written with shows in the mapping.
    {
        use std::io::{Seek, SeekFrom, Write};
        let mut writer = &file;
        writer.seek(SeekFrom::Start(3)).unwrap();
        writer.write_all(&[0xEE]).unwrap();
        expected[3] = 0xEE;
    }
    assert_eq!(bytes(ptr, len), expected);

    // The protection can be lowered, and raised back to what it was.
    // SAFETY: the mapping is only this test's, and accessed as allowed.
    unsafe {
        mem::protect(ptr, len, Protection::READ).unwrap();
        assert_eq!(bytes(ptr, len), expected);
        mem::protect(ptr, len, RW).unwrap();
        ptr.write(0x55);
        expected[0] = 0x55;
    }

    // The mappings outlive the handle they were made from.
    drop(file);
    assert_eq!(bytes(ptr, len), expected);
    assert_eq!(bytes(part, tail), expected[granularity..]);

    // SAFETY: whole mappings made above, not used afterwards.
    unsafe {
        mem::unmap(part, tail).unwrap();
        mem::unmap(ptr, len).unwrap();
    }
    assert_eq!(std::fs::read(&path).unwrap(), expected);
}

#[test]
fn file_private() {
    let dir = common::tmp_dir("mem-file-private");
    let path = dir.join("file");
    let len = mem::page_size() + 10;
    let content = pattern(len);
    std::fs::write(&path, &content).unwrap();
    // Reading is all a private mapping needs of the file.
    let file = File::open(&path).unwrap();
    let handle = common::handle_of(&file);

    if !SUPPORTED {
        let err = mem::map_file(&handle, 0, len, RW, Sharing::Private).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Unsupported);
        return;
    }

    let private = mem::map_file(&handle, 0, len, RW, Sharing::Private).unwrap();
    let shared = mem::map_file(&handle, 0, len, Protection::READ, Sharing::Shared).unwrap();
    assert_eq!(bytes(private, len), content);
    assert_eq!(bytes(shared, len), content);

    // Changes stay in the private mapping.
    let mut changed = content.clone();
    for at in [0, len - 1] {
        changed[at] = 0;
        // SAFETY: inside the writable mapping.
        unsafe { private.add(at).write(0) };
    }
    assert_eq!(bytes(private, len), changed);
    assert_eq!(bytes(shared, len), content);
    assert_eq!(std::fs::read(&path).unwrap(), content);

    // A private mapping made read-only can be made writable, and is still
    // private then.
    let late = mem::map_file(&handle, 0, len, Protection::READ, Sharing::Private).unwrap();
    assert_eq!(bytes(late, len), content);
    // SAFETY: the mapping is only this test's, and accessed as allowed.
    unsafe {
        mem::protect(late, len, RW).unwrap();
        late.add(1).write(0);
        assert_eq!(late.add(1).read(), 0);
        mem::protect(late, len, Protection::READ).unwrap();
        assert_eq!(late.add(1).read(), 0);
    }
    assert_eq!(bytes(shared, len), content);
    assert_eq!(bytes(private, len), changed);

    // The same goes for pages that are already private copies.
    // SAFETY: as above.
    unsafe {
        mem::protect(private, len, Protection::READ).unwrap();
        assert_eq!(bytes(private, len), changed);
        mem::protect(private, len, RW).unwrap();
        private.add(2).write(0);
        changed[2] = 0;
    }
    assert_eq!(bytes(private, len), changed);
    assert_eq!(bytes(shared, len), content);

    // A shared mapping cannot be given more than the file was opened for.
    let err = mem::map_file(&handle, 0, len, RW, Sharing::Shared).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::PermissionDenied);

    // SAFETY: whole mappings made above, not used afterwards.
    unsafe {
        mem::unmap(late, len).unwrap();
        mem::unmap(private, len).unwrap();
        mem::unmap(shared, len).unwrap();
    }
    assert_eq!(std::fs::read(&path).unwrap(), content);
}

#[test]
fn bad_handle() {
    let len = mem::page_size();
    // SAFETY: the handle is not used: -1 is never an open one.
    let handle = unsafe { BorrowedHandle::borrow_raw(-1isize as oscall::RawHandle) };
    for sharing in [Sharing::Shared, Sharing::Private] {
        let err = mem::map_file(&handle, 0, len, Protection::READ, sharing).unwrap_err();
        if SUPPORTED {
            assert_eq!(err.kind(), ErrorKind::BadHandle);
        } else {
            assert_eq!(err.kind(), ErrorKind::Unsupported);
        }
        let other = Mapping::file(&handle, 0, len, Protection::READ, sharing).unwrap_err();
        assert_eq!(other, err);
    }
}

#[test]
fn reserve_commit() {
    let err = mem::reserve(0).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput);

    let page = mem::page_size();
    // Far more than is committed: 64 MiB of address space.
    let len = 64 << 20;
    if !SUPPORTED {
        let err = mem::reserve(len).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Unsupported);
        let ptr = std::ptr::null_mut();
        // SAFETY: nothing is done on this platform.
        unsafe {
            let err = mem::commit(ptr, page, RW).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::Unsupported);
            let err = mem::decommit(ptr, page).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::Unsupported);
        }
        return;
    }

    let base = mem::reserve(len).unwrap();
    assert!(!base.is_null());
    assert!(base.addr().is_multiple_of(mem::allocation_granularity()));

    // SAFETY: the reservation is only this test's; only committed pages are
    // accessed, as their protection allows.
    unsafe {
        // Three pages in the middle, and the last one.
        let middle = base.add(5 * page);
        mem::commit(middle, 3 * page, RW).unwrap();
        let last = base.add(len - page);
        mem::commit(last, page, RW).unwrap();
        assert!(bytes(middle, 3 * page).iter().all(|&b| b == 0));
        assert!(bytes(last, page).iter().all(|&b| b == 0));
        let content = pattern(3 * page);
        middle.copy_from_nonoverlapping(content.as_ptr(), 3 * page);
        last.write(1);

        // Committing again keeps the contents and sets the protection.
        mem::commit(middle, 3 * page, Protection::READ).unwrap();
        assert_eq!(bytes(middle, 3 * page), content);
        mem::commit(middle, 3 * page, RW).unwrap();
        assert_eq!(bytes(middle, 3 * page), content);

        // A committed page is memory like any other.
        mem::protect(middle, page, Protection::READ).unwrap();
        assert_eq!(bytes(middle, page), content[..page]);
        mem::protect(middle, page, RW).unwrap();

        // Decommitting one page loses that page only.
        mem::decommit(middle.add(page), page).unwrap();
        assert_eq!(bytes(middle, page), content[..page]);
        assert_eq!(bytes(middle.add(2 * page), page), content[2 * page..]);
        mem::commit(middle.add(page), page, RW).unwrap();
        assert!(bytes(middle.add(page), page).iter().all(|&b| b == 0));
        assert_eq!(bytes(middle, page), content[..page]);
        assert_eq!(bytes(middle.add(2 * page), page), content[2 * page..]);

        // Decommitting what is not committed changes nothing.
        mem::decommit(base, 2 * page).unwrap();
        assert_eq!(last.read(), 1);

        let err = mem::commit(middle, 0, RW).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        let err = mem::commit(middle.add(1), page, RW).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        let err = mem::decommit(middle, 0).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        let err = mem::decommit(middle.add(1), page).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);

        // The whole reservation goes at once, committed or not.
        mem::unmap(base, len).unwrap();
    }

    // Anonymous memory can be decommitted and committed too.
    let ptr = mem::map_anonymous(2 * page, RW).unwrap();
    // SAFETY: as above.
    unsafe {
        ptr.write(1);
        ptr.add(page).write(2);
        mem::decommit(ptr, page).unwrap();
        mem::commit(ptr, page, RW).unwrap();
        assert_eq!(ptr.read(), 0);
        assert_eq!(ptr.add(page).read(), 2);
        mem::unmap(ptr, 2 * page).unwrap();
    }
}

#[test]
fn advice() {
    let page = mem::page_size();
    let len = 4 * page;
    if !SUPPORTED {
        let ptr = std::ptr::null_mut();
        for advice in [Advice::WillNeed, Advice::Discard] {
            // SAFETY: nothing is done on this platform.
            let err = unsafe { mem::advise(ptr, len, advice) }.unwrap_err();
            assert_eq!(err.kind(), ErrorKind::Unsupported);
        }
        return;
    }

    let ptr = mem::map_anonymous(len, RW).unwrap();
    let content = pattern(len);
    // SAFETY: the mapping is only this test's; after `Discard` its contents
    // are not relied on.
    unsafe {
        ptr.copy_from_nonoverlapping(content.as_ptr(), len);

        mem::advise(ptr, len, Advice::WillNeed).unwrap();
        assert_eq!(bytes(ptr, len), content);

        // Two pages are discarded: each holds what it held or zeroes, and
        // the others are untouched.
        mem::advise(ptr.add(page), page + 1, Advice::Discard).unwrap();
        assert_eq!(bytes(ptr, page), content[..page]);
        assert_eq!(bytes(ptr.add(3 * page), page), content[3 * page..]);
        for index in 1..3 {
            let now = bytes(ptr.add(index * page), page);
            let before = &content[index * page..(index + 1) * page];
            assert!(now == before || now.iter().all(|&b| b == 0));
        }
        // The memory is still there to use.
        ptr.add(page).write_bytes(7, 2 * page);
        assert!(bytes(ptr.add(page), 2 * page).iter().all(|&b| b == 7));

        for advice in [Advice::WillNeed, Advice::Discard] {
            let err = mem::advise(ptr, 0, advice).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
            let err = mem::advise(ptr.add(1), page, advice).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
        }
        mem::unmap(ptr, len).unwrap();
    }

    // A file mapping can be read ahead.
    let dir = common::tmp_dir("mem-advice");
    let content = pattern(len);
    let file = file_with(&dir.join("file"), &content);
    let handle = common::handle_of(&file);
    let map = Mapping::file(&handle, 0, len, Protection::READ, Sharing::Shared).unwrap();
    // SAFETY: the mapping is this test's.
    unsafe { mem::advise(map.as_ptr(), len, Advice::WillNeed) }.unwrap();
    assert_eq!(bytes(map.as_ptr(), len), content);
}

#[test]
fn locking() {
    let page = mem::page_size();
    if !SUPPORTED {
        let ptr = std::ptr::null();
        let err = mem::lock(ptr, page).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Unsupported);
        let err = mem::unlock(ptr, page).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Unsupported);
        return;
    }

    // One page: within the little every process is allowed to lock.
    let map = Mapping::anonymous(2 * page, RW).unwrap();
    let ptr = map.as_ptr();
    // SAFETY: inside the writable mapping.
    unsafe { ptr.write(42) };
    mem::lock(ptr, page).unwrap();
    // Locking twice is locking once.
    mem::lock(ptr, 1).unwrap();
    // SAFETY: as above.
    unsafe {
        assert_eq!(ptr.read(), 42);
        ptr.write(43);
    }
    mem::unlock(ptr, page).unwrap();
    // SAFETY: as above.
    assert_eq!(unsafe { ptr.read() }, 43);

    let err = mem::lock(ptr, 0).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
    let err = mem::lock(ptr.wrapping_add(1), page).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
    let err = mem::unlock(ptr, 0).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
    let err = mem::unlock(ptr.wrapping_add(1), page).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
}

#[test]
fn mapping() {
    let page = mem::page_size();
    let len = page + 123;
    for result in [Mapping::anonymous(0, RW), Mapping::reserve(0)] {
        assert_eq!(result.unwrap_err().kind(), ErrorKind::InvalidInput);
    }
    if !SUPPORTED {
        let err = Mapping::anonymous(len, RW).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Unsupported);
        let err = Mapping::reserve(len).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Unsupported);
        return;
    }

    let mut map = Mapping::anonymous(len, RW).unwrap();
    assert_eq!(map.len(), len);
    assert!(!map.is_empty());
    assert!(
        map.as_ptr()
            .addr()
            .is_multiple_of(mem::allocation_granularity())
    );
    assert!(format!("{map:?}").starts_with("Mapping {"));
    let content = pattern(len);
    // SAFETY: the mapping is readable, writable and only this test's.
    unsafe {
        assert!(map.as_slice().iter().all(|&b| b == 0));
        map.as_mut_slice().copy_from_slice(&content);
        assert_eq!(map.as_slice(), content);
    }

    // Ownership goes out and comes back.
    let (ptr, raw_len) = map.into_raw();
    assert_eq!(raw_len, len);
    assert_eq!(bytes(ptr, len), content);
    // SAFETY: the pointer and length of a whole mapping, just released.
    let map = unsafe { Mapping::from_raw(ptr, raw_len) };
    assert_eq!(map.as_ptr(), ptr);
    // It can be used from other threads.
    std::thread::scope(|scope| {
        scope.spawn(|| assert_eq!(bytes(map.as_ptr(), map.len()), content));
    });
    drop(map);

    // Dropping unmaps: address space is not leaked. These are 16 GiB of it
    // in total, far more than a 32-bit process has.
    for _ in 0..64 {
        let reserved = Mapping::reserve(256 << 20).unwrap();
        assert_eq!(reserved.len(), 256 << 20);
        // SAFETY: a range of the reservation that only this test knows.
        unsafe {
            mem::commit(reserved.as_ptr(), page, RW).unwrap();
            reserved.as_ptr().write(1);
        }
    }

    // A file, modified through the mapping.
    let dir = common::tmp_dir("mem-mapping");
    let path = dir.join("file");
    let file = file_with(&path, &content);
    let handle = common::handle_of(&file);
    let mut map = Mapping::file(&handle, 0, len, RW, Sharing::Shared).unwrap();
    assert_eq!(map.len(), len);
    // SAFETY: nothing else touches the file or the mapping.
    unsafe {
        assert_eq!(map.as_slice(), content);
        map.as_mut_slice().reverse();
    }
    mem::flush(map.as_ptr(), map.len(), &handle).unwrap();
    drop(map);
    let reversed: Vec<u8> = content.iter().rev().copied().collect();
    assert_eq!(std::fs::read(&path).unwrap(), reversed);
}

#[cfg(any(target_os = "linux", target_os = "fullrust"))]
#[test]
fn linux_remap() {
    let page = mem::page_size();
    let content = pattern(2 * page);
    let ptr = mem::map_anonymous(2 * page, RW).unwrap();
    // SAFETY: the mapping is only this test's, and is used at the address
    // and with the length `remap` last gave it.
    unsafe {
        ptr.copy_from_nonoverlapping(content.as_ptr(), 2 * page);

        // Growing, wherever that has to be: the contents follow.
        let grown = mem::linux::remap(ptr, 2 * page, 64 * page, true).unwrap();
        assert!(grown.addr().is_multiple_of(page));
        assert_eq!(bytes(grown, 2 * page), content);
        assert!(
            bytes(grown.add(2 * page), 62 * page)
                .iter()
                .all(|&b| b == 0)
        );
        grown.add(64 * page - 1).write(1);

        // Shrinking happens in place.
        let shrunk = mem::linux::remap(grown, 64 * page, page, false).unwrap();
        assert_eq!(shrunk, grown);
        assert_eq!(bytes(shrunk, page), content[..page]);

        let err = mem::linux::remap(shrunk, page, 0, true).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        let err = mem::linux::remap(shrunk, 0, page, true).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        let err = mem::linux::remap(shrunk.add(1), page, page, true).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);

        // Growing in place is impossible when something is in the way:
        // here, the second page of the mapping itself.
        let pair = mem::map_anonymous(2 * page, RW).unwrap();
        let err = mem::linux::remap(pair, page, 4 * page, false).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::OutOfMemory);
        mem::unmap(pair, 2 * page).unwrap();

        mem::unmap(shrunk, page).unwrap();
    }
}

#[cfg(any(target_os = "linux", target_os = "fullrust"))]
#[test]
fn linux_huge_pages() {
    let page = mem::page_size();
    let len = 4 << 20;
    let map = Mapping::anonymous(len, RW).unwrap();
    for enable in [true, false] {
        match mem::linux::huge_pages(map.as_ptr(), len, enable) {
            Ok(()) => {}
            // A kernel built without transparent huge pages.
            Err(err) => assert_eq!(err.kind(), ErrorKind::InvalidInput),
        }
        let err = mem::linux::huge_pages(map.as_ptr(), 0, enable).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
    }
    // The memory works the same either way.
    // SAFETY: inside the writable mapping.
    unsafe {
        map.as_ptr().add(len - page).write(5);
        assert_eq!(map.as_ptr().add(len - page).read(), 5);
    }
}
