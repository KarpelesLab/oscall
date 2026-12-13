//! `oscall::io::unix`: descriptor duplication and the holes of sparse files.
#![cfg(any(target_os = "linux", target_os = "fullrust", target_os = "macos"))]

mod common;

use oscall::fs::{self, OpenOptions};
use oscall::io::{self, SeekFrom, unix};

#[test]
fn duplicate_descriptors() {
    let (read, write) = io::pipe().unwrap();
    let inherited = unix::dup(&write).unwrap();
    assert!(io::is_inheritable(&inherited).unwrap());
    assert!(!io::is_inheritable(&write).unwrap());
    drop(inherited);
    io::set_inheritable(&write, true).unwrap();
    let high = unix::duplicate_min(&write, 32).unwrap();
    assert!(high.as_raw() >= 32);
    assert!(!io::is_inheritable(&high).unwrap());
    assert_eq!(
        unix::duplicate_min(&write, -1).unwrap_err().kind(),
        oscall::ErrorKind::InvalidInput
    );

    let (old_read, mut target) = io::pipe().unwrap();
    let number = target.as_raw();
    io::set_inheritable(&target, true).unwrap();
    unix::duplicate_into(&write, &mut target).unwrap();
    assert_eq!(target.as_raw(), number);
    assert!(!io::is_inheritable(&target).unwrap());
    assert!(io::is_inheritable(&write).unwrap());
    drop(write);
    io::set_nonblocking(&old_read, true).unwrap();
    assert_eq!(io::read(&old_read, &mut [0]).unwrap(), 0);
    io::write(&target, b"a").unwrap();
    io::write(&high, b"b").unwrap();
    let mut bytes = [0; 2];
    assert_eq!(io::read(&read, &mut bytes).unwrap(), bytes.len());
    assert_eq!(&bytes, b"ab");
}

#[test]
fn exact_descriptor_replacement() {
    let (read, write) = io::pipe().unwrap();
    let target = io::duplicate(&read).unwrap();
    // SAFETY: this test owns target exclusively. Self-duplication leaves
    // write alone, and a negative descriptor can never be open.
    unsafe {
        unix::dup2(&write, write.as_raw()).unwrap();
        assert!(!io::is_inheritable(&write).unwrap());
        assert!(unix::dup2(&write, -1).is_err());
        unix::dup2(&write, target.as_raw()).unwrap();
        assert!(io::is_inheritable(&target).unwrap());
        #[cfg(any(target_os = "linux", target_os = "fullrust"))]
        {
            assert_eq!(
                unix::dup3(&write, write.as_raw(), true).unwrap_err().kind(),
                oscall::ErrorKind::InvalidInput
            );
            unix::dup3(&write, target.as_raw(), true).unwrap();
            assert!(!io::is_inheritable(&target).unwrap());
            unix::dup3(&write, target.as_raw(), false).unwrap();
            assert!(io::is_inheritable(&target).unwrap());
        }
    }
    io::write(&target, b"x").unwrap();
    let mut byte = [0];
    assert_eq!(io::read(&read, &mut byte).unwrap(), 1);
    assert_eq!(&byte, b"x");
}

#[test]
fn seek_data_and_holes() {
    let dir = common::tmp_dir("io-unix-seek-data");
    let path = dir.join("sparse");
    let options = OpenOptions::new().read(true).write(true).create(true);
    let file = fs::open(path.to_str().unwrap(), &options).unwrap();

    // Empty: no data, and no hole either, at the end.
    assert_eq!(unix::seek_data(&file, 0).unwrap(), None);
    assert_eq!(unix::seek_hole(&file, 0).unwrap(), None);

    // 1 MiB of hole, then data.
    const AT: u64 = 1 << 20;
    io::write_at(&file, b"data", AT).unwrap();
    let len = AT + 4;
    // Data somewhere up to the end, a hole at its end at the latest.
    let data = unix::seek_data(&file, 0).unwrap().unwrap();
    assert!(data <= AT, "{data}");
    assert_eq!(io::seek(&file, SeekFrom::Current(0)).unwrap(), data);
    let hole = unix::seek_hole(&file, 0).unwrap().unwrap();
    assert!(hole <= len, "{hole}");
    // The end of the file counts as a hole, and past it is nothing.
    assert_eq!(unix::seek_hole(&file, AT).unwrap(), Some(len));
    assert_eq!(unix::seek_data(&file, len).unwrap(), None);
    assert_eq!(unix::seek_hole(&file, len + 1).unwrap(), None);
    if data == AT && hole == 0 {
        common::note("the filesystem tracks holes");
    }

    assert_eq!(
        unix::seek_data(&file, u64::MAX).unwrap_err().kind(),
        oscall::ErrorKind::InvalidInput
    );
    let (read, _write) = io::pipe().unwrap();
    assert_eq!(
        unix::seek_data(&read, 0).unwrap_err().kind(),
        oscall::ErrorKind::NotSeekable
    );
}
