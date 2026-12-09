//! `oscall::io::unix`: the holes of sparse files.
#![cfg(any(target_os = "linux", target_os = "fullrust", target_os = "macos"))]

mod common;

use oscall::fs::{self, OpenOptions};
use oscall::io::{self, SeekFrom, unix};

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
