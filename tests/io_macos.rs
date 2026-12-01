//! Tests of `oscall::io::macos`: POSIX asynchronous I/O.
//!
//! A process has few operations at a time (16 by default), and the tests of
//! one file run in threads of one process: each test takes a lock, so that
//! one test's operations are not refused for another's.
#![cfg(target_os = "macos")]

mod common;

/// Says what a test found: on the standard error output itself, which the
/// test harness does not capture.
macro_rules! note {
    ($($arg:tt)*) => {
        crate::common::note(&format!($($arg)*))
    };
}

use std::sync::{Mutex, MutexGuard};

use oscall::io::macos;

static SERIAL: Mutex<()> = Mutex::new(());

/// One test at a time. A test that failed has released what it held when
/// its operations were dropped.
fn serial() -> MutexGuard<'static, ()> {
    SERIAL
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[test]
fn limits() {
    let _serial = serial();
    let limits = macos::limits().unwrap();
    note!("io::macos: {limits:?}");
    assert!(limits.process >= 1, "{limits:?}");
    assert!(limits.system >= limits.process, "{limits:?}");
    assert!(limits.threads >= 1, "{limits:?}");
    assert_eq!(limits, macos::limits().unwrap());
    // What sysctl(8) says.
    let said = std::process::Command::new("sysctl")
        .args(["-n", "kern.aiomax", "kern.aioprocmax", "kern.aiothreads"])
        .output()
        .unwrap();
    let said: Vec<u32> = String::from_utf8(said.stdout)
        .unwrap()
        .lines()
        .map(|line| line.trim().parse().unwrap())
        .collect();
    assert_eq!(said, [limits.system, limits.process, limits.threads]);
}

#[cfg(feature = "alloc")]
mod operation {
    use std::time::{Duration, Instant};

    use oscall::io::macos::{self, Operation};
    use oscall::{ErrorKind, fs, io};

    use super::{common, serial};

    /// A wait that is never meant to end by itself.
    const LONG: Duration = Duration::from_secs(60);

    /// Waits for the operation and returns its outcome.
    fn finish(operation: &Operation) -> oscall::Result<usize> {
        assert_eq!(macos::wait(&[operation], Some(LONG)).unwrap(), Some(0));
        assert!(!operation.is_pending());
        operation.result().expect("the operation is over")
    }

    fn open(path: &std::path::Path, options: &fs::OpenOptions) -> oscall::OwnedHandle {
        fs::open(path, options).unwrap()
    }

    /// A FIFO open for reading and for writing, which is what holds an
    /// operation in flight for as long as a test likes: a read of it waits
    /// until something is written. (Pipes and sockets are refused, and a
    /// file is read at once.)
    struct Fifo(oscall::OwnedHandle);

    impl Fifo {
        fn new(name: &str) -> Self {
            let path = common::tmp_dir(name).join("fifo");
            fs::unix::mkfifo(&path, 0o600).unwrap();
            Self::open(&path)
        }

        fn open(path: &std::path::Path) -> Self {
            Self(open(path, &fs::OpenOptions::new().read(true).write(true)))
        }
    }

    impl Drop for Fifo {
        /// Closing a handle waits for the operations that run on it, and
        /// a read of a FIFO runs until it has a byte: a test that fails
        /// with reads in flight would never end. Every read of these
        /// tests is one of a single byte, and none has more than a few
        /// dozen.
        fn drop(&mut self) {
            let _ = io::set_nonblocking(&self.0, true);
            let _ = io::write(&self.0, &[b'!'; 256]);
        }
    }

    /// Asserts that a submission was refused for the reason `kind`. Before
    /// macOS 26 the kernel says `EAGAIN` whatever the reason.
    #[track_caller]
    fn assert_refused(error: oscall::Error, kind: ErrorKind) {
        if error.kind() != ErrorKind::WouldBlock {
            assert_eq!(error.kind(), kind, "{error:?}");
        }
    }

    fn read_write() -> fs::OpenOptions {
        fs::OpenOptions::new().read(true).write(true).create(true)
    }

    #[test]
    fn nothing_started() {
        let _serial = serial();
        let mut operation = Operation::new();
        assert!(format!("{operation:?}").starts_with("Operation"));
        assert!(!operation.is_pending());
        assert_eq!(operation.result(), None);
        assert_eq!(operation.cancel(), Ok(false));
        assert_eq!(operation.take_buffer(), None);
        // Nothing to wait for.
        let err = macos::wait(&[&operation], Some(Duration::ZERO)).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        let err = macos::wait(&[], Some(Duration::ZERO)).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        drop(Operation::default());
    }

    #[test]
    fn file_read_and_write() {
        let _serial = serial();
        let dir = common::tmp_dir("io_macos_file");
        let path = dir.join("data");
        let file = open(&path, &read_write());

        // A write, and what it leaves in the file.
        let mut operation = Operation::new();
        operation.write(&file, b"0123456789".to_vec(), 0).unwrap();
        assert_eq!(finish(&operation), Ok(10));
        // The outcome stays until something else is started.
        assert_eq!(operation.result(), Some(Ok(10)));
        assert_eq!(operation.cancel(), Ok(false));
        assert_eq!(operation.take_buffer().as_deref(), Some(&b"0123456789"[..]));
        assert_eq!(operation.take_buffer(), None);
        assert_eq!(operation.result(), Some(Ok(10)));
        assert_eq!(std::fs::read(&path).unwrap(), b"0123456789");

        // In the middle, and past the end: the gap reads as zeroes.
        operation.write(&file, b"abc".to_vec(), 4).unwrap();
        assert_eq!(finish(&operation), Ok(3));
        operation.write(&file, b"xy".to_vec(), 12).unwrap();
        assert_eq!(finish(&operation), Ok(2));
        assert_eq!(std::fs::read(&path).unwrap(), b"0123abc789\0\0xy");

        // The position of the handle is neither used nor moved.
        assert_eq!(io::seek(&file, io::SeekFrom::Current(0)), Ok(0));

        // A read fills the buffer up to its capacity, whatever it held.
        let mut buf = Vec::with_capacity(5);
        buf.extend_from_slice(b"??");
        let capacity = buf.capacity();
        operation.read(&file, buf, 2).unwrap();
        assert_eq!(finish(&operation), Ok(capacity.min(12)));
        let buf = operation.take_buffer().unwrap();
        assert_eq!(buf, &b"23abc789\0\0xy"[..capacity.min(12)]);
        assert_eq!(buf.capacity(), capacity);

        // Across the end: what there is. At the end and after it: nothing,
        // which is not an error.
        operation.read(&file, Vec::with_capacity(64), 10).unwrap();
        assert_eq!(finish(&operation), Ok(4));
        assert_eq!(operation.take_buffer().unwrap(), b"\0\0xy");
        for offset in [14, 15, 1 << 40] {
            operation
                .read(&file, Vec::with_capacity(64), offset)
                .unwrap();
            assert_eq!(finish(&operation), Ok(0), "at {offset}");
            assert_eq!(operation.take_buffer().unwrap(), b"");
        }

        // A buffer with no room reads nothing.
        operation.read(&file, Vec::new(), 0).unwrap();
        assert_eq!(finish(&operation), Ok(0));
        assert_eq!(operation.take_buffer().unwrap(), b"");
        operation.write(&file, Vec::new(), 0).unwrap();
        assert_eq!(finish(&operation), Ok(0));

        // The same as the synchronous functions read.
        let mut expected = [0u8; 14];
        assert_eq!(io::read_at(&file, &mut expected, 0), Ok(14));
        operation.read(&file, Vec::with_capacity(14), 0).unwrap();
        assert_eq!(finish(&operation), Ok(14));
        assert_eq!(operation.take_buffer().unwrap(), expected);
    }

    #[test]
    fn large_transfers() {
        let _serial = serial();
        let dir = common::tmp_dir("io_macos_large");
        let path = dir.join("data");
        let file = open(&path, &read_write());
        let data: Vec<u8> = (0..(8usize << 20)).map(|i| ((i * 31) >> 3) as u8).collect();

        // Several at once, each on its own part of the file.
        let part = data.len() / 4;
        let mut writes: Vec<Operation> = (0..4).map(|_| Operation::new()).collect();
        for (i, write) in writes.iter_mut().enumerate() {
            let chunk = data[i * part..(i + 1) * part].to_vec();
            write.write(&file, chunk, (i * part) as u64).unwrap();
        }
        let mut left: Vec<&Operation> = writes.iter().collect();
        while !left.is_empty() {
            let index = macos::wait(&left, Some(LONG)).unwrap().expect("a write");
            assert_eq!(left[index].result(), Some(Ok(part)));
            left.remove(index);
        }
        let mut sync = Operation::new();
        sync.sync(&file, false).unwrap();
        assert_eq!(finish(&sync), Ok(0));
        assert_eq!(sync.take_buffer(), None);
        sync.sync(&file, true).unwrap();
        assert_eq!(finish(&sync), Ok(0));
        assert!(std::fs::read(&path).unwrap() == data);

        let mut reads: Vec<Operation> = (0..4).map(|_| Operation::new()).collect();
        for (i, read) in reads.iter_mut().enumerate() {
            read.read(&file, Vec::with_capacity(part), (i * part) as u64)
                .unwrap();
        }
        for (i, read) in reads.iter_mut().enumerate() {
            assert_eq!(finish(read), Ok(part));
            assert!(read.take_buffer().unwrap() == data[i * part..(i + 1) * part]);
        }
    }

    #[test]
    fn what_fails() {
        let _serial = serial();
        let dir = common::tmp_dir("io_macos_fails");
        let path = dir.join("data");
        std::fs::write(&path, b"0123456789").unwrap();
        let mut operation = Operation::new();

        // An offset the system cannot hold: nothing is started.
        let file = open(&path, &read_write());
        let err = operation
            .read(&file, Vec::with_capacity(4), u64::MAX)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(!operation.is_pending());
        assert_eq!(operation.result(), None);

        // The wrong way round: the system tells when the operation is
        // submitted, and the buffer is there to take back.
        let read_only = open(&path, &fs::OpenOptions::new().read(true));
        let err = operation
            .write(&read_only, b"nothing".to_vec(), 0)
            .unwrap_err();
        assert_refused(err, ErrorKind::BadHandle);
        assert_eq!(operation.result(), None);
        assert_eq!(operation.take_buffer().as_deref(), Some(&b"nothing"[..]));
        let write_only = open(&path, &fs::OpenOptions::new().write(true));
        let err = operation
            .read(&write_only, Vec::with_capacity(4), 0)
            .unwrap_err();
        assert_refused(err, ErrorKind::BadHandle);
        assert_eq!(std::fs::read(&path).unwrap(), b"0123456789");

        // What has no positions is refused: pipes, and sockets.
        let (reader, writer) = io::pipe().unwrap();
        let err = operation
            .read(&reader, Vec::with_capacity(4), 0)
            .unwrap_err();
        assert_refused(err, ErrorKind::NotSeekable);
        let err = operation.write(&writer, b"x".to_vec(), 0).unwrap_err();
        assert_refused(err, ErrorKind::NotSeekable);
        note!("io::macos: a pipe is refused with {err:?}");

        // A directory is opened, and not read: the operation tells.
        let directory = open(&dir, &fs::OpenOptions::new().read(true));
        operation
            .read(&directory, Vec::with_capacity(4), 0)
            .unwrap();
        let err = finish(&operation).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::IsADirectory);
        assert_eq!(operation.take_buffer().unwrap(), b"");
    }

    #[test]
    fn in_flight() {
        let _serial = serial();
        let fifo = Fifo::new("io_macos_in_flight");
        let fifo = &fifo.0;
        let mut read = Operation::new();
        read.read(fifo, Vec::with_capacity(16), 0).unwrap();

        // Nothing to read: the operation is in flight, and stays so.
        assert!(read.is_pending());
        assert_eq!(read.result(), None);
        assert_eq!(read.take_buffer(), None);
        let err = read.read(fifo, Vec::new(), 0).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ResourceBusy);
        let err = read.sync(fifo, false).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ResourceBusy);
        assert_eq!(macos::wait(&[&read], Some(Duration::ZERO)), Ok(None));
        let start = Instant::now();
        assert_eq!(
            macos::wait(&[&read], Some(Duration::from_millis(60))),
            Ok(None)
        );
        assert!(start.elapsed() >= Duration::from_millis(60));
        assert!(read.is_pending());

        // A wait ends when the operation does.
        let start = Instant::now();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                std::thread::sleep(Duration::from_millis(100));
                io::write(fifo, b"hello").unwrap();
            });
            assert_eq!(macos::wait(&[&read], Some(LONG)), Ok(Some(0)));
            assert!(start.elapsed() >= Duration::from_millis(100));
            assert!(start.elapsed() < LONG);
        });
        assert_eq!(read.result(), Some(Ok(5)));
        // A complete operation is told again, as long as it is listed.
        assert_eq!(macos::wait(&[&read], None), Ok(Some(0)));
        assert_eq!(read.take_buffer().unwrap(), b"hello");
    }

    #[test]
    fn wait_for_one_of_several() {
        let _serial = serial();
        let fifos: Vec<_> = (0..3)
            .map(|i| Fifo::new(&format!("io_macos_several_{i}")))
            .collect();
        let fifos: Vec<_> = fifos.iter().map(|fifo| &fifo.0).collect();
        let mut reads: Vec<Operation> = (0..3).map(|_| Operation::new()).collect();
        for (read, fifo) in reads.iter_mut().zip(&fifos) {
            read.read(*fifo, Vec::with_capacity(8), 0).unwrap();
        }
        let idle = Operation::new();
        // An operation that started nothing is passed over.
        let list = [&idle, &reads[0], &reads[1], &reads[2]];
        assert_eq!(
            macos::wait(&list, Some(Duration::from_millis(20))),
            Ok(None)
        );

        io::write(fifos[1], b"one").unwrap();
        assert_eq!(macos::wait(&list, Some(LONG)), Ok(Some(2)));
        assert_eq!(reads[1].result(), Some(Ok(3)));
        // Without it, the others are still waited for.
        let list = [&reads[0], &idle, &reads[2]];
        assert_eq!(
            macos::wait(&list, Some(Duration::from_millis(20))),
            Ok(None)
        );
        io::write(fifos[2], b"two!").unwrap();
        assert_eq!(macos::wait(&list, Some(LONG)), Ok(Some(2)));
        assert_eq!(reads[2].result(), Some(Ok(4)));
        io::write(fifos[0], b"three").unwrap();
        assert_eq!(macos::wait(&[&reads[0]], None), Ok(Some(0)));
        assert_eq!(reads[0].take_buffer().unwrap(), b"three");
        assert_eq!(reads[1].take_buffer().unwrap(), b"one");
        assert_eq!(reads[2].take_buffer().unwrap(), b"two!");
    }

    #[test]
    fn moved_to_another_thread() {
        let _serial = serial();
        let fifo = Fifo::new("io_macos_moved");
        let fifo = &fifo.0;
        // Started by a thread that ends: the operation goes on.
        let mut read = std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    let mut read = Operation::new();
                    read.read(fifo, Vec::with_capacity(8), 0).unwrap();
                    read
                })
                .join()
                .unwrap()
        });
        assert!(read.is_pending());
        io::write(fifo, b"late").unwrap();
        assert_eq!(finish(&read), Ok(4));
        assert_eq!(read.take_buffer().unwrap(), b"late");
    }

    /// Starts a read of one byte of `fifo` that a thread of the kernel has
    /// started on: it waits for a byte, and cannot be cancelled.
    fn running_read(fifo: &oscall::OwnedHandle) -> Operation {
        for _ in 0..200 {
            let mut read = Operation::new();
            read.read(fifo, Vec::with_capacity(1), 0).unwrap();
            std::thread::sleep(Duration::from_millis(20));
            // Still in the queue: taken out of it, and tried again.
            if !read.cancel().unwrap() {
                assert!(read.is_pending());
                return read;
            }
        }
        panic!("the kernel started on none of 200 reads in 20 ms each");
    }

    /// Starts reads of one byte of `fifo` until the process may have no
    /// more, and returns them with the refusal.
    fn fill(fifo: &oscall::OwnedHandle, limit: usize) -> (Vec<Operation>, oscall::Error) {
        let mut reads = Vec::new();
        loop {
            let mut read = Operation::new();
            match read.read(fifo, Vec::with_capacity(1), 0) {
                Ok(()) => reads.push(read),
                Err(error) => return (reads, error),
            }
            assert!(reads.len() <= limit, "more operations than the limit");
        }
    }

    /// Ends the reads of one byte that are in flight: those the kernel
    /// gives up are cancelled, and the others are given their byte.
    fn release(fifo: &oscall::OwnedHandle, reads: &[Operation]) {
        let mut running = 0;
        for read in reads {
            if read.is_pending() && !read.cancel().unwrap() {
                running += 1;
            }
        }
        // A read that ended in between leaves its byte to nobody.
        assert_eq!(io::write(fifo, &vec![b'r'; running]), Ok(running));
        for read in reads {
            if read.result().is_none() {
                finish(read).unwrap();
            }
        }
    }

    #[test]
    fn limit_of_the_process() {
        let _serial = serial();
        let limit = macos::limits().unwrap().process as usize;
        let fifo = Fifo::new("io_macos_limit");
        let fifo = &fifo.0;
        let dir = common::tmp_dir("io_macos_limit_file");
        let file = open(&dir.join("data"), &read_write());

        let (mut reads, refused) = fill(fifo, limit);
        assert_eq!(refused.kind(), ErrorKind::WouldBlock, "{refused:?}");
        assert_eq!(reads.len(), limit);
        // Whatever the operation, and whatever the handle.
        let mut other = Operation::new();
        let err = other.write(&file, b"refused".to_vec(), 0).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::WouldBlock);
        assert_eq!(other.result(), None);
        assert_eq!(other.take_buffer().as_deref(), Some(&b"refused"[..]));
        let err = other.sync(&file, false).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::WouldBlock);

        // One of the reads gets a byte. Over or not, it holds its place
        // until its outcome is taken, which the wait does.
        io::write(fifo, b"1").unwrap();
        std::thread::sleep(Duration::from_millis(200));
        let mut another = Operation::new();
        let err = another.read(fifo, Vec::with_capacity(1), 0).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::WouldBlock);
        let list: Vec<&Operation> = reads.iter().collect();
        let over = macos::wait(&list, Some(LONG)).unwrap().expect("a read");
        assert_eq!(reads[over].result(), Some(Ok(1)));
        assert_eq!(reads[over].take_buffer().unwrap(), b"1");
        another.read(fifo, Vec::with_capacity(1), 0).unwrap();
        let err = other.sync(&file, true).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::WouldBlock);

        // Dropped, they give their places back: as many can be started
        // again.
        reads[over] = another;
        release(fifo, &reads);
        drop(reads);
        let (reads, refused) = fill(fifo, limit);
        assert_eq!(refused.kind(), ErrorKind::WouldBlock);
        assert_eq!(reads.len(), limit);
        release(fifo, &reads);
    }

    #[test]
    fn cancel() {
        let _serial = serial();
        let limit = macos::limits().unwrap().process as usize;
        let fifo = Fifo::new("io_macos_cancel");
        let fifo = &fifo.0;

        // The kernel starts on as many reads as it has threads for, and
        // those wait; the others are queued, and can be given up.
        let mut reads = vec![running_read(fifo)];
        reads.extend(fill(fifo, limit).0);
        assert_eq!(reads.len(), limit);
        std::thread::sleep(Duration::from_millis(200));
        let cancelled: Vec<bool> = reads.iter().map(|read| read.cancel().unwrap()).collect();
        let given_up = cancelled.iter().filter(|&&cancelled| cancelled).count();
        note!(
            "io::macos: of {limit} reads that wait, {given_up} were cancelled and {} run",
            limit - given_up
        );
        let mut running = Vec::new();
        for (mut read, cancelled) in reads.into_iter().zip(cancelled) {
            if cancelled {
                // Over at once, and nothing more to cancel.
                assert!(!read.is_pending());
                let err = read.result().expect("it is over").unwrap_err();
                assert_eq!(err.kind(), ErrorKind::Canceled);
                assert_eq!(read.cancel(), Ok(false));
                assert_eq!(macos::wait(&[&read], Some(Duration::ZERO)), Ok(Some(0)));
                assert_eq!(read.take_buffer().unwrap(), b"");
            } else {
                // It runs, and goes on running.
                assert!(read.is_pending());
                assert_eq!(read.cancel(), Ok(false));
                running.push(read);
            }
        }
        assert!(!running.is_empty());
        assert_eq!(
            io::write(fifo, &vec![b'c'; running.len()]),
            Ok(running.len())
        );
        for mut read in running {
            assert_eq!(finish(&read), Ok(1));
            assert_eq!(read.take_buffer().unwrap(), b"c");
        }
    }

    #[test]
    fn cancel_at_once() {
        let _serial = serial();
        let dir = common::tmp_dir("io_macos_cancel_at_once");
        let path = dir.join("data");
        let file = open(&path, &read_write());
        // A write that is cancelled was not made, and one that is not was
        // made whole: which of the two is the kernel's to say.
        const LEN: usize = 1 << 20;
        let mut write = Operation::new();
        let mut given_up = 0;
        for round in 0..32u8 {
            let offset = round as u64 * LEN as u64;
            write.write(&file, vec![round + 1; LEN], offset).unwrap();
            let cancelled = write.cancel().unwrap();
            let outcome = finish(&write);
            let mut written = vec![0u8; LEN];
            let read = io::read_at(&file, &mut written, offset).unwrap();
            if cancelled {
                given_up += 1;
                assert_eq!(outcome.unwrap_err().kind(), ErrorKind::Canceled);
                // Nothing of it is in the file, which may end before it.
                assert!(written[..read].iter().all(|&byte| byte == 0));
            } else {
                assert_eq!(outcome, Ok(LEN));
                assert_eq!(read, LEN);
                assert!(written.iter().all(|&byte| byte == round + 1));
            }
            assert_eq!(write.take_buffer().unwrap().len(), LEN);
        }
        note!("io::macos: of 32 writes cancelled at once, {given_up} were not made");
        // A thread of the kernel has to wake up to start on a write, and
        // the cancellation comes from the thread that submitted it: all
        // 32 were given up on the two systems this was run on. That none
        // is would mean the cancellation is not tested here, and on
        // macOS 26 nowhere (see `cancel`).
        assert!(given_up > 0, "none of 32 writes was cancelled");
    }

    #[test]
    fn dropped_in_flight() {
        let _serial = serial();
        let limit = macos::limits().unwrap().process as usize;
        let fifo = Fifo::new("io_macos_dropped");
        let fifo = &fifo.0;

        // An operation that runs is waited for, and has written to memory
        // that was still there: it took the byte.
        let read = running_read(fifo);
        let start = Instant::now();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                std::thread::sleep(Duration::from_millis(150));
                io::write(fifo, b"d").unwrap();
            });
            drop(read);
        });
        let waited = start.elapsed();
        assert!(waited >= Duration::from_millis(150), "{waited:?}");
        assert!(waited < Duration::from_secs(4), "{waited:?}");
        let again = running_read(fifo);
        assert!(again.is_pending(), "the byte was not read");
        io::write(fifo, b"e").unwrap();
        assert_eq!(finish(&again), Ok(1));

        // Operations on a file, dropped as soon as they are started:
        // cancelled or run to their end, as the kernel has it.
        let dir = common::tmp_dir("io_macos_dropped_file");
        let path = dir.join("data");
        std::fs::write(&path, vec![5u8; 1 << 20]).unwrap();
        let file = open(&path, &read_write());
        for round in 0..100 {
            let mut operation = Operation::new();
            match round % 3 {
                0 => operation.read(&file, Vec::with_capacity(1 << 20), 0),
                1 => operation.write(&file, vec![5u8; 1 << 20], 0),
                _ => operation.sync(&file, round % 2 == 0),
            }
            .unwrap();
        }
        assert!(std::fs::read(&path).unwrap() == vec![5u8; 1 << 20]);

        // Each gave its place back.
        let (reads, refused) = fill(fifo, limit);
        assert_eq!(refused.kind(), ErrorKind::WouldBlock);
        assert_eq!(reads.len(), limit);
        release(fifo, &reads);
    }

    /// The name of the variable that makes this program the helper of
    /// [`dropped_and_never_over`]: the path of its FIFO.
    const HELPER: &str = "OSCALL_IO_MACOS_HELPER";

    /// An operation that never ends is given up after a few seconds, and
    /// its place with it. That is for a process of its own: the place is
    /// lost for good.
    #[test]
    fn dropped_and_never_over() {
        let _serial = serial();
        let path = common::tmp_dir("io_macos_never_over").join("fifo");
        fs::unix::mkfifo(&path, 0o600).unwrap();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "operation::helper", "--nocapture"])
            .env(HELPER, &path)
            .status()
            .unwrap();
        assert!(status.success(), "{status:?}");
    }

    #[test]
    fn helper() {
        let Some(path) = std::env::var_os(HELPER) else {
            return;
        };
        let limit = macos::limits().unwrap().process as usize;
        let fifo = Fifo::open(std::path::Path::new(&path));
        let fifo = &fifo.0;
        let read = running_read(fifo);
        let start = Instant::now();
        drop(read);
        let waited = start.elapsed();
        assert!(waited >= Duration::from_secs(4), "{waited:?}");
        assert!(waited < Duration::from_secs(30), "{waited:?}");

        // The kernel still has the operation, which holds its place.
        let (reads, refused) = fill(fifo, limit);
        assert_eq!(refused.kind(), ErrorKind::WouldBlock);
        assert_eq!(reads.len(), limit - 1);
        // The byte for the read that was given up, which the kernel
        // writes to the memory left to it; without it the process would
        // not end.
        let mut running = 1;
        for read in &reads {
            if !read.cancel().unwrap() {
                running += 1;
            }
        }
        assert_eq!(io::write(fifo, &vec![b'h'; running]), Ok(running));
        for read in &reads {
            if read.result().is_none() {
                assert_eq!(finish(read), Ok(1));
            }
        }
        // And over, it holds its place still: nothing takes its outcome.
        std::thread::sleep(Duration::from_millis(200));
        drop(reads);
        let (reads, _) = fill(fifo, limit);
        assert_eq!(reads.len(), limit - 1);
        release(fifo, &reads);
    }
}
