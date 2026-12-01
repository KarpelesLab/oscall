//! Tests of `oscall::io::windows`: overlapped handles, completion ports and
//! owned operations.
#![cfg(windows)]

mod common;

/// Says what a test found: on the standard error output itself, which the
/// test harness does not capture.
#[allow(unused_macros)] // not without `alloc`
macro_rules! note {
    ($($arg:tt)*) => {
        crate::common::note(&format!($($arg)*))
    };
}

use std::time::{Duration, Instant};

use oscall::fs::{self, OpenOptions};
use oscall::io::windows::{self, Completion, CompletionPort};
use oscall::{ErrorKind, io};

/// A wait that is never meant to end by itself.
const LONG: Duration = Duration::from_secs(60);

#[cfg(feature = "alloc")]
const ERROR_HANDLE_EOF: i32 = 38;

/// Takes `count` completions from the port.
#[cfg(feature = "alloc")]
fn collect(port: &CompletionPort, count: usize) -> Vec<Completion> {
    let mut done = Vec::new();
    let deadline = Instant::now() + LONG;
    while done.len() < count {
        let mut batch = [Completion::EMPTY; 8];
        let taken = port.wait(&mut batch, Some(Duration::from_secs(1))).unwrap();
        done.extend_from_slice(&batch[..taken]);
        assert!(
            Instant::now() < deadline,
            "{} of {count} completions came: {done:?}",
            done.len()
        );
    }
    assert_eq!(done.len(), count, "{done:?}");
    done
}

/// Asserts that the port has nothing queued.
fn assert_empty(port: &CompletionPort) {
    let mut batch = [Completion::EMPTY; 8];
    let taken = port.wait(&mut batch, Some(Duration::ZERO)).unwrap();
    assert_eq!(taken, 0, "{:?}", &batch[..taken]);
}

#[test]
fn port_post_and_wait() {
    let port = CompletionPort::new().unwrap();
    assert!(format!("{port:?}").starts_with("CompletionPort"));
    assert_empty(&port);
    let err = port.wait(&mut [], Some(Duration::ZERO)).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput);

    // A timeout is waited for whole.
    let mut batch = [Completion::EMPTY; 4];
    let start = Instant::now();
    assert_eq!(
        port.wait(&mut batch, Some(Duration::from_millis(60)))
            .unwrap(),
        0
    );
    assert!(start.elapsed() >= Duration::from_millis(60));

    // What is posted comes back as it was given, in order, and as much at
    // a time as the buffer holds.
    for i in 0..6usize {
        port.post(i, usize::MAX - i, i as u32 * 10).unwrap();
    }
    assert_eq!(port.wait(&mut batch, None).unwrap(), 4);
    for (i, completion) in batch.iter().enumerate() {
        assert_eq!(completion.key(), i);
        assert_eq!(completion.id(), usize::MAX - i);
        assert_eq!(completion.bytes(), i as u32 * 10);
        assert_eq!(completion.status(), 0);
        assert_eq!(completion.result().unwrap(), i * 10);
    }
    assert_eq!(port.wait(&mut batch, Some(Duration::ZERO)).unwrap(), 2);
    assert_eq!(batch[1].key(), 5);
    assert_empty(&port);
    assert!(format!("{:?}", batch[1]).contains("key: 5"));
    assert_eq!(Completion::default().key(), 0);

    // A post wakes a thread that waits, and each of several waiters gets
    // its own.
    std::thread::scope(|scope| {
        let waiters: Vec<_> = (0..3)
            .map(|_| {
                scope.spawn(|| {
                    let mut one = [Completion::EMPTY; 1];
                    assert_eq!(port.wait(&mut one, Some(LONG)).unwrap(), 1);
                    one[0].key()
                })
            })
            .collect();
        std::thread::sleep(Duration::from_millis(30));
        for key in [100, 200, 300] {
            port.post(key, 0, 0).unwrap();
        }
        let mut keys: Vec<_> = waiters
            .into_iter()
            .map(|waiter| waiter.join().unwrap())
            .collect();
        keys.sort_unstable();
        assert_eq!(keys, [100, 200, 300]);
    });
}

#[test]
fn handles_for_overlapped_operation() {
    let dir = common::tmp_dir("io_windows_handles");
    let path = dir.join("data");
    let path = path.to_str().unwrap();
    let port = CompletionPort::new().unwrap();

    // A file opened by `fs::open` is not overlapped, and has no port.
    let plain = fs::open(
        path,
        &OpenOptions::new().read(true).write(true).create_new(true),
    )
    .unwrap();
    let err = port.associate(&plain, 1).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
    assert_eq!(io::write(&plain, b"0123456789").unwrap(), 10);
    drop(plain);
    // Nor are the ends of `io::pipe`.
    let (read, write) = io::pipe().unwrap();
    assert_eq!(
        port.associate(&read, 1).unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(
        port.associate(&write, 1).unwrap_err().kind(),
        ErrorKind::InvalidInput
    );

    // `open` makes one that is, with the options of `fs::open`.
    let options = OpenOptions::new().read(true).write(true);
    let file = windows::open(path, &options).unwrap();
    assert!(!io::is_inheritable(&file).unwrap());
    port.associate(&file, 7).unwrap();
    // Once, and for good.
    let other = CompletionPort::new().unwrap();
    assert_eq!(
        port.associate(&file, 8).unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(
        other.associate(&file, 8).unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(
        windows::open("target/oscall-tests/io_windows_handles/missing", &options)
            .unwrap_err()
            .kind(),
        ErrorKind::NotFound
    );
    assert_eq!(
        windows::open(path, &OpenOptions::new()).unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    let created = dir.join("created");
    let created = windows::open(
        created.to_str().unwrap(),
        &OpenOptions::new().write(true).create_new(true),
    )
    .unwrap();
    assert_eq!(io::write_at(&created, b"new", 0).unwrap(), 3);
    assert_eq!(std::fs::read(dir.join("created")).unwrap(), b"new");

    // The synchronous functions work on it, at an offset: each waits for
    // its own operation, and queues nothing to the port.
    let mut buf = [0u8; 4];
    assert_eq!(io::read_at(&file, &mut buf, 3).unwrap(), 4);
    assert_eq!(&buf, b"3456");
    assert_eq!(io::write_at(&file, b"ab", 0).unwrap(), 2);
    assert_eq!(fs::handle_metadata(&file).unwrap().len(), 10);
    // It has no position to read at.
    assert_eq!(
        io::read(&file, &mut buf).unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    assert_empty(&port);

    // A pipe whose two ends are overlapped, and otherwise a pipe.
    let (read, write) = windows::pipe().unwrap();
    assert!(!io::is_inheritable(&read).unwrap());
    assert!(!io::is_inheritable(&write).unwrap());
    port.associate(&read, 2).unwrap();
    port.associate(&write, 3).unwrap();
    assert_eq!(io::write(&write, b"piped").unwrap(), 5);
    let mut buf = [0u8; 16];
    assert_eq!(io::read(&read, &mut buf).unwrap(), 5);
    assert_eq!(&buf[..5], b"piped");
    // The write end can be made non-blocking, as any pipe; the read end
    // has no right to change its mode.
    io::set_nonblocking(&write, true).unwrap();
    io::set_nonblocking(&write, false).unwrap();
    assert_eq!(
        io::set_nonblocking(&read, true).unwrap_err().kind(),
        ErrorKind::PermissionDenied
    );
    // The end of it is the end.
    drop(write);
    assert_eq!(io::read(&read, &mut buf).unwrap(), 0);
    assert_empty(&port);
    // Several at once have names of their own.
    let pipes: Vec<_> = (0..8).map(|_| windows::pipe().unwrap()).collect();
    for (i, (read, write)) in pipes.iter().enumerate() {
        assert_eq!(io::write(write, &[i as u8]).unwrap(), 1);
        assert_eq!(io::read(read, &mut buf).unwrap(), 1);
        assert_eq!(buf[0], i as u8);
    }
}

/// The synchronous functions wait for their own operation on a handle
/// that has a port, however long it takes, and queue nothing to it.
#[test]
fn synchronous_calls_that_wait() {
    let port = CompletionPort::new().unwrap();
    let (read, write) = windows::pipe().unwrap();
    port.associate(&read, 1).unwrap();
    port.associate(&write, 2).unwrap();
    std::thread::scope(|scope| {
        // A read of an empty pipe.
        let reader = scope.spawn(|| {
            let mut buf = [0u8; 8];
            let count = io::read(&read, &mut buf).unwrap();
            buf[..count].to_vec()
        });
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(io::write(&write, b"abc").unwrap(), 3);
        assert_eq!(reader.join().unwrap(), b"abc");
        // A write that the pipe has no room for, until it is read.
        const BIG: usize = 1 << 20;
        let writer = scope.spawn(|| io::write(&write, &vec![7u8; BIG]).unwrap());
        std::thread::sleep(Duration::from_millis(50));
        let mut sink = vec![0u8; BIG];
        let mut total = 0;
        while total < BIG {
            let count = io::read(&read, &mut sink).unwrap();
            assert!(count > 0 && sink[..count].iter().all(|&byte| byte == 7));
            total += count;
        }
        assert_eq!(writer.join().unwrap(), BIG);
    });
    assert_empty(&port);
}

/// A port is not an event source of a poller.
#[cfg(feature = "alloc")]
#[test]
fn port_and_poller() {
    use oscall::event::{self, Poller};

    let port = CompletionPort::new().unwrap();
    let poller = Poller::new().unwrap();
    let err = event::windows::register(&poller, &port, 5).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
}

#[cfg(feature = "alloc")]
mod operations {
    use std::collections::HashMap;
    use std::net::{Ipv4Addr, SocketAddr};

    use oscall::io::windows::Operation;
    use oscall::net::{self, Address, Family, OwnedSocket, Protocol, RecvFlags, SendFlags, Type};

    use super::*;

    fn v4(port: u16) -> Address {
        SocketAddr::from((Ipv4Addr::LOCALHOST, port)).into()
    }

    fn tcp() -> OwnedSocket {
        net::socket(Family::Ipv4, Type::Stream, Protocol::Default).unwrap()
    }

    /// The completion of `operation` among `done`.
    fn of(done: &[Completion], operation: &Operation) -> Completion {
        *done
            .iter()
            .find(|completion| completion.id() == operation.id())
            .unwrap_or_else(|| panic!("no completion of {operation:?} in {done:?}"))
    }

    #[test]
    fn file() {
        let dir = common::tmp_dir("io_windows_file");
        let path = dir.join("data");
        let file = windows::open(
            path.to_str().unwrap(),
            &OpenOptions::new().read(true).write(true).create_new(true),
        )
        .unwrap();
        let port = CompletionPort::new().unwrap();
        port.associate(&file, 42).unwrap();

        let mut operation = Operation::new().unwrap();
        assert_ne!(operation.id(), 0);
        // Nothing started: nothing to tell, to take or to cancel.
        assert!(!operation.is_pending());
        assert!(operation.result().is_none());
        assert!(operation.wait(Some(Duration::ZERO)).is_none());
        assert!(operation.take_buffer().is_none());
        assert!(!operation.cancel().unwrap());
        assert!(format!("{operation:?}").contains("result: None"));

        // A write, whose completion names the operation and the handle.
        operation
            .write(&file, b"hello, world".to_vec(), Some(0))
            .unwrap();
        let done = collect(&port, 1);
        assert_eq!(done[0].id(), operation.id());
        assert_eq!(done[0].key(), 42);
        assert_eq!(done[0].bytes(), 12);
        assert_eq!(done[0].result().unwrap(), 12);
        assert!(!operation.is_pending());
        assert_eq!(operation.result().unwrap().unwrap(), 12);
        // The outcome stays until the next operation; the buffer is taken
        // once, as it was given.
        assert_eq!(operation.result().unwrap().unwrap(), 12);
        assert_eq!(operation.take_buffer().unwrap(), b"hello, world");
        assert!(operation.take_buffer().is_none());
        assert_eq!(std::fs::read(&path).unwrap(), b"hello, world");

        // The same operation, used again: a read, into the capacity of
        // the buffer and over what it held.
        let mut buf = Vec::with_capacity(64);
        buf.extend_from_slice(b"old content");
        operation.read(&file, buf, Some(7)).unwrap();
        let done = collect(&port, 1);
        assert_eq!(done[0].id(), operation.id());
        assert_eq!(done[0].result().unwrap(), 5);
        assert_eq!(operation.result().unwrap().unwrap(), 5);
        let buf = operation.take_buffer().unwrap();
        assert_eq!(buf, b"world");
        assert!(buf.capacity() >= 64);
        // A short buffer is a short read.
        operation
            .read(&file, Vec::with_capacity(3), Some(0))
            .unwrap();
        collect(&port, 1);
        let buf = operation.take_buffer().unwrap();
        assert!(buf.len() >= 3 && buf.len() == buf.capacity().min(12));
        assert!(b"hello, world".starts_with(&buf));

        // The end of the file is an error, at the start or at completion:
        // the system chooses.
        match operation.read(&file, Vec::with_capacity(8), Some(100)) {
            Err(error) => {
                note!("a read at the end of a file fails at once: {error}");
                assert_eq!(error.raw_os_error(), ERROR_HANDLE_EOF);
                assert!(operation.result().is_none());
                // Nothing was started: no completion, and the buffer is
                // there to take back.
                assert_empty(&port);
                let buf = operation.take_buffer().unwrap();
                assert!(buf.is_empty() && buf.capacity() >= 8);
            }
            Ok(()) => {
                let done = collect(&port, 1);
                let error = done[0].result().unwrap_err();
                note!("a read at the end of a file completes with: {error}");
                assert_eq!(error.raw_os_error(), ERROR_HANDLE_EOF);
                let error = operation.result().unwrap().unwrap_err();
                assert_eq!(error.raw_os_error(), ERROR_HANDLE_EOF);
                assert!(operation.take_buffer().unwrap().is_empty());
            }
        }
        // A file has no position: an offset is needed.
        let err = operation
            .read(&file, Vec::with_capacity(8), None)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(operation.result().is_none());
        // And one the system cannot count is refused before it is asked.
        let err = operation
            .write(&file, b"x".to_vec(), Some(u64::MAX))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert_empty(&port);

        // Many at once, each with its own memory: the completions come in
        // any order, and name their operations.
        let mut pending = HashMap::new();
        for i in 0..32u8 {
            let mut operation = Operation::new().unwrap();
            operation
                .write(
                    &file,
                    vec![b'a' + i % 26; 100],
                    Some(1000 + u64::from(i) * 100),
                )
                .unwrap();
            assert!(pending.insert(operation.id(), operation).is_none());
        }
        for completion in collect(&port, 32) {
            assert_eq!(completion.key(), 42);
            let mut operation = pending.remove(&completion.id()).unwrap();
            assert_eq!(operation.result().unwrap().unwrap(), 100);
            assert_eq!(operation.take_buffer().unwrap().len(), 100);
        }
        assert!(pending.is_empty());
        let content = std::fs::read(&path).unwrap();
        assert_eq!(content.len(), 1000 + 32 * 100);
        for i in 0..32usize {
            let chunk = &content[1000 + i * 100..1100 + i * 100];
            assert!(chunk.iter().all(|&byte| byte == b'a' + (i % 26) as u8));
        }
        assert_empty(&port);
    }

    #[test]
    fn completes_later() {
        let (read, write) = windows::pipe().unwrap();
        let port = CompletionPort::new().unwrap();
        port.associate(&read, 1).unwrap();

        // A read of an empty pipe is in flight until something is written.
        let mut operation = Operation::new().unwrap();
        operation.read(&read, Vec::with_capacity(16), None).unwrap();
        assert!(operation.is_pending());
        assert!(operation.result().is_none());
        assert!(operation.take_buffer().is_none());
        assert_empty(&port);
        // It holds its memory: nothing else can be started with it.
        let err = operation
            .read(&read, Vec::with_capacity(16), None)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ResourceBusy);
        let err = operation.write(&write, b"x".to_vec(), None).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ResourceBusy);
        assert!(operation.is_pending());
        let start = Instant::now();
        assert!(operation.wait(Some(Duration::from_millis(60))).is_none());
        assert!(start.elapsed() >= Duration::from_millis(60));

        assert_eq!(io::write(&write, b"later").unwrap(), 5);
        // The status is written when the operation completes, not when
        // its packet is taken from the port: the operation can be waited
        // for by itself, which is what dropping one relies on.
        assert_eq!(operation.wait(Some(LONG)).unwrap().unwrap(), 5);
        assert!(!operation.is_pending());
        let done = collect(&port, 1);
        assert_eq!(done[0].id(), operation.id());
        assert_eq!(done[0].key(), 1);
        assert_eq!(done[0].result().unwrap(), 5);
        assert_eq!(operation.take_buffer().unwrap(), b"later");

        // Data that is there already: complete by the time the call
        // returns, and a completion is queued all the same.
        assert_eq!(io::write(&write, b"sooner").unwrap(), 6);
        operation.read(&read, Vec::with_capacity(16), None).unwrap();
        assert_eq!(operation.wait(Some(LONG)).unwrap().unwrap(), 6);
        let done = collect(&port, 1);
        assert_eq!(done[0].id(), operation.id());
        assert_eq!(operation.take_buffer().unwrap(), b"sooner");
        assert_empty(&port);

        // A write end with a port of its own.
        let writes = CompletionPort::new().unwrap();
        writes.associate(&write, 2).unwrap();
        let mut writing = Operation::new().unwrap();
        writing.write(&write, b"both ends".to_vec(), None).unwrap();
        operation.read(&read, Vec::with_capacity(16), None).unwrap();
        assert_eq!(collect(&writes, 1)[0].result().unwrap(), 9);
        assert_eq!(collect(&port, 1)[0].result().unwrap(), 9);
        assert_eq!(operation.take_buffer().unwrap(), b"both ends");
        assert_eq!(writing.take_buffer().unwrap(), b"both ends");

        // The end of the pipe is an error, at the start or at completion.
        drop(write);
        match operation.read(&read, Vec::with_capacity(16), None) {
            Err(error) => {
                note!("a read at the end of a pipe fails at once: {error}");
                assert_eq!(error.kind(), ErrorKind::BrokenPipe);
                assert_empty(&port);
            }
            Ok(()) => {
                let error = collect(&port, 1)[0].result().unwrap_err();
                note!("a read at the end of a pipe completes with: {error}");
                assert_eq!(error.kind(), ErrorKind::BrokenPipe);
            }
        }
    }

    #[test]
    fn without_a_port() {
        // No port: the operation is waited for by itself.
        let (read, write) = windows::pipe().unwrap();
        let mut operation = Operation::new().unwrap();
        operation.read(&read, Vec::with_capacity(8), None).unwrap();
        assert!(operation.is_pending());
        std::thread::scope(|scope| {
            // Shared by reference, it can be waited for and looked at.
            let waiter = scope.spawn(|| operation.wait(None).unwrap().unwrap());
            std::thread::sleep(Duration::from_millis(30));
            assert_eq!(io::write(&write, b"sent").unwrap(), 4);
            assert_eq!(waiter.join().unwrap(), 4);
        });
        assert_eq!(operation.take_buffer().unwrap(), b"sent");

        // A handle that is not overlapped: the operation is complete when
        // the call returns.
        let (read, write) = io::pipe().unwrap();
        assert_eq!(io::write(&write, b"plain").unwrap(), 5);
        operation.read(&read, Vec::with_capacity(8), None).unwrap();
        assert!(!operation.is_pending());
        assert_eq!(operation.result().unwrap().unwrap(), 5);
        assert_eq!(operation.take_buffer().unwrap(), b"plain");
        operation.write(&write, b"again".to_vec(), None).unwrap();
        assert_eq!(operation.result().unwrap().unwrap(), 5);
        let mut buf = [0u8; 8];
        assert_eq!(io::read(&read, &mut buf).unwrap(), 5);

        // A handle that is no handle: nothing is started.
        drop(read);
        // SAFETY: the number is only given to calls that fail on it.
        let closed = unsafe { oscall::BorrowedHandle::borrow_raw(0x7fff_fffc_usize as _) };
        let err = operation
            .read(closed, Vec::with_capacity(8), None)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::BadHandle);
        assert!(operation.result().is_none());
        assert!(operation.take_buffer().is_some());
    }

    #[test]
    fn cancelled() {
        let (read, write) = windows::pipe().unwrap();
        let port = CompletionPort::new().unwrap();
        port.associate(&read, 1).unwrap();
        let mut operation = Operation::new().unwrap();
        operation.read(&read, Vec::with_capacity(16), None).unwrap();
        assert!(operation.cancel().unwrap());
        // Cancelled, it completes all the same, and says so.
        let done = collect(&port, 1);
        assert_eq!(done[0].id(), operation.id());
        let error = done[0].result().unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Canceled, "{error:?}");
        let error = operation.result().unwrap().unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Canceled);
        assert!(operation.take_buffer().unwrap().is_empty());
        // Nothing left to cancel.
        assert!(!operation.cancel().unwrap());
        // The pipe is as it was, and the operation good for another read.
        assert_eq!(io::write(&write, b"after").unwrap(), 5);
        operation.read(&read, Vec::with_capacity(16), None).unwrap();
        assert_eq!(collect(&port, 1)[0].result().unwrap(), 5);
        assert_eq!(operation.take_buffer().unwrap(), b"after");
    }

    #[test]
    fn dropped_in_flight() {
        let (read, write) = windows::pipe().unwrap();
        let port = CompletionPort::new().unwrap();
        port.associate(&read, 1).unwrap();

        // Dropped in flight, an operation is cancelled and waited for:
        // promptly, and its memory is then free to be used again.
        let mut operation = Operation::new().unwrap();
        operation
            .read(&read, Vec::with_capacity(1 << 16), None)
            .unwrap();
        let id = operation.id();
        let start = Instant::now();
        drop(operation);
        let took = start.elapsed();
        assert!(took < Duration::from_secs(4), "the drop took {took:?}");
        // Its packet is still queued: a completion that outlives its
        // operation, and says it was cancelled.
        let done = collect(&port, 1);
        assert_eq!(done[0].id(), id);
        assert_eq!(done[0].result().unwrap_err().kind(), ErrorKind::Canceled);
        // Many times over, with what the allocator hands out again: none
        // of the reads that were cancelled takes what is written next.
        for round in 0..50u8 {
            let mut operation = Operation::new().unwrap();
            operation.read(&read, Vec::with_capacity(64), None).unwrap();
            drop(operation);
            collect(&port, 1);
            let mut operation = Operation::new().unwrap();
            operation.read(&read, Vec::with_capacity(64), None).unwrap();
            assert_eq!(io::write(&write, &[round; 3]).unwrap(), 3);
            assert_eq!(collect(&port, 1)[0].result().unwrap(), 3);
            assert_eq!(operation.take_buffer().unwrap(), [round; 3]);
        }
        assert_empty(&port);

        // The same without a port.
        let (read, write) = windows::pipe().unwrap();
        let mut operation = Operation::new().unwrap();
        operation.read(&read, Vec::with_capacity(64), None).unwrap();
        let start = Instant::now();
        drop(operation);
        assert!(start.elapsed() < Duration::from_secs(4));
        assert_eq!(io::write(&write, b"kept").unwrap(), 4);
        let mut buf = [0u8; 8];
        assert_eq!(io::read(&read, &mut buf).unwrap(), 4);

        // A handle closed under its operation: the system ends the
        // operation by itself, and the drop has nothing to wait for.
        let (read, write) = windows::pipe().unwrap();
        let mut operation = Operation::new().unwrap();
        operation.read(&read, Vec::with_capacity(64), None).unwrap();
        drop(read);
        let outcome = operation.wait(Some(LONG));
        note!("a read whose handle is closed completes with: {outcome:?}");
        assert!(outcome.unwrap().is_err());
        drop(write);
        let start = Instant::now();
        drop(operation);
        assert!(start.elapsed() < Duration::from_secs(1));

        // Forgotten in flight, its memory is leaked, not freed: the write
        // that completes the read lands in a buffer that is still there.
        let (read, write) = windows::pipe().unwrap();
        let mut operation = Operation::new().unwrap();
        operation.read(&read, Vec::with_capacity(64), None).unwrap();
        std::mem::forget(operation);
        assert_eq!(io::write(&write, b"into the leak").unwrap(), 13);
    }

    #[test]
    fn moves_between_threads() {
        let (read, write) = windows::pipe().unwrap();
        let port = CompletionPort::new().unwrap();
        port.associate(&read, 9).unwrap();
        let mut operation = Operation::new().unwrap();
        operation.read(&read, Vec::with_capacity(16), None).unwrap();
        // Started here, completed and taken by another thread, on a port
        // that thread waits on.
        let port = &port;
        std::thread::scope(|scope| {
            let taker = scope.spawn(move || {
                let done = collect(port, 1);
                assert_eq!(done[0].id(), operation.id());
                assert_eq!(operation.take_buffer().unwrap(), b"moved");
                operation
            });
            assert_eq!(io::write(&write, b"moved").unwrap(), 5);
            let mut operation = taker.join().unwrap();
            // An operation belongs to the thread that started it: when
            // that thread ends, the system cancels it, port or no port.
            let read = &read;
            let mut operation = scope
                .spawn(move || {
                    operation.read(read, Vec::with_capacity(16), None).unwrap();
                    assert!(operation.is_pending());
                    operation
                })
                .join()
                .unwrap();
            let error = operation.wait(Some(LONG)).unwrap().unwrap_err();
            assert_eq!(error.kind(), ErrorKind::Canceled);
            let done = collect(port, 1);
            assert_eq!(done[0].id(), operation.id());
            assert_eq!(done[0].result().unwrap_err().kind(), ErrorKind::Canceled);
            // Nothing was read, and the pipe is as it was.
            assert!(operation.take_buffer().unwrap().is_empty());
            assert_eq!(io::write(&write, b"again").unwrap(), 5);
            operation.read(read, Vec::with_capacity(16), None).unwrap();
            assert_eq!(collect(port, 1)[0].result().unwrap(), 5);
            assert_eq!(operation.take_buffer().unwrap(), b"again");
        });
    }

    #[test]
    fn sockets() {
        let port = CompletionPort::new().unwrap();
        let listener = tcp();
        net::bind(&listener, &v4(0)).unwrap();
        net::listen(&listener, 8).unwrap();
        let addr = net::local_addr(&listener).unwrap();
        port.associate_socket(&listener, 1).unwrap();
        assert_eq!(
            port.associate_socket(&listener, 1).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );

        // Accept and connect, both in flight at once.
        let mut accept = Operation::new().unwrap();
        accept.accept(&listener, tcp()).unwrap();
        assert!(accept.is_pending());
        assert!(accept.take_accepted().is_none());

        let client = tcp();
        let mut connect = Operation::new().unwrap();
        // A socket that is not bound cannot be connected this way.
        let err = connect.connect(&client, &addr).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(connect.result().is_none());
        net::bind(&client, &v4(0)).unwrap();
        port.associate_socket(&client, 2).unwrap();
        connect.connect(&client, &addr).unwrap();
        assert!(connect.take_accepted().is_none());

        let done = collect(&port, 2);
        assert_eq!(of(&done, &accept).key(), 1);
        assert_eq!(of(&done, &connect).key(), 2);
        assert_eq!(of(&done, &connect).result().unwrap(), 0);
        assert!(accept.finish_connect().is_none());
        connect.finish_connect().unwrap().unwrap();
        assert!(connect.finish_connect().is_none());
        let (server, peer) = accept.take_accepted().unwrap().unwrap();
        assert!(accept.take_accepted().is_none());
        // Both are sockets like any other from here on.
        assert_eq!(peer, net::local_addr(&client).unwrap());
        assert_eq!(net::peer_addr(&server).unwrap(), peer);
        assert_eq!(net::peer_addr(&client).unwrap(), addr);
        assert_eq!(net::local_addr(&server).unwrap(), addr);

        // A receive waits for the send.
        port.associate_socket(&server, 3).unwrap();
        let mut recv = Operation::new().unwrap();
        recv.recv(&server, Vec::with_capacity(64), RecvFlags::empty())
            .unwrap();
        assert!(recv.is_pending());
        assert_empty(&port);
        let mut send = Operation::new().unwrap();
        send.send(&client, b"over the port".to_vec(), SendFlags::empty())
            .unwrap();
        let done = collect(&port, 2);
        assert_eq!(of(&done, &send).key(), 2);
        assert_eq!(of(&done, &send).result().unwrap(), 13);
        assert_eq!(of(&done, &recv).key(), 3);
        assert_eq!(of(&done, &recv).result().unwrap(), 13);
        assert_eq!(recv.take_buffer().unwrap(), b"over the port");
        assert_eq!(send.take_buffer().unwrap(), b"over the port");

        // The synchronous calls still work on a socket that has a port,
        // and queue nothing.
        assert_eq!(net::send(&server, b"plain", SendFlags::empty()).unwrap(), 5);
        let mut buf = [0u8; 16];
        assert_eq!(net::recv(&client, &mut buf, RecvFlags::empty()).unwrap(), 5);
        assert_empty(&port);

        // A receive in flight is cancelled like anything else.
        recv.recv(&server, Vec::with_capacity(64), RecvFlags::empty())
            .unwrap();
        assert!(recv.cancel().unwrap());
        let done = collect(&port, 1);
        assert_eq!(done[0].result().unwrap_err().kind(), ErrorKind::Canceled);
        // And one dropped in flight leaves the connection usable.
        let mut dropped = Operation::new().unwrap();
        dropped
            .recv(&server, Vec::with_capacity(64), RecvFlags::empty())
            .unwrap();
        drop(dropped);
        collect(&port, 1);

        // The end of the stream is a receive of nothing.
        net::shutdown(&client, net::Shutdown::Write).unwrap();
        recv.recv(&server, Vec::with_capacity(64), RecvFlags::empty())
            .unwrap();
        let done = collect(&port, 1);
        assert_eq!(done[0].result().unwrap(), 0);
        assert!(recv.take_buffer().unwrap().is_empty());

        // An accept that is cancelled closes its socket, and says so.
        accept.accept(&listener, tcp()).unwrap();
        assert!(accept.cancel().unwrap());
        collect(&port, 1);
        let error = accept.take_accepted().unwrap().unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Canceled);

        // A connection nobody accepts: refused, as the outcome.
        let holder = tcp();
        net::set_reuse_addr(&holder, false).unwrap();
        net::bind(&holder, &v4(0)).unwrap();
        let nobody = net::local_addr(&holder).unwrap();
        let refused = tcp();
        net::bind(&refused, &v4(0)).unwrap();
        port.associate_socket(&refused, 4).unwrap();
        connect.connect(&refused, &nobody).unwrap();
        let done = collect(&port, 1);
        assert_eq!(done[0].key(), 4);
        let error = done[0].result().unwrap_err();
        assert_eq!(error.kind(), ErrorKind::ConnectionRefused, "{error:?}");
        let error = connect.finish_connect().unwrap().unwrap_err();
        assert_eq!(error.kind(), ErrorKind::ConnectionRefused);
        assert_empty(&port);
    }
}
