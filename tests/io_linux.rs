//! Tests of `oscall::io::linux`: io_uring.
//!
//! Whether there is an io_uring to test is up to the environment: an
//! emulator may not pass the system calls on (qemu-user: `ENOSYS`), the
//! system call filter of a container refuses them (Docker's default one:
//! `EPERM`), an administrator can switch it off (`kernel.io_uring_disabled`:
//! `EPERM`), and an old kernel charges the queues to a locked memory limit
//! a container sets low (`ENOMEM`). A test that cannot have a ring says so
//! (`skipped: ...`) and passes. `OSCALL_REQUIRE_IO_URING=1` makes that a
//! failure: CI sets it where io_uring is known to work (the Linux runners
//! themselves), so that the tests cannot all skip unnoticed.
#![cfg(any(target_os = "linux", target_os = "fullrust"))]

mod common;

/// Says what a test skipped: on the standard error output itself, which
/// the test harness does not capture.
macro_rules! note {
    ($($arg:tt)*) => {
        crate::common::note(&format!($($arg)*))
    };
}

use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use oscall::event::{self, Interest};
use oscall::fs::{self, OpenOptions};
use oscall::io::linux::{
    CURRENT_POSITION, Features, Opcode, RawSqe, Ring, Setup, SockAddr, Sqe, SqeFlags, Timespec,
};
use oscall::io::{self, IoSlice, IoSliceMut, SeekFrom};
use oscall::net::{self, Address, Family, OwnedSocket, Protocol, RecvFlags, SendFlags, Type};
use oscall::raw::linux::syscall;
use oscall::{AsHandle, ErrorKind, OwnedHandle};

const EPERM: i32 = 1;
const ENOMEM: i32 = 12;
const EINVAL: i32 = 22;
const ENOSYS: i32 = 38;
const ETIME: i32 = 62;
const ECANCELED: i32 = 125;

/// A long wait that is never meant to end by itself.
const LONG: Duration = Duration::from_secs(60);

/// A ring, or `None` with a note when the environment has no io_uring.
fn ring_with(entries: u32, setup: &Setup) -> Option<Ring> {
    match Ring::with_setup(entries, setup) {
        Ok(ring) => Some(ring),
        Err(error) if matches!(error.raw_os_error(), EPERM | ENOMEM | ENOSYS) => {
            let why = match error.raw_os_error() {
                ENOSYS => "the system call is missing (an emulator, an old kernel)",
                EPERM => {
                    "not permitted (a container's system call filter, kernel.io_uring_disabled)"
                }
                _ => "no memory may be locked for the queues (RLIMIT_MEMLOCK)",
            };
            assert!(
                std::env::var_os("OSCALL_REQUIRE_IO_URING").is_none_or(|v| v.is_empty()),
                "io_uring is required here, and there is none: {error}"
            );
            note!("skipped: no io_uring here: {why}: {error}");
            None
        }
        Err(error) => panic!("io_uring_setup: {error}"),
    }
}

fn ring(entries: u32) -> Option<Ring> {
    ring_with(entries, &Setup::new())
}

/// Submits what is queued and takes `count` completions, in the order they
/// came.
fn reap(ring: &mut Ring, count: usize) -> Vec<oscall::io::linux::Cqe> {
    let mut done = Vec::new();
    while done.len() < count {
        match ring.pop() {
            Some(cqe) => done.push(cqe),
            None => {
                ring.wait(1, None).unwrap();
            }
        }
    }
    done
}

/// The completion of `user_data` among `done`.
fn of(done: &[oscall::io::linux::Cqe], user_data: u64) -> oscall::io::linux::Cqe {
    *done
        .iter()
        .find(|cqe| cqe.user_data() == user_data)
        .unwrap_or_else(|| panic!("no completion of {user_data} in {done:?}"))
}

fn v4(port: u16) -> Address {
    SocketAddr::from((Ipv4Addr::LOCALHOST, port)).into()
}

fn tcp() -> OwnedSocket {
    net::socket(Family::Ipv4, Type::Stream, Protocol::Default).unwrap()
}

#[test]
fn setup() {
    let Some(ring) = ring(5) else { return };
    // Sizes are rounded up to powers of two, and the completion queue is
    // twice the submission queue.
    assert_eq!(ring.sq_entries(), 8);
    assert_eq!(ring.cq_entries(), 16);
    assert_eq!(ring.unsubmitted(), 0);
    assert_eq!(ring.ready(), 0);
    assert_eq!(ring.in_flight(), 0);
    assert!(!ring.overflowed());
    assert_eq!(ring.dropped(), 0);
    // Every kernel oscall supports (5.10) has these.
    let features = ring.features();
    assert!(features.contains(Features::SINGLE_MMAP), "{features:?}");
    assert!(features.contains(Features::NODROP), "{features:?}");
    assert!(features.contains(Features::RW_CUR_POS), "{features:?}");
    assert!(format!("{ring:?}").contains("sq_entries: 8"));

    let err = Ring::new(0).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
    assert_eq!(err.raw_os_error(), EINVAL);
    // Too many, unless the kernel is asked to make do.
    let err = Ring::new(1 << 20).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
    let clamped = Ring::with_setup(1 << 20, &Setup::new().clamp(true)).unwrap();
    assert_eq!(clamped.sq_entries(), 32768);

    let sized = Ring::with_setup(4, &Setup::new().cq_entries(100)).unwrap();
    assert_eq!(sized.sq_entries(), 4);
    assert_eq!(sized.cq_entries(), 128);
    // A completion queue cannot be smaller than the submission queue.
    let err = Ring::with_setup(8, &Setup::new().cq_entries(4)).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput);

    // Newer options: there, or refused as unknown.
    for (name, setup) in [
        ("coop_taskrun", Setup::new().coop_taskrun(true)),
        ("single_issuer", Setup::new().single_issuer(true)),
    ] {
        match Ring::with_setup(4, &setup) {
            Ok(mut ring) => {
                ring.push(Sqe::nop().user_data(1)).unwrap();
                assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 0);
            }
            Err(error) if error.raw_os_error() == EINVAL => {
                note!("skipped: this kernel has no {name}");
            }
            Err(error) => panic!("{name}: {error}"),
        }
    }
}

#[test]
fn nop_and_queues() {
    let Some(mut ring) = ring(4) else { return };
    assert!(ring.pop().is_none());
    // Nothing queued: no system call, and nothing taken.
    assert_eq!(ring.submit().unwrap(), 0);

    for user_data in [10, 20, 30] {
        ring.push(Sqe::nop().user_data(user_data)).unwrap();
    }
    assert_eq!(ring.unsubmitted(), 3);
    assert_eq!(ring.submit().unwrap(), 3);
    assert_eq!(ring.unsubmitted(), 0);
    assert_eq!(ring.in_flight(), 3);
    ring.wait(3, None).unwrap();
    assert_eq!(ring.ready(), 3);
    for user_data in [10, 20, 30] {
        let cqe = ring.pop().unwrap();
        assert_eq!(cqe.user_data(), user_data);
        assert_eq!(cqe.result().unwrap(), 0);
        assert_eq!(cqe.raw_result(), 0);
        assert!(!cqe.has_more());
    }
    assert!(ring.pop().is_none());
    assert_eq!(ring.in_flight(), 0);

    // The submission queue is full when it holds its size, whatever was
    // submitted before (the indexes wrap).
    for round in 0..5u64 {
        for i in 0..4 {
            ring.push(Sqe::nop().user_data(round * 4 + i)).unwrap();
        }
        let err = ring.push(Sqe::nop()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::WouldBlock);
        // `wait` submits too.
        assert_eq!(ring.wait(4, None).unwrap(), 4);
        for i in 0..4 {
            assert_eq!(ring.pop().unwrap().user_data(), round * 4 + i);
        }
    }
    // The widest user data comes back whole, on 32-bit targets too.
    ring.push(Sqe::nop().user_data(u64::MAX - 1)).unwrap();
    assert_eq!(reap(&mut ring, 1)[0].user_data(), u64::MAX - 1);
}

#[test]
fn completion_queue_overflow() {
    // Two submissions at a time, four completions of room.
    let Some(mut ring) = ring(2) else { return };
    assert_eq!(ring.cq_entries(), 4);
    const TOTAL: u64 = 12;
    let mut seen = [false; TOTAL as usize];
    let mut taken = 0;
    let mut take = |ring: &mut Ring, taken: &mut u64| {
        while let Some(cqe) = ring.pop() {
            assert_eq!(cqe.result().unwrap(), 0);
            let slot = &mut seen[cqe.user_data() as usize];
            assert!(!*slot, "{} completed twice", cqe.user_data());
            *slot = true;
            *taken += 1;
        }
    };
    let mut pushed = 0;
    let mut overflowed = false;
    while pushed < TOTAL || ring.unsubmitted() > 0 {
        if pushed < TOTAL && ring.unsubmitted() == 0 {
            ring.push(Sqe::nop().user_data(pushed)).unwrap();
            pushed += 1;
        }
        match ring.submit() {
            Ok(_) => {}
            // Some kernels take nothing more while completions are held
            // back: make room, and have them.
            Err(error) if error.kind() == ErrorKind::ResourceBusy => {
                overflowed = true;
                take(&mut ring, &mut taken);
                ring.wait(0, None).unwrap();
            }
            Err(error) => panic!("submit: {error}"),
        }
        overflowed |= ring.overflowed();
    }
    // Twelve completions cannot be in a queue of four: the kernel holds
    // the others back, and says so.
    assert!(overflowed, "nothing overflowed");
    assert!(ring.ready() <= 4);
    // Nothing is lost: making room and asking brings them all.
    let deadline = Instant::now() + LONG;
    while taken < TOTAL {
        take(&mut ring, &mut taken);
        if taken < TOTAL {
            ring.wait(1, None).unwrap();
        }
        assert!(Instant::now() < deadline);
    }
    assert!(!ring.overflowed());
    assert_eq!(ring.dropped(), 0);
    assert_eq!(ring.in_flight(), 0);
    assert!(ring.pop().is_none());
}

#[test]
fn files() {
    let Some(mut ring) = ring(8) else { return };
    let dir = common::tmp_dir("io_linux_files");
    let path = dir.join("data");
    let c_path = std::ffi::CString::new(path.to_str().unwrap()).unwrap();

    // Open, as `fs::open` would.
    let options = OpenOptions::new().read(true).write(true).create_new(true);
    // SAFETY: the path lives until the completion is taken, below.
    ring.push(unsafe { Sqe::open(&c_path, &options) }.user_data(1))
        .unwrap();
    let opened = reap(&mut ring, 1)[0].result().unwrap();
    // SAFETY: the descriptor was just made by the kernel, for nobody else.
    let file = unsafe { OwnedHandle::from_raw(opened as i32) };
    // Private to the process, as every handle of oscall.
    assert!(!io::is_inheritable(&file).unwrap());
    // A second exclusive creation fails as it does everywhere.
    // SAFETY: as above.
    ring.push(unsafe { Sqe::open(&c_path, &options) }).unwrap();
    let err = reap(&mut ring, 1)[0].result().unwrap_err();
    assert_eq!(err.kind(), ErrorKind::AlreadyExists);

    // Positional writes, out of order, then to the storage.
    let hello = *b"hello, ";
    let world = *b"world";
    // SAFETY: both buffers live until the completions are taken, below.
    unsafe {
        ring.push(Sqe::write(&file, world.as_ptr(), 5, 7).user_data(2))
            .unwrap();
        ring.push(Sqe::write(&file, hello.as_ptr(), 7, 0).user_data(1))
            .unwrap();
    }
    let done = reap(&mut ring, 2);
    assert_eq!(of(&done, 1).result().unwrap(), 7);
    assert_eq!(of(&done, 2).result().unwrap(), 5);
    ring.push(Sqe::fsync(&file, false).user_data(3)).unwrap();
    ring.push(Sqe::fsync(&file, true).user_data(4)).unwrap();
    let done = reap(&mut ring, 2);
    assert_eq!(of(&done, 3).result().unwrap(), 0);
    assert_eq!(of(&done, 4).result().unwrap(), 0);
    assert_eq!(std::fs::read(&path).unwrap(), b"hello, world");

    // A positional read leaves the position of the handle alone.
    let mut buf = [0u8; 32];
    // SAFETY: `buf` lives, unused, until the completion is taken.
    ring.push(unsafe { Sqe::read(&file, buf.as_mut_ptr(), 32, 7) })
        .unwrap();
    assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 5);
    assert_eq!(&buf[..5], b"world");
    assert_eq!(io::seek(&file, SeekFrom::Current(0)).unwrap(), 0);
    // A read at the position moves it.
    // SAFETY: as above.
    ring.push(unsafe { Sqe::read(&file, buf.as_mut_ptr(), 5, CURRENT_POSITION) })
        .unwrap();
    assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 5);
    assert_eq!(&buf[..5], b"hello");
    assert_eq!(io::seek(&file, SeekFrom::Current(0)).unwrap(), 5);
    // The end of the file is a read of nothing.
    // SAFETY: as above.
    ring.push(unsafe { Sqe::read(&file, buf.as_mut_ptr(), 32, 100) })
        .unwrap();
    assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 0);

    // Vectored, far beyond what 32 bits of offset reach.
    let far = 5 << 32;
    let (a, b) = (*b"abc", *b"defgh");
    let out = [IoSlice::new(&a), IoSlice::new(&b)];
    // SAFETY: the array and the buffers live until the completion is taken.
    ring.push(unsafe { Sqe::writev(&file, out.as_ptr(), 2, far) })
        .unwrap();
    assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 8);
    assert_eq!(fs::metadata(path.to_str().unwrap()).unwrap().len(), far + 8);
    let (mut x, mut y) = ([0u8; 2], [0u8; 16]);
    let mut into = [IoSliceMut::new(&mut x), IoSliceMut::new(&mut y)];
    // SAFETY: as above, and nothing else uses the buffers meanwhile.
    ring.push(unsafe { Sqe::readv(&file, into.as_mut_ptr(), 2, far) })
        .unwrap();
    assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 8);
    assert_eq!(&x, b"ab");
    assert_eq!(&y[..6], b"cdefgh");

    // Relative to a directory.
    let dir_handle = fs::open(
        dir.to_str().unwrap(),
        &OpenOptions::new().read(true).directory(true),
    )
    .unwrap();
    // SAFETY: the name is a constant.
    ring.push(unsafe {
        Sqe::openat(
            Some(dir_handle.as_handle()),
            c"data".as_ptr(),
            &OpenOptions::new().read(true),
        )
    })
    .unwrap();
    let second = reap(&mut ring, 1)[0].result().unwrap() as i32;
    // SAFETY: a new descriptor that nothing owns.
    let second = unsafe { OwnedHandle::from_raw(second) };
    let mut start = [0u8; 5];
    assert_eq!(io::read(&second, &mut start).unwrap(), 5);
    assert_eq!(&start, b"hello");
    // And what is not there is not found.
    // SAFETY: the name is a constant.
    ring.push(unsafe {
        Sqe::openat(
            Some(dir_handle.as_handle()),
            c"missing".as_ptr(),
            &OpenOptions::new().read(true),
        )
    })
    .unwrap();
    let err = reap(&mut ring, 1)[0].result().unwrap_err();
    assert_eq!(err.kind(), ErrorKind::NotFound);

    // Closing: the number is no handle afterwards.
    let number = second.as_raw();
    ring.push(Sqe::close(second)).unwrap();
    assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 0);
    // SAFETY: the number is only asked about; nothing else in this test
    // opens a descriptor meanwhile that the call could harm.
    let gone = unsafe { oscall::BorrowedHandle::borrow_raw(number) };
    assert!(
        io::is_inheritable(gone).is_err() || number != opened as i32,
        "the descriptor is still open"
    );
    assert_eq!(ring.in_flight(), 0);
}

#[test]
fn registered_buffers_and_files() {
    let Some(mut ring) = ring(8) else { return };
    let dir = common::tmp_dir("io_linux_registered");
    let path = dir.join("data");
    std::fs::write(&path, b"0123456789").unwrap();
    let file = fs::open(
        path.to_str().unwrap(),
        &OpenOptions::new().read(true).write(true),
    )
    .unwrap();

    // Files by index: the ring holds them, the handle need not stay.
    let (pipe_read, pipe_write) = io::pipe().unwrap();
    ring.register_files(&[file.as_handle(), pipe_read.as_handle()])
        .unwrap();
    let err = ring.register_files(&[file.as_handle()]).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::ResourceBusy);
    drop(pipe_read);
    io::write(&pipe_write, b"piped").unwrap();
    let mut buf = [0u8; 16];
    // SAFETY: `buf` lives, unused, until the completion is taken. The
    // handle given is replaced by the index.
    ring.push(unsafe { Sqe::read(&file, buf.as_mut_ptr(), 16, CURRENT_POSITION) }.fixed_file(1))
        .unwrap();
    assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 5);
    assert_eq!(&buf[..5], b"piped");
    // An index nothing is registered at.
    ring.push(Sqe::fsync(&file, false).fixed_file(7)).unwrap();
    let err = reap(&mut ring, 1)[0].result().unwrap_err();
    assert_eq!(err.kind(), ErrorKind::BadHandle);
    ring.unregister_files().unwrap();
    assert!(ring.unregister_files().is_err());

    // Buffers by index.
    let mut memory = vec![0u8; 8192];
    let mut other = vec![0u8; 4096];
    let registered =
        ring.register_buffers(&[IoSliceMut::new(&mut memory), IoSliceMut::new(&mut other)]);
    match registered {
        Ok(()) => {}
        Err(error) if error.raw_os_error() == ENOMEM => {
            note!("skipped: no memory may be locked for registered buffers: {error}");
            return;
        }
        Err(error) => panic!("register_buffers: {error}"),
    }
    let err = ring
        .register_buffers(&[IoSliceMut::new(&mut [0u8; 16])])
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::ResourceBusy);
    // SAFETY: the registered memory lives, and is not used otherwise,
    // until the completions are taken.
    ring.push(unsafe { Sqe::read_fixed(&file, memory.as_mut_ptr().add(100), 10, 0, 0) })
        .unwrap();
    assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 10);
    assert_eq!(&memory[100..110], b"0123456789");
    other[..4].copy_from_slice(b"WXYZ");
    // SAFETY: as above.
    ring.push(unsafe { Sqe::write_fixed(&file, other.as_ptr(), 4, 3, 1) })
        .unwrap();
    assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 4);
    assert_eq!(std::fs::read(&path).unwrap(), b"012WXYZ789");
    // Memory that is not within the buffer named is refused.
    // SAFETY: nothing is transferred.
    ring.push(unsafe { Sqe::read_fixed(&file, memory.as_mut_ptr(), 10, 0, 1) })
        .unwrap();
    assert!(reap(&mut ring, 1)[0].result().is_err());
    ring.unregister_buffers().unwrap();
    assert!(ring.unregister_buffers().is_err());
}

#[test]
fn completes_later_and_cancel() {
    let Some(mut ring) = ring(8) else { return };
    let (read, write) = io::pipe().unwrap();

    // A read of an empty pipe is in flight until something is written.
    let mut buf = [0u8; 16];
    // SAFETY: `buf` lives, unused, until the completion is taken: every
    // path below takes it, or fails the test.
    ring.push(unsafe { Sqe::read(&read, buf.as_mut_ptr(), 16, CURRENT_POSITION) }.user_data(1))
        .unwrap();
    assert_eq!(ring.submit().unwrap(), 1);
    assert_eq!(ring.wait(0, None).unwrap(), 0);
    assert_eq!(ring.ready(), 0);
    assert_eq!(ring.in_flight(), 1);
    assert_eq!(io::write(&write, b"later").unwrap(), 5);
    ring.wait(1, None).unwrap();
    let cqe = ring.pop().unwrap();
    assert_eq!(cqe.user_data(), 1);
    assert_eq!(cqe.result().unwrap(), 5);
    assert_eq!(&buf[..5], b"later");
    assert_eq!(ring.in_flight(), 0);

    // Cancelled, it completes all the same, and says so.
    // SAFETY: as above.
    ring.push(unsafe { Sqe::read(&read, buf.as_mut_ptr(), 16, CURRENT_POSITION) }.user_data(2))
        .unwrap();
    ring.submit().unwrap();
    ring.push(Sqe::cancel(2).user_data(3)).unwrap();
    let done = reap(&mut ring, 2);
    let cancelled = of(&done, 2).result().unwrap_err();
    assert_eq!(cancelled.raw_os_error(), ECANCELED);
    assert_eq!(cancelled.kind(), ErrorKind::Canceled);
    match of(&done, 3).result() {
        Ok(0) => {}
        // The operation was running: it was asked to stop, and did.
        Err(error) if error.kind() == ErrorKind::InProgress => {}
        other => panic!("cancel: {other:?}"),
    }
    assert_eq!(ring.in_flight(), 0);

    // Nothing to cancel: not found.
    ring.push(Sqe::cancel(99)).unwrap();
    let err = reap(&mut ring, 1)[0].result().unwrap_err();
    assert_eq!(err.kind(), ErrorKind::NotFound);

    // The end of a pipe is a read of nothing.
    drop(write);
    // SAFETY: as above.
    ring.push(unsafe { Sqe::read(&read, buf.as_mut_ptr(), 16, CURRENT_POSITION) })
        .unwrap();
    assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 0);
    // And writing to one that has no reader is a broken pipe, with no
    // signal that the test would die of... which `SIGPIPE` being ignored
    // in a Rust program guarantees, not io_uring.
    let (read, write) = io::pipe().unwrap();
    drop(read);
    // SAFETY: a constant.
    ring.push(unsafe { Sqe::write(&write, b"x".as_ptr(), 1, CURRENT_POSITION) })
        .unwrap();
    let err = reap(&mut ring, 1)[0].result().unwrap_err();
    assert_eq!(err.kind(), ErrorKind::BrokenPipe);
}

#[test]
fn dropped_with_an_operation_in_flight() {
    let Some(mut ring) = ring(4) else { return };
    let (read, write) = io::pipe().unwrap();
    // The contract: memory whose completion is never taken is never
    // freed. This buffer is leaked for that reason.
    let buf: &'static mut [u8; 64] = Box::leak(Box::new([0u8; 64]));
    // SAFETY: `buf` lives for ever.
    ring.push(unsafe { Sqe::read(&read, buf.as_mut_ptr(), 64, CURRENT_POSITION) })
        .unwrap();
    ring.submit().unwrap();
    assert_eq!(ring.in_flight(), 1);
    drop(ring);
    // The pipe is as it was: the kernel cancelled the read, or will.
    assert_eq!(io::write(&write, b"still here").unwrap(), 10);
    // Another ring is not disturbed by the end of the first.
    let mut second = Ring::new(4).unwrap();
    second.push(Sqe::nop().user_data(5)).unwrap();
    assert_eq!(reap(&mut second, 1)[0].user_data(), 5);
}

#[test]
fn sockets() {
    let Some(mut ring) = ring(8) else { return };
    let listener = tcp();
    net::bind(&listener, &v4(0)).unwrap();
    net::listen(&listener, 8).unwrap();
    let addr = net::local_addr(&listener).unwrap();

    // Accept and connect, both in flight at once.
    let client = tcp();
    let mut peer = SockAddr::new();
    assert_eq!(peer.address(), None);
    let target = SockAddr::from_address(&addr).unwrap();
    assert_eq!(target.address(), Some(addr));
    // SAFETY: both addresses live, and `peer` is not used, until the
    // completions are taken.
    unsafe {
        ring.push(Sqe::accept(&listener, &raw mut peer).user_data(1))
            .unwrap();
        ring.push(Sqe::connect(&client, &raw const target).user_data(2))
            .unwrap();
    }
    let done = reap(&mut ring, 2);
    assert_eq!(of(&done, 2).result().unwrap(), 0);
    let accepted = of(&done, 1).result().unwrap();
    // SAFETY: a new socket that nothing owns.
    let server = unsafe { OwnedSocket::from_raw(accepted as i32) };
    // The address the kernel wrote is the client's, and the socket is
    // private to the process.
    assert_eq!(peer.address(), Some(net::local_addr(&client).unwrap()));
    assert_eq!(net::peer_addr(&server).unwrap(), peer.address().unwrap());
    // SAFETY: the socket stays open while the handle is used.
    let as_handle = unsafe { oscall::BorrowedHandle::borrow_raw(server.as_raw()) };
    assert!(!io::is_inheritable(as_handle).unwrap());

    // A receive waits for the send.
    let mut buf = [0u8; 64];
    // SAFETY: `buf` lives, unused, until the completion is taken.
    ring.push(unsafe { Sqe::recv(&server, buf.as_mut_ptr(), 64, RecvFlags::empty()) }.user_data(3))
        .unwrap();
    ring.submit().unwrap();
    assert_eq!(ring.wait(0, None).unwrap(), 0);
    assert_eq!(ring.ready(), 0);
    let message = *b"over the ring";
    // SAFETY: `message` lives until the completion is taken.
    ring.push(unsafe { Sqe::send(&client, message.as_ptr(), 13, SendFlags::empty()) }.user_data(4))
        .unwrap();
    let done = reap(&mut ring, 2);
    assert_eq!(of(&done, 4).result().unwrap(), 13);
    assert_eq!(of(&done, 3).result().unwrap(), 13);
    assert_eq!(&buf[..13], b"over the ring");

    // Without an address to fill.
    let second = tcp();
    // SAFETY: `target` lives until the completions are taken.
    unsafe {
        ring.push(Sqe::accept(&listener, core::ptr::null_mut()).user_data(5))
            .unwrap();
        ring.push(Sqe::connect(&second, &raw const target).user_data(6))
            .unwrap();
    }
    let done = reap(&mut ring, 2);
    assert_eq!(of(&done, 6).result().unwrap(), 0);
    // SAFETY: a new socket that nothing owns.
    drop(unsafe { OwnedSocket::from_raw(of(&done, 5).result().unwrap() as i32) });

    // The end of the stream is a receive of nothing.
    let probe = ring.probe().unwrap();
    if probe.supports(Opcode::Shutdown) {
        ring.push(Sqe::shutdown(&client, net::Shutdown::Write).user_data(7))
            .unwrap();
        assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 0);
    } else {
        note!("skipped: this kernel has no shutdown operation (Linux 5.11)");
        net::shutdown(&client, net::Shutdown::Write).unwrap();
    }
    // SAFETY: as above.
    ring.push(unsafe { Sqe::recv(&server, buf.as_mut_ptr(), 64, RecvFlags::empty()) })
        .unwrap();
    assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 0);
    // Sending on what was shut down: a broken pipe, and no signal.
    // SAFETY: as above.
    ring.push(unsafe { Sqe::send(&client, message.as_ptr(), 13, SendFlags::empty()) })
        .unwrap();
    let err = reap(&mut ring, 1)[0].result().unwrap_err();
    assert_eq!(err.kind(), ErrorKind::BrokenPipe);

    // A connection nobody accepts: refused.
    let holder = tcp();
    net::bind(&holder, &v4(0)).unwrap();
    let nobody = SockAddr::from_address(&net::local_addr(&holder).unwrap()).unwrap();
    let third = tcp();
    // SAFETY: `nobody` lives until the completion is taken.
    ring.push(unsafe { Sqe::connect(&third, &raw const nobody) })
        .unwrap();
    let err = reap(&mut ring, 1)[0].result().unwrap_err();
    assert_eq!(err.kind(), ErrorKind::ConnectionRefused);
    assert_eq!(ring.in_flight(), 0);
}

#[test]
fn timeouts() {
    let Some(mut ring) = ring(8) else { return };
    let short = Timespec::from(Duration::from_millis(60));
    let long = Timespec::from(LONG);
    assert_eq!(long.sec, 60);

    // A timeout expires, and says so.
    let start = Instant::now();
    // SAFETY: the time lives until the completion is taken.
    ring.push(unsafe { Sqe::timeout(&raw const short, 0) }.user_data(1))
        .unwrap();
    let err = reap(&mut ring, 1)[0].result().unwrap_err();
    assert!(start.elapsed() >= Duration::from_millis(60));
    assert_eq!(err.raw_os_error(), ETIME);
    assert_eq!(err.kind(), ErrorKind::TimedOut);

    // At a time of the monotonic clock.
    let at = oscall::time::Clock::Monotonic.now().unwrap() + Duration::from_millis(60);
    let at_spec = Timespec::from(at);
    // SAFETY: as above.
    ring.push(unsafe { Sqe::timeout_at(&raw const at_spec, 0) })
        .unwrap();
    let err = reap(&mut ring, 1)[0].result().unwrap_err();
    assert_eq!(err.raw_os_error(), ETIME);
    assert!(oscall::time::Clock::Monotonic.now().unwrap() >= at);

    // Or completes with success once enough else has completed.
    // SAFETY: as above.
    ring.push(unsafe { Sqe::timeout(&raw const long, 2) }.user_data(1))
        .unwrap();
    ring.submit().unwrap();
    ring.push(Sqe::nop().user_data(2)).unwrap();
    ring.push(Sqe::nop().user_data(3)).unwrap();
    let done = reap(&mut ring, 3);
    assert_eq!(of(&done, 1).result().unwrap(), 0);

    // Removed, it is cancelled.
    // SAFETY: as above.
    ring.push(unsafe { Sqe::timeout(&raw const long, 0) }.user_data(4))
        .unwrap();
    ring.submit().unwrap();
    ring.push(Sqe::timeout_remove(4).user_data(5)).unwrap();
    let done = reap(&mut ring, 2);
    assert_eq!(of(&done, 5).result().unwrap(), 0);
    assert_eq!(
        of(&done, 4).result().unwrap_err().kind(),
        ErrorKind::Canceled
    );
    ring.push(Sqe::timeout_remove(4)).unwrap();
    let err = reap(&mut ring, 1)[0].result().unwrap_err();
    assert_eq!(err.kind(), ErrorKind::NotFound);

    // A linked timeout bounds the operation before it.
    let (read, _write) = io::pipe().unwrap();
    let mut buf = [0u8; 8];
    let start = Instant::now();
    // SAFETY: `buf` and the time live until the completions are taken.
    unsafe {
        ring.push(
            Sqe::read(&read, buf.as_mut_ptr(), 8, CURRENT_POSITION)
                .flags(SqeFlags::LINK)
                .user_data(6),
        )
        .unwrap();
        ring.push(Sqe::link_timeout(&raw const short).user_data(7))
            .unwrap();
    }
    let done = reap(&mut ring, 2);
    assert!(start.elapsed() >= Duration::from_millis(60));
    let read_error = of(&done, 6).result().unwrap_err();
    assert!(
        matches!(
            read_error.kind(),
            ErrorKind::Canceled | ErrorKind::Interrupted
        ),
        "{read_error:?}"
    );
    assert_eq!(of(&done, 7).result().unwrap_err().raw_os_error(), ETIME);

    // The wait itself can be bounded, where the kernel can.
    if ring.features().contains(Features::EXT_ARG) {
        let start = Instant::now();
        assert_eq!(ring.wait(1, Some(Duration::from_millis(60))).unwrap(), 0);
        assert!(start.elapsed() >= Duration::from_millis(60));
        assert_eq!(ring.ready(), 0);
        // What is submitted with it is counted, and what is there ends it.
        ring.push(Sqe::nop().user_data(8)).unwrap();
        assert_eq!(ring.wait(1, Some(LONG)).unwrap(), 1);
        assert_eq!(ring.pop().unwrap().user_data(), 8);
        // No time at all: a look.
        assert_eq!(ring.wait(1, Some(Duration::ZERO)).unwrap(), 0);
    } else {
        note!("skipped: this kernel's io_uring_enter takes no timeout (Linux 5.11)");
        let err = ring.wait(1, Some(Duration::ZERO)).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Unsupported);
    }
    assert_eq!(ring.in_flight(), 0);
}

#[test]
fn polling() {
    let Some(mut ring) = ring(8) else { return };
    let (read, write) = io::pipe().unwrap();

    // Not ready: in flight, until it is.
    ring.push(Sqe::poll_add(&read, Interest::READABLE).user_data(1))
        .unwrap();
    ring.submit().unwrap();
    assert_eq!(ring.wait(0, None).unwrap(), 0);
    assert_eq!(ring.ready(), 0);
    io::write(&write, b"x").unwrap();
    let cqe = reap(&mut ring, 1)[0];
    assert!(cqe.result().unwrap() > 0);
    assert!(cqe.readiness().is_readable());
    assert!(!cqe.readiness().contains(event::Readiness::WRITABLE));
    // Ready already: at once, and once.
    ring.push(Sqe::poll_add(&write, Interest::WRITABLE).user_data(2))
        .unwrap();
    let cqe = reap(&mut ring, 1)[0];
    assert!(cqe.readiness().contains(event::Readiness::WRITABLE));
    assert_eq!(ring.wait(0, None).unwrap(), 0);
    assert_eq!(ring.ready(), 0);

    // Removed before it has anything to say.
    let (idle, _keep) = io::pipe().unwrap();
    ring.push(Sqe::poll_add(&idle, Interest::READABLE).user_data(3))
        .unwrap();
    ring.submit().unwrap();
    ring.push(Sqe::poll_remove(3).user_data(4)).unwrap();
    let done = reap(&mut ring, 2);
    assert_eq!(of(&done, 4).result().unwrap(), 0);
    let removed = of(&done, 3);
    assert_eq!(removed.result().unwrap_err().kind(), ErrorKind::Canceled);
    assert!(removed.readiness().is_empty());
    ring.push(Sqe::poll_remove(3)).unwrap();
    let err = reap(&mut ring, 1)[0].result().unwrap_err();
    assert_eq!(err.kind(), ErrorKind::NotFound);
}

#[test]
fn event_descriptor_and_poll() {
    let Some(mut ring) = ring(8) else { return };
    const O_CLOEXEC: usize = 0o2000000;
    // SAFETY: eventfd2 takes two integers and makes a descriptor.
    let fd = unsafe { syscall!(EVENTFD2, 0, O_CLOEXEC) }.unwrap();
    // SAFETY: the descriptor was just made.
    let eventfd = unsafe { OwnedHandle::from_raw(fd as i32) };
    ring.register_eventfd(&eventfd).unwrap();
    let err = ring.register_eventfd(&eventfd).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::ResourceBusy);

    let ready = |handle: oscall::BorrowedHandle<'_>| {
        let mut entries = [event::unix::poll_entry(&handle, Interest::READABLE)];
        event::poll(&mut entries, Some(Duration::ZERO)).unwrap() == 1
    };
    // Nothing completed: neither the event descriptor nor the ring itself
    // is readable.
    assert!(!ready(eventfd.as_handle()));
    assert!(!ready(ring.as_handle()));
    ring.push(Sqe::nop().user_data(1)).unwrap();
    ring.wait(1, None).unwrap();
    assert!(ready(eventfd.as_handle()));
    assert!(ready(ring.as_handle()));
    // The counter says how many times completions were posted.
    let mut count = [0u8; 8];
    assert_eq!(io::read(&eventfd, &mut count).unwrap(), 8);
    assert_eq!(u64::from_ne_bytes(count), 1);
    assert_eq!(ring.pop().unwrap().user_data(), 1);
    assert!(!ready(ring.as_handle()));

    ring.unregister_eventfd().unwrap();
    assert!(ring.unregister_eventfd().is_err());
    ring.push(Sqe::nop().user_data(2)).unwrap();
    assert_eq!(reap(&mut ring, 1)[0].user_data(), 2);
    assert!(!ready(eventfd.as_handle()));
}

#[test]
fn probe() {
    let Some(ring) = ring(2) else { return };
    let probe = ring.probe().unwrap();
    // What the oldest kernel oscall supports has: everything this module
    // makes an entry of, but `shutdown`.
    for opcode in [
        Opcode::Nop,
        Opcode::Readv,
        Opcode::Writev,
        Opcode::Fsync,
        Opcode::ReadFixed,
        Opcode::WriteFixed,
        Opcode::PollAdd,
        Opcode::PollRemove,
        Opcode::Timeout,
        Opcode::TimeoutRemove,
        Opcode::Accept,
        Opcode::AsyncCancel,
        Opcode::LinkTimeout,
        Opcode::Connect,
        Opcode::Openat,
        Opcode::Close,
        Opcode::Read,
        Opcode::Write,
        Opcode::Send,
        Opcode::Recv,
    ] {
        assert!(probe.supports(opcode), "{opcode:?}");
        assert!(probe.supports_raw(opcode as u8));
    }
    assert!(probe.last_opcode() >= Opcode::Splice as u8);
    assert!(!probe.supports_raw(255));
    assert!(format!("{probe:?}").contains("last_opcode"));
    note!(
        "io_uring here: last opcode {}, features {:?}",
        probe.last_opcode(),
        ring.features()
    );
}

#[test]
fn links_drain_and_raw() {
    let Some(mut ring) = ring(8) else { return };
    let dir = common::tmp_dir("io_linux_links");
    let path = dir.join("data");
    let file = fs::open(
        path.to_str().unwrap(),
        &OpenOptions::new().read(true).write(true).create(true),
    )
    .unwrap();

    // A link runs in order: the read sees what the write before it wrote.
    let data = *b"linked";
    let mut buf = [0u8; 6];
    // SAFETY: both buffers live until the completions are taken.
    unsafe {
        ring.push(
            Sqe::write(&file, data.as_ptr(), 6, 0)
                .flags(SqeFlags::LINK)
                .user_data(1),
        )
        .unwrap();
        ring.push(
            Sqe::fsync(&file, true)
                .flags(SqeFlags::HARD_LINK)
                .user_data(2),
        )
        .unwrap();
        ring.push(Sqe::read(&file, buf.as_mut_ptr(), 6, 0).user_data(3))
            .unwrap();
    }
    let done = reap(&mut ring, 3);
    assert_eq!(of(&done, 1).result().unwrap(), 6);
    assert_eq!(of(&done, 2).result().unwrap(), 0);
    assert_eq!(of(&done, 3).result().unwrap(), 6);
    assert_eq!(&buf, b"linked");

    // A link is broken by a failure: what follows is cancelled.
    let (read, write) = io::pipe().unwrap();
    drop(read);
    // SAFETY: a constant.
    ring.push(
        unsafe { Sqe::write(&write, b"x".as_ptr(), 1, CURRENT_POSITION) }
            .flags(SqeFlags::LINK)
            .user_data(4),
    )
    .unwrap();
    ring.push(Sqe::nop().user_data(5)).unwrap();
    let done = reap(&mut ring, 2);
    assert_eq!(
        of(&done, 4).result().unwrap_err().kind(),
        ErrorKind::BrokenPipe
    );
    assert_eq!(
        of(&done, 5).result().unwrap_err().kind(),
        ErrorKind::Canceled
    );

    // Drained and forced to a worker: they complete all the same.
    ring.push(Sqe::nop().user_data(6)).unwrap();
    ring.push(Sqe::nop().flags(SqeFlags::DRAIN).user_data(7))
        .unwrap();
    ring.push(Sqe::nop().flags(SqeFlags::ASYNC).user_data(8))
        .unwrap();
    let done = reap(&mut ring, 3);
    for user_data in 6..=8 {
        assert_eq!(of(&done, user_data).result().unwrap(), 0);
    }

    // An entry made by hand: the same no-operation, and an operation no
    // kernel has.
    let raw = RawSqe {
        user_data: 9,
        fd: -1,
        ..RawSqe::default()
    };
    assert_eq!(*Sqe::nop().user_data(9).as_raw(), raw);
    // SAFETY: neither entry names memory.
    unsafe {
        ring.push(Sqe::from_raw(raw)).unwrap();
        ring.push(Sqe::from_raw(RawSqe {
            opcode: 255,
            user_data: 10,
            ..RawSqe::default()
        }))
        .unwrap();
    }
    let done = reap(&mut ring, 2);
    assert_eq!(of(&done, 9).result().unwrap(), 0);
    let err = of(&done, 10).result().unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
    assert_eq!(ring.in_flight(), 0);
}

#[test]
fn moves_between_threads() {
    let Some(mut ring) = ring(8) else { return };
    let (read, write) = io::pipe().unwrap();
    // Leaked: the read is in flight while the ring changes threads, and a
    // failed assertion must not free what the kernel may write to.
    let buf: &'static mut [u8; 8] = Box::leak(Box::new([0u8; 8]));
    let pointer = buf.as_mut_ptr();
    // SAFETY: `buf` lives for ever, and is read only after the completion.
    ring.push(unsafe { Sqe::read(&read, pointer, 8, CURRENT_POSITION) }.user_data(1))
        .unwrap();
    ring.submit().unwrap();
    // Submitted by this thread, reaped by another.
    let reaper = std::thread::spawn(move || {
        let done = reap(&mut ring, 1);
        assert_eq!(done[0].user_data(), 1);
        assert_eq!(done[0].result().unwrap(), 4);
        // And that thread submits in turn.
        ring.push(Sqe::nop().user_data(2)).unwrap();
        assert_eq!(reap(&mut ring, 1)[0].user_data(), 2);
        ring
    });
    io::write(&write, b"sent").unwrap();
    let ring = reaper.join().unwrap();
    assert_eq!(&buf[..4], b"sent");
    assert_eq!(ring.in_flight(), 0);
    // Shared by reference, a ring can be looked at.
    std::thread::scope(|scope| {
        scope.spawn(|| assert_eq!(ring.ready(), 0));
    });
}
