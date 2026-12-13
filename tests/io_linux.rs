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
use oscall::fs::unix::XattrMode;
use oscall::fs::{self, OpenOptions};
use oscall::io::linux::{
    Advice, BufRing, CURRENT_POSITION, Cancel, DirectSlot, EpollEvent, EpollOp, FallocateMode,
    Features, FileSlot, FutexWaitv, IncBufRing, MsgHdr, Opcode, OpenHow, RawSqe, RecvMsgOut,
    RegisterOp, RenameFlags, ResolveFlags, Restriction, Ring, SendBufRing, Setup, SockAddr,
    SpliceFlags, Sqe, SqeFlags, Statx, SyncRangeFlags, Timespec, WaitInfo,
};
use oscall::io::{self, IoSlice, IoSliceMut, SeekFrom};
use oscall::net::{self, Address, Family, OwnedSocket, Protocol, RecvFlags, SendFlags, Type};
use oscall::raw::linux::syscall;
use oscall::{AsHandle, ErrorKind, OwnedHandle};

const EPERM: i32 = 1;
const ENXIO: i32 = 6;
const EXDEV: i32 = 18;
const ENFILE: i32 = 23;
const ENODATA: i32 = 61;
const ECHILD: i32 = 10;
const ENOMEM: i32 = 12;
const EACCES: i32 = 13;
const EINVAL: i32 = 22;
const ENOSYS: i32 = 38;
const ETIME: i32 = 62;
const EBADFD: i32 = 77;
const ENOBUFS: i32 = 105;
const ECANCELED: i32 = 125;

/// A long wait that is never meant to end by itself.
const LONG: Duration = Duration::from_secs(60);

/// Held for reading by every test, from its first ring to its end, and
/// for writing while a child process is created: a child holds every
/// descriptor of the process until it runs its program, and a pipe whose
/// other end a test has just closed is then not closed yet (no end of
/// stream, no broken pipe). See `docs/internals.md`.
static NO_CHILD_IS_BORN: std::sync::RwLock<()> = std::sync::RwLock::new(());

thread_local! {
    static NO_CHILD: std::cell::RefCell<Option<std::sync::RwLockReadGuard<'static, ()>>> =
        const { std::cell::RefCell::new(None) };
}

/// Keeps child processes from being created until this test, which is
/// this thread, ends.
fn no_child() {
    NO_CHILD.with(|held| {
        let mut held = held.borrow_mut();
        if held.is_none() {
            *held = Some(
                NO_CHILD_IS_BORN
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            );
        }
    });
}

/// A ring, or `None` with a note when the environment has no io_uring.
fn ring_with(entries: u32, setup: &Setup) -> Option<Ring> {
    no_child();
    match Ring::with_setup(entries, setup) {
        Ok(ring) => Some(ring),
        Err(error) if matches!(error.raw_os_error(), EPERM | ENOMEM | ENOSYS) => {
            let why = match error.raw_os_error() {
                ENOSYS => "the system call is missing (an emulator, an old kernel)",
                EPERM => {
                    "not permitted (a container's system call filter, kernel.io_uring_disabled)"
                }
                _ => "insufficient memory for the queues (check RLIMIT_MEMLOCK)",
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
    drop(ring);

    let err = Ring::new(0).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
    assert_eq!(err.raw_os_error(), EINVAL);
    // Too many, unless the kernel is asked to make do.
    let err = Ring::new(1 << 20).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
    // This requires the largest queues the kernel supports. On a busy
    // host the allocation can transiently fail even when small rings
    // succeed. Retry only ENOMEM.
    let setup = Setup::new().clamp(true);
    let mut clamped = Ring::with_setup(1 << 20, &setup);
    for delay in [10, 25, 50, 100, 200, 400] {
        if !matches!(&clamped, Err(e) if e.raw_os_error() == ENOMEM) {
            break;
        }
        std::thread::sleep(Duration::from_millis(delay));
        clamped = Ring::with_setup(1 << 20, &setup);
    }
    match clamped {
        Ok(ring) => assert_eq!(ring.sq_entries(), 32768),
        // Check the resource limit independently with an ordinary ring
        // of exactly that size. ring_with keeps OSCALL_REQUIRE_IO_URING
        // strict, and the remaining setup checks still run otherwise.
        Err(e) if e.raw_os_error() == ENOMEM && ring_with(32768, &Setup::new()).is_none() => {
            note!("skipped: maximum ring size unavailable");
            assert_eq!(Ring::with_setup(4, &setup).unwrap().sq_entries(), 4);
        }
        Err(e) => panic!("clamping the submission queue: {e}"),
    }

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
    if ring.probe().supports(Opcode::Shutdown) {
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
    let probe = ring.probe();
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
        Opcode::Sendmsg,
        Opcode::Recvmsg,
        Opcode::Fallocate,
        Opcode::Statx,
        Opcode::Fadvise,
        Opcode::Madvise,
        Opcode::Splice,
        Opcode::ProvideBuffers,
        Opcode::RemoveBuffers,
        Opcode::Tee,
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

    // An entry made by hand: the same no-operation, and one the kernel
    // finds wrong (a flag of `fsync` that does not exist).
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
            op_flags: 1 << 20,
            user_data: 10,
            ..*Sqe::fsync(&file, false).as_raw()
        }))
        .unwrap();
    }
    let done = reap(&mut ring, 2);
    assert_eq!(of(&done, 9).result().unwrap(), 0);
    let err = of(&done, 10).result().unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
    assert_eq!(ring.in_flight(), 0);

    // An operation no kernel has is refused before it is queued: the ring
    // asked the kernel what there is.
    // SAFETY: the entry names no memory.
    let unknown = unsafe {
        Sqe::from_raw(RawSqe {
            opcode: 255,
            ..RawSqe::default()
        })
    };
    let err = ring.push(unknown).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Unsupported);
    assert_eq!(ring.unsubmitted(), 0);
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

// ---------------------------------------------------------------------------
// What came after Linux 5.10
// ---------------------------------------------------------------------------

/// The release of the running kernel, or (0, 0) if it cannot be read.
fn kernel() -> (u32, u32) {
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    let mut parts = release
        .split(|c: char| !c.is_ascii_digit())
        .map(|part| part.parse().unwrap_or(0));
    (parts.next().unwrap_or(0), parts.next().unwrap_or(0))
}

/// Whether the kernel has the operation, which came with the release
/// `since`. A kernel that should have it and has not is a failure; an
/// older one is a test skipped, and said.
fn has(ring: &Ring, opcode: Opcode, since: (u32, u32)) -> bool {
    if ring.probe().supports(opcode) {
        return true;
    }
    assert!(
        kernel() < since,
        "Linux {:?} has no {opcode:?}, which came with {since:?}",
        kernel()
    );
    note!(
        "skipped: Linux {:?} has no {opcode:?} (Linux {}.{})",
        kernel(),
        since.0,
        since.1
    );
    false
}

/// Whether `error` is how a kernel older than `since` refuses `what`, a
/// way of using something it has: `EINVAL` is all it says. From a kernel
/// that should know, it is a failure.
fn too_old(what: &str, since: (u32, u32), error: &oscall::Error) -> bool {
    let refused = error.raw_os_error() == EINVAL || error.kind() == ErrorKind::Unsupported;
    if !refused {
        return false;
    }
    assert!(
        kernel() < since,
        "Linux {:?} refused {what}, which came with {since:?}: {error}",
        kernel()
    );
    note!(
        "skipped: Linux {:?} has no {what} (Linux {}.{})",
        kernel(),
        since.0,
        since.1
    );
    true
}

/// A ring made with an option that came with `since`, or `None` (said)
/// on an older kernel, and where there is no io_uring at all.
fn ring_since(entries: u32, setup: &Setup, what: &str, since: (u32, u32)) -> Option<Ring> {
    // Is there io_uring at all? That is said, or fails, by `ring`.
    drop(ring(1)?);
    match Ring::with_setup(entries, setup) {
        Ok(ring) => Some(ring),
        Err(error) if too_old(what, since, &error) => None,
        Err(error) => panic!("{what}: {error}"),
    }
}

/// Polls until `done` says so, for as long as a test may take.
fn eventually(mut done: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + LONG;
    while !done() {
        if Instant::now() > deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    true
}

fn stream_pair() -> (OwnedSocket, OwnedSocket) {
    net::unix::pair(Type::Stream).unwrap()
}

fn tcp_pair() -> (OwnedSocket, OwnedSocket) {
    let listener = tcp();
    net::bind(&listener, &v4(0)).unwrap();
    net::listen(&listener, 8).unwrap();
    let client = tcp();
    net::connect(&client, &net::local_addr(&listener).unwrap()).unwrap();
    let (server, _) = net::accept(&listener).unwrap();
    (client, server)
}

#[test]
fn setup_options() {
    let Some(_) = ring(1) else { return };

    // An entry the kernel cannot start ends the batch: what follows it
    // stays queued...
    let bad = |user_data| {
        // SAFETY: the entry names no memory.
        unsafe {
            Sqe::from_raw(RawSqe {
                op_flags: 1 << 20,
                user_data,
                ..*Sqe::fsync(io::stdout().unwrap(), false).as_raw()
            })
        }
    };
    let mut plain = Ring::new(8).unwrap();
    plain.push(Sqe::nop().user_data(1)).unwrap();
    plain.push(bad(2)).unwrap();
    plain.push(Sqe::nop().user_data(3)).unwrap();
    assert_eq!(plain.submit().unwrap(), 2);
    assert_eq!(plain.unsubmitted(), 1);
    assert_eq!(plain.in_flight(), 2);
    let done = reap(&mut plain, 3);
    assert_eq!(
        of(&done, 2).result().unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(of(&done, 3).result().unwrap(), 0);
    assert_eq!(plain.in_flight(), 0);
    // ... unless the ring was asked to go on.
    let all = Setup::new().submit_all(true);
    if let Some(mut ring) = ring_since(8, &all, "submit_all", (5, 18)) {
        ring.push(Sqe::nop().user_data(1)).unwrap();
        ring.push(bad(2)).unwrap();
        ring.push(Sqe::nop().user_data(3)).unwrap();
        assert_eq!(ring.submit().unwrap(), 3);
        assert_eq!(ring.unsubmitted(), 0);
        let done = reap(&mut ring, 3);
        assert!(of(&done, 2).result().is_err());
        assert_eq!(of(&done, 3).result().unwrap(), 0);
    }

    // A ring that starts disabled takes nothing until it is enabled.
    let mut ring = Ring::with_setup(4, &Setup::new().disabled(true)).unwrap();
    ring.push(Sqe::nop().user_data(1)).unwrap();
    let err = ring.submit().unwrap_err();
    assert_eq!(err.raw_os_error(), EBADFD);
    assert_eq!(ring.unsubmitted(), 1);
    ring.enable().unwrap();
    assert_eq!(ring.enable().unwrap_err().raw_os_error(), EBADFD);
    assert_eq!(reap(&mut ring, 1)[0].user_data(), 1);
    // And one that did not cannot be enabled.
    assert_eq!(plain.enable().unwrap_err().raw_os_error(), EBADFD);

    // Sharing the workers of another ring.
    let attached = Ring::with_setup(4, &Setup::new().attach_wq(plain.as_handle()));
    let mut attached = attached.unwrap();
    attached
        .push(Sqe::nop().flags(SqeFlags::ASYNC).user_data(4))
        .unwrap();
    assert_eq!(reap(&mut attached, 1)[0].result().unwrap(), 0);
    // What is not a ring has no workers to share.
    let (pipe, _write) = io::pipe().unwrap();
    assert!(Ring::with_setup(4, &Setup::new().attach_wq(pipe.as_handle())).is_err());

    // Completions that wait for the thread to ask.
    let deferred = Setup::new().defer_taskrun(true);
    if let Some(mut ring) = ring_since(4, &deferred, "defer_taskrun", (6, 1)) {
        let (read, write) = io::pipe().unwrap();
        let mut buf = [0u8; 8];
        // SAFETY: `buf` lives, unused, until the completion is taken.
        ring.push(unsafe { Sqe::read(&read, buf.as_mut_ptr(), 8, CURRENT_POSITION) })
            .unwrap();
        ring.submit().unwrap();
        io::write(&write, b"deferred").unwrap();
        // The data is there, and the completion is not: nothing posts it
        // until this thread waits.
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(ring.ready(), 0);
        ring.wait(0, None).unwrap();
        assert_eq!(ring.ready(), 1);
        assert_eq!(ring.pop().unwrap().result().unwrap(), 8);
        assert_eq!(&buf, b"deferred");
        // Such a ring is its thread's: another may not submit to it.
        ring.push(Sqe::nop()).unwrap();
        let ring = std::thread::spawn(move || {
            let err = ring.submit().unwrap_err();
            assert_eq!(err.kind(), ErrorKind::AlreadyExists);
            // Nor register anything with it, a group of buffers included
            // (which is why a `BufRing` dropped elsewhere keeps its
            // memory).
            let err = ring.set_iowq_max_workers(0, 0).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::AlreadyExists);
            let err = BufRing::new(&ring, 0, 2, 16).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::AlreadyExists);
            ring
        })
        .join()
        .unwrap();
        // Dropped here, in the thread it belongs to.
        drop(ring);
    }
}

#[test]
fn submission_thread() {
    let Some(_) = ring(1) else { return };
    // Long enough for this thread to push an entry within it, however
    // slow the machine.
    let idle = Duration::from_millis(500);
    let mut ring = match Ring::with_setup(8, &Setup::new().sqpoll(idle)) {
        Ok(ring) => ring,
        // Before Linux 5.13 it took privilege.
        Err(error) if error.raw_os_error() == EPERM && kernel() < (5, 13) => {
            note!(
                "skipped: Linux {:?} keeps SQPOLL for root: {error}",
                kernel()
            );
            return;
        }
        Err(error) => panic!("sqpoll: {error}"),
    };
    assert!(ring.features().contains(Features::SQPOLL_NONFIXED));

    // The thread of a new ring is asleep, or is not: a 64-bit kernel
    // starts it asleep, and a 32-bit one awake for its first minutes
    // (both measured). `submit` does what it takes either way.
    std::thread::sleep(Duration::from_millis(20));
    note!(
        "the thread of a new ring is {}",
        if ring.needs_wakeup() {
            "asleep"
        } else {
            "awake"
        }
    );
    ring.push(Sqe::nop().user_data(0)).unwrap();
    assert!(ring.submit().unwrap() <= 1);
    assert!(eventually(|| ring.ready() == 1), "the thread did not wake");
    assert_eq!(ring.pop().unwrap().user_data(), 0);
    // Awake, pushing is all it takes: the thread finds the entry, and no
    // system call is made here. (A machine so busy that this test is
    // kept from running for the whole idle time lets the thread go to
    // sleep in between: then it is woken, and this is tried again.)
    let mut without_a_call = false;
    for _ in 0..20 {
        ring.push(Sqe::nop().user_data(1)).unwrap();
        assert!(eventually(|| ring.ready() == 1 || ring.needs_wakeup()));
        without_a_call = ring.ready() == 1;
        if !without_a_call {
            ring.submit().unwrap();
            assert!(eventually(|| ring.ready() == 1), "the thread did not wake");
        }
        assert_eq!(ring.unsubmitted(), 0);
        assert_eq!(ring.in_flight(), 1);
        assert_eq!(ring.pop().unwrap().user_data(), 1);
        assert_eq!(ring.in_flight(), 0);
        if without_a_call {
            break;
        }
    }
    assert!(without_a_call, "the entry was never taken without a call");

    // Left alone, the thread goes to sleep, and says so.
    assert!(eventually(|| ring.needs_wakeup()), "the thread never slept");
    // An entry pushed now waits for `submit`, which wakes the thread and
    // says how many entries it handed over.
    ring.push(Sqe::nop().user_data(2)).unwrap();
    std::thread::sleep(Duration::from_millis(20));
    assert_eq!(ring.ready(), 0);
    assert_eq!(ring.unsubmitted(), 1);
    assert_eq!(ring.submit().unwrap(), 1);
    assert!(eventually(|| ring.ready() == 1), "the thread did not wake");
    assert_eq!(ring.pop().unwrap().user_data(), 2);
    // With nothing queued, `submit` is no call at all.
    assert_eq!(ring.submit().unwrap(), 0);

    // `wait` wakes it too, and waits for the completion as on any ring.
    assert!(eventually(|| ring.needs_wakeup()));
    let (read, write) = io::pipe().unwrap();
    let mut buf = [0u8; 8];
    // SAFETY: `buf` lives, unused, until the completion is taken.
    ring.push(unsafe { Sqe::read(&read, buf.as_mut_ptr(), 8, CURRENT_POSITION) }.user_data(3))
        .unwrap();
    assert_eq!(ring.wait(0, None).unwrap(), 1);
    io::write(&write, b"polled").unwrap();
    let done = reap(&mut ring, 1);
    assert_eq!(done[0].user_data(), 3);
    assert_eq!(done[0].result().unwrap(), 6);
    assert_eq!(&buf[..6], b"polled");

    // More entries than the queue holds, one burst after another: the
    // queue empties by itself, and `wait_for_room` waits for that.
    let mut pushed = 0u64;
    let mut seen = 0u64;
    while pushed < 100 {
        match ring.push(Sqe::nop().user_data(100 + pushed)) {
            Ok(()) => pushed += 1,
            Err(error) => {
                assert_eq!(error.kind(), ErrorKind::WouldBlock);
                ring.submit().unwrap();
                ring.wait_for_room().unwrap();
            }
        }
        while let Some(cqe) = ring.pop() {
            assert_eq!(cqe.user_data(), 100 + seen);
            seen += 1;
        }
    }
    while seen < pushed {
        match ring.pop() {
            Some(cqe) => {
                assert_eq!(cqe.user_data(), 100 + seen);
                seen += 1;
            }
            None => {
                ring.wait(1, None).unwrap();
            }
        }
    }
    assert_eq!(ring.in_flight(), 0);
    assert_eq!(ring.dropped(), 0);

    // Kept on a processor this thread may use, and sharing the thread of
    // the first ring.
    let mut allowed = [0usize; 8192 / usize::BITS as usize];
    oscall::thread::linux::affinity(&mut allowed).unwrap();
    let cpu = allowed
        .iter()
        .enumerate()
        .find(|(_, word)| **word != 0)
        .map(|(index, word)| index as u32 * usize::BITS + word.trailing_zeros())
        .unwrap();
    let pinned = Setup::new()
        .sqpoll(idle)
        .sqpoll_cpu(cpu)
        .attach_wq(ring.as_handle());
    let mut pinned = Ring::with_setup(4, &pinned).unwrap();
    pinned.push(Sqe::nop().user_data(7)).unwrap();
    pinned.submit().unwrap();
    assert!(eventually(|| pinned.ready() == 1));
    assert_eq!(pinned.pop().unwrap().user_data(), 7);
    // A processor without a thread to keep there is refused.
    let err = Ring::with_setup(4, &Setup::new().sqpoll_cpu(cpu)).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput);

    // On a ring without such a thread, nothing ever needs waking, and
    // room is made by submitting.
    let mut plain = Ring::new(2).unwrap();
    plain.push(Sqe::nop()).unwrap();
    plain.push(Sqe::nop()).unwrap();
    assert!(!plain.needs_wakeup());
    plain.wait_for_room().unwrap();
    assert_eq!(plain.unsubmitted(), 0);
    assert_eq!(reap(&mut plain, 2).len(), 2);
}

#[test]
fn provided_buffers() {
    let Some(mut ring) = ring(8) else { return };
    const GROUP: u16 = 7;
    const SIZE: usize = 64;
    // Leaked: the kernel is given this memory, and a failed assertion
    // must not free it under an operation.
    let memory: &'static mut [u8] = Box::leak(vec![0u8; 4 * SIZE].into_boxed_slice());
    let base = memory.as_mut_ptr();
    // SAFETY: the memory lives for ever, and is read below only where a
    // completion says a buffer is the program's again.
    ring.push(unsafe { Sqe::provide_buffers(base, SIZE as u32, 4, GROUP, 10) })
        .unwrap();
    assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 0);

    let (read, write) = io::pipe().unwrap();
    let select = |len: u32| {
        // SAFETY: no buffer is named, and the group's memory is leaked.
        unsafe {
            Sqe::read(&read, core::ptr::null_mut(), len, CURRENT_POSITION).buffer_select(GROUP)
        }
    };
    // The buffer is picked when there is something to put in it: a read
    // in flight holds none, and the completion says which was used.
    ring.push(select(SIZE as u32).user_data(1)).unwrap();
    ring.submit().unwrap();
    io::write(&write, b"picked").unwrap();
    let cqe = reap(&mut ring, 1)[0];
    assert_eq!(cqe.result().unwrap(), 6);
    let id = cqe.buffer_id().expect("a buffer was picked");
    assert!((10..14).contains(&id), "{id}");
    // SAFETY: the completion was taken: the buffer is the program's.
    let data = unsafe { core::slice::from_raw_parts(base.add((id as usize - 10) * SIZE), 6) };
    assert_eq!(data, b"picked");
    // A completion of anything else names no buffer.
    ring.push(Sqe::nop()).unwrap();
    assert_eq!(reap(&mut ring, 1)[0].buffer_id(), None);

    // The length of the entry bounds the transfer.
    io::write(&write, b"0123456789").unwrap();
    ring.push(select(4)).unwrap();
    let cqe = reap(&mut ring, 1)[0];
    assert_eq!(cqe.result().unwrap(), 4);
    let second = cqe.buffer_id().unwrap();
    assert_ne!(second, id);
    // Two more, and the group is empty: the kernel does not wait for a
    // buffer, it says there is none.
    let mut used = vec![id, second];
    for _ in 0..2 {
        ring.push(select(3)).unwrap();
        let cqe = reap(&mut ring, 1)[0];
        assert_eq!(cqe.result().unwrap(), 3);
        used.push(cqe.buffer_id().unwrap());
    }
    used.sort_unstable();
    assert_eq!(used, [10, 11, 12, 13]);
    io::write(&write, b"more").unwrap();
    ring.push(select(4)).unwrap();
    let cqe = reap(&mut ring, 1)[0];
    assert_eq!(cqe.result().unwrap_err().raw_os_error(), ENOBUFS);
    assert_eq!(cqe.buffer_id(), None);

    // Given again, one buffer; taken back, as many as there are.
    // SAFETY: as above; the buffer 12 is the program's to give.
    ring.push(unsafe { Sqe::provide_buffers(base.add(2 * SIZE), SIZE as u32, 1, GROUP, 12) })
        .unwrap();
    assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 0);
    ring.push(select(4)).unwrap();
    let cqe = reap(&mut ring, 1)[0];
    assert_eq!(cqe.result().unwrap(), 4);
    assert_eq!(cqe.buffer_id(), Some(12));
    assert_eq!(&memory[2 * SIZE..2 * SIZE + 4], b"more");
    // SAFETY: as above.
    ring.push(unsafe { Sqe::provide_buffers(base, SIZE as u32, 3, GROUP, 10) })
        .unwrap();
    assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 0);
    ring.push(Sqe::remove_buffers(8, GROUP)).unwrap();
    assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 3);
    // A group that never was.
    ring.push(Sqe::remove_buffers(1, GROUP + 1)).unwrap();
    let err = reap(&mut ring, 1)[0].result().unwrap_err();
    assert_eq!(err.kind(), ErrorKind::NotFound);
    assert_eq!(ring.in_flight(), 0);
}

#[test]
fn buffer_ring() {
    let Some(mut ring) = ring(8) else { return };
    const GROUP: u16 = 3;
    let mut bufs = match BufRing::new(&ring, GROUP, 4, 256) {
        Ok(bufs) => bufs,
        Err(error) if too_old("rings of buffers", (5, 19), &error) => {
            assert_eq!(error.kind(), ErrorKind::Unsupported);
            return;
        }
        Err(error) => panic!("BufRing::new: {error}"),
    };
    assert_eq!(
        (bufs.group(), bufs.count(), bufs.buf_len()),
        (GROUP, 4, 256)
    );
    assert_eq!(bufs.held(), 0);
    assert!(format!("{bufs:?}").contains("count: 4"));
    // Sizes that cannot be, and a number that is taken.
    for (count, len) in [(3, 256), (0, 256), (4, 0)] {
        let err = BufRing::new(&ring, GROUP + 1, count, len).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
    }
    let err = BufRing::new(&ring, GROUP, 2, 16).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::AlreadyExists);

    let (near, far) = stream_pair();
    let select = |user_data| {
        // SAFETY: no buffer is named; `bufs` outlives every completion of
        // these entries, which are all taken below.
        unsafe {
            Sqe::recv(&near, core::ptr::null_mut(), 256, RecvFlags::empty())
                .buffer_select(GROUP)
                .user_data(user_data)
        }
    };
    ring.push(select(1)).unwrap();
    ring.submit().unwrap();
    net::send(&far, b"into a ring", SendFlags::empty()).unwrap();
    let cqe = reap(&mut ring, 1)[0];
    assert_eq!(cqe.result().unwrap(), 11);
    // SAFETY: the completion is of an entry that selected from `bufs`.
    let buf = unsafe { bufs.take(&cqe) }.expect("a buffer was picked");
    assert_eq!(Some(buf.id()), cqe.buffer_id());
    assert_eq!((buf.len(), buf.is_empty()), (11, false));
    assert_eq!(bufs.bytes(&buf), b"into a ring");
    assert_eq!(bufs.held(), 1);
    // The same completion again names a buffer the program holds already.
    // SAFETY: nothing is done with a buffer the kernel has.
    assert!(unsafe { bufs.take(&cqe) }.is_none());
    // And a completion without a buffer names none.
    ring.push(Sqe::nop()).unwrap();
    let nop = reap(&mut ring, 1)[0];
    // SAFETY: as above.
    assert!(unsafe { bufs.take(&nop) }.is_none());

    // Held by the program, the buffers run out: four, and no more.
    let mut held = vec![buf];
    for round in 0..3u8 {
        net::send(&far, &[b'a' + round; 5], SendFlags::empty()).unwrap();
        ring.push(select(2)).unwrap();
        let cqe = reap(&mut ring, 1)[0];
        assert_eq!(cqe.result().unwrap(), 5);
        // SAFETY: as above.
        let buf = unsafe { bufs.take(&cqe) }.unwrap();
        assert_eq!(bufs.bytes(&buf), [b'a' + round; 5]);
        held.push(buf);
    }
    assert_eq!(bufs.held(), 4);
    let mut ids: Vec<u16> = held.iter().map(|buf| buf.id()).collect();
    ids.sort_unstable();
    assert_eq!(ids, [0, 1, 2, 3]);
    net::send(&far, b"no room", SendFlags::empty()).unwrap();
    ring.push(select(3)).unwrap();
    let cqe = reap(&mut ring, 1)[0];
    assert_eq!(cqe.result().unwrap_err().raw_os_error(), ENOBUFS);
    // Given back, a buffer is picked again: no system call was made for
    // that, and what waited in the socket is read into it.
    let last = held.pop().unwrap();
    let last_id = last.id();
    bufs.give_back(last);
    assert_eq!(bufs.held(), 3);
    ring.push(select(4)).unwrap();
    let cqe = reap(&mut ring, 1)[0];
    assert_eq!(cqe.result().unwrap(), 7);
    assert_eq!(cqe.buffer_id(), Some(last_id));
    // SAFETY: as above.
    let buf = unsafe { bufs.take(&cqe) }.unwrap();
    assert_eq!(bufs.bytes(&buf), b"no room");
    bufs.give_back(buf);
    // Many rounds: the ring of buffers wraps, and each is used in turn.
    for buf in held.drain(..) {
        bufs.give_back(buf);
    }
    for round in 0..40u8 {
        net::send(&far, &[round; 9], SendFlags::empty()).unwrap();
        ring.push(select(5)).unwrap();
        let cqe = reap(&mut ring, 1)[0];
        // SAFETY: as above.
        let buf = unsafe { bufs.take(&cqe) }.unwrap();
        assert_eq!(bufs.bytes(&buf), [round; 9]);
        bufs.give_back(buf);
    }
    assert_eq!(bufs.held(), 0);
    assert_eq!(ring.in_flight(), 0);

    // Dropped, the group is gone from the ring: its number is free, and an
    // entry that selects from it finds no buffer.
    drop(bufs);
    net::send(&far, b"x", SendFlags::empty()).unwrap();
    // SAFETY: there is no group, and so no memory, to outlive.
    ring.push(unsafe {
        Sqe::recv(&near, core::ptr::null_mut(), 8, RecvFlags::empty()).buffer_select(GROUP)
    })
    .unwrap();
    let err = reap(&mut ring, 1)[0].result().unwrap_err();
    assert_eq!(err.raw_os_error(), ENOBUFS);
    let again = BufRing::new(&ring, GROUP, 2, 16).unwrap();
    // A group outlives the handle of its ring: it holds one of its own.
    drop(ring);
    drop(again);
}

#[test]
fn multishot_accept() {
    let Some(mut ring) = ring(8) else { return };
    let listener = tcp();
    net::bind(&listener, &v4(0)).unwrap();
    net::listen(&listener, 8).unwrap();
    let addr = net::local_addr(&listener).unwrap();
    ring.push(Sqe::accept_multishot(&listener).user_data(1))
        .unwrap();
    ring.submit().unwrap();

    // One entry, a completion for each connection.
    let mut clients = Vec::new();
    for round in 0..3 {
        let client = tcp();
        net::connect(&client, &addr).unwrap();
        let cqe = reap(&mut ring, 1)[0];
        assert_eq!(cqe.user_data(), 1);
        let accepted = match cqe.result() {
            Ok(fd) => fd,
            Err(error) if round == 0 && too_old("multishot accept", (5, 19), &error) => return,
            Err(error) => panic!("accept: {error}"),
        };
        // SAFETY: a new socket that nothing owns.
        let server = unsafe { OwnedSocket::from_raw(accepted as i32) };
        assert!(cqe.has_more(), "the accept ended by itself");
        assert_eq!(
            net::peer_addr(&server).unwrap(),
            net::local_addr(&client).unwrap()
        );
        // Still in flight, whatever it has completed.
        assert_eq!(ring.in_flight(), 1);
        clients.push((client, server));
    }
    // Cancelled, it has a last completion, which says so.
    ring.push(Sqe::cancel(1).user_data(2)).unwrap();
    let done = reap(&mut ring, 2);
    assert_eq!(of(&done, 2).result().unwrap(), 0);
    let last = of(&done, 1);
    assert_eq!(last.result().unwrap_err().kind(), ErrorKind::Canceled);
    assert!(!last.has_more());
    assert_eq!(ring.in_flight(), 0);
}

#[test]
fn multishot_receive() {
    let Some(mut ring) = ring(8) else { return };
    const GROUP: u16 = 1;
    let mut bufs = match BufRing::new(&ring, GROUP, 2, 64) {
        Ok(bufs) => bufs,
        Err(error) if too_old("rings of buffers", (5, 19), &error) => return,
        Err(error) => panic!("BufRing::new: {error}"),
    };
    let (near, far) = stream_pair();
    // SAFETY: `bufs` outlives the last completion of each of these
    // entries: all are taken below.
    let receive = |user_data| unsafe {
        Sqe::recv_multishot(&near, GROUP, RecvFlags::empty()).user_data(user_data)
    };
    ring.push(receive(1)).unwrap();
    ring.submit().unwrap();

    // One entry, a completion for each arrival, each in a buffer of its
    // own.
    for round in 0..5u8 {
        net::send(&far, &[b'0' + round; 7], SendFlags::empty()).unwrap();
        let cqe = reap(&mut ring, 1)[0];
        assert_eq!(cqe.user_data(), 1);
        match cqe.result() {
            Ok(count) => assert_eq!(count, 7),
            Err(error) if round == 0 && too_old("multishot receive", (6, 0), &error) => return,
            Err(error) => panic!("receive: {error}"),
        }
        assert!(cqe.has_more(), "the receive ended by itself");
        // SAFETY: the completion is of an entry that selected from `bufs`.
        let buf = unsafe { bufs.take(&cqe) }.unwrap();
        assert_eq!(bufs.bytes(&buf), [b'0' + round; 7]);
        bufs.give_back(buf);
        assert_eq!(ring.in_flight(), 1);
    }

    // With no buffer left the entry ends: a last completion, with no
    // more to come, which is no error of the socket.
    let mut held = Vec::new();
    for _ in 0..2 {
        net::send(&far, b"hold", SendFlags::empty()).unwrap();
        let cqe = reap(&mut ring, 1)[0];
        assert!(cqe.has_more());
        // SAFETY: as above.
        held.push(unsafe { bufs.take(&cqe) }.unwrap());
    }
    net::send(&far, b"late", SendFlags::empty()).unwrap();
    let cqe = reap(&mut ring, 1)[0];
    assert_eq!(cqe.result().unwrap_err().raw_os_error(), ENOBUFS);
    assert!(!cqe.has_more());
    assert_eq!(ring.in_flight(), 0);
    // Pushed again once there are buffers, it goes on where it stopped.
    for buf in held.drain(..) {
        bufs.give_back(buf);
    }
    ring.push(receive(2)).unwrap();
    let cqe = reap(&mut ring, 1)[0];
    assert_eq!((cqe.user_data(), cqe.result().unwrap()), (2, 4));
    assert!(cqe.has_more());
    // SAFETY: as above.
    let buf = unsafe { bufs.take(&cqe) }.unwrap();
    assert_eq!(bufs.bytes(&buf), b"late");
    bufs.give_back(buf);

    // Cancelled by its handle.
    ring.push(Sqe::cancel_fd(&near).user_data(3)).unwrap();
    let done = reap(&mut ring, 2);
    match of(&done, 3).result() {
        Ok(count) => {
            assert_eq!(count, 1);
            let last = of(&done, 2);
            assert_eq!(last.result().unwrap_err().kind(), ErrorKind::Canceled);
            assert!(!last.has_more());
        }
        Err(error) => panic!("cancel_fd: {error}"),
    }
    assert_eq!(ring.in_flight(), 0);

    // The end of the stream ends it too, with a count of nothing.
    ring.push(receive(4)).unwrap();
    ring.submit().unwrap();
    net::send(&far, b"bye", SendFlags::empty()).unwrap();
    drop(far);
    let mut last = None;
    while last.is_none() {
        let cqe = reap(&mut ring, 1)[0];
        // SAFETY: as above.
        if let Some(buf) = unsafe { bufs.take(&cqe) } {
            if !buf.is_empty() {
                assert_eq!(bufs.bytes(&buf), b"bye");
            }
            bufs.give_back(buf);
        }
        if !cqe.has_more() {
            last = Some(cqe);
        }
    }
    assert_eq!(last.unwrap().result().unwrap(), 0);
    assert_eq!(ring.in_flight(), 0);
    assert_eq!(bufs.held(), 0);

    // The same, for what is read and not received.
    let (read, write) = io::pipe().unwrap();
    // SAFETY: as above.
    let entry = unsafe { Sqe::read_multishot(&read, GROUP) }.user_data(5);
    match ring.push(entry) {
        Ok(()) => {
            ring.submit().unwrap();
            for round in 0..3u8 {
                io::write(&write, &[round; 3]).unwrap();
                let cqe = reap(&mut ring, 1)[0];
                assert_eq!(cqe.result().unwrap(), 3);
                assert!(cqe.has_more());
                // SAFETY: as above.
                let buf = unsafe { bufs.take(&cqe) }.unwrap();
                assert_eq!(bufs.bytes(&buf), [round; 3]);
                bufs.give_back(buf);
            }
            ring.push(Sqe::cancel(5).user_data(6)).unwrap();
            let done = reap(&mut ring, 2);
            assert!(!of(&done, 5).has_more());
            assert_eq!(ring.in_flight(), 0);
        }
        Err(error) => {
            assert_eq!(error.kind(), ErrorKind::Unsupported);
            assert!(!has(&ring, Opcode::ReadMultishot, (6, 7)));
        }
    }
}

#[test]
fn multishot_poll_and_timeout() {
    let Some(mut ring) = ring(8) else { return };
    let (read, write) = io::pipe().unwrap();
    ring.push(Sqe::poll_multishot(&read, Interest::READABLE).user_data(1))
        .unwrap();
    ring.submit().unwrap();
    // A completion each time the pipe becomes readable.
    let mut byte = [0u8; 1];
    for _ in 0..3 {
        assert_eq!(ring.wait(0, None).unwrap(), 0);
        assert_eq!(ring.ready(), 0);
        io::write(&write, b"x").unwrap();
        let cqe = reap(&mut ring, 1)[0];
        assert_eq!(cqe.user_data(), 1);
        assert!(cqe.readiness().is_readable());
        assert!(cqe.has_more(), "the poll ended by itself");
        io::read(&read, &mut byte).unwrap();
    }
    assert_eq!(ring.in_flight(), 1);
    ring.push(Sqe::poll_remove(1).user_data(2)).unwrap();
    let done = reap(&mut ring, 2);
    assert_eq!(of(&done, 2).result().unwrap(), 0);
    let last = of(&done, 1);
    assert_eq!(last.result().unwrap_err().kind(), ErrorKind::Canceled);
    assert!(!last.has_more());
    assert_eq!(ring.in_flight(), 0);

    // A timeout that fires three times.
    let tick = Timespec::from(Duration::from_millis(20));
    let start = Instant::now();
    // SAFETY: the time lives until the completions are taken.
    ring.push(unsafe { Sqe::timeout_multishot(&raw const tick, 3) }.user_data(3))
        .unwrap();
    for round in 0..3 {
        let cqe = reap(&mut ring, 1)[0];
        let error = cqe.result().unwrap_err();
        if round == 0 && too_old("multishot timeouts", (6, 4), &error) {
            return;
        }
        assert_eq!(error.raw_os_error(), ETIME);
        // The last one says it is.
        assert_eq!(cqe.has_more(), round < 2, "round {round}");
    }
    assert!(start.elapsed() >= Duration::from_millis(60));
    assert_eq!(ring.in_flight(), 0);
    // And one that fires until it is removed.
    // SAFETY: as above.
    ring.push(unsafe { Sqe::timeout_multishot(&raw const tick, 0) }.user_data(4))
        .unwrap();
    for _ in 0..4 {
        let cqe = reap(&mut ring, 1)[0];
        assert_eq!(cqe.result().unwrap_err().raw_os_error(), ETIME);
        assert!(cqe.has_more());
    }
    ring.push(Sqe::timeout_remove(4).user_data(5)).unwrap();
    let last = loop {
        let cqe = reap(&mut ring, 1)[0];
        if cqe.user_data() == 4 && !cqe.has_more() {
            break cqe;
        }
    };
    assert_eq!(last.result().unwrap_err().kind(), ErrorKind::Canceled);
    while ring.in_flight() > 0 {
        reap(&mut ring, 1);
    }
}

#[test]
fn messages() {
    let Some(mut ring) = ring(8) else { return };
    let udp = || {
        let socket = net::socket(Family::Ipv4, Type::Datagram, Protocol::Default).unwrap();
        net::bind(&socket, &v4(0)).unwrap();
        socket
    };
    let (sender, receiver) = (udp(), udp());
    let target = SockAddr::from_address(&net::local_addr(&receiver).unwrap()).unwrap();

    // A datagram from two buffers, to an address.
    let (a, b) = (*b"two ", *b"parts");
    let out = [IoSlice::new(&a), IoSlice::new(&b)];
    let send = MsgHdr::new().to(&target).buffers(out.as_ptr(), 2);
    // Into two buffers, with room for the address of the sender.
    let (mut x, mut y) = ([0u8; 3], [0u8; 32]);
    let mut into = [IoSliceMut::new(&mut x), IoSliceMut::new(&mut y)];
    let mut from = SockAddr::new();
    let mut receive = MsgHdr::default()
        .from(&raw mut from)
        .buffers(into.as_mut_ptr(), 2);
    // SAFETY: the headers and all they name live, and what is written to
    // is not used, until the completions are taken.
    unsafe {
        ring.push(Sqe::recvmsg(&receiver, &raw mut receive, RecvFlags::empty()).user_data(1))
            .unwrap();
        ring.submit().unwrap();
        ring.push(Sqe::sendmsg(&sender, &raw const send, SendFlags::empty()).user_data(2))
            .unwrap();
    }
    let done = reap(&mut ring, 2);
    assert_eq!(of(&done, 2).result().unwrap(), 9);
    assert_eq!(of(&done, 1).result().unwrap(), 9);
    assert_eq!(&x, b"two");
    assert_eq!(&y[..6], b" parts");
    assert_eq!(receive.flags, 0);
    from.set_received_len(receive.name_len);
    assert_eq!(from.address(), Some(net::local_addr(&sender).unwrap()));

    // A datagram longer than the room for it is cut, and the header says
    // so (`MSG_TRUNC`).
    const MSG_TRUNC: i32 = 0x20;
    let mut small = [0u8; 4];
    let mut into = [IoSliceMut::new(&mut small)];
    let mut receive = MsgHdr::new().buffers(into.as_mut_ptr(), 1);
    // SAFETY: as above.
    unsafe {
        ring.push(Sqe::sendmsg(&sender, &raw const send, SendFlags::empty()).user_data(3))
            .unwrap();
        ring.push(Sqe::recvmsg(&receiver, &raw mut receive, RecvFlags::empty()).user_data(4))
            .unwrap();
    }
    let done = reap(&mut ring, 2);
    assert_eq!(of(&done, 4).result().unwrap(), 4);
    assert_eq!(&small, b"two ");
    assert_eq!(receive.flags & MSG_TRUNC, MSG_TRUNC);

    // On a stream whose reader is gone: a broken pipe, and no signal.
    let (near, far) = stream_pair();
    drop(far);
    let message = MsgHdr::new().buffers(out.as_ptr(), 2);
    // SAFETY: as above.
    ring.push(unsafe { Sqe::sendmsg(&near, &raw const message, SendFlags::empty()) })
        .unwrap();
    let err = reap(&mut ring, 1)[0].result().unwrap_err();
    assert_eq!(err.kind(), ErrorKind::BrokenPipe);
    assert_eq!(ring.in_flight(), 0);
}

#[test]
fn zero_copy_send() {
    let Some(mut ring) = ring(8) else { return };
    if !has(&ring, Opcode::SendZc, (6, 0)) {
        // SAFETY: nothing is sent: the entry is refused.
        let entry = unsafe { Sqe::send_zc(tcp(), c"".as_ptr().cast(), 0, SendFlags::empty()) };
        assert_eq!(ring.push(entry).unwrap_err().kind(), ErrorKind::Unsupported);
        return;
    }
    let (client, server) = tcp_pair();
    // Leaked: the kernel sends from these pages, until it says otherwise.
    let data: &'static [u8] = Box::leak(vec![0x5au8; 64 * 1024].into_boxed_slice());
    // `IORING_SEND_ZC_REPORT_USAGE` (Linux 6.2): the notification then
    // says whether the kernel copied after all.
    const REPORT_USAGE: u16 = 1 << 3;
    const COPIED: u32 = 1 << 31;
    // SAFETY: `data` lives for ever.
    let plain = unsafe {
        Sqe::send_zc(
            &client,
            data.as_ptr(),
            data.len() as u32,
            SendFlags::empty(),
        )
    };
    let reporting = RawSqe {
        ioprio: REPORT_USAGE,
        user_data: 1,
        ..*plain.as_raw()
    };
    // SAFETY: as above.
    ring.push(unsafe { Sqe::from_raw(reporting) }).unwrap();
    ring.submit().unwrap();

    // The receiver takes it all, so that nothing holds the send back.
    let reader = std::thread::spawn(move || {
        let mut total = 0;
        let mut buf = vec![0u8; 16 * 1024];
        while total < 64 * 1024 {
            let count = net::recv(&server, &mut buf, RecvFlags::empty()).unwrap();
            assert!(count > 0);
            assert!(buf[..count].iter().all(|byte| *byte == 0x5a));
            total += count;
        }
        server
    });
    // Two completions: the result of the send, with more to come, and
    // the notification that the memory is the program's again.
    let first = reap(&mut ring, 1)[0];
    let mut reported = true;
    let first = match first.result() {
        Err(error) if kernel() < (6, 2) && error.raw_os_error() == EINVAL => {
            // The report came later than the operation: without it.
            note!(
                "skipped: Linux {:?} does not report zero-copy usage (Linux 6.2)",
                kernel()
            );
            reported = false;
            assert!(!first.has_more());
            ring.push(plain.user_data(1)).unwrap();
            reap(&mut ring, 1)[0]
        }
        _ => first,
    };
    assert_eq!(first.user_data(), 1);
    assert!(first.result().unwrap() > 0);
    assert!(first.has_more());
    assert!(!first.is_notification());
    // In flight, and its memory in use, until the second.
    assert_eq!(ring.in_flight(), 1);
    let second = reap(&mut ring, 1)[0];
    assert_eq!(second.user_data(), 1);
    assert!(second.is_notification());
    assert!(!second.has_more());
    assert_eq!(ring.in_flight(), 0);
    if reported {
        note!(
            "zero-copy send over loopback: the kernel {} the data",
            if second.raw_result() as u32 & COPIED != 0 {
                "copied"
            } else {
                "did not copy"
            }
        );
    }
    let server = reader.join().unwrap();

    // The same with a header, where the kernel has it.
    if has(&ring, Opcode::SendmsgZc, (6, 1)) {
        let out = [IoSlice::new(&data[..10]), IoSlice::new(&data[..5])];
        let message = MsgHdr::new().buffers(out.as_ptr(), 2);
        // SAFETY: the header, the array and `data` live until the
        // notification is taken.
        ring.push(
            unsafe { Sqe::sendmsg_zc(&client, &raw const message, SendFlags::empty()) }
                .user_data(2),
        )
        .unwrap();
        let done = reap(&mut ring, 2);
        assert_eq!(done[0].result().unwrap(), 15);
        assert!(done[0].has_more() && !done[0].is_notification());
        assert!(done[1].is_notification() && !done[1].has_more());
        let mut buf = [0u8; 32];
        assert_eq!(
            net::recv(&server, &mut buf, RecvFlags::empty()).unwrap(),
            15
        );
    }

    // A send that cannot start: how many completions that has is the
    // kernel's choice, and `has_more` says which it made.
    let unconnected = tcp();
    // SAFETY: as above.
    ring.push(unsafe { Sqe::send_zc(&unconnected, data.as_ptr(), 16, SendFlags::empty()) })
        .unwrap();
    let cqe = reap(&mut ring, 1)[0];
    assert!(cqe.result().is_err());
    note!(
        "a zero-copy send that fails ({}) has {} completion(s)",
        cqe.result().unwrap_err(),
        if cqe.has_more() { 2 } else { 1 }
    );
    if cqe.has_more() {
        let notification = reap(&mut ring, 1)[0];
        assert!(notification.is_notification());
    }
    assert_eq!(ring.in_flight(), 0);
}

#[test]
fn file_operations() {
    let Some(mut ring) = ring(8) else { return };
    let dir = common::tmp_dir("io_linux_file_operations");
    let dir_handle = fs::open(
        dir.to_str().unwrap(),
        &OpenOptions::new().read(true).directory(true),
    )
    .unwrap();
    let at = Some(dir_handle.as_handle());
    std::fs::write(dir.join("file"), b"0123456789").unwrap();

    // What a file is, as `fs::metadata` says it.
    let mut found = Statx::new();
    // SAFETY: the name is a constant, and `found` lives, unused, until
    // the completion is taken.
    ring.push(unsafe { Sqe::statx(at, c"file".as_ptr(), true, &raw mut found) })
        .unwrap();
    assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 0);
    let expected = fs::metadata(dir.join("file").to_str().unwrap()).unwrap();
    let metadata = found.metadata();
    assert_eq!(metadata.len(), 10);
    assert!(metadata.is_file());
    assert_eq!(metadata.inode(), expected.inode());
    assert_eq!(metadata.modified(), expected.modified());
    // SAFETY: as above.
    ring.push(unsafe { Sqe::statx(at, c"missing".as_ptr(), true, &raw mut found) })
        .unwrap();
    let err = reap(&mut ring, 1)[0].result().unwrap_err();
    assert_eq!(err.kind(), ErrorKind::NotFound);

    // Space, and advice.
    let file = fs::open(
        dir.join("file").to_str().unwrap(),
        &OpenOptions::new().read(true).write(true),
    )
    .unwrap();
    ring.push(Sqe::fallocate(&file, FallocateMode::empty(), 0, 8192).user_data(1))
        .unwrap();
    match reap(&mut ring, 1)[0].result() {
        Ok(_) => {
            assert_eq!(fs::handle_metadata(&file).unwrap().len(), 8192);
            // Kept at its length, the file only gains storage.
            ring.push(Sqe::fallocate(&file, FallocateMode::KEEP_SIZE, 0, 1 << 16))
                .unwrap();
            assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 0);
            assert_eq!(fs::handle_metadata(&file).unwrap().len(), 8192);
        }
        // Not every filesystem reserves space.
        Err(error) if error.kind() == ErrorKind::Unsupported => {
            note!("skipped: the filesystem of the tests has no fallocate: {error}");
        }
        Err(error) => panic!("fallocate: {error}"),
    }
    for advice in [
        Advice::Normal,
        Advice::Random,
        Advice::Sequential,
        Advice::WillNeed,
        Advice::DontNeed,
    ] {
        ring.push(Sqe::fadvise(&file, 0, 0, advice)).unwrap();
        assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 0, "{advice:?}");
    }
    let (pipe, _write) = io::pipe().unwrap();
    ring.push(Sqe::fadvise(&pipe, 0, 0, Advice::Normal))
        .unwrap();
    assert!(reap(&mut ring, 1)[0].result().is_err());
    // Memory: discarded, private pages read as zeros.
    let len = oscall::mem::page_size();
    let pages = oscall::mem::map_anonymous(len, oscall::mem::Protection::READ_WRITE).unwrap();
    // SAFETY: a mapping of this test's own, of `len` bytes.
    unsafe {
        pages.write_bytes(0xff, len);
        // (Not `WillNeed`: for memory that is no file's, a kernel built
        // without swap answers `EBADF`, as the one of `scripts/vm.sh`.)
        ring.push(Sqe::madvise(pages, len as u32, Advice::Sequential))
            .unwrap();
        assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 0);
        assert_eq!(pages.read(), 0xff);
        ring.push(Sqe::madvise(pages, len as u32, Advice::DontNeed))
            .unwrap();
        assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 0);
        assert_eq!(pages.read(), 0);
        oscall::mem::unmap(pages, len).unwrap();
    }

    // Names: each of these came with a later kernel.
    if has(&ring, Opcode::Renameat, (5, 11)) {
        // SAFETY: the names are constants.
        unsafe {
            ring.push(Sqe::renameat(
                at,
                c"file".as_ptr(),
                at,
                c"renamed".as_ptr(),
                RenameFlags::empty(),
            ))
            .unwrap();
        }
        assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 0);
        assert!(!dir.join("file").exists());
        assert!(dir.join("renamed").exists());
        // Not over another name, when told so.
        std::fs::write(dir.join("other"), b"other").unwrap();
        // SAFETY: as above.
        unsafe {
            ring.push(Sqe::renameat(
                at,
                c"renamed".as_ptr(),
                at,
                c"other".as_ptr(),
                RenameFlags::NO_REPLACE,
            ))
            .unwrap();
        }
        match reap(&mut ring, 1)[0].result() {
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {
                // Exchanged, both names stay.
                // SAFETY: as above.
                unsafe {
                    ring.push(Sqe::renameat(
                        at,
                        c"renamed".as_ptr(),
                        at,
                        c"other".as_ptr(),
                        RenameFlags::EXCHANGE,
                    ))
                    .unwrap();
                }
                assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 0);
                assert_eq!(std::fs::read(dir.join("renamed")).unwrap(), b"other");
            }
            // Not every filesystem takes the flags of `renameat2`.
            Err(error) if error.kind() == ErrorKind::InvalidInput => {
                note!("skipped: the filesystem of the tests takes no rename flags: {error}");
            }
            other => panic!("renameat: {other:?}"),
        }
        // SAFETY: as above.
        unsafe {
            ring.push(Sqe::unlinkat(at, c"other".as_ptr(), false))
                .unwrap();
        }
        assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 0);
        assert!(!dir.join("other").exists());
        // A file is not removed as a directory.
        // SAFETY: as above.
        unsafe {
            ring.push(Sqe::unlinkat(at, c"renamed".as_ptr(), true))
                .unwrap();
        }
        let err = reap(&mut ring, 1)[0].result().unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotADirectory);
    }
    if has(&ring, Opcode::Mkdirat, (5, 15)) {
        // SAFETY: the names are constants.
        unsafe {
            ring.push(Sqe::mkdirat(at, c"made".as_ptr(), 0o700).user_data(1))
                .unwrap();
            ring.push(Sqe::mkdirat(None, c"/".as_ptr(), 0o700).user_data(2))
                .unwrap();
        }
        let done = reap(&mut ring, 2);
        assert_eq!(of(&done, 1).result().unwrap(), 0);
        assert_eq!(
            of(&done, 2).result().unwrap_err().kind(),
            ErrorKind::AlreadyExists
        );
        let made = fs::metadata(dir.join("made").to_str().unwrap()).unwrap();
        assert!(made.is_dir());
        assert_eq!(made.permissions().mode() & 0o777, 0o700 & !current_umask());

        std::fs::write(dir.join("made/inner"), b"inner").unwrap();
        // SAFETY: as above.
        unsafe {
            ring.push(Sqe::symlinkat(c"made/inner".as_ptr(), at, c"link".as_ptr()).user_data(1))
                .unwrap();
            ring.push(
                Sqe::linkat(at, c"made/inner".as_ptr(), at, c"second".as_ptr(), false).user_data(2),
            )
            .unwrap();
        }
        let done = reap(&mut ring, 2);
        assert_eq!(of(&done, 1).result().unwrap(), 0);
        assert_eq!(of(&done, 2).result().unwrap(), 0);
        assert_eq!(
            std::fs::read_link(dir.join("link")).unwrap().to_str(),
            Some("made/inner")
        );
        assert_eq!(std::fs::read(dir.join("second")).unwrap(), b"inner");
        // A link is what it is, or what it leads to.
        // SAFETY: as above; `found` is used after each completion only.
        unsafe {
            ring.push(Sqe::statx(at, c"link".as_ptr(), false, &raw mut found))
                .unwrap();
        }
        assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 0);
        assert!(found.metadata().is_symlink());
        // SAFETY: as above.
        unsafe {
            ring.push(Sqe::statx(at, c"link".as_ptr(), true, &raw mut found))
                .unwrap();
        }
        assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 0);
        assert!(found.metadata().is_file());
        assert_eq!(found.metadata().links(), 2);
        // A second name for what a link leads to, when it is followed.
        // SAFETY: as above.
        unsafe {
            ring.push(Sqe::linkat(
                at,
                c"link".as_ptr(),
                at,
                c"third".as_ptr(),
                true,
            ))
            .unwrap();
        }
        assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 0);
        assert!(
            !std::fs::symlink_metadata(dir.join("third"))
                .unwrap()
                .is_symlink()
        );
        // A directory that is not empty stays.
        // SAFETY: as above.
        unsafe {
            ring.push(Sqe::unlinkat(at, c"made".as_ptr(), true))
                .unwrap();
        }
        let err = reap(&mut ring, 1)[0].result().unwrap_err();
        assert_eq!(err.kind(), ErrorKind::DirectoryNotEmpty);
    }
    assert_eq!(ring.in_flight(), 0);
}

/// The file creation mask of the process, read without changing it for
/// longer than it takes.
fn current_umask() -> u32 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    status
        .lines()
        .find_map(|line| line.strip_prefix("Umask:"))
        .and_then(|mask| u32::from_str_radix(mask.trim(), 8).ok())
        .unwrap_or(0o022)
}

#[test]
fn splice_and_tee() {
    let Some(mut ring) = ring(8) else { return };
    let dir = common::tmp_dir("io_linux_splice");
    let (from_read, from_write) = io::pipe().unwrap();
    let (to_read, to_write) = io::pipe().unwrap();
    io::write(&from_write, b"through the kernel").unwrap();

    // Copied to another pipe, the data stays in the first.
    ring.push(Sqe::tee(&from_read, &to_write, 7, SpliceFlags::empty()))
        .unwrap();
    assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 7);
    let mut buf = [0u8; 32];
    assert_eq!(io::read(&to_read, &mut buf).unwrap(), 7);
    assert_eq!(&buf[..7], b"through");

    // Moved to a file, at an offset, it is gone from the pipe.
    let path = dir.join("out");
    let file = fs::open(
        path.to_str().unwrap(),
        &OpenOptions::new().read(true).write(true).create(true),
    )
    .unwrap();
    ring.push(Sqe::splice(
        &from_read,
        None,
        &file,
        Some(4),
        8,
        SpliceFlags::MOVE,
    ))
    .unwrap();
    assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 8);
    assert_eq!(std::fs::read(&path).unwrap(), b"\0\0\0\0through ");
    // The handle's own position was not used.
    assert_eq!(io::seek(&file, SeekFrom::Current(0)).unwrap(), 0);
    // From a file at an offset to a pipe; and at the position, which
    // moves.
    ring.push(Sqe::splice(
        &file,
        Some(4),
        &to_write,
        None,
        7,
        SpliceFlags::empty(),
    ))
    .unwrap();
    assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 7);
    assert_eq!(io::read(&to_read, &mut buf).unwrap(), 7);
    assert_eq!(&buf[..7], b"through");
    ring.push(Sqe::splice(
        &file,
        None,
        &to_write,
        None,
        4,
        SpliceFlags::empty(),
    ))
    .unwrap();
    assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 4);
    assert_eq!(io::seek(&file, SeekFrom::Current(0)).unwrap(), 4);
    assert_eq!(io::read(&to_read, &mut buf).unwrap(), 4);
    // What is left in the first pipe is what was not moved.
    assert_eq!(io::read(&from_read, &mut buf).unwrap(), 10);
    assert_eq!(&buf[..10], b"the kernel");
    // An empty pipe makes a splice wait, unless it is told not to.
    ring.push(Sqe::splice(
        &from_read,
        None,
        &to_write,
        None,
        4,
        SpliceFlags::NONBLOCK,
    ))
    .unwrap();
    let err = reap(&mut ring, 1)[0].result().unwrap_err();
    assert_eq!(err.kind(), ErrorKind::WouldBlock);
    // Neither end a pipe: refused.
    ring.push(Sqe::splice(
        &file,
        Some(0),
        &file,
        Some(100),
        4,
        SpliceFlags::empty(),
    ))
    .unwrap();
    let err = reap(&mut ring, 1)[0].result().unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
    assert_eq!(ring.in_flight(), 0);
}

#[test]
fn sockets_made_by_the_ring() {
    let Some(mut ring) = ring(8) else { return };
    if !has(&ring, Opcode::Socket, (5, 19)) {
        let entry = Sqe::socket(Family::Ipv4, Type::Stream, Protocol::Default);
        assert_eq!(ring.push(entry).unwrap_err().kind(), ErrorKind::Unsupported);
        return;
    }
    ring.push(Sqe::socket(Family::Ipv4, Type::Stream, Protocol::Default).user_data(1))
        .unwrap();
    ring.push(Sqe::socket(Family::Unix, Type::Datagram, Protocol::Default).user_data(2))
        .unwrap();
    let done = reap(&mut ring, 2);
    // SAFETY: new sockets that nothing owns.
    let (stream, datagram) = unsafe {
        (
            OwnedSocket::from_raw(of(&done, 1).result().unwrap() as i32),
            OwnedSocket::from_raw(of(&done, 2).result().unwrap() as i32),
        )
    };
    assert_eq!(net::socket_type(&stream).unwrap(), Type::Stream);
    assert_eq!(net::socket_type(&datagram).unwrap(), Type::Datagram);
    // Private to the process, as every socket of oscall, and usable.
    // SAFETY: the socket stays open while the handle is used.
    let as_handle = unsafe { oscall::BorrowedHandle::borrow_raw(stream.as_raw()) };
    assert!(!io::is_inheritable(as_handle).unwrap());
    net::bind(&stream, &v4(0)).unwrap();
    net::listen(&stream, 1).unwrap();
}

#[test]
fn cancelling_many() {
    let Some(mut ring) = ring(16) else { return };
    let (first, _first_write) = io::pipe().unwrap();
    let (second, _second_write) = io::pipe().unwrap();
    // Leaked: reads are in flight on it while assertions may fail.
    let buf: &'static mut [u8; 64] = Box::leak(Box::new([0u8; 64]));
    let pointer = buf.as_mut_ptr();
    let read = |handle: &OwnedHandle, user_data| {
        // SAFETY: the memory lives for ever; the reads all write to it,
        // and nothing reads it.
        unsafe { Sqe::read(handle, pointer, 64, CURRENT_POSITION) }.user_data(user_data)
    };
    let submit = |ring: &mut Ring| {
        ring.push(read(&first, 1)).unwrap();
        ring.push(read(&first, 1)).unwrap();
        ring.push(read(&second, 2)).unwrap();
        ring.submit().unwrap();
        assert_eq!(ring.in_flight(), 3);
    };
    let cancelled = |done: &[oscall::io::linux::Cqe], user_data, count| {
        let of: Vec<_> = done
            .iter()
            .filter(|cqe| cqe.user_data() == user_data)
            .collect();
        assert_eq!(of.len(), count, "{done:?}");
        for cqe in of {
            assert_eq!(cqe.result().unwrap_err().kind(), ErrorKind::Canceled);
        }
    };

    // Every operation of a user data, not the first found.
    submit(&mut ring);
    ring.push(Sqe::cancel_all(1).user_data(9)).unwrap();
    ring.submit().unwrap();
    let answer = reap(&mut ring, 1)[0];
    let mut rest = Vec::new();
    match answer.result() {
        // The answer may come after what it cancelled.
        _ if answer.user_data() != 9 => rest.push(answer),
        Ok(count) => assert_eq!(count, 2),
        Err(error) if too_old("cancelling several operations", (5, 19), &error) => {
            // Nothing was cancelled: end what is in flight, one by one.
            for user_data in [1, 1, 2] {
                ring.push(Sqe::cancel(user_data).user_data(9)).unwrap();
            }
            reap(&mut ring, 6);
            return;
        }
        Err(error) => panic!("cancel_all: {error}"),
    }
    rest.extend(reap(&mut ring, 2));
    if let Some(answer) = rest.iter().find(|cqe| cqe.user_data() == 9) {
        assert_eq!(answer.result().unwrap(), 2);
    }
    cancelled(&rest, 1, 2);
    assert_eq!(ring.in_flight(), 1);

    // Every operation on a handle: on its file, that is, whichever
    // handle of it the operation was started through.
    ring.push(read(&first, 1)).unwrap();
    ring.submit().unwrap();
    let duplicate = io::duplicate(&second).unwrap();
    ring.push(Sqe::cancel_fd(&duplicate).user_data(9)).unwrap();
    let done = reap(&mut ring, 2);
    assert_eq!(of(&done, 9).result().unwrap(), 1);
    cancelled(&done, 2, 1);
    drop(duplicate);
    // A handle with nothing in flight: none cancelled, which is no
    // error when all are asked for.
    ring.push(Sqe::cancel_fd(&second).user_data(9)).unwrap();
    assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 0);
    assert_eq!(ring.in_flight(), 1);

    // Everything.
    ring.push(read(&first, 1)).unwrap();
    ring.push(read(&second, 2)).unwrap();
    ring.submit().unwrap();
    ring.push(Sqe::cancel_any().user_data(9)).unwrap();
    let done = reap(&mut ring, 4);
    assert_eq!(of(&done, 9).result().unwrap(), 3);
    cancelled(&done, 1, 2);
    cancelled(&done, 2, 1);
    assert_eq!(ring.in_flight(), 0);
}

#[test]
fn message_to_another_ring() {
    let Some(mut sender) = ring(4) else { return };
    let mut receiver = Ring::new(4).unwrap();
    if !has(&sender, Opcode::MsgRing, (5, 18)) {
        return;
    }
    // SAFETY: the ring is returned by the thread it moves to, and lives
    // until the end of the test.
    let target = unsafe { oscall::BorrowedHandle::borrow_raw(receiver.as_handle().as_raw()) };
    // A thread that waits on its ring is woken by a completion another
    // ring posts there.
    let waiter = std::thread::spawn(move || {
        let cqe = reap(&mut receiver, 1)[0];
        (receiver, cqe)
    });
    sender
        .push(Sqe::msg_ring(target, 42, u64::MAX - 7).user_data(1))
        .unwrap();
    let sent = reap(&mut sender, 1)[0];
    assert_eq!((sent.user_data(), sent.result().unwrap()), (1, 0));
    let (mut receiver, cqe) = waiter.join().unwrap();
    assert_eq!(cqe.user_data(), u64::MAX - 7);
    assert_eq!(cqe.result().unwrap(), 42);
    assert!(!cqe.has_more());
    assert_eq!(sender.in_flight(), 0);
    // To what is not a ring.
    let (pipe, _write) = io::pipe().unwrap();
    sender.push(Sqe::msg_ring(&pipe, 0, 0)).unwrap();
    assert!(reap(&mut sender, 1)[0].result().is_err());
    // The receiver is none the worse for it.
    receiver.push(Sqe::nop().user_data(3)).unwrap();
    assert_eq!(reap(&mut receiver, 1)[0].user_data(), 3);
}

#[test]
fn futexes() {
    use std::sync::atomic::AtomicU32;
    let Some(mut ring) = ring(8) else { return };
    // Leaked: a wait is in flight on it while assertions may fail.
    let futex: &'static AtomicU32 = Box::leak(Box::new(AtomicU32::new(5)));
    // SAFETY: the futex lives for ever.
    let wait =
        |expected, user_data| unsafe { Sqe::futex_wait(futex, expected) }.user_data(user_data);
    if !has(&ring, Opcode::FutexWait, (6, 7)) {
        assert_eq!(
            ring.push(wait(5, 1)).unwrap_err().kind(),
            ErrorKind::Unsupported
        );
        return;
    }
    // Another value than expected: no wait.
    ring.push(wait(4, 1)).unwrap();
    let err = reap(&mut ring, 1)[0].result().unwrap_err();
    assert_eq!(err.kind(), ErrorKind::WouldBlock);
    // The value expected: in flight, with no thread blocked, until the
    // address is woken the way `sync` wakes.
    ring.push(wait(5, 2)).unwrap();
    ring.submit().unwrap();
    assert_eq!(ring.wait(0, None).unwrap(), 0);
    assert_eq!(ring.ready(), 0);
    oscall::sync::wake_one(futex);
    let cqe = reap(&mut ring, 1)[0];
    assert_eq!((cqe.user_data(), cqe.result().unwrap()), (2, 0));

    // Woken through the ring: the count of those that were.
    ring.push(wait(5, 3)).unwrap();
    ring.push(wait(5, 4)).unwrap();
    ring.submit().unwrap();
    ring.push(Sqe::futex_wake(futex, 1).user_data(5)).unwrap();
    let done = reap(&mut ring, 2);
    assert_eq!(of(&done, 5).result().unwrap(), 1);
    assert_eq!(ring.in_flight(), 1);
    ring.push(Sqe::futex_wake(futex, u32::MAX >> 1).user_data(6))
        .unwrap();
    let done = reap(&mut ring, 2);
    assert_eq!(of(&done, 6).result().unwrap(), 1);
    // Nobody waits: nobody is woken.
    ring.push(Sqe::futex_wake(futex, 1)).unwrap();
    assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 0);
    // A thread that waits with `sync` is woken by the ring.
    let sleeper = std::thread::spawn(move || {
        while futex.load(std::sync::atomic::Ordering::SeqCst) == 5 {
            let _ = oscall::sync::wait(futex, 5, None).unwrap();
        }
    });
    futex.store(6, std::sync::atomic::Ordering::SeqCst);
    assert!(eventually(|| {
        ring.push(Sqe::futex_wake(futex, 1)).unwrap();
        reap(&mut ring, 1);
        sleeper.is_finished()
    }));
    sleeper.join().unwrap();
    // A wait can be cancelled.
    ring.push(wait(6, 7)).unwrap();
    ring.submit().unwrap();
    ring.push(Sqe::cancel(7).user_data(8)).unwrap();
    let done = reap(&mut ring, 2);
    assert_eq!(
        of(&done, 7).result().unwrap_err().kind(),
        ErrorKind::Canceled
    );
    assert_eq!(ring.in_flight(), 0);
}

/// A child process that exits with the status 0 as soon as it can: this
/// program, asked for a test that does not exist.
fn child() -> std::process::Child {
    std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "no test has this name"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap()
}

// The children are collected by the ring, which is what is tested.
#[allow(clippy::zombie_processes)]
#[test]
fn waiting_for_a_child() {
    let Some(mut ring) = ring(8) else { return };
    if !has(&ring, Opcode::Waitid, (6, 7)) {
        let mut info = WaitInfo::new();
        // SAFETY: the entry is refused.
        let entry = unsafe { Sqe::waitid_pid(1, &raw mut info) };
        assert_eq!(ring.push(entry).unwrap_err().kind(), ErrorKind::Unsupported);
        return;
    }
    // The children are created while no other test runs: see
    // `NO_CHILD_IS_BORN`, which this thread holds for reading until here.
    let (first, mut second) = {
        NO_CHILD.with(|held| held.borrow_mut().take());
        let _alone = NO_CHILD_IS_BORN
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (child(), child())
    };
    no_child();
    let mut info = WaitInfo::new();
    assert_eq!(
        (info.pid(), info.exit_code(), info.signal()),
        (None, None, None)
    );
    // By its identifier: collected by the ring, the child is gone.
    // SAFETY: `info` lives, unused, until the completion is taken.
    ring.push(unsafe { Sqe::waitid_pid(first.id(), &raw mut info) }.user_data(1))
        .unwrap();
    let cqe = reap(&mut ring, 1)[0];
    assert_eq!(cqe.result().unwrap(), 0);
    assert_eq!(info.pid(), Some(first.id()));
    assert_eq!(info.exit_code(), Some(0));
    assert_eq!(info.signal(), None);
    assert!(format!("{info:?}").contains("exit_code: Some(0)"));
    // SAFETY: as above.
    ring.push(unsafe { Sqe::waitid_pid(first.id(), &raw mut info) })
        .unwrap();
    let err = reap(&mut ring, 1)[0].result().unwrap_err();
    assert_eq!(err.raw_os_error(), ECHILD);

    // By a descriptor of the process, and ended by a signal.
    // SAFETY: pidfd_open takes two integers and makes a descriptor.
    let pidfd = unsafe { syscall!(PIDFD_OPEN, second.id() as usize, 0) }.unwrap();
    // SAFETY: the descriptor was just made.
    let pidfd = unsafe { OwnedHandle::from_raw(pidfd as i32) };
    let mut info = WaitInfo::new();
    // SAFETY: as above.
    ring.push(unsafe { Sqe::waitid_pidfd(&pidfd, &raw mut info) }.user_data(2))
        .unwrap();
    ring.submit().unwrap();
    // It may have exited already: either way it ends, and the ring says
    // how.
    let _ = second.kill();
    let cqe = reap(&mut ring, 1)[0];
    assert_eq!(cqe.result().unwrap(), 0);
    assert_eq!(info.pid(), Some(second.id()));
    match (info.exit_code(), info.signal()) {
        (Some(0), None) | (None, Some(9)) => {}
        other => panic!("the child ended with {other:?}"),
    }
    assert_eq!(ring.in_flight(), 0);
}

#[test]
fn wide_entries() {
    let Some(mut plain) = ring(4) else { return };
    // An ordinary ring has neither half.
    let err = plain.push_wide(Sqe::nop(), &[0; 64]).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
    plain.push(Sqe::nop().user_data(1)).unwrap();
    plain.wait(1, None).unwrap();
    let (cqe, more) = plain.pop_wide().unwrap();
    assert_eq!((cqe.user_data(), more), (1, [0, 0]));

    // `IORING_NOP_CQE32` (Linux 6.18): a no-operation that answers in
    // the second half of its completion with two members of its entry.
    const NOP_CQE32: u32 = 1 << 5;
    let echo = |user_data: u64| {
        // SAFETY: the entry names no memory: the kernel copies the
        // numbers.
        unsafe {
            Sqe::from_raw(RawSqe {
                op_flags: NOP_CQE32,
                off: user_data * 3,
                addr: !user_data,
                user_data,
                ..*Sqe::nop().as_raw()
            })
        }
    };
    for (sqe128, cqe32) in [(true, true), (true, false), (false, true)] {
        let setup = Setup::new().sqe128(sqe128).cqe32(cqe32);
        let what = format!("wide entries (sqe128 {sqe128}, cqe32 {cqe32})");
        let Some(mut ring) = ring_since(4, &setup, &what, (5, 19)) else {
            return;
        };
        assert_eq!((ring.sq_entries(), ring.cq_entries()), (4, 8));
        // The queues wrap, several times, with entries of either size.
        let mut echoes = cqe32;
        for round in 0..6u64 {
            for i in 0..4 {
                let user_data = round * 4 + i + 1;
                let entry = if echoes {
                    echo(user_data)
                } else {
                    Sqe::nop().user_data(user_data)
                };
                if sqe128 && i % 2 == 0 {
                    ring.push_wide(entry, &[0xa5; 64]).unwrap();
                } else {
                    ring.push(entry).unwrap();
                }
            }
            assert_eq!(
                ring.push(Sqe::nop()).unwrap_err().kind(),
                ErrorKind::WouldBlock
            );
            assert_eq!(ring.wait(4, None).unwrap(), 4);
            for i in 0..4 {
                let user_data = round * 4 + i + 1;
                let (cqe, more) = ring.pop_wide().unwrap();
                assert_eq!(cqe.user_data(), user_data, "{what}");
                match cqe.result() {
                    Ok(_) if echoes => assert_eq!(more, [user_data * 3, !user_data], "{what}"),
                    Ok(_) => assert_eq!(more, [0, 0], "{what}"),
                    Err(error) if echoes && round == 0 && i == 0 => {
                        assert!(too_old(
                            "no-operations that fill a wide completion",
                            (6, 18),
                            &error
                        ));
                        echoes = false;
                    }
                    // The rest of the first round was pushed before the
                    // kernel said it has no such thing.
                    Err(error) if round == 0 => assert_eq!(error.raw_os_error(), EINVAL),
                    Err(error) => panic!("{what}: {error}"),
                }
            }
            assert!(ring.pop().is_none());
        }
        if !cqe32 {
            // Wide answers need a ring of wide completions.
            ring.push(echo(1)).unwrap();
            assert!(reap(&mut ring, 1)[0].result().is_err());
        }
        assert_eq!(ring.in_flight(), 0);
    }

    // A command for a driver: sockets have had two since Linux 6.5,
    // which ask how much there is to read and how much is not sent yet.
    if has(&plain, Opcode::UringCmd, (5, 19)) {
        let (near, far) = tcp_pair();
        net::send(&far, b"12345", SendFlags::empty()).unwrap();
        let mut buf = [0u8; 1];
        // Wait for it to be there.
        assert_eq!(net::recv(&near, &mut buf, RecvFlags::PEEK).unwrap(), 1);
        // SAFETY: the commands name no memory.
        unsafe {
            plain
                .push(Sqe::uring_cmd(&near, 0, [0; 16]).user_data(1))
                .unwrap();
            plain
                .push(Sqe::uring_cmd(&near, 1, [0; 16]).user_data(2))
                .unwrap();
        }
        let done = reap(&mut plain, 2);
        match of(&done, 1).result() {
            Ok(pending) => {
                assert_eq!(pending, 5);
                assert_eq!(of(&done, 2).result().unwrap(), 0);
            }
            // Before, a socket had no commands at all.
            Err(error) => {
                assert!(kernel() < (6, 5), "a command for a socket: {error}");
                note!(
                    "skipped: Linux {:?} has no commands for sockets (Linux 6.5): {error}",
                    kernel()
                );
            }
        }
        // What has no commands says so.
        let (pipe, _write) = io::pipe().unwrap();
        // SAFETY: as above.
        plain
            .push(unsafe { Sqe::uring_cmd(&pipe, 0, [0; 16]) })
            .unwrap();
        assert!(reap(&mut plain, 1)[0].result().is_err());
    }
}

#[test]
fn file_table_updates() {
    let Some(mut ring) = ring(8) else { return };
    let (read, write) = io::pipe().unwrap();
    let (other_read, other_write) = io::pipe().unwrap();
    // Without a table there is nothing to update.
    let err = ring
        .register_files_update(0, &[FileSlot::file(read.as_handle())])
        .unwrap_err();
    assert_eq!(err.raw_os_error(), ENXIO);

    // A table with nothing in it, where the kernel has them; otherwise
    // one with a file to replace.
    let size = match ring.register_files_sparse(4) {
        Ok(()) => 4,
        Err(error) if too_old("sparse file tables", (5, 19), &error) => {
            assert_eq!(error.kind(), ErrorKind::Unsupported);
            let files = [write.as_handle(); 4];
            ring.register_files(&files).unwrap();
            4
        }
        Err(error) => panic!("register_files_sparse: {error}"),
    };
    assert_eq!(
        ring.register_files_sparse(4).unwrap_err().kind(),
        if kernel() < (5, 19) {
            ErrorKind::Unsupported
        } else {
            ErrorKind::ResourceBusy
        }
    );
    let mut buf = [0u8; 8];
    let read_at = |index: u32, buf: &mut [u8; 8]| {
        // SAFETY: `buf` lives, unused, until the completion is taken. The
        // handle given is replaced by the index.
        unsafe { Sqe::read(&write, buf.as_mut_ptr(), 8, CURRENT_POSITION) }.fixed_file(index)
    };
    // Places 1 and 2 filled, the ring holding the files and not the
    // handles.
    let slots = [
        FileSlot::file(read.as_handle()),
        FileSlot::file(other_read.as_handle()),
    ];
    assert!(format!("{slots:?}").contains("FileSlot("));
    assert_eq!(ring.register_files_update(1, &slots).unwrap(), 2);
    drop((read, other_read));
    io::write(&write, b"one").unwrap();
    io::write(&other_write, b"two").unwrap();
    ring.push(read_at(1, &mut buf)).unwrap();
    assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 3);
    assert_eq!(&buf[..3], b"one");
    // One place emptied, one kept as it is.
    assert_eq!(format!("{:?}", FileSlot::EMPTY), "FileSlot::EMPTY");
    assert_eq!(format!("{:?}", FileSlot::KEEP), "FileSlot::KEEP");
    let changed = ring.register_files_update(1, &[FileSlot::EMPTY, FileSlot::KEEP]);
    assert_eq!(changed.unwrap(), 2);
    ring.push(read_at(1, &mut buf)).unwrap();
    let err = reap(&mut ring, 1)[0].result().unwrap_err();
    assert_eq!(err.kind(), ErrorKind::BadHandle);
    ring.push(read_at(2, &mut buf)).unwrap();
    assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 3);
    assert_eq!(&buf[..3], b"two");
    // Beyond the table.
    let err = ring
        .register_files_update(size, &[FileSlot::EMPTY])
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
    ring.unregister_files().unwrap();
    assert_eq!(ring.in_flight(), 0);
}

#[test]
fn workers_and_ring_descriptor() {
    let Some(mut ring) = ring(8) else { return };
    // The limits on the workers of this thread: asked, changed, and put
    // back.
    match ring.set_iowq_max_workers(0, 0) {
        Ok((bounded, unbounded)) => {
            // The second is 0 for a thread that may create any number of
            // processes (root in a container): no limit reads as none.
            assert!(bounded > 0, "{bounded} {unbounded}");
            note!("the workers of a thread: {bounded} bounded, {unbounded} unbounded");
            assert_eq!(
                ring.set_iowq_max_workers(2, 3).unwrap(),
                (bounded, unbounded)
            );
            assert_eq!(ring.set_iowq_max_workers(0, 0).unwrap(), (2, 3));
            assert_eq!(
                ring.set_iowq_max_workers(bounded, unbounded).unwrap(),
                (2, 3)
            );
        }
        Err(error) if too_old("limits on workers", (5, 15), &error) => {
            assert_eq!(error.kind(), ErrorKind::Unsupported);
        }
        Err(error) => panic!("set_iowq_max_workers: {error}"),
    }
    // Where they run: on the processors of this thread, which is where
    // they run already.
    let mut allowed = [0usize; 8192 / usize::BITS as usize];
    oscall::thread::linux::affinity(&mut allowed).unwrap();
    match ring.set_iowq_affinity(&allowed) {
        Ok(()) => {
            // A worker does a blocking operation all the same.
            ring.push(Sqe::nop().flags(SqeFlags::ASYNC).user_data(1))
                .unwrap();
            assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 0);
            ring.clear_iowq_affinity().unwrap();
            ring.clear_iowq_affinity().unwrap();
        }
        Err(error) if too_old("the affinity of workers", (5, 14), &error) => {}
        Err(error) => panic!("set_iowq_affinity: {error}"),
    }

    // The descriptor registered with this thread: the ring works as
    // before, by an index.
    assert_eq!(
        ring.unregister_ring_fd().unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    match ring.register_ring_fd() {
        Ok(()) => {
            assert_eq!(
                ring.register_ring_fd().unwrap_err().kind(),
                ErrorKind::AlreadyExists
            );
            let (read, write) = io::pipe().unwrap();
            let mut buf = [0u8; 8];
            // SAFETY: `buf` lives, unused, until the completion is taken.
            ring.push(unsafe { Sqe::read(&read, buf.as_mut_ptr(), 8, CURRENT_POSITION) })
                .unwrap();
            assert_eq!(ring.submit().unwrap(), 1);
            assert_eq!(ring.wait(1, Some(Duration::ZERO)).unwrap(), 0);
            io::write(&write, b"by index").unwrap();
            assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 8);
            assert_eq!(&buf, b"by index");
            // In another thread the index names nothing: the calls fail,
            // and nothing is submitted.
            ring.push(Sqe::nop().user_data(5)).unwrap();
            ring = std::thread::spawn(move || {
                let err = ring.submit().unwrap_err();
                assert!(
                    matches!(err.kind(), ErrorKind::BadHandle | ErrorKind::InvalidInput),
                    "{err:?}"
                );
                assert_eq!(ring.unsubmitted(), 1);
                note!("a ring registered with one thread, entered by another: {err}");
                ring
            })
            .join()
            .unwrap();
            // Back in its thread, it goes on.
            assert_eq!(reap(&mut ring, 1)[0].user_data(), 5);
            ring.unregister_ring_fd().unwrap();
            ring.push(Sqe::nop().user_data(6)).unwrap();
            assert_eq!(reap(&mut ring, 1)[0].user_data(), 6);
        }
        Err(error) if too_old("registered ring descriptors", (5, 18), &error) => {
            assert_eq!(error.kind(), ErrorKind::Unsupported);
        }
        Err(error) => panic!("register_ring_fd: {error}"),
    }
    assert_eq!(ring.in_flight(), 0);
}

#[test]
fn restrictions() {
    let Some(mut open) = ring(4) else { return };
    // Only a ring that has not started can be restricted.
    let allowed = [
        Restriction::op(Opcode::Nop),
        Restriction::op_raw(Opcode::Read as u8),
        Restriction::register(RegisterOp::Eventfd),
        Restriction::register_raw(RegisterOp::UnregisterEventfd as u8),
        Restriction::flags_allowed(SqeFlags::LINK | SqeFlags::FIXED_FILE),
    ];
    assert_eq!(allowed[0], Restriction::op_raw(0));
    let err = open.register_restrictions(&allowed).unwrap_err();
    assert_eq!(err.raw_os_error(), EBADFD);

    let mut ring = Ring::with_setup(8, &Setup::new().disabled(true)).unwrap();
    ring.register_restrictions(&allowed).unwrap();
    // Once.
    let err = ring.register_restrictions(&allowed).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::ResourceBusy);
    ring.enable().unwrap();

    // What is allowed works; the rest completes with a refusal, or fails
    // with one.
    let (read, write) = io::pipe().unwrap();
    io::write(&write, b"allowed").unwrap();
    let mut buf = [0u8; 8];
    ring.push(Sqe::nop().flags(SqeFlags::LINK).user_data(1))
        .unwrap();
    // SAFETY: `buf` lives, unused, until the completion is taken.
    ring.push(unsafe { Sqe::read(&read, buf.as_mut_ptr(), 8, CURRENT_POSITION) }.user_data(2))
        .unwrap();
    let done = reap(&mut ring, 2);
    assert_eq!(of(&done, 1).result().unwrap(), 0);
    assert_eq!(of(&done, 2).result().unwrap(), 7);
    // An operation that is not listed, and a flag that is not.
    ring.push(Sqe::fsync(&read, false).user_data(3)).unwrap();
    let refused = reap(&mut ring, 1)[0].result().unwrap_err();
    assert_eq!(refused.raw_os_error(), EACCES);
    assert_eq!(refused.kind(), ErrorKind::PermissionDenied);
    ring.push(Sqe::nop().flags(SqeFlags::ASYNC).user_data(4))
        .unwrap();
    let refused = reap(&mut ring, 1)[0].result().unwrap_err();
    assert_eq!(refused.raw_os_error(), EACCES);
    // Registrations likewise.
    const O_CLOEXEC: usize = 0o2000000;
    // SAFETY: eventfd2 takes two integers and makes a descriptor.
    let fd = unsafe { syscall!(EVENTFD2, 0, O_CLOEXEC) }.unwrap();
    // SAFETY: the descriptor was just made.
    let eventfd = unsafe { OwnedHandle::from_raw(fd as i32) };
    ring.register_eventfd(&eventfd).unwrap();
    ring.unregister_eventfd().unwrap();
    let err = ring.register_files(&[read.as_handle()]).unwrap_err();
    assert_eq!(err.raw_os_error(), EACCES);
    let err = ring.set_iowq_max_workers(0, 0).unwrap_err();
    assert_eq!(err.raw_os_error(), EACCES);
    // What the ring learnt of the kernel when it was made is still
    // there, though it may not ask again.
    assert!(ring.probe().supports(Opcode::Fsync));

    // Flags every entry must have.
    let mut strict = Ring::with_setup(8, &Setup::new().disabled(true)).unwrap();
    strict
        .register_restrictions(&[
            Restriction::op(Opcode::Nop),
            Restriction::flags_required(SqeFlags::ASYNC),
            Restriction::flags_allowed(SqeFlags::ASYNC),
        ])
        .unwrap();
    strict.enable().unwrap();
    strict.push(Sqe::nop().user_data(1)).unwrap();
    let refused = reap(&mut strict, 1)[0].result().unwrap_err();
    assert_eq!(refused.raw_os_error(), EACCES);
    strict
        .push(Sqe::nop().flags(SqeFlags::ASYNC).user_data(2))
        .unwrap();
    assert_eq!(reap(&mut strict, 1)[0].result().unwrap(), 0);

    // The flags `Sqe::flags` does not set are there for this, and only
    // for this.
    let entry = Sqe::nop().flags(SqeFlags::FIXED_FILE | SqeFlags::BUFFER_SELECT | SqeFlags::DRAIN);
    assert_eq!(entry.as_raw().flags, 1 << 1);
    open.push(entry).unwrap();
    assert_eq!(reap(&mut open, 1)[0].result().unwrap(), 0);
}

// ---------------------------------------------------------------------------
// The operations that came last
// ---------------------------------------------------------------------------

/// A handle of the directory `dir`.
fn open_dir(dir: &std::path::Path) -> OwnedHandle {
    fs::open(
        dir.to_str().unwrap(),
        &OpenOptions::new().read(true).directory(true),
    )
    .unwrap()
}

#[test]
fn open_how_and_file_lengths() {
    let Some(mut ring) = ring(8) else { return };
    let dir = common::tmp_dir("io_linux_open_how");
    let dir_handle = open_dir(&dir);
    let at = Some(dir_handle.as_handle());
    std::fs::write(dir.join("file"), b"0123456789").unwrap();

    // `openat2`, resolving beneath the directory: the file is there,
    // its parent is not.
    let how = OpenHow::new(&OpenOptions::new().read(true).write(true))
        .resolve(ResolveFlags::BENEATH | ResolveFlags::NO_MAGICLINKS);
    assert!(format!("{how:?}").contains("OpenHow"));
    // SAFETY: the path is a constant, and `how` lives until the
    // completion.
    ring.push(unsafe { Sqe::openat2(at, c"file".as_ptr(), &how) })
        .unwrap();
    let fd = reap(&mut ring, 1)[0].result().unwrap();
    // SAFETY: a new handle that nothing owns.
    let file = unsafe { OwnedHandle::from_raw(fd as i32) };
    assert!(!io::is_inheritable(&file).unwrap());
    // SAFETY: as above.
    ring.push(unsafe { Sqe::openat2(at, c"../file".as_ptr(), &how) })
        .unwrap();
    let err = reap(&mut ring, 1)[0].result().unwrap_err();
    assert_eq!(err.raw_os_error(), EXDEV);
    // A file created, with its mode.
    let how = OpenHow::new(&OpenOptions::new().write(true).create_new(true).mode(0o600));
    // SAFETY: as above.
    ring.push(unsafe { Sqe::openat2(at, c"new".as_ptr(), &how) })
        .unwrap();
    let fd = reap(&mut ring, 1)[0].result().unwrap();
    // SAFETY: as above.
    drop(unsafe { OwnedHandle::from_raw(fd as i32) });
    let mode = fs::metadata(dir.join("new").to_str().unwrap())
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600 & !current_umask());

    // Writing a range out, and cutting the file.
    ring.push(Sqe::sync_file_range(
        &file,
        0,
        0,
        SyncRangeFlags::WAIT_BEFORE | SyncRangeFlags::WRITE | SyncRangeFlags::WAIT_AFTER,
    ))
    .unwrap();
    assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 0);
    if has(&ring, Opcode::Ftruncate, (6, 9)) {
        ring.push(Sqe::ftruncate(&file, 4)).unwrap();
        assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 0);
        assert_eq!(std::fs::read(dir.join("file")).unwrap(), b"0123");
        ring.push(Sqe::ftruncate(&file, 6)).unwrap();
        assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 0);
        assert_eq!(std::fs::read(dir.join("file")).unwrap(), b"0123\0\0");
        // A handle that cannot write.
        let read_only = fs::open(
            dir.join("file").to_str().unwrap(),
            &OpenOptions::new().read(true),
        )
        .unwrap();
        ring.push(Sqe::ftruncate(&read_only, 0)).unwrap();
        assert!(reap(&mut ring, 1)[0].result().is_err());
    } else {
        assert_eq!(
            ring.push(Sqe::ftruncate(&file, 0)).unwrap_err().kind(),
            ErrorKind::Unsupported
        );
    }
    assert_eq!(ring.in_flight(), 0);
}

#[test]
fn extended_attributes() {
    let Some(mut ring) = ring(8) else { return };
    if !has(&ring, Opcode::Fsetxattr, (5, 19)) {
        return;
    }
    let dir = common::tmp_dir("io_linux_extended_attributes");
    let path = dir.join("file");
    std::fs::write(&path, b"").unwrap();
    let file = fs::open(
        path.to_str().unwrap(),
        &OpenOptions::new().read(true).write(true),
    )
    .unwrap();
    let value = b"a value";
    // SAFETY: the name and the value are constants.
    ring.push(unsafe {
        Sqe::fsetxattr(
            &file,
            c"user.oscall".as_ptr(),
            value.as_ptr(),
            value.len() as u32,
            XattrMode::Create,
        )
    })
    .unwrap();
    match reap(&mut ring, 1)[0].result() {
        Ok(0) => {}
        Err(error) if error.kind() == ErrorKind::Unsupported => {
            note!("skipped: the filesystem of the tests has no extended attributes: {error}");
            return;
        }
        other => panic!("fsetxattr: {other:?}"),
    }
    // Asked for the length, then read, by handle and by path.
    let mut buf = [0u8; 32];
    // SAFETY: the name is a constant; nothing is written with a length of
    // 0.
    ring.push(unsafe { Sqe::fgetxattr(&file, c"user.oscall".as_ptr(), buf.as_mut_ptr(), 0) })
        .unwrap();
    assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 7);
    // SAFETY: `buf` lives, unused, until the completion is taken.
    ring.push(unsafe { Sqe::fgetxattr(&file, c"user.oscall".as_ptr(), buf.as_mut_ptr(), 32) })
        .unwrap();
    assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 7);
    assert_eq!(&buf[..7], value);
    let c_path = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
    buf = [0; 32];
    // SAFETY: as above, and the path lives until the completion.
    ring.push(unsafe {
        Sqe::getxattr(
            c_path.as_ptr(),
            c"user.oscall".as_ptr(),
            buf.as_mut_ptr(),
            32,
        )
    })
    .unwrap();
    assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 7);
    assert_eq!(&buf[..7], value);
    // Created once; replaced by path.
    // SAFETY: as above.
    ring.push(unsafe {
        Sqe::setxattr(
            c_path.as_ptr(),
            c"user.oscall".as_ptr(),
            b"new".as_ptr(),
            3,
            XattrMode::Create,
        )
    })
    .unwrap();
    let err = reap(&mut ring, 1)[0].result().unwrap_err();
    assert_eq!(err.kind(), ErrorKind::AlreadyExists);
    // SAFETY: as above.
    ring.push(unsafe {
        Sqe::setxattr(
            c_path.as_ptr(),
            c"user.oscall".as_ptr(),
            b"new".as_ptr(),
            3,
            XattrMode::Replace,
        )
    })
    .unwrap();
    assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 0);
    let mut read = [0u8; 8];
    let len = fs::unix::fget_xattr(&file, "user.oscall", &mut read).unwrap();
    assert_eq!(&read[..len.unwrap()], b"new");
    // What is not there.
    // SAFETY: as above.
    ring.push(unsafe { Sqe::fgetxattr(&file, c"user.missing".as_ptr(), buf.as_mut_ptr(), 32) })
        .unwrap();
    let err = reap(&mut ring, 1)[0].result().unwrap_err();
    assert_eq!(err.raw_os_error(), ENODATA);
    assert_eq!(ring.in_flight(), 0);
}

#[test]
fn pipes_made_by_the_ring() {
    let Some(mut ring) = ring(8) else { return };
    let mut fds = [-1i32; 2];
    if !has(&ring, Opcode::Pipe, (6, 16)) {
        // SAFETY: the entry is refused.
        let entry = unsafe { Sqe::pipe(&raw mut fds) };
        assert_eq!(ring.push(entry).unwrap_err().kind(), ErrorKind::Unsupported);
        return;
    }
    // SAFETY: `fds` lives, unused, until the completion is taken.
    ring.push(unsafe { Sqe::pipe(&raw mut fds) }).unwrap();
    assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 0);
    // SAFETY: two new handles that nothing owns.
    let (read, write) = unsafe { (OwnedHandle::from_raw(fds[0]), OwnedHandle::from_raw(fds[1])) };
    assert!(!io::is_inheritable(&read).unwrap());
    assert!(!io::is_inheritable(&write).unwrap());
    io::write(&write, b"pipe").unwrap();
    let mut buf = [0u8; 8];
    assert_eq!(io::read(&read, &mut buf).unwrap(), 4);
    assert_eq!(&buf[..4], b"pipe");

    // Into the table of files: at an index and the next, or anywhere.
    ring.register_files_sparse(4).unwrap();
    // SAFETY: as above.
    ring.push(unsafe { Sqe::pipe_direct(&raw mut fds, DirectSlot::Index(1)) })
        .unwrap();
    assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 0);
    assert_eq!(fds, [1, 2]);
    let data = b"direct";
    // SAFETY: a constant, read by the kernel; the handle given is replaced
    // by the index.
    let entry = unsafe { Sqe::write(&write, data.as_ptr(), 6, CURRENT_POSITION) };
    ring.push(entry.fixed_file(2)).unwrap();
    assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 6);
    // SAFETY: `buf` lives, unused, until the completion is taken.
    let entry = unsafe { Sqe::read(&read, buf.as_mut_ptr(), 8, CURRENT_POSITION) };
    ring.push(entry.fixed_file(1)).unwrap();
    assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 6);
    assert_eq!(&buf[..6], b"direct");
    // SAFETY: as above.
    ring.push(unsafe { Sqe::pipe_direct(&raw mut fds, DirectSlot::Any) })
        .unwrap();
    assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 0);
    let mut picked = fds;
    picked.sort_unstable();
    assert_eq!(picked, [0, 3]);
    assert_eq!(ring.in_flight(), 0);
}

#[test]
fn bind_and_listen() {
    let Some(mut ring) = ring(8) else { return };
    let socket = tcp();
    let addr = SockAddr::from_address(&v4(0)).unwrap();
    if !has(&ring, Opcode::Bind, (6, 11)) {
        // SAFETY: the entry is refused.
        let entry = unsafe { Sqe::bind(&socket, &addr) };
        assert_eq!(ring.push(entry).unwrap_err().kind(), ErrorKind::Unsupported);
        return;
    }
    // SAFETY: `addr` lives until the completion.
    ring.push(unsafe { Sqe::bind(&socket, &addr) }.user_data(1))
        .unwrap();
    assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 0);
    let bound = net::local_addr(&socket).unwrap();
    ring.push(Sqe::listen(&socket, 4).user_data(2)).unwrap();
    assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 0);
    let client = tcp();
    net::connect(&client, &bound).unwrap();
    let (server, _) = net::accept(&socket).unwrap();
    net::send(&client, b"up", SendFlags::empty()).unwrap();
    let mut buf = [0u8; 2];
    assert_eq!(net::recv(&server, &mut buf, RecvFlags::empty()).unwrap(), 2);
    // A second bind of the same socket.
    // SAFETY: as above.
    ring.push(unsafe { Sqe::bind(&socket, &addr) }).unwrap();
    assert_eq!(
        reap(&mut ring, 1)[0].result().unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(ring.in_flight(), 0);
}

#[test]
fn epoll_through_the_ring() {
    const EPOLL_CLOEXEC: usize = 0o2000000;
    let Some(mut ring) = ring(8) else { return };
    // SAFETY: epoll_create1 takes flags, and makes a descriptor.
    let epoll = unsafe { syscall!(EPOLL_CREATE1, EPOLL_CLOEXEC) }.unwrap();
    // SAFETY: the descriptor was just made.
    let epoll = unsafe { OwnedHandle::from_raw(epoll as i32) };
    let (read, write) = io::pipe().unwrap();
    let event = EpollEvent::new(Interest::READABLE, 42);
    assert_eq!(event.data(), 42);
    assert!(format!("{event:?}").contains("data: 42"));
    // SAFETY: `event` lives until the completion.
    ring.push(unsafe { Sqe::epoll_ctl(&epoll, EpollOp::Add, &read, &event) })
        .unwrap();
    assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 0);
    // Twice is refused.
    // SAFETY: as above.
    ring.push(unsafe { Sqe::epoll_ctl(&epoll, EpollOp::Add, &read, &event) })
        .unwrap();
    assert_eq!(
        reap(&mut ring, 1)[0].result().unwrap_err().kind(),
        ErrorKind::AlreadyExists
    );
    let edge = EpollEvent::new(Interest::READABLE, 7)
        .edge_triggered()
        .oneshot();
    // SAFETY: as above.
    ring.push(unsafe { Sqe::epoll_ctl(&epoll, EpollOp::Modify, &read, &edge) })
        .unwrap();
    assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 0);

    if has(&ring, Opcode::EpollWait, (6, 15)) {
        let mut events = [EpollEvent::default(); 4];
        // SAFETY: `events` lives, unused, until the completion is taken.
        let entry = unsafe { Sqe::epoll_wait(&epoll, events.as_mut_ptr(), 4) };
        ring.push(entry.user_data(9)).unwrap();
        ring.submit().unwrap();
        std::thread::sleep(Duration::from_millis(20));
        assert!(ring.pop().is_none(), "nothing is ready yet");
        io::write(&write, b"x").unwrap();
        let cqe = reap(&mut ring, 1)[0];
        assert_eq!((cqe.user_data(), cqe.result().unwrap()), (9, 1));
        assert_eq!(events[0].data(), 7);
        assert!(events[0].readiness().contains(event::Readiness::READABLE));
    }
    // SAFETY: nothing is read for a removal.
    ring.push(unsafe { Sqe::epoll_ctl(&epoll, EpollOp::Delete, &read, std::ptr::null()) })
        .unwrap();
    assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 0);
    assert_eq!(ring.in_flight(), 0);
}

#[test]
fn updating_timeouts_and_polls() {
    let Some(mut ring) = ring(8) else { return };
    // A timeout of a minute, brought down to a millisecond.
    let long = Timespec::from(LONG);
    let short = Timespec::from(Duration::from_millis(1));
    // SAFETY: the times live until the completions.
    ring.push(unsafe { Sqe::timeout(&long, 0) }.user_data(1))
        .unwrap();
    ring.submit().unwrap();
    let started = Instant::now();
    // SAFETY: as above.
    ring.push(unsafe { Sqe::timeout_update(1, &short, false) }.user_data(2))
        .unwrap();
    let done = reap(&mut ring, 2);
    assert_eq!(of(&done, 2).result().unwrap(), 0);
    assert_eq!(of(&done, 1).result().unwrap_err().raw_os_error(), ETIME);
    assert!(started.elapsed() < LONG / 2);
    // SAFETY: as above.
    ring.push(unsafe { Sqe::timeout_update(1, &short, false) })
        .unwrap();
    assert_eq!(
        reap(&mut ring, 1)[0].result().unwrap_err().kind(),
        ErrorKind::NotFound
    );

    // A link timeout, brought down: the read it bounds is cancelled.
    let (read, _write) = io::pipe().unwrap();
    let mut buf = [0u8; 4];
    // SAFETY: `buf` lives, unused, until the completion is taken.
    let entry = unsafe { Sqe::read(&read, buf.as_mut_ptr(), 4, CURRENT_POSITION) };
    ring.push(entry.user_data(3).flags(SqeFlags::LINK)).unwrap();
    // SAFETY: as above.
    ring.push(unsafe { Sqe::link_timeout(&long) }.user_data(4))
        .unwrap();
    ring.submit().unwrap();
    // SAFETY: as above.
    ring.push(unsafe { Sqe::link_timeout_update(4, &short) }.user_data(5))
        .unwrap();
    let done = reap(&mut ring, 3);
    assert_eq!(of(&done, 5).result().unwrap(), 0);
    assert_eq!(of(&done, 4).result().unwrap_err().raw_os_error(), ETIME);
    assert_eq!(of(&done, 3).result().unwrap_err().raw_os_error(), ECANCELED);

    // A poll given another user data, then another interest.
    let (read, write) = io::pipe().unwrap();
    ring.push(Sqe::poll_add(&read, Interest::READABLE).user_data(6))
        .unwrap();
    ring.submit().unwrap();
    ring.push(Sqe::poll_update(6, Some(7), None).user_data(8))
        .unwrap();
    assert_eq!(reap(&mut ring, 1)[0].user_data(), 8);
    io::write(&write, b"x").unwrap();
    let cqe = reap(&mut ring, 1)[0];
    assert_eq!(cqe.user_data(), 7);
    assert!(cqe.readiness().contains(event::Readiness::READABLE));
    // A multishot poll for what will not come, made one for what is.
    ring.push(Sqe::poll_multishot(&write, Interest::READABLE).user_data(9))
        .unwrap();
    ring.submit().unwrap();
    ring.push(Sqe::poll_update(9, None, Some(Interest::WRITABLE)).user_data(10))
        .unwrap();
    let done = reap(&mut ring, 2);
    assert_eq!(of(&done, 10).result().unwrap(), 0);
    let first = of(&done, 9);
    assert!(first.readiness().contains(event::Readiness::WRITABLE));
    assert!(first.has_more());
    ring.push(Sqe::poll_remove(9)).unwrap();
    let done = reap(&mut ring, 2);
    assert!(
        done.iter()
            .any(|cqe| cqe.user_data() == 9 && !cqe.has_more())
    );
    ring.push(Sqe::poll_update(9, Some(1), None)).unwrap();
    assert_eq!(
        reap(&mut ring, 1)[0].result().unwrap_err().kind(),
        ErrorKind::NotFound
    );
    assert_eq!(ring.in_flight(), 0);
}

#[test]
fn direct_descriptors() {
    let Some(mut ring) = ring(16) else { return };
    if !has(&ring, Opcode::Socket, (5, 19)) {
        return;
    }
    ring.register_files_sparse(8).unwrap();

    // A socket at an index, then anywhere: a free place, which the
    // kernel looks for from after the last it filled.
    let socket = |slot| Sqe::socket_direct(Family::Ipv4, Type::Stream, Protocol::Default, slot);
    ring.push(socket(DirectSlot::Index(1))).unwrap();
    assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 0);
    ring.push(socket(DirectSlot::Any)).unwrap();
    let any = reap(&mut ring, 1)[0].result().unwrap();
    assert!(any != 1 && any < 8, "{any}");
    ring.push(socket(DirectSlot::Index(8))).unwrap();
    assert_eq!(
        reap(&mut ring, 1)[0].result().unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    // Anywhere within a range.
    if has(&ring, Opcode::SendZc, (6, 0)) {
        ring.register_file_alloc_range(4, 2).unwrap();
        ring.push(socket(DirectSlot::Any)).unwrap();
        assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 4);
        ring.push(socket(DirectSlot::Any)).unwrap();
        assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 5);
        ring.push(socket(DirectSlot::Any)).unwrap();
        let err = reap(&mut ring, 1)[0].result().unwrap_err();
        assert_eq!(err.raw_os_error(), ENFILE);
        assert_eq!(
            ring.register_file_alloc_range(4, 8).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
        ring.register_file_alloc_range(0, 8).unwrap();
        for index in [4, 5] {
            ring.push(Sqe::close_direct(index)).unwrap();
            assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 0);
        }
    }
    // Closed, an index is empty.
    ring.push(Sqe::close_direct(any)).unwrap();
    assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 0);
    ring.push(Sqe::close_direct(any)).unwrap();
    assert_eq!(
        reap(&mut ring, 1)[0].result().unwrap_err().kind(),
        ErrorKind::BadHandle
    );

    // A file opened into the table, and read through it.
    let dir = common::tmp_dir("io_linux_direct_descriptors");
    std::fs::write(dir.join("file"), b"direct").unwrap();
    let dir_handle = open_dir(&dir);
    let at = Some(dir_handle.as_handle());
    let options = OpenOptions::new().read(true);
    // SAFETY: the path is a constant.
    let entry = unsafe { Sqe::openat_direct(at, c"file".as_ptr(), &options, DirectSlot::Index(2)) };
    ring.push(entry).unwrap();
    assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 0);
    let mut buf = [0u8; 8];
    let read_at = |index: u32, buf: &mut [u8; 8]| {
        // SAFETY: `buf` lives, unused, until the completion is taken; the
        // handle given is replaced by the index.
        unsafe { Sqe::read(&dir_handle, buf.as_mut_ptr(), 8, 0) }.fixed_file(index)
    };
    ring.push(read_at(2, &mut buf)).unwrap();
    assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 6);
    assert_eq!(&buf[..6], b"direct");
    let how = OpenHow::new(&options).resolve(ResolveFlags::BENEATH);
    // A `how` that is close-on-exec is refused.
    // SAFETY: the path is a constant, and `how` lives until the
    // completion.
    let entry = unsafe { Sqe::openat2_direct(at, c"file".as_ptr(), &how, DirectSlot::Any) };
    ring.push(entry).unwrap();
    assert_eq!(
        reap(&mut ring, 1)[0].result().unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    let how = how.direct();
    // SAFETY: as above.
    let entry = unsafe { Sqe::openat2_direct(at, c"file".as_ptr(), &how, DirectSlot::Any) };
    ring.push(entry).unwrap();
    let index = reap(&mut ring, 1)[0].result().unwrap();
    ring.push(read_at(index, &mut buf)).unwrap();
    assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 6);

    // Given a number of its own: a handle like any other.
    if has(&ring, Opcode::FixedFdInstall, (6, 8)) {
        ring.push(Sqe::fixed_fd_install(2)).unwrap();
        let fd = reap(&mut ring, 1)[0].result().unwrap();
        // SAFETY: a new handle that nothing owns.
        let file = unsafe { OwnedHandle::from_raw(fd as i32) };
        assert!(!io::is_inheritable(&file).unwrap());
        assert_eq!(io::read(&file, &mut buf).unwrap(), 6);
        ring.push(Sqe::fixed_fd_install(7)).unwrap();
        assert_eq!(
            reap(&mut ring, 1)[0].result().unwrap_err().kind(),
            ErrorKind::BadHandle
        );
    }

    // Connections accepted into the table, once, then again and again.
    let listener = tcp();
    net::bind(&listener, &v4(0)).unwrap();
    net::listen(&listener, 8).unwrap();
    let to = net::local_addr(&listener).unwrap();
    let mut peer = SockAddr::new();
    // SAFETY: `peer` lives, unused, until the completion is taken.
    let entry = unsafe { Sqe::accept_direct(&listener, &raw mut peer, DirectSlot::Index(3)) };
    ring.push(entry).unwrap();
    ring.submit().unwrap();
    let first = tcp();
    net::connect(&first, &to).unwrap();
    assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 0);
    assert_eq!(peer.address(), Some(net::local_addr(&first).unwrap()));
    net::send(&first, b"one", SendFlags::empty()).unwrap();
    let recv_at = |index: u32, buf: &mut [u8; 8]| {
        // SAFETY: as `read_at`.
        unsafe { Sqe::recv(&listener, buf.as_mut_ptr(), 8, RecvFlags::empty()) }.fixed_file(index)
    };
    ring.push(recv_at(3, &mut buf)).unwrap();
    assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 3);
    assert_eq!(&buf[..3], b"one");
    ring.push(Sqe::accept_multishot_direct(&listener).user_data(10))
        .unwrap();
    ring.submit().unwrap();
    let clients: Vec<_> = (0..2)
        .map(|_| {
            let client = tcp();
            net::connect(&client, &to).unwrap();
            client
        })
        .collect();
    let done = reap(&mut ring, 2);
    let mut indexes = Vec::new();
    for cqe in &done {
        assert_eq!(cqe.user_data(), 10);
        assert!(cqe.has_more());
        indexes.push(cqe.result().unwrap());
    }
    // Which connection went where is the kernel's business: each index
    // has one of them.
    for client in &clients {
        net::send(client, b"many", SendFlags::empty()).unwrap();
    }
    for index in &indexes {
        ring.push(recv_at(*index, &mut buf)).unwrap();
        assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 4);
    }
    ring.push(Sqe::cancel(10)).unwrap();
    let done = reap(&mut ring, 2);
    assert!(
        done.iter()
            .any(|cqe| cqe.user_data() == 10 && !cqe.has_more())
    );
    ring.unregister_files().unwrap();
    assert_eq!(ring.in_flight(), 0);
}

#[test]
fn personalities() {
    let Some(mut ring) = ring(4) else { return };
    let id = ring.register_personality().unwrap();
    let other = ring.register_personality().unwrap();
    assert_ne!(id, other);
    ring.push(Sqe::nop().personality(id).user_data(1)).unwrap();
    assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 0);
    ring.unregister_personality(id).unwrap();
    assert_eq!(
        ring.unregister_personality(id).unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    ring.push(Sqe::nop().personality(id)).unwrap();
    assert_eq!(
        reap(&mut ring, 1)[0].result().unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    // A handle of the thread's is not made with credentials of the
    // ring's.
    if has(&ring, Opcode::FixedFdInstall, (6, 8)) {
        let (read, _write) = io::pipe().unwrap();
        ring.register_files(&[read.as_handle()]).unwrap();
        ring.push(Sqe::fixed_fd_install(0).personality(other))
            .unwrap();
        assert_eq!(
            reap(&mut ring, 1)[0].result().unwrap_err().kind(),
            ErrorKind::PermissionDenied
        );
    }
    ring.unregister_personality(other).unwrap();
    assert_eq!(ring.in_flight(), 0);
}

#[test]
fn napi_clocks_and_cloned_buffers() {
    let Some(mut ring) = ring(4) else { return };
    match ring.register_napi(Duration::from_micros(50), true) {
        Ok(()) => {
            ring.register_napi(Duration::from_micros(10), false)
                .unwrap();
            ring.unregister_napi().unwrap();
        }
        Err(error) if error.kind() == ErrorKind::Unsupported => {
            note!("skipped: no busy polling for io_uring here: {error}");
        }
        Err(error) => panic!("register_napi: {error}"),
    }

    // Waits on the clock that counts suspension.
    match ring.register_clock(oscall::time::Clock::Boottime) {
        Ok(()) => {
            let started = Instant::now();
            ring.wait(1, Some(Duration::from_millis(20))).unwrap();
            assert!(started.elapsed() >= Duration::from_millis(20));
            ring.register_clock(oscall::time::Clock::Monotonic).unwrap();
        }
        Err(error) if too_old("a clock of waits", (6, 12), &error) => {}
        Err(error) => panic!("register_clock: {error}"),
    }
    assert_eq!(
        ring.register_clock(oscall::time::Clock::ThreadCpu)
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidInput
    );

    // The buffers of one ring, used by another.
    let Some(mut other) = self::ring(4) else {
        return;
    };
    match other.clone_buffers(&ring) {
        Err(error) if too_old("cloned buffers", (6, 12), &error) => return,
        Err(error) => assert_eq!(error.raw_os_error(), ENXIO),
        Ok(()) => panic!("a ring with no buffers was cloned"),
    }
    let mut memory = vec![0u8; 4096];
    let pointer = memory.as_mut_ptr();
    ring.register_buffers(&[IoSliceMut::new(&mut memory)])
        .unwrap();
    other.clone_buffers(&ring).unwrap();
    assert_eq!(
        other.clone_buffers(&ring).unwrap_err().kind(),
        ErrorKind::ResourceBusy
    );
    let (read, write) = io::pipe().unwrap();
    io::write(&write, b"cloned").unwrap();
    // SAFETY: the memory lives, unused, until the completion is taken.
    let entry = unsafe { Sqe::read_fixed(&read, pointer, 4096, CURRENT_POSITION, 0) };
    other.push(entry).unwrap();
    assert_eq!(reap(&mut other, 1)[0].result().unwrap(), 6);
    ring.unregister_buffers().unwrap();
    other.unregister_buffers().unwrap();
    assert_eq!(&memory[..6], b"cloned");
}

#[test]
fn bundles() {
    const GROUP: u16 = 3;
    let Some(mut ring) = ring(8) else { return };
    let mut bufs = match BufRing::new(&ring, GROUP, 8, 16) {
        Ok(bufs) => bufs,
        Err(error) if too_old("rings of buffers", (5, 19), &error) => return,
        Err(error) => panic!("BufRing::new: {error}"),
    };
    let (near, far) = stream_pair();
    // What a bundle has fills its buffers one after the other, in the
    // order the ring has them, from the one the completion names: all of
    // each but the last.
    let check = |bufs: &mut BufRing, cqe: &oscall::io::linux::Cqe, into: &mut Vec<u8>| {
        let count = cqe.result().unwrap() as usize;
        // SAFETY: the completion is of an entry that selected from `bufs`.
        let bundle = unsafe { bufs.take_bundle(cqe) }.unwrap();
        assert_eq!(bundle.len(), count);
        assert_eq!(usize::from(bundle.count()), count.div_ceil(16).max(1));
        assert_eq!(bufs.held(), bundle.count());
        let pieces: Vec<&[u8]> = bufs.bundle_bytes(&bundle).collect();
        assert_eq!(pieces.len(), usize::from(bundle.count()));
        for piece in &pieces[..pieces.len() - 1] {
            assert_eq!(piece.len(), 16);
        }
        into.extend(pieces.concat());
        let count = bundle.count();
        bufs.give_back_bundle(bundle);
        assert_eq!(bufs.held(), 0);
        count
    };
    // Many times round a ring of eight.
    let mut most = 0;
    for round in 0..8u8 {
        let data: Vec<u8> = (0..40u32)
            .map(|i| (u32::from(round) * 40 + i) as u8)
            .collect();
        net::send(&far, &data, SendFlags::empty()).unwrap();
        let mut received = Vec::new();
        while received.len() < data.len() {
            // SAFETY: `bufs` outlives the completion, taken below.
            let entry = unsafe { Sqe::recv_bundle(&near, GROUP, RecvFlags::empty()) };
            ring.push(entry.user_data(1)).unwrap();
            let cqe = reap(&mut ring, 1)[0];
            match cqe.result() {
                Ok(_) => {}
                Err(error) if round == 0 && too_old("bundles", (6, 10), &error) => {
                    assert!(!ring.features().contains(Features::RECVSEND_BUNDLE));
                    return;
                }
                Err(error) => panic!("recv_bundle: {error}"),
            }
            assert!(ring.features().contains(Features::RECVSEND_BUNDLE));
            most = most.max(check(&mut bufs, &cqe, &mut received));
        }
        assert_eq!(received, data);
    }
    assert!(most > 1, "no completion had more than one buffer");
    // An ordinary receive is a bundle of one.
    net::send(&far, b"one", SendFlags::empty()).unwrap();
    // SAFETY: as above.
    let entry = unsafe { Sqe::recv(&near, std::ptr::null_mut(), 16, RecvFlags::empty()) };
    // SAFETY: as above.
    ring.push(unsafe { entry.buffer_select(GROUP) }).unwrap();
    let cqe = reap(&mut ring, 1)[0];
    // SAFETY: as above.
    let bundle = unsafe { bufs.take_bundle(&cqe) }.unwrap();
    assert_eq!(bundle.count(), 1);
    assert_eq!(bufs.bundle_bytes(&bundle).collect::<Vec<_>>(), [b"one"]);
    // SAFETY: deliberately given twice: refused, as the buffer is held.
    assert!(unsafe { bufs.take_bundle(&cqe) }.is_none());
    bufs.give_back_bundle(bundle);

    // As a multishot receive, until it is cancelled.
    // SAFETY: as above.
    let entry = unsafe { Sqe::recv_multishot_bundle(&near, GROUP, RecvFlags::empty()) };
    ring.push(entry.user_data(2)).unwrap();
    ring.submit().unwrap();
    net::send(&far, &[7; 40], SendFlags::empty()).unwrap();
    let mut received = Vec::new();
    while received.len() < 40 {
        let cqe = reap(&mut ring, 1)[0];
        assert_eq!(cqe.user_data(), 2);
        assert!(cqe.has_more());
        check(&mut bufs, &cqe, &mut received);
    }
    assert_eq!(received, [7; 40]);
    ring.push(Sqe::cancel(2)).unwrap();
    let done = reap(&mut ring, 2);
    assert!(!of(&done, 2).has_more());
    assert_eq!(ring.in_flight(), 0);
    assert_eq!(bufs.held(), 0);
}

#[test]
fn buffers_in_pieces() {
    const GROUP: u16 = 4;
    let Some(mut ring) = ring(8) else { return };
    let mut bufs = match IncBufRing::new(&ring, GROUP, 2, 64) {
        Ok(bufs) => bufs,
        Err(error) if too_old("incremental rings of buffers", (6, 12), &error) => return,
        Err(error) => panic!("IncBufRing::new: {error}"),
    };
    assert!(format!("{bufs:?}").contains("IncBufRing"));
    let (near, far) = stream_pair();
    // SAFETY: `bufs` outlives the last completion of the entry; it is the
    // one entry of the group, with a length of 0, and its completions are
    // taken in order.
    let entry = unsafe { Sqe::recv_multishot(&near, GROUP, RecvFlags::empty()) };
    ring.push(entry.user_data(1)).unwrap();
    ring.submit().unwrap();
    let receive = |data: &[u8], ring: &mut Ring| {
        net::send(&far, data, SendFlags::empty()).unwrap();
        let cqe = reap(ring, 1)[0];
        assert!(cqe.has_more());
        cqe
    };

    // Pieces of one buffer, one after the other.
    let cqe = receive(b"abc", &mut ring);
    assert!(cqe.buffer_more());
    // SAFETY: as above.
    let first = unsafe { bufs.take(&cqe) }.unwrap();
    assert_eq!((first.offset(), first.len()), (0, 3));
    let cqe = receive(b"defgh", &mut ring);
    // SAFETY: as above.
    let second = unsafe { bufs.take(&cqe) }.unwrap();
    assert_eq!(second.id(), first.id());
    assert_eq!((second.offset(), second.len()), (3, 5));
    assert_eq!(bufs.bytes(&first), b"abc");
    assert_eq!(bufs.bytes(&second), b"defgh");
    assert_eq!(bufs.held(), 1);
    bufs.give_back(first);
    // The rest of it, filled: the kernel is done with it, and what did not
    // fit goes to the next buffer.
    let cqe = receive(&[b'x'; 60], &mut ring);
    assert_eq!(cqe.result().unwrap(), 56);
    assert!(!cqe.buffer_more());
    // SAFETY: as above.
    let third = unsafe { bufs.take(&cqe) }.unwrap();
    assert_eq!(
        (third.id(), third.offset(), third.len()),
        (second.id(), 8, 56)
    );
    assert_eq!(bufs.bytes(&third), [b'x'; 56]);
    let cqe = reap(&mut ring, 1)[0];
    assert_eq!(cqe.result().unwrap(), 4);
    // SAFETY: as above.
    let fourth = unsafe { bufs.take(&cqe) }.unwrap();
    assert_ne!(fourth.id(), second.id());
    assert_eq!((fourth.offset(), fourth.len()), (0, 4));
    assert_eq!(bufs.held(), 2);
    // Every piece back, the full buffer is the kernel's again, whole.
    bufs.give_back(second);
    assert_eq!(bufs.held(), 2);
    bufs.give_back(third);
    assert_eq!(bufs.held(), 1);
    bufs.give_back(fourth);
    assert_eq!(bufs.held(), 0);
    net::send(&far, &[b'y'; 64], SendFlags::empty()).unwrap();
    let mut got = 0;
    while got < 64 {
        let cqe = reap(&mut ring, 1)[0];
        assert!(cqe.has_more());
        // SAFETY: as above.
        let piece = unsafe { bufs.take(&cqe) }.unwrap();
        assert!(bufs.bytes(&piece).iter().all(|byte| *byte == b'y'));
        got += piece.len();
        bufs.give_back(piece);
    }
    assert_eq!(got, 64);

    ring.push(Sqe::cancel(1)).unwrap();
    let done = reap(&mut ring, 2);
    assert!(!of(&done, 1).has_more());
    assert_eq!(ring.in_flight(), 0);
}

#[test]
fn no_array_of_indexes() {
    let setup = Setup::new().no_sqarray(true);
    let Some(mut ring) = ring_since(4, &setup, "rings without an array of indexes", (6, 6)) else {
        return;
    };
    // Several times round the queue, in order.
    for round in 0..4u64 {
        for i in 0..3 {
            ring.push(Sqe::nop().user_data(round * 3 + i)).unwrap();
        }
        let done = reap(&mut ring, 3);
        let order: Vec<u64> = done.iter().map(|cqe| cqe.user_data()).collect();
        assert_eq!(order, [round * 3, round * 3 + 1, round * 3 + 2]);
    }
    // With entries of twice the size too.
    let setup = setup.sqe128(true);
    let Some(mut wide) = ring_since(2, &setup, "rings without an array of indexes", (6, 6)) else {
        return;
    };
    for user_data in 0..5 {
        wide.push_wide(Sqe::nop().user_data(user_data), &[0; 64])
            .unwrap();
        assert_eq!(reap(&mut wide, 1)[0].user_data(), user_data);
    }
}

#[test]
fn resizing() {
    // Only a ring that defers its work can be resized.
    let Some(mut plain) = ring(4) else { return };
    let err = plain.resize(8, None).unwrap_err();
    assert!(matches!(
        err.kind(),
        ErrorKind::InvalidInput | ErrorKind::Unsupported
    ));
    // Nor one with an array of indexes.
    let setup = Setup::new().defer_taskrun(true);
    let Some(mut ring) = ring_since(4, &setup, "deferred work", (6, 1)) else {
        return;
    };
    let err = ring.resize(8, None).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
    assert_eq!(ring.sq_entries(), 4);
    let setup = setup.no_sqarray(true);
    let Some(mut ring) = ring_since(4, &setup, "rings without an array of indexes", (6, 6)) else {
        return;
    };
    assert_eq!((ring.sq_entries(), ring.cq_entries()), (4, 8));
    // A completion not taken, and an entry not submitted, move with the
    // queues.
    ring.push(Sqe::nop().user_data(1)).unwrap();
    ring.wait(1, None).unwrap();
    ring.push(Sqe::nop().user_data(2)).unwrap();
    match ring.resize(16, None) {
        Ok(()) => {}
        Err(error) if too_old("resizing", (6, 13), &error) => return,
        Err(error) => panic!("resize: {error}"),
    }
    assert_eq!((ring.sq_entries(), ring.cq_entries()), (16, 32));
    assert_eq!(ring.unsubmitted(), 1);
    assert_eq!(ring.pop().unwrap().user_data(), 1);
    assert_eq!(reap(&mut ring, 1)[0].user_data(), 2);
    // Room for sixteen at once, and more completions than before.
    for user_data in 0..16 {
        ring.push(Sqe::nop().user_data(user_data)).unwrap();
    }
    let done = reap(&mut ring, 16);
    assert_eq!(done.len(), 16);
    assert_eq!(ring.in_flight(), 0);

    // A completion queue of its own size, and back down.
    ring.resize(2, Some(64)).unwrap();
    assert_eq!((ring.sq_entries(), ring.cq_entries()), (2, 64));
    for user_data in 0..3 {
        ring.push(Sqe::nop().user_data(user_data))
            .unwrap_or_else(|_| {
                ring.submit().unwrap();
                ring.push(Sqe::nop().user_data(user_data)).unwrap();
            });
    }
    ring.submit().unwrap();
    // Too small for what is queued.
    ring.wait(3, None).unwrap();
    let err = ring.resize(1, Some(2)).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
    assert_eq!(reap(&mut ring, 3).len(), 3);
    assert_eq!(ring.in_flight(), 0);
}

#[test]
fn several_futexes() {
    use std::sync::atomic::AtomicU32;
    let Some(mut ring) = ring(8) else { return };
    // Leaked: a wait is in flight on them while assertions may fail.
    let futexes: &'static [AtomicU32; 3] = Box::leak(Box::new([
        AtomicU32::new(1),
        AtomicU32::new(2),
        AtomicU32::new(3),
    ]));
    let waiters = |values: [u32; 3]| {
        let mut waiters = [FutexWaitv::new(&futexes[0], 0); 3];
        for (i, value) in values.into_iter().enumerate() {
            waiters[i] = FutexWaitv::new(&futexes[i], value);
        }
        waiters
    };
    let expected = waiters([1, 2, 3]);
    // SAFETY: the array lives until the entry is submitted (below, before
    // it goes), the futexes for ever.
    let wait = |waiters: &[FutexWaitv; 3]| unsafe { Sqe::futex_waitv(waiters.as_ptr(), 3) };
    if !has(&ring, Opcode::FutexWaitv, (6, 7)) {
        assert_eq!(
            ring.push(wait(&expected)).unwrap_err().kind(),
            ErrorKind::Unsupported
        );
        return;
    }
    // One of them holds another value: no wait.
    let wrong = waiters([1, 5, 3]);
    ring.push(wait(&wrong).user_data(1)).unwrap();
    let err = reap(&mut ring, 1)[0].result().unwrap_err();
    assert_eq!(err.kind(), ErrorKind::WouldBlock);
    // All as expected: in flight until one is woken, whose index the
    // completion has.
    ring.push(wait(&expected).user_data(2)).unwrap();
    ring.submit().unwrap();
    assert_eq!(ring.wait(0, None).unwrap(), 0);
    assert_eq!(ring.ready(), 0);
    oscall::sync::wake_one(&futexes[2]);
    let cqe = reap(&mut ring, 1)[0];
    assert_eq!((cqe.user_data(), cqe.result().unwrap()), (2, 2));
    // Woken through the ring.
    ring.push(wait(&expected).user_data(3)).unwrap();
    ring.submit().unwrap();
    ring.push(Sqe::futex_wake(&futexes[1], 1).user_data(4))
        .unwrap();
    let done = reap(&mut ring, 2);
    assert_eq!(of(&done, 4).result().unwrap(), 1);
    assert_eq!(of(&done, 3).result().unwrap(), 1);
    // None, or too many: refused.
    // SAFETY: nothing is read.
    ring.push(unsafe { Sqe::futex_waitv(expected.as_ptr(), 0) })
        .unwrap();
    let err = reap(&mut ring, 1)[0].result().unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
    // Cancelled as any other.
    ring.push(wait(&expected).user_data(5)).unwrap();
    ring.submit().unwrap();
    ring.push(Sqe::cancel(5).user_data(6)).unwrap();
    let done = reap(&mut ring, 2);
    assert_eq!(
        of(&done, 5).result().unwrap_err().kind(),
        ErrorKind::Canceled
    );
    assert_eq!(ring.in_flight(), 0);
}

#[test]
fn vectors_of_registered_buffers() {
    let Some(mut ring) = ring(8) else { return };
    let dir = common::tmp_dir("io_linux_vectored_fixed");
    let path = dir.join("data");
    std::fs::write(&path, b"0123456789abcdef").unwrap();
    let file = fs::open(
        path.to_str().unwrap(),
        &OpenOptions::new().read(true).write(true),
    )
    .unwrap();
    let mut memory = vec![0u8; 4096];
    match ring.register_buffers(&[IoSliceMut::new(&mut memory)]) {
        Ok(()) => {}
        Err(error) if error.raw_os_error() == ENOMEM => {
            note!("skipped: no memory may be locked for registered buffers: {error}");
            return;
        }
        Err(error) => panic!("register_buffers: {error}"),
    }
    let base = memory.as_mut_ptr();
    // Two pieces of the registered buffer, far apart.
    // SAFETY: both are within `memory`, which outlives the completions.
    let (first, second) = unsafe {
        (
            std::slice::from_raw_parts_mut(base.add(10), 4),
            std::slice::from_raw_parts_mut(base.add(1000), 6),
        )
    };
    let bufs = [IoSliceMut::new(first), IoSliceMut::new(second)];
    // SAFETY: the array and the memory live, unused, until the completion
    // is taken.
    let read = unsafe { Sqe::readv_fixed(&file, bufs.as_ptr(), 2, 2, 0) };
    if !has(&ring, Opcode::ReadvFixed, (6, 15)) {
        assert_eq!(ring.push(read).unwrap_err().kind(), ErrorKind::Unsupported);
        return;
    }
    ring.push(read).unwrap();
    assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 10);
    assert_eq!(&memory[10..14], b"2345");
    assert_eq!(&memory[1000..1006], b"6789ab");
    memory[2000..2003].copy_from_slice(b"XYZ");
    memory[3000..3002].copy_from_slice(b"!?");
    // SAFETY: within `memory`, read only.
    let pieces = unsafe {
        [
            IoSlice::new(std::slice::from_raw_parts(memory.as_ptr().add(2000), 3)),
            IoSlice::new(std::slice::from_raw_parts(memory.as_ptr().add(3000), 2)),
        ]
    };
    // SAFETY: as above.
    ring.push(unsafe { Sqe::writev_fixed(&file, pieces.as_ptr(), 2, 1, 0) })
        .unwrap();
    assert_eq!(reap(&mut ring, 1)[0].result().unwrap(), 5);
    assert_eq!(std::fs::read(&path).unwrap(), b"0XYZ!?6789abcdef");
    // A buffer that is not within the registered one is refused.
    let mut outside = [0u8; 4];
    let bufs = [IoSliceMut::new(&mut outside)];
    // SAFETY: nothing is transferred.
    ring.push(unsafe { Sqe::readv_fixed(&file, bufs.as_ptr(), 1, 0, 0) })
        .unwrap();
    assert!(reap(&mut ring, 1)[0].result().is_err());
    ring.unregister_buffers().unwrap();
}

#[test]
fn multishot_messages() {
    const GROUP: u16 = 5;
    let Some(mut ring) = ring(8) else { return };
    let mut bufs = match BufRing::new(&ring, GROUP, 4, 128) {
        Ok(bufs) => bufs,
        Err(error) if too_old("rings of buffers", (5, 19), &error) => return,
        Err(error) => panic!("BufRing::new: {error}"),
    };
    let udp = || net::socket(Family::Ipv4, Type::Datagram, Protocol::Default).unwrap();
    let (near, far) = (udp(), udp());
    net::bind(&near, &v4(0)).unwrap();
    net::bind(&far, &v4(0)).unwrap();
    let to = net::local_addr(&near).unwrap();
    let from = net::local_addr(&far).unwrap();
    // Room for an IPv4 address, and for no control message.
    let msg = MsgHdr {
        name_len: 16,
        ..MsgHdr::new()
    };
    // SAFETY: `msg` and `bufs` outlive the last completion, taken below.
    let entry = unsafe { Sqe::recvmsg_multishot(&near, &msg, GROUP, RecvFlags::empty()) };
    ring.push(entry.user_data(1)).unwrap();
    ring.submit().unwrap();
    for round in 0..6u8 {
        let data = vec![b'a' + round; 10 + usize::from(round)];
        net::send_to(&far, &data, &to, SendFlags::empty()).unwrap();
        let cqe = reap(&mut ring, 1)[0];
        let count = match cqe.result() {
            Ok(count) => count as usize,
            Err(error) if round == 0 && too_old("multishot recvmsg", (6, 0), &error) => return,
            Err(error) => panic!("recvmsg: {error}"),
        };
        assert!(cqe.has_more());
        // The header, the room for the address, the data.
        assert_eq!(count, 16 + 16 + data.len());
        // SAFETY: the completion is of an entry that selected from `bufs`.
        let buf = unsafe { bufs.take(&cqe) }.unwrap();
        let out = RecvMsgOut::parse(bufs.bytes(&buf), &msg).unwrap();
        assert_eq!(out.payload(), data);
        assert!(!out.truncated() && !out.name_truncated() && !out.control_truncated());
        assert_eq!(out.address(), Some(from));
        assert!(out.control().is_empty());
        bufs.give_back(buf);
    }
    // A datagram longer than the buffer: what fits, and said.
    net::send_to(&far, &[9; 200], &to, SendFlags::empty()).unwrap();
    let cqe = reap(&mut ring, 1)[0];
    assert_eq!(cqe.result().unwrap(), 128);
    // SAFETY: as above.
    let buf = unsafe { bufs.take(&cqe) }.unwrap();
    let out = RecvMsgOut::parse(bufs.bytes(&buf), &msg).unwrap();
    assert_eq!(out.payload(), [9; 128 - 32]);
    assert!(out.truncated());
    // Read with more room than the entry had: nothing makes sense, but
    // nothing is read out of the buffer either.
    let bigger = MsgHdr {
        name_len: 16,
        control_len: 200,
        ..MsgHdr::new()
    };
    assert!(RecvMsgOut::parse(bufs.bytes(&buf), &bigger).is_none());
    assert!(RecvMsgOut::parse(&[0; 15], &MsgHdr::new()).is_none());
    bufs.give_back(buf);
    ring.push(Sqe::cancel(1)).unwrap();
    let done = reap(&mut ring, 2);
    assert!(!of(&done, 1).has_more());
    assert_eq!(ring.in_flight(), 0);

    // Less room for the address than it takes: cut, and said.
    let small = MsgHdr {
        name_len: 4,
        ..MsgHdr::new()
    };
    // SAFETY: as above.
    let entry = unsafe { Sqe::recvmsg_multishot(&near, &small, GROUP, RecvFlags::empty()) };
    ring.push(entry.user_data(2)).unwrap();
    ring.submit().unwrap();
    net::send_to(&far, b"short", &to, SendFlags::empty()).unwrap();
    let cqe = reap(&mut ring, 1)[0];
    assert_eq!(cqe.result().unwrap(), 16 + 4 + 5);
    // SAFETY: as above.
    let buf = unsafe { bufs.take(&cqe) }.unwrap();
    let out = RecvMsgOut::parse(bufs.bytes(&buf), &small).unwrap();
    assert!(out.name_truncated());
    assert_eq!(out.name().len(), 4);
    assert_eq!(out.address(), None);
    assert_eq!(out.payload(), b"short");
    bufs.give_back(buf);
    ring.push(Sqe::cancel(2)).unwrap();
    reap(&mut ring, 2);
    assert_eq!(ring.in_flight(), 0);
}

#[test]
fn cancelling_synchronously() {
    let Some(mut ring) = ring(8) else { return };
    let long = Timespec::from(LONG);
    // SAFETY: `long` outlives the completions, all taken below.
    let timeout = |user_data| unsafe { Sqe::timeout(&long, 0) }.user_data(user_data);
    ring.push(timeout(1)).unwrap();
    ring.submit().unwrap();
    match ring.cancel_sync(Cancel::UserData(1), None) {
        Ok(found) => assert_eq!(found, 0),
        Err(error) if too_old("cancelling synchronously", (6, 0), &error) => {
            ring.push(Sqe::cancel(1)).unwrap();
            reap(&mut ring, 2);
            return;
        }
        Err(error) => panic!("cancel_sync: {error}"),
    }
    // The completion is in the queue as soon as the call returns.
    let cqe = ring.pop().unwrap();
    assert_eq!(cqe.user_data(), 1);
    assert_eq!(cqe.result().unwrap_err().kind(), ErrorKind::Canceled);
    // Nothing of that user data any more.
    let err = ring.cancel_sync(Cancel::UserData(1), None).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::NotFound);
    // Several at once: how many.
    for _ in 0..3 {
        ring.push(timeout(2)).unwrap();
    }
    ring.push(timeout(3)).unwrap();
    ring.submit().unwrap();
    assert_eq!(ring.cancel_sync(Cancel::AllUserData(2), None).unwrap(), 3);
    assert_eq!(ring.cancel_sync(Cancel::AllUserData(2), None).unwrap(), 0);
    assert_eq!(reap(&mut ring, 3).len(), 3);
    assert_eq!(ring.cancel_sync(Cancel::Any, None).unwrap(), 1);
    reap(&mut ring, 1);
    // By handle; and one a worker of the kernel is running, which the call
    // waits for.
    let (near, _far) = stream_pair();
    let mut buf = [0u8; 8];
    // SAFETY: `buf` lives, unused, until the completion is taken.
    let recv = unsafe { Sqe::recv(&near, buf.as_mut_ptr(), 8, RecvFlags::empty()) };
    ring.push(recv.user_data(4)).unwrap();
    let (pipe_read, _pipe_write) = io::pipe().unwrap();
    let mut other = [0u8; 8];
    // SAFETY: as above.
    let read = unsafe { Sqe::read(&pipe_read, other.as_mut_ptr(), 8, CURRENT_POSITION) };
    ring.push(read.flags(SqeFlags::ASYNC).user_data(5)).unwrap();
    ring.submit().unwrap();
    assert_eq!(
        ring.cancel_sync(Cancel::Handle(near.as_handle()), None)
            .unwrap(),
        1
    );
    // The kernel looks again each time a completion is posted: an
    // operation that a worker hands to polling meanwhile is found then,
    // or at the next call, the first having timed out.
    let short = Some(Duration::from_millis(100));
    match ring.cancel_sync(Cancel::UserData(5), short) {
        Ok(found) => assert_eq!(found, 0),
        Err(error) => {
            assert_eq!(error.kind(), ErrorKind::TimedOut);
            assert_eq!(ring.cancel_sync(Cancel::UserData(5), short).unwrap(), 0);
        }
    }
    let done = reap(&mut ring, 2);
    assert_eq!(
        of(&done, 4).result().unwrap_err().kind(),
        ErrorKind::Canceled
    );
    assert!(of(&done, 5).result().is_err());
    assert_eq!(ring.in_flight(), 0);
}

#[test]
fn wait_region() {
    // A ring that is enabled cannot have one.
    let Some(mut ring) = ring(4) else { return };
    let err = ring.register_wait_region().unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
    let Some(mut ring) = ring_with(4, &Setup::new().disabled(true)) else {
        return;
    };
    match ring.register_wait_region() {
        Ok(()) => {}
        Err(error) if too_old("regions of memory", (6, 13), &error) => return,
        Err(error) => panic!("register_wait_region: {error}"),
    }
    let err = ring.register_wait_region().unwrap_err();
    assert_eq!(err.kind(), ErrorKind::ResourceBusy);
    ring.enable().unwrap();
    // Waits read their timeout from the region.
    let start = Instant::now();
    assert_eq!(ring.wait(1, Some(Duration::from_millis(20))).unwrap(), 0);
    assert!(start.elapsed() >= Duration::from_millis(20));
    assert!(ring.pop().is_none());
    for user_data in 0..3 {
        ring.push(Sqe::nop().user_data(user_data)).unwrap();
        assert_eq!(ring.wait(1, Some(LONG)).unwrap(), 1);
        assert_eq!(ring.pop().unwrap().user_data(), user_data);
    }
    // And with no timeout, as ever.
    ring.push(Sqe::nop().user_data(9)).unwrap();
    ring.wait(1, None).unwrap();
    assert_eq!(ring.pop().unwrap().user_data(), 9);
    let err = ring.register_wait_region().unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
}

#[test]
fn mixed_completions() {
    // `IORING_NOP_CQE32`, as in `wide_entries`.
    const NOP_CQE32: u32 = 1 << 5;
    let echo = |user_data: u64| {
        // SAFETY: the entry names no memory.
        unsafe {
            Sqe::from_raw(RawSqe {
                op_flags: NOP_CQE32,
                off: user_data * 3,
                addr: !user_data,
                user_data,
                ..*Sqe::nop().as_raw()
            })
        }
    };
    let setup = Setup::new().cqe_mixed(true);
    let Some(mut ring) = ring_since(4, &setup, "completions of mixed sizes", (6, 18)) else {
        return;
    };
    assert_eq!((ring.sq_entries(), ring.cq_entries()), (4, 8));
    // Not with completions that are all wide.
    let err = Ring::with_setup(4, &setup.cqe32(true)).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
    // Wide and narrow ones, in an order that makes the queue of eight
    // places wrap where a wide one does not fit, again and again.
    let mut user_data = 0;
    for round in 0..12 {
        let mut expected = Vec::new();
        for i in 0..3 {
            user_data += 1;
            let wide = (round + i) % 3 != 0;
            ring.push(if wide {
                echo(user_data)
            } else {
                Sqe::nop().user_data(user_data)
            })
            .unwrap();
            expected.push((user_data, wide));
        }
        ring.submit().unwrap();
        let places: u32 = expected.iter().map(|(_, wide)| 1 + u32::from(*wide)).sum();
        // The count waited for is of places; skipped ones count too.
        ring.wait(places, None).unwrap();
        assert!(ring.ready() >= places);
        for (user_data, wide) in expected {
            let (cqe, more) = ring.pop_wide().unwrap();
            assert_eq!(cqe.user_data(), user_data);
            cqe.result().unwrap();
            if wide {
                assert_eq!(more, [user_data * 3, !user_data]);
            } else {
                assert_eq!(more, [0, 0]);
            }
        }
        assert!(ring.pop().is_none());
        assert_eq!(ring.ready(), 0);
    }
    // `pop` drops the second half.
    ring.push(echo(99)).unwrap();
    ring.push(Sqe::nop().user_data(100)).unwrap();
    assert_eq!(
        reap(&mut ring, 2)
            .iter()
            .map(|cqe| cqe.user_data())
            .collect::<Vec<_>>(),
        [99, 100]
    );
    assert_eq!(ring.in_flight(), 0);
}

#[test]
fn napi_by_identifier() {
    // A socket that received over the loopback interface has no queue of
    // a device to poll.
    let (near, far) = tcp_pair();
    assert_eq!(net::linux::napi_id(&near).unwrap(), 0);
    net::send(&far, b"x", SendFlags::empty()).unwrap();
    let mut buf = [0u8; 1];
    net::recv(&near, &mut buf, RecvFlags::empty()).unwrap();
    assert_eq!(net::linux::napi_id(&near).unwrap(), 0);

    let Some(ring) = ring(4) else { return };
    if let Err(error) = ring.register_napi(Duration::from_micros(10), false) {
        assert_eq!(error.kind(), ErrorKind::Unsupported);
        note!("skipped: no busy polling for io_uring here: {error}");
        return;
    }
    // Identifiers are for the static mode only.
    const ID: u32 = 1 << 20;
    let err = ring.napi_add_id(ID).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
    match ring.register_napi_static(Duration::from_micros(10), true) {
        Ok(()) => {}
        Err(error) if too_old("static tracking of NAPI", (6, 13), &error) => return,
        Err(error) => panic!("register_napi_static: {error}"),
    }
    // The kernel takes any identifier a queue could have, without looking
    // for the queue.
    ring.napi_add_id(ID).unwrap();
    let err = ring.napi_add_id(ID).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::AlreadyExists);
    ring.napi_add_id(ID + 1).unwrap();
    ring.napi_remove_id(ID).unwrap();
    let err = ring.napi_remove_id(ID).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::NotFound);
    // Not one no queue can have.
    let err = ring.napi_add_id(0).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
    // Registering again starts afresh.
    ring.register_napi_static(Duration::from_micros(10), false)
        .unwrap();
    let err = ring.napi_remove_id(ID + 1).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::NotFound);
    ring.unregister_napi().unwrap();
}

#[test]
fn sending_from_a_group() {
    const GROUP: u16 = 6;
    let Some(mut ring) = ring(8) else { return };
    let mut bufs = match SendBufRing::new(&ring, GROUP, 8, 16) {
        Ok(bufs) => bufs,
        Err(error) if too_old("rings of buffers", (5, 19), &error) => return,
        Err(error) => panic!("SendBufRing::new: {error}"),
    };
    assert_eq!((bufs.available(), bufs.queued()), (8, 0));
    let (near, far) = stream_pair();
    let receive = |len: usize| {
        let mut data = vec![0u8; len];
        let mut got = 0;
        while got < len {
            got += net::recv(&far, &mut data[got..], RecvFlags::empty()).unwrap();
        }
        data
    };
    // One buffer a send: the first queued, whole.
    let data: Vec<u8> = (0..40u8).collect();
    assert_eq!(bufs.queue_bytes(&data), 40);
    assert_eq!((bufs.available(), bufs.queued()), (5, 3));
    for (round, len) in [16, 16, 8].into_iter().enumerate() {
        // SAFETY: `bufs` outlives the completion, taken below; one entry
        // at a time sends from it.
        let send = unsafe {
            Sqe::send(&near, std::ptr::null(), 0, SendFlags::empty()).buffer_select(GROUP)
        };
        ring.push(send.user_data(1)).unwrap();
        let cqe = reap(&mut ring, 1)[0];
        match cqe.result() {
            Ok(count) => assert_eq!(count, len),
            Err(error) if round == 0 && too_old("sending from a group", (6, 10), &error) => {
                return;
            }
            Err(error) => panic!("send: {error}"),
        }
        // SAFETY: as above.
        assert_eq!(unsafe { bufs.complete(&cqe) }, Some(1));
    }
    assert_eq!(receive(40), data);
    assert_eq!((bufs.available(), bufs.queued()), (8, 0));

    // Bundles: everything queued, in one send, many times round the ring.
    let mut most = 0;
    for round in 0..10u32 {
        let len = 20 + (round as usize * 13) % 100;
        let data: Vec<u8> = (0..len).map(|i| (i as u32 * 7 + round) as u8).collect();
        assert_eq!(bufs.queue_bytes(&data), len);
        let buffers = len.div_ceil(16) as u16;
        assert_eq!(bufs.queued(), buffers);
        // SAFETY: as above.
        let send = unsafe { Sqe::send_bundle(&near, GROUP, SendFlags::empty()) };
        ring.push(send.user_data(2)).unwrap();
        let mut sent = 0;
        let mut released = 0;
        loop {
            let cqe = reap(&mut ring, 1)[0];
            match cqe.result() {
                Ok(count) => sent += count as usize,
                Err(error) if round == 0 && too_old("bundles of sends", (6, 10), &error) => {
                    return;
                }
                Err(error) => panic!("send_bundle: {error}"),
            }
            // SAFETY: as above.
            let count = unsafe { bufs.complete(&cqe) }.unwrap();
            most = most.max(count);
            released += count;
            if !cqe.has_more() {
                break;
            }
        }
        assert_eq!((sent, released), (len, buffers));
        assert_eq!(receive(len), data);
        assert_eq!((bufs.available(), bufs.queued()), (8, 0));
    }
    assert!(most > 1, "no send took more than one buffer");

    // Filled by hand; given back unsent.
    let mut buf = bufs.get().unwrap();
    bufs.buf_mut(&mut buf)[..3].copy_from_slice(b"abc");
    let id = buf.id();
    bufs.queue(buf, 3);
    let mut empty = bufs.get().unwrap();
    assert_ne!(empty.id(), id);
    assert_eq!(bufs.buf_mut(&mut empty).len(), 16);
    bufs.queue(empty, 0);
    assert_eq!((bufs.available(), bufs.queued()), (7, 1));
    // SAFETY: as above.
    let send = unsafe { Sqe::send_bundle(&near, GROUP, SendFlags::empty()) };
    ring.push(send.user_data(3)).unwrap();
    let cqe = reap(&mut ring, 1)[0];
    assert_eq!(cqe.result().unwrap(), 3);
    // SAFETY: as above; given twice on purpose: the second is refused.
    assert_eq!(unsafe { bufs.complete(&cqe) }, Some(1));
    assert_eq!(unsafe { bufs.complete(&cqe) }, None);
    assert_eq!(receive(3), b"abc");
    // Nothing queued: no buffer, and nothing to give back.
    // SAFETY: as above.
    let send = unsafe { Sqe::send_bundle(&near, GROUP, SendFlags::empty()) };
    ring.push(send.user_data(4)).unwrap();
    let cqe = reap(&mut ring, 1)[0];
    assert_eq!(cqe.result().unwrap_err().raw_os_error(), ENOBUFS);
    // SAFETY: as above.
    assert_eq!(unsafe { bufs.complete(&cqe) }, None);
    // Every buffer taken: none to get.
    let held: Vec<_> = std::iter::from_fn(|| bufs.get()).collect();
    assert_eq!(held.len(), 8);
    for (i, buf) in held.into_iter().enumerate() {
        bufs.queue(buf, if i < 4 { 16 } else { 0 });
    }
    assert_eq!((bufs.available(), bufs.queued()), (4, 4));

    // A send that fails: the kernel took the buffers it picked, which the
    // program has back with the next completion...
    drop(far);
    // SAFETY: as above.
    let send = unsafe { Sqe::send_bundle(&near, GROUP, SendFlags::empty()) };
    ring.push(send.user_data(5)).unwrap();
    let cqe = reap(&mut ring, 1)[0];
    assert!(cqe.result().is_err());
    // SAFETY: as above.
    assert_eq!(unsafe { bufs.complete(&cqe) }, Some(0));
    assert_eq!(bufs.queued(), 4);
    let (near, far) = stream_pair();
    assert_eq!(bufs.queue_bytes(b"again"), 5);
    // SAFETY: as above.
    let send = unsafe { Sqe::send_bundle(&near, GROUP, SendFlags::empty()) };
    ring.push(send.user_data(6)).unwrap();
    let cqe = reap(&mut ring, 1)[0];
    assert_eq!(cqe.result().unwrap(), 5);
    // SAFETY: as above.
    assert_eq!(unsafe { bufs.complete(&cqe) }, Some(5));
    assert_eq!((bufs.available(), bufs.queued()), (8, 0));
    let mut got = [0u8; 5];
    net::recv(&far, &mut got, RecvFlags::empty()).unwrap();
    assert_eq!(&got, b"again");
    // ...or once it asks where the kernel is.
    drop(far);
    assert_eq!(bufs.queue_bytes(&[1; 40]), 40);
    // SAFETY: as above.
    let send = unsafe { Sqe::send_bundle(&near, GROUP, SendFlags::empty()) };
    ring.push(send.user_data(7)).unwrap();
    let cqe = reap(&mut ring, 1)[0];
    assert!(cqe.result().is_err());
    // SAFETY: as above.
    assert_eq!(unsafe { bufs.complete(&cqe) }, Some(0));
    // SAFETY: no entry sends from the group any more.
    assert_eq!(unsafe { bufs.reclaim() }.unwrap(), 3);
    assert_eq!(unsafe { bufs.reclaim() }.unwrap(), 0);
    assert_eq!((bufs.available(), bufs.queued()), (8, 0));
    assert_eq!(ring.in_flight(), 0);
}

/// An ioctl that makes a descriptor: the user namespace that owns the
/// network namespace of the process (`NS_GET_USERNS`, Linux 4.9).
#[test]
fn ioctl_new_handle() {
    use oscall::io::unix;
    const NS_GET_USERNS: core::ffi::c_ulong = 0xb701;
    let ns = fs::open("/proc/self/ns/net", &OpenOptions::new().read(true)).unwrap();
    // SAFETY: the request takes no argument and makes a descriptor.
    match unsafe { unix::ioctl_new_handle(&ns, NS_GET_USERNS, core::ptr::null_mut()) } {
        Ok(owner) => {
            assert!(!oscall::io::is_inheritable(&owner).unwrap());
            let meta = fs::handle_metadata(&owner).unwrap();
            let expected = fs::metadata("/proc/self/ns/user").unwrap();
            assert_eq!(meta.inode(), expected.inode());
        }
        Err(error) => common::note(&format!("skipped: NS_GET_USERNS refused: {error}")),
    }
    // A request that makes nothing fails as `ioctl` does.
    // SAFETY: not a request of a namespace: refused.
    let error = unsafe { unix::ioctl_new_handle(&ns, 0x7fff, core::ptr::null_mut()) }.unwrap_err();
    assert_eq!(error.errno_name(), Some("ENOTTY"));
}
