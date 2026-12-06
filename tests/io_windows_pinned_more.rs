//! Tests of `oscall::io::windows` on memory the program places: scattered
//! reads and gathered writes of a `PinnedOperation`, and registered I/O on
//! memory the program brings.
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

use std::pin::pin;
use std::time::{Duration, Instant};

use oscall::ErrorKind;
use oscall::fs::OpenOptions;
use oscall::io::windows::{self, PinnedOperation, ScatterRoom};
use oscall::mem::{self, Protection};

/// A wait that is never meant to end by itself.
const LONG: Duration = Duration::from_secs(60);

/// Whole pages of memory, at an address that is a multiple of the size of
/// a page.
struct Pages(*mut u8, usize);

impl Pages {
    fn new(len: usize) -> Self {
        Self(
            mem::map_anonymous(len, Protection::READ_WRITE).unwrap(),
            len,
        )
    }

    fn slice(&mut self) -> &mut [u8] {
        // SAFETY: the mapping is this object's, readable and writable.
        unsafe { std::slice::from_raw_parts_mut(self.0, self.1) }
    }
}

impl Drop for Pages {
    fn drop(&mut self) {
        // SAFETY: the mapping is this object's, and nothing uses it any
        // more: every test waits for its operations, or drops them first.
        unsafe { mem::unmap(self.0, self.1) }.unwrap();
    }
}

#[test]
fn pinned_scatter_and_gather() {
    let wait = |operation: &PinnedOperation<ScatterRoom<4>>| -> oscall::Result<usize> {
        operation.wait(Some(LONG)).expect("the operation completes")
    };
    let dir = common::tmp_dir("io_windows_pinned_scatter");
    let path = dir.join("data");
    let path = path.to_str().unwrap();
    let options = OpenOptions::new().read(true).write(true).create(true);
    let file = windows::open_unbuffered(path, &options).unwrap();
    let page = mem::page_size();

    let mut gathered = Pages::new(4 * page);
    for (i, chunk) in gathered.slice().chunks_mut(page).enumerate() {
        chunk.fill(b'a' + i as u8);
    }
    let mut scattered = Pages::new(4 * page);
    let mut operation = pin!(PinnedOperation::with_room(ScatterRoom::<4>::new()).unwrap());
    assert!(format!("{:?}", ScatterRoom::<4>::new()).contains("ScatterRoom"));
    assert!(operation.result().is_none());

    // SAFETY: the pages are within the mappings, which outlive the
    // operations: each is waited for, or dropped first.
    unsafe {
        // Pages one by one, in any order, as many as the room has:
        // gathered into the file, and scattered out of it.
        let order = [3, 1, 0, 2].map(|i| gathered.0.add(i * page).cast_const());
        operation
            .as_mut()
            .write_gather(&file, &order, 8 * page as u64)
            .unwrap();
        note!(
            "pinned, a gathered write of 4 pages is complete at start: {}",
            operation.completed_at_start()
        );
        assert_eq!(wait(&operation).unwrap(), 4 * page);
        let order = [2, 0, 3, 1].map(|i| scattered.0.add(i * page));
        operation
            .as_mut()
            .read_scatter(&file, &order, 8 * page as u64)
            .unwrap();
        assert_eq!(wait(&operation).unwrap(), 4 * page);
        // The file has the pages d, b, a, c, which went to the places 2,
        // 0, 3, 1.
        let firsts: Vec<u8> = scattered.slice().chunks(page).map(|c| c[0]).collect();
        assert_eq!(firsts, b"bcda");
        for chunk in scattered.slice().chunks(page) {
            assert!(chunk.iter().all(|&byte| byte == chunk[0]));
        }

        // Fewer pages than the room has, after more: the array ends where
        // they do.
        scattered.slice().fill(0);
        let order = [scattered.0.add(page), scattered.0];
        operation
            .as_mut()
            .read_scatter(&file, &order, 9 * page as u64)
            .unwrap();
        assert_eq!(wait(&operation).unwrap(), 2 * page);
        let firsts: Vec<u8> = scattered.slice().chunks(page).map(|c| c[0]).collect();
        assert_eq!(firsts, [b'a', b'b', 0, 0]);

        // No page, more than the room has, and a file that goes through
        // the cache.
        let err = operation.as_mut().read_scatter(&file, &[], 0).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        let err = operation.as_mut().write_gather(&file, &[], 0).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        let five = [scattered.0; 5];
        let err = operation
            .as_mut()
            .read_scatter(&file, &five, 0)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        let cached = windows::open(path, &options).unwrap();
        let order = [scattered.0];
        let refused = operation.as_mut().read_scatter(&cached, &order, 0);
        note!("pinned, a page scattered out of a file that goes through the cache: {refused:?}");
        assert_eq!(refused.unwrap_err().kind(), ErrorKind::InvalidInput);
        // What the system refused started nothing, and left no outcome.
        assert!(!operation.is_pending());
        assert!(operation.result().is_none());

        // Dropped as soon as it is started, in flight or not: the drop
        // (at the end of the block, where the pinned value goes) waits for
        // it, and the room is there as long as that takes.
        for _ in 0..8 {
            let start = {
                let mut dropped =
                    pin!(PinnedOperation::with_room(ScatterRoom::<4>::new()).unwrap());
                let order = [0, 1, 2, 3].map(|i| scattered.0.add(i * page));
                dropped
                    .as_mut()
                    .read_scatter(&file, &order, 8 * page as u64)
                    .unwrap();
                Instant::now()
            };
            assert!(start.elapsed() < Duration::from_secs(10));
        }
    }
}

#[cfg(feature = "alloc")]
mod registered {
    use std::net::{Ipv4Addr, SocketAddr};

    use oscall::io::windows::rio::{
        self, CompletionKind, Group, MessageSlots, Part, RegisteredSocket, RequestCompletion,
        RequestFlags, Slot,
    };
    use oscall::net::{self, Address, Family, Protocol, RecvFlags, SendFlags, Type};

    use super::*;

    fn v4(port: u16) -> Address {
        SocketAddr::from((Ipv4Addr::LOCALHOST, port)).into()
    }

    #[test]
    fn registered_socket_on_program_memory() {
        /// Takes `count` completions.
        fn complete(rio: &mut RegisteredSocket, count: usize) -> Vec<rio::Completion> {
            let mut done = Vec::new();
            let deadline = Instant::now() + LONG;
            while done.len() < count {
                let mut batch = [rio::Completion::EMPTY; 4];
                let taken = rio
                    .complete(&mut batch, Some(Duration::from_secs(1)))
                    .unwrap();
                done.extend_from_slice(&batch[..taken]);
                assert!(Instant::now() < deadline, "{done:?}");
            }
            assert_eq!(done.len(), count, "{done:?}");
            done
        }

        let listener = net::socket(Family::Ipv4, Type::Stream, Protocol::Default).unwrap();
        net::bind(&listener, &v4(0)).unwrap();
        net::listen(&listener, 2).unwrap();
        let connect = || {
            let client = rio::socket(Family::Ipv4, Type::Stream, Protocol::Default).unwrap();
            net::connect(&client, &net::local_addr(&listener).unwrap()).unwrap();
            let (server, _) = net::accept(&listener).unwrap();
            net::set_recv_timeout(&server, Some(Duration::from_secs(20))).unwrap();
            (client, server)
        };
        let page = mem::page_size();
        let mut memory = Pages::new(page);
        memory.slice().fill(b'm');

        // A null address is refused, and the socket closed.
        let (client, _server) = connect();
        // SAFETY: nothing is registered.
        let refused = unsafe { RegisteredSocket::with_memory(client, std::ptr::null_mut(), 4, 64) };
        assert_eq!(refused.unwrap_err().kind(), ErrorKind::InvalidInput);
        let (client, _server) = connect();
        // SAFETY: as above.
        let refused = unsafe { RegisteredSocket::with_memory(client, memory.0, 0, 64) };
        assert_eq!(refused.unwrap_err().kind(), ErrorKind::InvalidInput);

        let (client, server) = connect();
        // SAFETY: the mapping outlives the object, which is dropped
        // before it is looked at, and nothing else touches it meanwhile.
        let mut rio = unsafe { RegisteredSocket::with_memory(client, memory.0, 4, 64) }.unwrap();
        assert_eq!((rio.slots(), rio.slot_size(), rio.in_flight()), (4, 64, 0));
        // Registered as it is, not zeroed.
        assert_eq!(rio.slot(0).unwrap(), &[b'm'; 64][..]);
        assert!(rio.slot(4).is_none());

        // A send from a slot of the program's memory.
        rio.slot_mut(0).unwrap()[..12].copy_from_slice(b"program sent");
        rio.send(0, 12).unwrap();
        let done = complete(&mut rio, 1);
        assert_eq!((done[0].slot(), done[0].kind()), (0, CompletionKind::Send));
        assert_eq!(done[0].result().unwrap(), 12);
        let mut buf = [0u8; 64];
        let mut got = 0;
        while got < 12 {
            got += net::recv(&server, &mut buf[got..], RecvFlags::empty()).unwrap();
        }
        assert_eq!(&buf[..12], b"program sent");

        // A receive into one, which is the system's while in flight.
        rio.recv(1).unwrap();
        assert!(rio.slot(1).is_none());
        assert_eq!(
            net::send(&server, b"received", SendFlags::empty()).unwrap(),
            8
        );
        let done = complete(&mut rio, 1);
        assert_eq!(
            (done[0].slot(), done[0].kind()),
            (1, CompletionKind::Receive)
        );
        let count = done[0].result().unwrap();
        assert!((1..=8).contains(&count), "{count}");
        assert!(b"received".starts_with(&rio.slot(1).unwrap()[..count]));

        // Dropped once every request completed, the memory is the
        // program's again. (Dropped with a receive in flight, it would be
        // the system's: a request on a socket that was closed need not
        // complete.)
        rio.recv(2).unwrap();
        net::send(&server, b"!", SendFlags::empty()).unwrap();
        assert_eq!(complete(&mut rio, 1)[0].result().unwrap(), 1);
        assert_eq!(rio.in_flight(), 0);
        let start = Instant::now();
        drop(rio);
        assert!(start.elapsed() < Duration::from_secs(10));
        let bytes = memory.slice();
        assert_eq!(bytes[128], b'!');
        assert_eq!(&bytes[..12], b"program sent");
        assert!(b"received".starts_with(&bytes[64..64 + count]));
        assert!(bytes[64 + count..128].iter().all(|&byte| byte == b'm'));
        // Beyond the slots, the memory was never the object's.
        assert!(bytes[4 * 64..].iter().all(|&byte| byte == b'm'));
        drop(server);
    }

    #[test]
    fn group_on_program_memory() {
        /// Takes `count` completions.
        fn complete(group: &mut Group, count: usize) -> Vec<RequestCompletion> {
            let mut done = Vec::new();
            let deadline = Instant::now() + LONG;
            while done.len() < count {
                let mut batch = [RequestCompletion::EMPTY; 4];
                let taken = group
                    .complete(&mut batch, Some(Duration::from_secs(1)))
                    .unwrap();
                done.extend_from_slice(&batch[..taken]);
                assert!(Instant::now() < deadline, "{done:?}");
            }
            assert_eq!(done.len(), count, "{done:?}");
            done
        }
        fn of(done: &[RequestCompletion], request: u64) -> RequestCompletion {
            *done
                .iter()
                .find(|completion| completion.request() == request)
                .unwrap_or_else(|| panic!("no completion of {request} in {done:?}"))
        }
        let rio_udp = || {
            let socket = rio::socket(Family::Ipv4, Type::Datagram, Protocol::Default).unwrap();
            net::bind(&socket, &v4(0)).unwrap();
            let addr = net::local_addr(&socket).unwrap();
            (socket, addr)
        };

        let page = mem::page_size();
        let mut memory = Pages::new(page);
        memory.slice().fill(b'm');
        let mut group = Group::new(8).unwrap();
        // SAFETY: nothing is registered by what is refused.
        unsafe {
            for (ptr, slots, size) in [
                (std::ptr::null_mut(), 4, 64),
                (memory.0.add(4), 4, 64),
                (memory.0, 0, 64),
                (memory.0, 4, 0),
            ] {
                let err = group.register_memory(ptr, slots, size).unwrap_err();
                assert_eq!(err.kind(), ErrorKind::InvalidInput, "{slots} of {size}");
            }
        }
        // SAFETY: the mapping outlives the group, which is dropped before
        // it is looked at, and nothing else touches it meanwhile.
        let program = unsafe { group.register_memory(memory.0, 4, 64) }.unwrap();
        let owned = group.register(4, 64).unwrap();
        let addresses = group.register(4, 32).unwrap();
        let slot = |pool, index| Slot::new(pool, index);
        assert_eq!(group.slot(slot(program, 0)).unwrap(), &[b'm'; 64][..]);
        assert!(group.slot(slot(program, 4)).is_none());

        let (a, a_addr) = rio_udp();
        let (b, b_addr) = rio_udp();
        let a = group.add_socket(a, 2, 2, 1).unwrap();
        let b = group.add_socket(b, 2, 2, 1).unwrap();

        // A datagram from the program's memory into the group's, with the
        // address it came from.
        let received = group
            .recv(
                a,
                &[Part::new(slot(owned, 0), 64)],
                &MessageSlots::new().remote(slot(addresses, 0)),
                RequestFlags::empty(),
            )
            .unwrap();
        group.slot_mut(slot(program, 1)).unwrap()[..7].copy_from_slice(b"program");
        group.set_address(slot(addresses, 1), &a_addr).unwrap();
        let sent = group
            .send(
                b,
                &[Part::new(slot(program, 1), 7)],
                &MessageSlots::new().remote(slot(addresses, 1)),
                RequestFlags::empty(),
            )
            .unwrap();
        let done = complete(&mut group, 2);
        assert_eq!(of(&done, sent).result().unwrap(), 7);
        assert_eq!(of(&done, received).result().unwrap(), 7);
        assert_eq!(&group.slot(slot(owned, 0)).unwrap()[..7], b"program");
        assert_eq!(group.address(slot(addresses, 0)).unwrap(), b_addr);

        // And back, into the program's memory; a pool with a slot lent is
        // not deregistered.
        let received = group
            .recv(
                b,
                &[Part::new(slot(program, 2), 64)],
                &MessageSlots::new(),
                RequestFlags::empty(),
            )
            .unwrap();
        assert_eq!(
            group.deregister(program).unwrap_err().kind(),
            ErrorKind::ResourceBusy
        );
        group.slot_mut(slot(owned, 1)).unwrap()[..4].copy_from_slice(b"back");
        group.set_address(slot(addresses, 2), &b_addr).unwrap();
        let sent = group
            .send(
                a,
                &[Part::new(slot(owned, 1), 4)],
                &MessageSlots::new().remote(slot(addresses, 2)),
                RequestFlags::empty(),
            )
            .unwrap();
        let done = complete(&mut group, 2);
        assert_eq!(of(&done, sent).result().unwrap(), 4);
        let recv = of(&done, received);
        assert_eq!((recv.socket(), recv.kind()), (b, CompletionKind::Receive));
        assert_eq!(recv.result().unwrap(), 4);
        assert_eq!(&group.slot(slot(program, 2)).unwrap()[..4], b"back");

        // Deregistered, the memory is the program's again; so it is when
        // a pool of the program's registered again is dropped with the
        // group, once its receive completed. (Dropped with the receive in
        // flight, the pool would be the system's.)
        group.deregister(program).unwrap();
        assert!(group.slot(slot(program, 0)).is_none());
        assert_eq!(&memory.slice()[64..71], b"program");
        assert_eq!(&memory.slice()[128..132], b"back");
        // SAFETY: as above.
        let program = unsafe { group.register_memory(memory.0, 4, 64) }.unwrap();
        group
            .recv(
                a,
                &[Part::new(slot(program, 3), 64)],
                &MessageSlots::new(),
                RequestFlags::empty(),
            )
            .unwrap();
        assert_eq!(group.in_flight(), 1);
        let sender = net::socket(Family::Ipv4, Type::Datagram, Protocol::Default).unwrap();
        net::send_to(&sender, b"last", &a_addr, SendFlags::empty()).unwrap();
        assert_eq!(complete(&mut group, 1)[0].result().unwrap(), 4);
        assert_eq!(group.in_flight(), 0);
        let start = Instant::now();
        drop(group);
        assert!(start.elapsed() < Duration::from_secs(10));
        assert_eq!(&memory.slice()[192..196], b"last");
        assert!(memory.slice()[196..256].iter().all(|&byte| byte == b'm'));
    }
}
