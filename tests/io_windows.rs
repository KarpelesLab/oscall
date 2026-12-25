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

/// An operation on pinned memory, which needs no allocator: there without
/// `alloc` too.
#[test]
fn pinned_operations() {
    use std::net::{Ipv4Addr, SocketAddr};
    use std::pin::pin;

    use oscall::io::windows::PinnedOperation;
    use oscall::net::{self, Address, Family, Protocol, RecvFlags, SendFlags, Type};

    let wait = |operation: &PinnedOperation| -> oscall::Result<usize> {
        operation.wait(Some(LONG)).expect("the operation completes")
    };
    let dir = common::tmp_dir("io_windows_pinned");
    let path = dir.join("data");
    let file = windows::open(
        path.to_str().unwrap(),
        &OpenOptions::new().read(true).write(true).create_new(true),
    )
    .unwrap();
    let port = CompletionPort::new().unwrap();
    port.associate(&file, 3).unwrap();

    let mut operation = pin!(PinnedOperation::new().unwrap());
    assert!(!operation.is_pending());
    assert!(!operation.completed_at_start());
    assert!(operation.result().is_none());
    assert!(operation.wait(Some(Duration::ZERO)).is_none());
    assert!(!operation.cancel().unwrap());
    assert!(operation.source().is_none());
    assert!(format!("{operation:?}").contains("result: None"));
    let id = operation.as_ref().id();
    assert_ne!(id, 0);

    // A write and a read of a file, whose completions name the operation.
    let data = *b"pinned memory";
    // SAFETY: `data` outlives the operation, which is waited for.
    unsafe {
        operation
            .as_mut()
            .write(&file, data.as_ptr(), data.len(), Some(2))
    }
    .unwrap();
    let mut batch = [Completion::EMPTY; 4];
    let deadline = Instant::now() + LONG;
    let mut taken = 0;
    while taken == 0 {
        taken = port.wait(&mut batch, Some(Duration::from_secs(1))).unwrap();
        assert!(Instant::now() < deadline);
    }
    assert_eq!(taken, 1);
    assert_eq!(batch[0].id(), id);
    assert_eq!(batch[0].key(), 3);
    assert_eq!(operation.result().unwrap().unwrap(), 13);
    assert_eq!(std::fs::read(&path).unwrap(), b"\0\0pinned memory");
    let mut buf = [b'.'; 16];
    // SAFETY: `buf` outlives the operation, which is waited for before it
    // is looked at.
    unsafe {
        operation
            .as_mut()
            .read(&file, buf[1..].as_mut_ptr(), 6, Some(2))
    }
    .unwrap();
    assert_eq!(wait(&operation).unwrap(), 6);
    assert_eq!(&buf[..8], b".pinned.");
    // The end of the file is an error, as for an `Operation`.
    // SAFETY: as above.
    unsafe {
        operation
            .as_mut()
            .read(&file, buf.as_mut_ptr(), 4, Some(100))
    }
    .unwrap();
    assert_eq!(wait(&operation).unwrap_err().raw_os_error(), 38);
    let mut drained = 0;
    while drained < 2 {
        drained += port.wait(&mut batch, Some(LONG)).unwrap();
    }
    assert_eq!(operation.as_ref().id(), id);

    // Datagrams, with their address.
    let localhost = Address::from(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
    let receiver = net::socket(Family::Ipv4, Type::Datagram, Protocol::Default).unwrap();
    net::bind(&receiver, &localhost).unwrap();
    let to = net::local_addr(&receiver).unwrap();
    let sender = net::socket(Family::Ipv4, Type::Datagram, Protocol::Default).unwrap();
    net::bind(&sender, &localhost).unwrap();
    let from = net::local_addr(&sender).unwrap();
    let mut recv = pin!(PinnedOperation::new().unwrap());
    let (mut a, mut b) = ([0u8; 3], [0u8; 16]);
    {
        let mut bufs = [io::IoSliceMut::new(&mut a), io::IoSliceMut::new(&mut b)];
        // SAFETY: the arrays outlive the operation, which is waited for in
        // this block.
        unsafe {
            recv.as_mut()
                .recv_from(&receiver, &mut bufs, RecvFlags::empty())
        }
        .unwrap();
        // Busy while in flight.
        let mut other = [0u8; 4];
        let mut others = [io::IoSliceMut::new(&mut other)];
        // SAFETY: nothing is started.
        let err = unsafe {
            recv.as_mut()
                .recv(&receiver, &mut others, RecvFlags::empty())
        }
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ResourceBusy);
        let parts = [io::IoSlice::new(b"pin"), io::IoSlice::new(b"ned!")];
        // SAFETY: the parts are statics.
        unsafe {
            operation
                .as_mut()
                .send_to(&sender, &parts, &to, SendFlags::empty())
        }
        .unwrap();
        assert_eq!(wait(&operation).unwrap(), 7);
        assert_eq!(wait(&recv).unwrap(), 7);
    }
    assert_eq!(&a, b"pin");
    assert_eq!(&b[..4], b"ned!");
    assert_eq!(recv.source().unwrap(), from);

    // Cancelled; and dropped in flight, which waits for the cancel.
    let mut buf = [0u8; 8];
    {
        let mut bufs = [io::IoSliceMut::new(&mut buf)];
        // SAFETY: the operation is cancelled and waited for in this block.
        unsafe { recv.as_mut().recv(&receiver, &mut bufs, RecvFlags::empty()) }.unwrap();
        assert!(recv.is_pending());
        assert!(recv.cancel().unwrap());
        assert_eq!(wait(&recv).unwrap_err().kind(), ErrorKind::Canceled);
    }
    let mut buf = [0u8; 8];
    {
        let mut dropped = Box::pin(PinnedOperation::new().unwrap());
        let mut bufs = [io::IoSliceMut::new(&mut buf)];
        // SAFETY: dropping the operation waits for it, in this block.
        unsafe {
            dropped
                .as_mut()
                .recv(&receiver, &mut bufs, RecvFlags::empty())
        }
        .unwrap();
        assert!(dropped.is_pending());
        let start = Instant::now();
        drop(dropped);
        assert!(start.elapsed() < LONG);
    }
    // The socket still works.
    net::send_to(&sender, b"after", &to, SendFlags::empty()).unwrap();
    let mut bufs = [io::IoSliceMut::new(&mut buf)];
    // SAFETY: the operation is waited for before `buf` is looked at.
    unsafe { recv.as_mut().recv(&receiver, &mut bufs, RecvFlags::empty()) }.unwrap();
    assert_eq!(wait(&recv).unwrap(), 5);
    assert_eq!(&buf[..5], b"after");
}

#[test]
fn pinned_operations_with_room() {
    use std::net::{Ipv4Addr, SocketAddr};
    use std::num::NonZeroU32;
    use std::pin::pin;

    use oscall::AsHandle;
    use oscall::io::windows::{
        AcceptRoom, ChangeKind, ControlBuilder, FilePart, KeptPacket, MessageRoom, PacketInfo,
        PinnedOperation, TransmitFlags, TransmitRoom, Watch, WatchRoom,
    };
    use oscall::net::{self, Address, Family, Protocol, RecvFlags, SendFlags, Type};

    fn wait<R>(operation: &PinnedOperation<R>) -> oscall::Result<usize> {
        operation.wait(Some(LONG)).expect("the operation completes")
    }
    let localhost = Address::from(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
    let tcp = || net::socket(Family::Ipv4, Type::Stream, Protocol::Default).unwrap();

    // An accept and a connect, at once.
    let listener = tcp();
    net::bind(&listener, &localhost).unwrap();
    net::listen(&listener, 1).unwrap();
    let addr = net::local_addr(&listener).unwrap();
    let mut accept = pin!(PinnedOperation::with_room(AcceptRoom::new()).unwrap());
    assert!(format!("{:?}", AcceptRoom::new()).contains("AcceptRoom"));
    assert!(accept.as_mut().take_accepted().is_none());
    accept.as_mut().accept(&listener, tcp()).unwrap();
    let client = tcp();
    net::bind(&client, &localhost).unwrap();
    let mut connect = pin!(PinnedOperation::new().unwrap());
    connect.as_mut().connect(&client, &addr).unwrap();
    assert_eq!(wait(&connect).unwrap(), 0);
    connect.as_mut().finish_connect().unwrap().unwrap();
    assert!(connect.as_mut().finish_connect().is_none());
    wait(&accept).unwrap();
    let (server, peer) = accept.as_mut().take_accepted().unwrap().unwrap();
    assert!(accept.as_mut().take_accepted().is_none());
    assert_eq!(peer, net::local_addr(&client).unwrap());
    assert_eq!(net::peer_addr(&client).unwrap(), addr);
    net::set_recv_timeout(&server, Some(Duration::from_secs(20))).unwrap();
    let receive = |len: usize| {
        let mut received = vec![0u8; len];
        let mut got = 0;
        while got < len {
            let count = net::recv(&server, &mut received[got..], RecvFlags::empty())
                .unwrap_or_else(|error| {
                    panic!(
                        "after {got} of {len} bytes, {:?}: {error:?}",
                        &received[..got]
                    )
                });
            assert!(count > 0, "the stream ended after {got} of {len} bytes");
            got += count;
        }
        received
    };

    // A file, then a file with a head and a tail, then packets.
    let dir = common::tmp_dir("io_windows_pinned_room");
    let path = dir.join("data");
    let content: Vec<u8> = (0..5000u32).map(|i| (i % 241) as u8).collect();
    std::fs::write(&path, &content).unwrap();
    // Open for overlapped operation: on another handle the system sends
    // from the position of the file, which the first send moved, not from
    // the offset asked (measured: the whole file sent next started where
    // the first send had ended).
    let file = windows::open(path.to_str().unwrap(), &OpenOptions::new().read(true)).unwrap();
    let part =
        |offset: u64, len: u32| FilePart::new(file.as_handle(), offset, NonZeroU32::new(len));
    connect
        .as_mut()
        .send_file(&client, Some(part(100, 400)), TransmitFlags::empty())
        .unwrap();
    assert!(receive(400) == content[100..500]);
    assert_eq!(wait(&connect).unwrap(), 400);
    let mut transmit = pin!(PinnedOperation::with_room(TransmitRoom::<3>::new()).unwrap());
    let (head, tail) = (*b"<pinned>", *b"</pinned>");
    // SAFETY: the arrays outlive the operation, which is waited for.
    unsafe {
        transmit.as_mut().send_file_with(
            &client,
            Some(FilePart::whole(file.as_handle())),
            io::IoSlice::new(&head),
            io::IoSlice::new(&tail),
            TransmitFlags::empty(),
        )
    }
    .unwrap();
    let expected = [&head[..], &content, &tail[..]].concat();
    assert!(receive(expected.len()) == expected);
    assert_eq!(wait(&transmit).unwrap(), expected.len());
    // The file of packets is open for overlapped operation: see
    // `more::send_file_with_buffers_and_packets`.
    let packet_file =
        windows::open(path.to_str().unwrap(), &OpenOptions::new().read(true)).unwrap();
    let words = *b"three elements";
    let packets = [
        KeptPacket::memory(&words[..6]),
        KeptPacket::file(FilePart::new(
            packet_file.as_handle(),
            0,
            NonZeroU32::new(4),
        )),
        KeptPacket::memory(&words[6..]),
    ];
    // SAFETY: as above.
    unsafe {
        transmit
            .as_mut()
            .send_packets(&client, &packets, TransmitFlags::empty())
    }
    .unwrap();
    let expected = [&words[..6], &content[..4], &words[6..]].concat();
    assert!(receive(expected.len()) == expected);
    assert_eq!(wait(&transmit).unwrap(), expected.len());
    // More than the room holds: nothing is started.
    let four = [KeptPacket::memory(b"x"); 4];
    // SAFETY: nothing is started.
    let err = unsafe {
        transmit
            .as_mut()
            .send_packets(&client, &four, TransmitFlags::empty())
    }
    .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
    assert_eq!(transmit.result().unwrap().unwrap(), expected.len());
    // The files are the operation's to keep, as duplicates of their
    // handles: those given may be closed once it is started.
    let open = || windows::open(path.to_str().unwrap(), &OpenOptions::new().read(true)).unwrap();
    let closed = open();
    connect
        .as_mut()
        .send_file(
            &client,
            Some(FilePart::new(
                closed.as_handle(),
                1000,
                NonZeroU32::new(3000),
            )),
            TransmitFlags::empty(),
        )
        .unwrap();
    drop(closed);
    assert!(receive(3000) == content[1000..4000]);
    assert_eq!(wait(&connect).unwrap(), 3000);
    let closed = open();
    {
        let packets = [
            KeptPacket::file(FilePart::new(closed.as_handle(), 0, NonZeroU32::new(10))),
            KeptPacket::memory(&words[..6]),
            KeptPacket::file(FilePart::new(closed.as_handle(), 4990, None)),
        ];
        // SAFETY: as above.
        unsafe {
            transmit
                .as_mut()
                .send_packets(&client, &packets, TransmitFlags::empty())
        }
        .unwrap();
    }
    drop(closed);
    let expected = [&content[..10], &words[..6], &content[4990..]].concat();
    assert!(receive(expected.len()) == expected);
    assert_eq!(wait(&transmit).unwrap(), expected.len());

    // Datagrams with control data.
    let receiver = net::socket(Family::Ipv4, Type::Datagram, Protocol::Default).unwrap();
    net::bind(
        &receiver,
        &SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)).into(),
    )
    .unwrap();
    let number = net::local_addr(&receiver).unwrap().as_ip().unwrap().port();
    let to = Address::from(SocketAddr::from((Ipv4Addr::LOCALHOST, number)));
    net::windows::set_packet_info(&receiver, true).unwrap();
    let sender = net::socket(Family::Ipv4, Type::Datagram, Protocol::Default).unwrap();
    net::bind(&sender, &localhost).unwrap();
    let from = net::local_addr(&sender).unwrap();
    let mut recv = pin!(PinnedOperation::with_room(MessageRoom::<2, 128>::new()).unwrap());
    let mut send = pin!(PinnedOperation::with_room(MessageRoom::<2, 64>::new()).unwrap());
    let (mut a, mut b) = ([0u8; 4], [0u8; 32]);
    {
        let mut bufs = [io::IoSliceMut::new(&mut a), io::IoSliceMut::new(&mut b)];
        // SAFETY: the arrays outlive the operation, which is waited for in
        // this block.
        unsafe {
            recv.as_mut()
                .recv_msg(&receiver, &mut bufs, RecvFlags::empty())
        }
        .unwrap();
        assert!(recv.control_messages().is_none());
        let mut room = [0u8; 64];
        let mut control = ControlBuilder::new(&mut room);
        control
            .packet_info(&PacketInfo::new(Ipv4Addr::LOCALHOST.into(), 0))
            .unwrap();
        let parts = [io::IoSlice::new(b"pinned "), io::IoSlice::new(b"message")];
        // SAFETY: the parts are statics.
        unsafe {
            send.as_mut().send_msg(
                &sender,
                &parts,
                Some(&to),
                control.as_bytes(),
                SendFlags::empty(),
            )
        }
        .unwrap();
        assert_eq!(wait(&send).unwrap(), 14);
        assert_eq!(wait(&recv).unwrap(), 14);
    }
    assert_eq!(&a, b"pinn");
    assert_eq!(&b[..10], b"ed message");
    assert_eq!(recv.source().unwrap(), from);
    assert_eq!(
        recv.packet_info().unwrap().addr,
        std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)
    );
    assert!(recv.message_flags().unwrap().is_empty());
    assert!(send.control_messages().is_none());
    // Too many buffers, too much control data: nothing is started.
    let parts = [io::IoSlice::new(b"x"); 3];
    // SAFETY: nothing is started.
    let err = unsafe {
        send.as_mut()
            .send_msg(&sender, &parts, Some(&to), &[], SendFlags::empty())
    }
    .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
    // SAFETY: nothing is started.
    let err = unsafe {
        send.as_mut().send_msg(
            &sender,
            &parts[..1],
            Some(&to),
            &[0; 65],
            SendFlags::empty(),
        )
    }
    .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput);

    // Waiting for the client of a named pipe, which needs no room.
    let name = format!(r"\\.\pipe\oscall-pinned-room-{}", std::process::id());
    let both = windows::PipeOptions::new().read(true).write(true);
    let pipe = windows::pipe_server(name.as_str(), &both.first_instance(true)).unwrap();
    let mut wait_client = pin!(PinnedOperation::new().unwrap());
    assert!(wait_client.as_mut().connect_pipe(&pipe).unwrap());
    let pipe_client = windows::pipe_client(name.as_str(), &both).unwrap();
    assert_eq!(wait(&wait_client).unwrap(), 0);
    // Connected already: nothing is started.
    assert!(!wait_client.as_mut().connect_pipe(&pipe).unwrap());
    assert!(!wait_client.is_pending());
    drop((pipe, pipe_client));

    // A watch, whose records are in the room.
    let watched = dir.join("watched");
    std::fs::create_dir(&watched).unwrap();
    let directory = windows::open(
        watched.to_str().unwrap(),
        &OpenOptions::new().read(true).directory(true),
    )
    .unwrap();
    let mut watch = Box::pin(PinnedOperation::with_room(WatchRoom::<4096>::new()).unwrap());
    watch
        .as_mut()
        .watch(&directory, Watch::FILE_NAMES, false)
        .unwrap();
    assert!(watch.changes().is_none());
    std::fs::write(watched.join("pinned.txt"), b"x").unwrap();
    assert!(wait(&watch).unwrap() > 0);
    let told: Vec<_> = watch
        .changes()
        .unwrap()
        .map(|change| {
            (
                change.kind(),
                String::from_utf16(change.name_wide()).unwrap(),
            )
        })
        .collect();
    assert_eq!(told, [(ChangeKind::Added, "pinned.txt".to_owned())]);
    assert!(watch.extended_changes().is_none());
    assert!(!watch.has_full_records());
    // Dropped in flight: cancelled, and waited for.
    watch
        .as_mut()
        .watch(&directory, Watch::FILE_NAMES, false)
        .unwrap();
    let start = Instant::now();
    drop(watch);
    assert!(start.elapsed() < LONG);
    // Extended or full records, on a handle of their own.
    let directory = windows::open(
        watched.to_str().unwrap(),
        &OpenOptions::new().read(true).directory(true),
    )
    .unwrap();
    let mut full = pin!(PinnedOperation::with_room(WatchRoom::<8192>::new()).unwrap());
    match full
        .as_mut()
        .watch_full(&directory, Watch::FILE_NAMES, false)
    {
        Err(error) => note!("no full or extended records in a pinned watch: {error:?}"),
        Ok(()) => {
            std::fs::write(watched.join("full.txt"), b"x").unwrap();
            let outcome = wait(&full);
            note!(
                "a pinned watch of full records ({}): {outcome:?}",
                full.has_full_records()
            );
            if outcome.is_ok() {
                let names: Vec<_> = full
                    .extended_changes()
                    .unwrap()
                    .map(|change| String::from_utf16(change.name_wide()).unwrap())
                    .collect();
                assert!(names.contains(&"full.txt".to_owned()), "{names:?}");
            }
        }
    }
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

/// Memory the caller keeps, vectored and datagram operations, files that
/// are sent, completion modes, named pipes, directories that are watched
/// and files without the cache.
#[cfg(feature = "alloc")]
mod more {
    use std::net::{Ipv4Addr, SocketAddr};
    use std::num::NonZeroU32;
    use std::sync::atomic::{AtomicU32, Ordering};

    use oscall::io::windows::{
        ChangeKind, CompletionModes, Operation, PipeOptions, Watch, disconnect_pipe, pipe_client,
        pipe_server, wait_pipe,
    };
    use oscall::mem::{self, Protection};
    use oscall::net::{self, Address, Family, OwnedSocket, Protocol, RecvFlags, SendFlags, Type};

    use super::*;

    /// A while in which something that is not to happen does not.
    const QUIET: Duration = Duration::from_millis(150);

    fn v4(port: u16) -> Address {
        SocketAddr::from((Ipv4Addr::LOCALHOST, port)).into()
    }

    /// Two stream sockets connected to each other.
    fn tcp_pair() -> (OwnedSocket, OwnedSocket) {
        let listener = net::socket(Family::Ipv4, Type::Stream, Protocol::Default).unwrap();
        net::bind(&listener, &v4(0)).unwrap();
        net::listen(&listener, 1).unwrap();
        let client = net::socket(Family::Ipv4, Type::Stream, Protocol::Default).unwrap();
        net::connect(&client, &net::local_addr(&listener).unwrap()).unwrap();
        let (server, _) = net::accept(&listener).unwrap();
        (client, server)
    }

    /// A datagram socket, and its address.
    fn udp() -> (OwnedSocket, Address) {
        let socket = net::socket(Family::Ipv4, Type::Datagram, Protocol::Default).unwrap();
        net::bind(&socket, &v4(0)).unwrap();
        let addr = net::local_addr(&socket).unwrap();
        (socket, addr)
    }

    /// Waits for the operation, which has to complete.
    fn finish(operation: &Operation) -> oscall::Result<usize> {
        operation.wait(Some(LONG)).expect("the operation completes")
    }

    /// Whole pages of memory, at an address that is a multiple of the
    /// size of a page.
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
            // SAFETY: the mapping is this object's, and nothing uses it
            // any more: every test waits for its operations.
            unsafe { mem::unmap(self.0, self.1) }.unwrap();
        }
    }

    #[test]
    fn kept_memory() {
        let dir = common::tmp_dir("io_windows_kept");
        let path = dir.join("data");
        let file = windows::open(
            path.to_str().unwrap(),
            &OpenOptions::new().read(true).write(true).create_new(true),
        )
        .unwrap();
        let port = CompletionPort::new().unwrap();
        port.associate(&file, 1).unwrap();
        let mut operation = Operation::new().unwrap();

        // Written from memory that is not a `Vec`, read into the middle
        // of an array.
        static DATA: [u8; 12] = *b"kept memory!";
        // SAFETY: a static lives, and nothing writes it.
        unsafe { operation.write_kept(&file, DATA.as_ptr(), DATA.len(), Some(3)) }.unwrap();
        let done = collect(&port, 1);
        assert_eq!(done[0].id(), operation.id());
        assert_eq!(operation.result().unwrap().unwrap(), 12);
        // There is no buffer to hand back.
        assert!(operation.take_buffer().is_none());
        assert!(operation.take_buffers().is_none());
        assert_eq!(std::fs::read(&path).unwrap(), b"\0\0\0kept memory!");

        let mut array = [b'.'; 16];
        // SAFETY: the array outlives the operation, which is waited for
        // before the array is looked at.
        unsafe { operation.read_kept(&file, array[2..].as_mut_ptr(), 8, Some(3)) }.unwrap();
        assert_eq!(finish(&operation).unwrap(), 8);
        collect(&port, 1);
        assert_eq!(&array, b"..kept mem......");
        // The end of the file is a short count.
        // SAFETY: as above.
        unsafe { operation.read_kept(&file, array.as_mut_ptr(), 16, Some(11)) }.unwrap();
        assert_eq!(finish(&operation).unwrap(), 4);
        collect(&port, 1);
        assert_eq!(&array, b"ory!pt mem......");
        // An offset the system cannot count: nothing is started.
        // SAFETY: nothing is started.
        let err = unsafe { operation.read_kept(&file, array.as_mut_ptr(), 16, Some(u64::MAX)) }
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert_empty(&port);

        // In flight, the system writes when it comes to it: the memory
        // has to be there until then.
        let (read, write) = windows::pipe().unwrap();
        let mut late = Box::new([0u8; 8]);
        // SAFETY: the box is kept until the operation is over.
        unsafe { operation.read_kept(&read, late.as_mut_ptr(), 8, None) }.unwrap();
        assert!(operation.is_pending());
        assert!(!operation.completed_at_start());
        // SAFETY: a static; nothing is started.
        let err = unsafe { operation.write_kept(&file, DATA.as_ptr(), 12, Some(0)) }.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ResourceBusy);
        assert_eq!(io::write(&write, b"late").unwrap(), 4);
        assert_eq!(finish(&operation).unwrap(), 4);
        assert_eq!(&late[..4], b"late");

        // Dropped in flight, it is cancelled and waited for as any other:
        // the memory was not written, and may go afterwards.
        let mut dropped = Operation::new().unwrap();
        // SAFETY: the box outlives the operation, which its drop ends.
        unsafe { dropped.read_kept(&read, late.as_mut_ptr(), 8, None) }.unwrap();
        assert!(dropped.is_pending());
        let start = Instant::now();
        drop(dropped);
        assert!(start.elapsed() < Duration::from_secs(4));
        assert_eq!(io::write(&write, b"kept").unwrap(), 4);
        assert_eq!(&late[..4], b"late");
        let mut buf = [0u8; 8];
        assert_eq!(io::read(&read, &mut buf).unwrap(), 4);

        // Sockets.
        let (client, server) = tcp_pair();
        let mut received = [0u8; 32];
        let mut recv = Operation::new().unwrap();
        // SAFETY: the array outlives the operation, which is waited for.
        unsafe { recv.recv_kept(&server, received.as_mut_ptr(), 32, RecvFlags::empty()) }.unwrap();
        assert!(recv.is_pending());
        // SAFETY: a static.
        unsafe { operation.send_kept(&client, DATA.as_ptr(), 12, SendFlags::empty()) }.unwrap();
        assert_eq!(finish(&operation).unwrap(), 12);
        assert_eq!(finish(&recv).unwrap(), 12);
        assert!(recv.take_buffer().is_none());
        assert_eq!(&received[..12], &DATA);
    }

    #[test]
    fn vectored() {
        let (client, server) = tcp_pair();
        let port = CompletionPort::new().unwrap();
        port.associate_socket(&server, 1).unwrap();
        let mut send = Operation::new().unwrap();
        let mut recv = Operation::new().unwrap();

        // Several buffers sent as one, and received into several, each
        // full before the next has anything.
        let parts = vec![b"scatter".to_vec(), Vec::new(), b"ed and gathered".to_vec()];
        send.send_vectored(&client, parts.clone(), SendFlags::empty())
            .unwrap();
        assert_eq!(finish(&send).unwrap(), 22);
        assert!(send.take_buffer().is_none());
        assert_eq!(send.take_buffers().unwrap(), parts);
        assert!(send.take_buffers().is_none());
        let mut first = Vec::with_capacity(4);
        first.extend_from_slice(b"old");
        let bufs = vec![first, Vec::with_capacity(6), Vec::with_capacity(64)];
        let capacities: Vec<usize> = bufs.iter().map(Vec::capacity).collect();
        std::thread::sleep(QUIET);
        recv.recv_vectored(&server, bufs, RecvFlags::empty())
            .unwrap();
        // With all of it there, or not: the stream gives what it has.
        let count = finish(&recv).unwrap();
        collect(&port, 1);
        let bufs = recv.take_buffers().unwrap();
        assert!(recv.take_buffers().is_none());
        let all: Vec<u8> = bufs.concat();
        assert_eq!(all.len(), count);
        assert!(b"scattered and gathered".starts_with(&all));
        assert!(count >= 1);
        let mut left = count;
        for (buf, capacity) in bufs.iter().zip(&capacities) {
            assert_eq!(buf.len(), left.min(*capacity));
            left -= buf.len();
        }
        // The rest, if the receive was short of it.
        let mut rest = vec![0u8; 22 - count];
        let mut got = 0;
        while got < rest.len() {
            got += net::recv(&server, &mut rest[got..], RecvFlags::empty()).unwrap();
        }
        assert_eq!([all, rest].concat(), b"scattered and gathered");

        // No buffer at all is an empty one; in flight, the buffers are
        // not to be had, and the operation is cancelled as any other.
        send.send_vectored(&client, Vec::new(), SendFlags::empty())
            .unwrap();
        assert_eq!(finish(&send).unwrap(), 0);
        assert_eq!(send.take_buffers().unwrap().len(), 0);
        recv.recv_vectored(
            &server,
            vec![Vec::with_capacity(8), Vec::with_capacity(8)],
            RecvFlags::empty(),
        )
        .unwrap();
        assert!(recv.is_pending());
        assert!(recv.take_buffers().is_none());
        assert!(recv.cancel().unwrap());
        assert_eq!(
            collect(&port, 1)[0].result().unwrap_err().kind(),
            ErrorKind::Canceled
        );
        let bufs = recv.take_buffers().unwrap();
        assert!(bufs.iter().all(Vec::is_empty) && bufs.len() == 2);
        // Dropped in flight.
        let mut dropped = Operation::new().unwrap();
        dropped
            .recv_vectored(
                &server,
                vec![Vec::with_capacity(8), Vec::with_capacity(8)],
                RecvFlags::empty(),
            )
            .unwrap();
        drop(dropped);
        collect(&port, 1);
        assert_eq!(net::send(&client, b"after", SendFlags::empty()).unwrap(), 5);
        recv.recv_vectored(
            &server,
            vec![Vec::with_capacity(2), Vec::with_capacity(8)],
            RecvFlags::empty(),
        )
        .unwrap();
        assert_eq!(finish(&recv).unwrap(), 5);
        assert_eq!(
            recv.take_buffers().unwrap(),
            [b"af".to_vec(), b"ter".to_vec()]
        );
    }

    #[test]
    fn vectored_kept_memory() {
        let (client, server) = tcp_pair();
        let port = CompletionPort::new().unwrap();
        port.associate_socket(&server, 1).unwrap();
        let mut send = Operation::new().unwrap();
        let mut recv = Operation::new().unwrap();

        // Sent from parts of two arrays and a static; the array of
        // buffers goes when the call returns.
        static TAIL: [u8; 9] = *b" gathered";
        let head = *b">>scattered and";
        {
            let bufs = [
                io::IoSlice::new(&head[2..]),
                io::IoSlice::new(&[]),
                io::IoSlice::new(&TAIL),
            ];
            // SAFETY: the memory outlives the operation, which is waited
            // for in this block, and nothing writes it.
            unsafe { send.send_vectored_kept(&client, &bufs, SendFlags::empty()) }.unwrap();
            assert_eq!(finish(&send).unwrap(), 22);
        }
        assert!(send.take_buffer().is_none());
        assert!(send.take_buffers().is_none());

        // Received into the middle of two arrays.
        let mut first = [b'.'; 8];
        let mut second = [b'.'; 32];
        std::thread::sleep(QUIET);
        let count = {
            let (a, b) = (&mut first[2..6], &mut second[1..]);
            let mut bufs = [io::IoSliceMut::new(a), io::IoSliceMut::new(b)];
            // SAFETY: the arrays outlive the operation, which is waited
            // for before they are looked at.
            unsafe { recv.recv_vectored_kept(&server, &mut bufs, RecvFlags::empty()) }.unwrap();
            finish(&recv).unwrap()
        };
        collect(&port, 1);
        assert!(recv.take_buffers().is_none());
        assert!((1..=22).contains(&count), "{count}");
        let mut all = first[2..2 + count.min(4)].to_vec();
        all.extend_from_slice(&second[1..1 + count.saturating_sub(4)]);
        assert!(b"scattered and gathered".starts_with(&all), "{all:?}");
        assert_eq!(&first[..2], b"..");
        assert_eq!(&first[6..], b"..");
        assert_eq!(second[0], b'.');
        assert_eq!(
            second[1 + count.saturating_sub(4)..]
                .iter()
                .filter(|&&b| b != b'.')
                .count(),
            0
        );
        let mut rest = vec![0u8; 22 - count];
        let mut got = 0;
        while got < rest.len() {
            got += net::recv(&server, &mut rest[got..], RecvFlags::empty()).unwrap();
        }
        assert_eq!([all, rest].concat(), b"scattered and gathered");

        // No buffer at all is an empty one, and a receive in flight is
        // cancelled as any other.
        // SAFETY: there is no memory.
        unsafe { send.send_vectored_kept(&client, &[], SendFlags::empty()) }.unwrap();
        assert_eq!(finish(&send).unwrap(), 0);
        let mut buf = [0u8; 8];
        let mut bufs = [io::IoSliceMut::new(&mut buf)];
        // SAFETY: the operation is cancelled and waited for before the
        // array is used again.
        unsafe { recv.recv_vectored_kept(&server, &mut bufs, RecvFlags::empty()) }.unwrap();
        assert!(recv.is_pending());
        assert!(recv.cancel().unwrap());
        assert_eq!(finish(&recv).unwrap_err().kind(), ErrorKind::Canceled);
        collect(&port, 1);

        // Datagrams, with their address.
        let (receiver, to) = udp();
        let (sender, from) = udp();
        let parts: [&[u8]; 3] = [b"one ", b"datagram", b" in three"];
        let bufs = parts.map(io::IoSlice::new);
        // SAFETY: the parts are statics.
        unsafe { send.send_to_vectored_kept(&sender, &bufs, &to, SendFlags::empty()) }.unwrap();
        assert_eq!(finish(&send).unwrap(), 21);
        let (mut a, mut b) = ([0u8; 4], [0u8; 64]);
        {
            let mut bufs = [io::IoSliceMut::new(&mut a), io::IoSliceMut::new(&mut b)];
            // SAFETY: the arrays outlive the operation, which is waited
            // for in this block.
            unsafe { recv.recv_from_vectored_kept(&receiver, &mut bufs, RecvFlags::empty()) }
                .unwrap();
            assert_eq!(finish(&recv).unwrap(), 21);
        }
        assert_eq!(&a, b"one ");
        assert_eq!(&b[..17], b"datagram in three");
        assert_eq!(recv.source().unwrap(), from);
    }

    #[test]
    fn messages_with_control_data() {
        use std::net::{IpAddr, Ipv6Addr};

        use oscall::io::windows::{MessageFlags, PacketInfo};

        // A receiver bound to every address, told where each datagram
        // went.
        let receiver = net::socket(Family::Ipv4, Type::Datagram, Protocol::Default).unwrap();
        let any = SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0));
        net::bind(&receiver, &any.into()).unwrap();
        let number = net::local_addr(&receiver).unwrap().as_ip().unwrap().port();
        let to = v4(number);
        assert!(!net::windows::packet_info(&receiver).unwrap());
        net::windows::set_packet_info(&receiver, true).unwrap();
        assert!(net::windows::packet_info(&receiver).unwrap());
        let (sender, from) = udp();
        let mut recv = Operation::new().unwrap();
        let mut send = Operation::new().unwrap();
        assert!(recv.control_messages().is_none());
        assert!(recv.message_flags().is_none());
        assert!(recv.packet_info().is_none());

        recv.recv_msg(
            &receiver,
            vec![Vec::with_capacity(4), Vec::with_capacity(64)],
            256,
            RecvFlags::empty(),
        )
        .unwrap();
        assert!(recv.control_messages().is_none());
        let parts = vec![b"with ".to_vec(), b"control".to_vec()];
        send.send_msg(&sender, parts.clone(), Some(&to), None, SendFlags::empty())
            .unwrap();
        assert_eq!(finish(&send).unwrap(), 12);
        assert_eq!(send.take_buffers().unwrap(), parts);
        // A send has no control data to tell.
        assert!(send.control_messages().is_none());
        assert!(send.message_flags().is_none());
        assert_eq!(finish(&recv).unwrap(), 12);
        assert_eq!(
            recv.take_buffers().unwrap(),
            [b"with".to_vec(), b" control".to_vec()]
        );
        assert_eq!(recv.source().unwrap(), from);
        assert_eq!(recv.message_flags().unwrap(), MessageFlags::empty());
        let messages: Vec<_> = recv.control_messages().unwrap().collect();
        note!("the control data of a datagram: {messages:?}");
        assert!(
            messages
                .iter()
                .any(|message| message.level() == 0 && message.kind() == 19),
            "{messages:?}"
        );
        let info = recv.packet_info().expect("the socket tells where");
        assert_eq!(info.addr, IpAddr::V4(Ipv4Addr::LOCALHOST));
        note!(
            "a datagram to 127.0.0.1 came in by the interface {}",
            info.interface
        );

        // From a source and by an interface the sender names.
        let source = PacketInfo::new(Ipv4Addr::LOCALHOST.into(), 0);
        recv.recv_msg(
            &receiver,
            vec![Vec::with_capacity(64)],
            256,
            RecvFlags::empty(),
        )
        .unwrap();
        send.send_msg(
            &sender,
            vec![b"from where".to_vec()],
            Some(&to),
            Some(&source),
            SendFlags::empty(),
        )
        .unwrap();
        assert_eq!(finish(&send).unwrap(), 10);
        assert_eq!(finish(&recv).unwrap(), 10);
        assert_eq!(recv.take_buffers().unwrap(), [b"from where".to_vec()]);
        assert_eq!(recv.source().unwrap(), from);
        assert_eq!(recv.packet_info().unwrap().addr, info.addr);

        // Longer than the buffers: the start of it, and what the system
        // says of it.
        recv.recv_msg(
            &receiver,
            vec![Vec::with_capacity(4)],
            256,
            RecvFlags::empty(),
        )
        .unwrap();
        net::send_to(&sender, b"too long for it", &to, SendFlags::empty()).unwrap();
        assert_eq!(finish(&recv).unwrap(), 4);
        assert_eq!(recv.take_buffers().unwrap(), [b"too ".to_vec()]);
        let flags = recv.message_flags().unwrap();
        note!("a datagram cut: {flags:?}, {:?}", recv.packet_info());

        // With no room for the control data, which the documentation
        // does not say the outcome of.
        let started = recv.recv_msg(
            &receiver,
            vec![Vec::with_capacity(64)],
            0,
            RecvFlags::empty(),
        );
        note!("a receive of a message with no room for control data: {started:?}");
        if started.is_ok() {
            net::send_to(&sender, b"no room", &to, SendFlags::empty()).unwrap();
            let outcome = finish(&recv);
            note!(
                "a message with no room for its control data: {outcome:?}, {:?}",
                recv.message_flags()
            );
            if outcome.is_ok() {
                assert_eq!(recv.control_messages().unwrap().count(), 0);
                assert!(recv.packet_info().is_none());
            }
        }

        // In flight, cancelled.
        recv.recv_msg(
            &receiver,
            vec![Vec::with_capacity(4)],
            64,
            RecvFlags::empty(),
        )
        .unwrap();
        assert!(recv.cancel().unwrap());
        assert_eq!(finish(&recv).unwrap_err().kind(), ErrorKind::Canceled);
        assert!(recv.control_messages().is_none());

        // A stream has no messages.
        let (client, _server) = tcp_pair();
        match recv.recv_msg(&client, vec![Vec::with_capacity(4)], 64, RecvFlags::empty()) {
            Err(error) => note!("WSARecvMsg on a stream: {error:?}"),
            Ok(()) => {
                let outcome = finish(&recv);
                note!("WSARecvMsg on a stream, started: {outcome:?}");
                assert!(outcome.is_err());
            }
        }

        // IPv6, where the machine has it.
        let Ok(receiver) = net::socket(Family::Ipv6, Type::Datagram, Protocol::Default) else {
            note!("no IPv6 sockets");
            return;
        };
        let loopback = Address::from(SocketAddr::from((Ipv6Addr::LOCALHOST, 0)));
        if let Err(error) = net::bind(&receiver, &loopback) {
            note!("no IPv6 loopback: {error:?}");
            return;
        }
        net::windows::set_packet_info(&receiver, true).unwrap();
        let to = net::local_addr(&receiver).unwrap();
        let sender = net::socket(Family::Ipv6, Type::Datagram, Protocol::Default).unwrap();
        net::bind(&sender, &loopback).unwrap();
        recv.recv_msg(
            &receiver,
            vec![Vec::with_capacity(16)],
            256,
            RecvFlags::empty(),
        )
        .unwrap();
        let source = PacketInfo::new(Ipv6Addr::LOCALHOST.into(), 0);
        send.send_msg(
            &sender,
            vec![b"v6".to_vec()],
            Some(&to),
            Some(&source),
            SendFlags::empty(),
        )
        .unwrap();
        assert_eq!(finish(&send).unwrap(), 2);
        assert_eq!(finish(&recv).unwrap(), 2);
        assert_eq!(recv.source().unwrap(), net::local_addr(&sender).unwrap());
        assert_eq!(
            recv.packet_info().unwrap().addr,
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        );
    }

    #[test]
    fn control_data_of_sends() {
        use std::net::IpAddr;

        use oscall::io::windows::{ControlBuilder, ControlMessages, Ecn, PacketInfo};

        // What the builder writes reads back.
        let mut room = [0xffu8; 128];
        let mut control = ControlBuilder::new(&mut room);
        assert!(control.is_empty());
        let source = PacketInfo::new(Ipv4Addr::LOCALHOST.into(), 7);
        control.packet_info(&source).unwrap();
        control.tos(0xb9).unwrap();
        control.ecn_v4(Ecn::Ce).unwrap();
        control.push(0x1234, 99, b"own").unwrap();
        let space = ControlBuilder::space(8) + 2 * ControlBuilder::space(4);
        assert_eq!(control.len(), space + ControlBuilder::space(3));
        assert!(format!("{control:?}").contains("level"));
        let messages: Vec<_> = ControlMessages::new(control.as_bytes()).collect();
        assert_eq!(messages.len(), 4, "{messages:?}");
        assert_eq!(messages[0].packet_info(), Some(source));
        assert_eq!(messages[1].tos(), Some(0xb9));
        assert_eq!(messages[1].ecn(), None);
        assert_eq!(messages[2].ecn(), Some(Ecn::Ce));
        assert_eq!(messages[2].tos(), None);
        assert_eq!((messages[3].level(), messages[3].kind()), (0x1234, 99));
        assert_eq!(messages[3].data(), b"own");
        assert_eq!(Ecn::from_bits(0xfe), Ecn::Ect0);
        assert_eq!(Ecn::Ect1.bits(), 1);
        // No room: nothing is added.
        let len = control.len();
        let err = control.push(0, 0, &[0; 64]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::BufferTooSmall);
        assert_eq!(control.len(), len);
        control.clear();
        assert!(control.is_empty());
        let mut v6 = [0u8; 64];
        let mut control = ControlBuilder::new(&mut v6);
        control.traffic_class(0x2e << 2).unwrap();
        control.ecn_v6(Ecn::Ect1).unwrap();
        let messages: Vec<_> = ControlMessages::new(control.as_bytes()).collect();
        assert_eq!(messages[0].traffic_class(), Some(0xb8));
        assert_eq!(messages[1].ecn(), Some(Ecn::Ect1));

        // The options that ask for the type of service and for ECN, on a
        // receiver bound to every address.
        let receiver = net::socket(Family::Ipv4, Type::Datagram, Protocol::Default).unwrap();
        let any = SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0));
        net::bind(&receiver, &any.into()).unwrap();
        let number = net::local_addr(&receiver).unwrap().as_ip().unwrap().port();
        let to = v4(number);
        net::windows::set_packet_info(&receiver, true).unwrap();
        assert!(!net::windows::recv_tos(&receiver).unwrap_or(false));
        let tos = net::windows::set_recv_tos(&receiver, true);
        note!("IP_RECVTOS: {tos:?}");
        if tos.is_ok() {
            assert!(net::windows::recv_tos(&receiver).unwrap());
        }
        let ecn = net::windows::set_recv_ecn(&receiver, true);
        note!("IP_RECVECN: {ecn:?}");
        if ecn.is_ok() {
            assert!(net::windows::recv_ecn(&receiver).unwrap());
        }
        let (sender, from) = udp();
        let mut recv = Operation::new().unwrap();
        let mut send = Operation::new().unwrap();

        // A source of the sender's, the codepoint of ECN, and the type of
        // service, each in a datagram of its own: what the system does
        // not take fails that send alone.
        let mut kinds = Vec::new();
        {
            let mut room = [0u8; 64];
            let mut control = ControlBuilder::new(&mut room);
            let source = PacketInfo::new(Ipv4Addr::LOCALHOST.into(), 0);
            control.packet_info(&source).unwrap();
            kinds.push(("packet information", room));
        }
        {
            let mut room = [0u8; 64];
            ControlBuilder::new(&mut room).ecn_v4(Ecn::Ect0).unwrap();
            kinds.push(("ECN", room));
        }
        {
            let mut room = [0u8; 64];
            ControlBuilder::new(&mut room).tos(0x88 | 2).unwrap();
            kinds.push(("type of service", room));
        }
        for (what, room) in &kinds {
            let len = ControlMessages::new(room)
                .map(|message| ControlBuilder::space(message.data().len()))
                .sum();
            recv.recv_msg(
                &receiver,
                vec![Vec::with_capacity(64)],
                256,
                RecvFlags::empty(),
            )
            .unwrap();
            let started = send.send_msg_with(
                &sender,
                vec![what.as_bytes().to_vec()],
                Some(&to),
                &room[..len],
                SendFlags::empty(),
            );
            let sent = started.and_then(|()| finish(&send));
            note!("a send with control data of {what}: {sent:?}");
            if what == &"packet information" {
                assert_eq!(sent.as_ref().unwrap(), &what.len());
            }
            if sent.is_err() {
                assert!(recv.cancel().is_ok());
                let _ = finish(&recv);
                continue;
            }
            assert_eq!(finish(&recv).unwrap(), what.len());
            assert_eq!(recv.source().unwrap(), from);
            let messages: Vec<_> = recv.control_messages().unwrap().collect();
            note!("received with {what}: {messages:?}");
            assert_eq!(
                recv.packet_info().unwrap().addr,
                IpAddr::V4(Ipv4Addr::LOCALHOST)
            );
            let told_tos = messages.iter().find_map(|message| message.tos());
            let told_ecn = messages.iter().find_map(|message| message.ecn());
            note!("type of service {told_tos:?}, ECN {told_ecn:?}");
            if tos.is_err() {
                assert!(told_tos.is_none());
            }
            if ecn.is_err() {
                assert!(told_ecn.is_none());
            }
        }

        // Control data that is no message at all.
        let started = send.send_msg_with(
            &sender,
            vec![b"junk".to_vec()],
            Some(&to),
            &[1, 2, 3],
            SendFlags::empty(),
        );
        let outcome = started.and_then(|()| finish(&send));
        note!("a send with control data that is not: {outcome:?}");
    }

    #[test]
    fn datagrams() {
        let (receiver, to) = udp();
        let (sender, from) = udp();
        let port = CompletionPort::new().unwrap();
        port.associate_socket(&receiver, 1).unwrap();
        let mut recv = Operation::new().unwrap();
        let mut send = Operation::new().unwrap();
        assert!(recv.source().is_none());

        // A receive in flight, and the datagram that completes it: the
        // address it came from is the sender's.
        recv.recv_from(&receiver, Vec::with_capacity(64), RecvFlags::empty())
            .unwrap();
        assert!(recv.is_pending());
        assert!(recv.source().is_none());
        send.send_to(&sender, b"to an address".to_vec(), &to, SendFlags::empty())
            .unwrap();
        assert_eq!(finish(&send).unwrap(), 13);
        assert_eq!(send.take_buffer().unwrap(), b"to an address");
        assert!(send.source().is_none());
        let done = collect(&port, 1);
        assert_eq!(done[0].id(), recv.id());
        assert_eq!(done[0].result().unwrap(), 13);
        assert_eq!(recv.source(), Some(from));
        assert_eq!(recv.take_buffer().unwrap(), b"to an address");
        // The address stays until the next operation.
        assert_eq!(recv.source(), Some(from));

        // Several buffers, both ways.
        let parts = vec![b"one ".to_vec(), b"datagram".to_vec()];
        send.send_to_vectored(&sender, parts.clone(), &to, SendFlags::empty())
            .unwrap();
        assert_eq!(finish(&send).unwrap(), 12);
        assert_eq!(send.take_buffers().unwrap(), parts);
        recv.recv_from_vectored(
            &receiver,
            vec![Vec::with_capacity(3), Vec::with_capacity(32)],
            RecvFlags::empty(),
        )
        .unwrap();
        assert_eq!(collect(&port, 1)[0].result().unwrap(), 12);
        assert_eq!(recv.source(), Some(from));
        assert_eq!(
            recv.take_buffers().unwrap(),
            [b"one".to_vec(), b" datagram".to_vec()]
        );
        // A plain receive has no address to tell.
        send.send_to(&sender, b"plain".to_vec(), &to, SendFlags::empty())
            .unwrap();
        finish(&send).unwrap();
        recv.recv(&receiver, Vec::with_capacity(32), RecvFlags::empty())
            .unwrap();
        assert_eq!(collect(&port, 1)[0].result().unwrap(), 5);
        assert!(recv.source().is_none());

        // A datagram longer than the buffer: its start, as with the
        // synchronous calls, whether it was there already or not.
        for waiting in [true, false] {
            if !waiting {
                recv.recv_from(&receiver, Vec::with_capacity(4), RecvFlags::empty())
                    .unwrap();
                assert!(recv.is_pending());
            }
            send.send_to(&sender, b"too long".to_vec(), &to, SendFlags::empty())
                .unwrap();
            finish(&send).unwrap();
            if waiting {
                std::thread::sleep(QUIET);
                recv.recv_from(&receiver, Vec::with_capacity(4), RecvFlags::empty())
                    .unwrap();
                note!(
                    "a datagram longer than the buffer, there already: complete at start: {}, \
                     pending: {}",
                    recv.completed_at_start(),
                    recv.is_pending()
                );
            }
            let mut batch = [Completion::EMPTY; 4];
            let taken = port.wait(&mut batch, Some(Duration::from_secs(5))).unwrap();
            note!(
                "a datagram longer than the buffer: {taken} completions, with the status {:#x}",
                batch[0].status()
            );
            assert_eq!(taken, 1);
            assert_eq!(batch[0].id(), recv.id());
            assert_eq!(batch[0].result().unwrap(), 4);
            assert_eq!(recv.result().unwrap().unwrap(), 4);
            assert_eq!(recv.source(), Some(from));
            assert_eq!(recv.take_buffer().unwrap(), b"too ");
        }
        assert_empty(&port);

        // Cancelled, and dropped in flight: the address the system was to
        // write is the operation's own memory.
        recv.recv_from(&receiver, Vec::with_capacity(64), RecvFlags::empty())
            .unwrap();
        assert!(recv.cancel().unwrap());
        assert_eq!(
            collect(&port, 1)[0].result().unwrap_err().kind(),
            ErrorKind::Canceled
        );
        assert!(recv.source().is_none());
        for _ in 0..20 {
            let mut dropped = Operation::new().unwrap();
            dropped
                .recv_from(&receiver, Vec::with_capacity(64), RecvFlags::empty())
                .unwrap();
            drop(dropped);
            collect(&port, 1);
        }
        // Nothing of it took the next datagram.
        send.send_to(&sender, b"kept".to_vec(), &to, SendFlags::empty())
            .unwrap();
        finish(&send).unwrap();
        recv.recv_from(&receiver, Vec::with_capacity(64), RecvFlags::empty())
            .unwrap();
        assert_eq!(collect(&port, 1)[0].result().unwrap(), 4);
        assert_eq!(recv.take_buffer().unwrap(), b"kept");

        // An address of another family is refused when the send starts.
        let v6: Address = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 9)).into();
        let err = send
            .send_to(&sender, b"nowhere".to_vec(), &v6, SendFlags::empty())
            .unwrap_err();
        note!("a datagram to an address of another family: {err:?}");
        assert!(send.result().is_none());
        assert_eq!(send.take_buffer().unwrap(), b"nowhere");
    }

    #[test]
    fn send_file() {
        let dir = common::tmp_dir("io_windows_send_file");
        let path = dir.join("data");
        let content: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(&path, &content).unwrap();
        let path = path.to_str().unwrap();
        let (client, server) = tcp_pair();
        // A receive that is never answered ends, and the test with it.
        net::set_recv_timeout(&server, Some(Duration::from_secs(20))).unwrap();
        let port = CompletionPort::new().unwrap();
        port.associate_socket(&client, 5).unwrap();
        let mut send = Operation::new().unwrap();

        // Reads `len` bytes from the other end.
        let receive = |len: usize| {
            let mut received = vec![0u8; len];
            let mut got = 0;
            while got < len {
                let count = net::recv(&server, &mut received[got..], RecvFlags::empty())
                    .unwrap_or_else(|error| panic!("after {got} of {len} bytes: {error:?}"));
                assert!(count > 0, "the stream ended after {got} of {len} bytes");
                got += count;
            }
            received
        };

        // A part of the file, from a handle that is not overlapped.
        let file = fs::open(path, &OpenOptions::new().read(true)).unwrap();
        send.send_file(&client, &file, 1000, NonZeroU32::new(5000))
            .unwrap();
        assert!(receive(5000) == content[1000..6000]);
        let done = collect(&port, 1);
        assert_eq!(done[0].id(), send.id());
        assert_eq!(done[0].key(), 5);
        assert_eq!(done[0].result().unwrap(), 5000);
        assert_eq!(send.result().unwrap().unwrap(), 5000);
        assert!(send.take_buffer().is_none());
        // The position of a handle that has one is not where the file
        // is read from, and the system moves it all the same, to the
        // end of what was sent; or does not, as the machine has it (on
        // one runner it was 0 in 60 runs of 60, where the same build had
        // 6000 in 60 of 60 on another an hour before).
        let position = io::seek(&file, io::SeekFrom::Current(0)).unwrap();
        assert!(position == 0 || position == 6000, "{position}");
        // The rest of it.
        send.send_file(&client, &file, 100_000, None).unwrap();
        assert!(receive(200_000) == content[100_000..]);
        assert_eq!(collect(&port, 1)[0].result().unwrap(), 200_000);

        // From a handle that is overlapped.
        let overlapped = windows::open(path, &OpenOptions::new().read(true)).unwrap();
        match send.send_file(&client, &overlapped, 100_000, NonZeroU32::new(50_000)) {
            Err(error) => note!("a file open for overlapped operation is not sent: {error:?}"),
            Ok(()) => {
                let outcome = send.wait(Some(Duration::from_secs(20)));
                note!("a file open for overlapped operation, sent: {outcome:?}");
                match outcome {
                    Some(Ok(count)) => {
                        assert_eq!(count, 50_000);
                        assert!(receive(count) == content[100_000..150_000]);
                    }
                    Some(Err(_)) => {}
                    None => assert!(send.cancel().is_ok()),
                }
                collect(&port, 1);
            }
        }
        drop(overlapped);

        // From the end of the file: nothing.
        send.send_file(&client, &file, 300_000, None).unwrap();
        assert_eq!(collect(&port, 1)[0].result().unwrap(), 0);

        // What is not a file to send, and what is not a socket to send
        // on: nothing is started.
        // SAFETY: the number is only given to calls that fail on it.
        let no_handle = unsafe { oscall::BorrowedHandle::borrow_raw(0x7fff_fffc_usize as _) };
        let err = send.send_file(&client, no_handle, 0, None).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::BadHandle, "{err:?}");
        assert!(send.result().is_none());
        let unconnected = net::socket(Family::Ipv4, Type::Stream, Protocol::Default).unwrap();
        let err = send.send_file(&unconnected, &file, 0, None).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotConnected, "{err:?}");
        assert_empty(&port);

        // In flight for as long as nobody reads: a file larger than the
        // buffers of a connection. Dropped, it is cancelled.
        let big = dir.join("big");
        let big_file = std::fs::File::create(&big).unwrap();
        big_file.set_len(64 << 20).unwrap();
        drop(big_file);
        let big = fs::open(big.to_str().unwrap(), &OpenOptions::new().read(true)).unwrap();
        let (unread, _unread_server) = tcp_pair();
        port.associate_socket(&unread, 6).unwrap();
        let mut dropped = Operation::new().unwrap();
        dropped.send_file(&unread, &big, 0, None).unwrap();
        std::thread::sleep(QUIET);
        assert!(dropped.is_pending());
        assert!(!dropped.completed_at_start());
        let start = Instant::now();
        drop(dropped);
        let took = start.elapsed();
        assert!(took < Duration::from_secs(4), "the drop took {took:?}");
        let done = collect(&port, 1);
        assert_eq!(done[0].key(), 6);
        assert_eq!(done[0].result().unwrap_err().kind(), ErrorKind::Canceled);

        // The operation sends from a duplicate of the handle, which it
        // keeps: the file closed as soon as the send is started, and
        // another opened (which may well be given the number of the one
        // closed), what comes is the first file, whole.
        let other = dir.join("other");
        std::fs::write(&other, vec![0xeeu8; 300_000]).unwrap();
        let closed = fs::open(path, &OpenOptions::new().read(true)).unwrap();
        send.send_file(&client, &closed, 0, NonZeroU32::new(250_000))
            .unwrap();
        drop(closed);
        let reopened = fs::open(other.to_str().unwrap(), &OpenOptions::new().read(true)).unwrap();
        assert!(receive(250_000) == content[..250_000]);
        let outcome = send.wait(Some(LONG)).expect("it completes");
        assert_eq!(outcome.unwrap(), 250_000);
        collect(&port, 1);
        drop(reopened);
        // And the connection goes on.
        send.send_file(&client, &file, 0, NonZeroU32::new(1000))
            .unwrap();
        assert!(receive(1000) == content[..1000]);
        assert_eq!(send.wait(Some(LONG)).expect("it completes").unwrap(), 1000);
        collect(&port, 1);
        // The duplicate is closed once the operation is known to be over,
        // the `Operation` still alive: the file can then be opened with
        // nothing shared, which no other open handle allows.
        let alone = dir.join("alone");
        std::fs::write(&alone, b"0123456789").unwrap();
        let held = fs::open(alone.to_str().unwrap(), &OpenOptions::new().read(true)).unwrap();
        send.send_file(&client, &held, 0, None).unwrap();
        drop(held);
        assert!(receive(10) == b"0123456789");
        assert_eq!(send.wait(Some(LONG)).expect("it completes").unwrap(), 10);
        collect(&port, 1);
        {
            use std::os::windows::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .read(true)
                .share_mode(0)
                .open(&alone)
                .unwrap();
        }
    }

    #[test]
    fn send_file_flags_and_reuse() {
        use oscall::AsHandle;
        use oscall::io::windows::{FilePart, KeptPacket, Packet, TransmitFlags};

        let dir = common::tmp_dir("io_windows_send_flags");
        let path = dir.join("data");
        let content: Vec<u8> = (0..20_000u32).map(|i| (i % 249) as u8).collect();
        std::fs::write(&path, &content).unwrap();
        // Open for overlapped operation: on another handle the system sends
        // from the position of the file, not from the offset asked.
        let file = windows::open(path.to_str().unwrap(), &OpenOptions::new().read(true)).unwrap();
        let part =
            |offset: u64, len: u32| FilePart::new(file.as_handle(), offset, NonZeroU32::new(len));
        // The file of packets is open for overlapped operation: see
        // `send_file_with_buffers_and_packets`.
        let packet_file =
            windows::open(path.to_str().unwrap(), &OpenOptions::new().read(true)).unwrap();
        let mut send = Operation::new().unwrap();
        // Reads from `server` until `len` bytes came or the stream ended.
        let receive = |server: &OwnedSocket, len: usize| {
            let mut received = vec![0u8; len];
            let mut got = 0;
            while got < len {
                let count = net::recv(server, &mut received[got..], RecvFlags::empty())
                    .unwrap_or_else(|error| panic!("after {got} of {len} bytes: {error:?}"));
                if count == 0 {
                    break;
                }
                got += count;
            }
            received.truncate(got);
            received
        };

        // The ways of the system's threads, and a send that completes
        // before the peer has acknowledged it.
        let (client, server) = tcp_pair();
        net::set_recv_timeout(&server, Some(Duration::from_secs(20))).unwrap();
        for flags in [
            TransmitFlags::empty(),
            TransmitFlags::SYSTEM_THREAD,
            TransmitFlags::KERNEL_APC,
            TransmitFlags::WRITE_BEHIND,
        ] {
            send.send_file_flags(
                &client,
                Some(part(10, 990)),
                b"<".to_vec(),
                b">".to_vec(),
                flags,
            )
            .unwrap();
            let expected = [&b"<"[..], &content[10..1000], b">"].concat();
            assert!(receive(&server, expected.len()) == expected, "{flags:?}");
            assert_eq!(finish(&send).unwrap(), expected.len(), "{flags:?}");
        }
        assert!(format!("{:?}", TransmitFlags::KERNEL_APC).contains("KERNEL_APC"));
        // What Microsoft's documentation does not have together, refused
        // before anything is started.
        let refused = send
            .send_file_flags(
                &client,
                None,
                Vec::new(),
                b"x".to_vec(),
                TransmitFlags::WRITE_BEHIND | TransmitFlags::DISCONNECT,
            )
            .unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::InvalidInput);
        let refused = send
            .send_packets_flags(
                &client,
                vec![Packet::memory(b"x".to_vec())],
                TransmitFlags::WRITE_BEHIND,
            )
            .unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::InvalidInput);
        // Refused before anything was prepared: the outcome is still that
        // of the last send.
        assert!(!send.is_pending());
        assert_eq!(send.result().unwrap().unwrap(), 992);

        // Memory the caller keeps: a head and a tail, and packets.
        let (head, tail) = (*b"[kept ", *b" kept]");
        // SAFETY: the arrays outlive the operation, which is waited for.
        unsafe {
            send.send_file_kept(
                &client,
                Some(part(0, 100)),
                io::IoSlice::new(&head),
                io::IoSlice::new(&tail),
                TransmitFlags::empty(),
            )
        }
        .unwrap();
        let expected = [&head[..], &content[..100], &tail[..]].concat();
        assert!(receive(&server, expected.len()) == expected);
        assert_eq!(finish(&send).unwrap(), expected.len());
        assert!(send.take_buffers().is_none());
        let words = *b"packets of kept memory";
        let packets = [
            KeptPacket::memory(&words[..8]),
            KeptPacket::file(FilePart::new(
                packet_file.as_handle(),
                5,
                NonZeroU32::new(5),
            ))
            .end_of_packet(),
            KeptPacket::memory(&words[8..]),
        ];
        assert!(format!("{packets:?}").contains("Memory"));
        // SAFETY: as above.
        unsafe { send.send_packets_kept(&client, &packets, TransmitFlags::empty()) }.unwrap();
        let expected = [&words[..8], &content[5..10], &words[8..]].concat();
        assert!(receive(&server, expected.len()) == expected);
        assert_eq!(finish(&send).unwrap(), expected.len());

        // A disconnect once all is sent: the peer reads the end.
        send.send_packets_flags(
            &client,
            vec![Packet::memory(b"last words".to_vec())],
            TransmitFlags::DISCONNECT,
        )
        .unwrap();
        assert_eq!(finish(&send).unwrap(), 10);
        assert_eq!(receive(&server, 64), b"last words");
        assert!(send.take_reusable().is_none());
        drop((client, server));

        // A file served on an accepted socket, which is then handed back
        // and accepts the next connection.
        let listener = net::socket(Family::Ipv4, Type::Stream, Protocol::Default).unwrap();
        net::bind(&listener, &v4(0)).unwrap();
        net::listen(&listener, 2).unwrap();
        let addr = net::local_addr(&listener).unwrap();
        let mut accept = Operation::new().unwrap();
        let fresh = net::socket(Family::Ipv4, Type::Stream, Protocol::Default).unwrap();
        accept.accept(&listener, fresh).unwrap();
        let client = net::socket(Family::Ipv4, Type::Stream, Protocol::Default).unwrap();
        net::connect(&client, &addr).unwrap();
        net::set_recv_timeout(&client, Some(Duration::from_secs(20))).unwrap();
        finish(&accept).unwrap();
        let (served, _) = accept.take_accepted().unwrap().unwrap();
        send.send_file_and_reuse(
            served,
            Some(part(0, 3000)),
            b"HEAD ".to_vec(),
            Vec::new(),
            TransmitFlags::empty(),
        )
        .unwrap();
        let expected = [&b"HEAD "[..], &content[..3000]].concat();
        assert!(receive(&client, expected.len() + 1) == expected);
        drop(client);
        // A socket that disconnected first may wait out TIME_WAIT before
        // it is ready again, which Microsoft's documentation leaves
        // open: what was seen is told.
        let outcome = send.wait(Some(Duration::from_secs(10)));
        note!("a send of a file that reuses its socket: {outcome:?}");
        let Some(outcome) = outcome else {
            assert!(send.cancel().is_ok());
            return;
        };
        assert_eq!(outcome.unwrap(), expected.len());
        let reusable = send.take_reusable().unwrap().unwrap();
        assert!(send.take_reusable().is_none());
        assert!(format!("{reusable:?}").starts_with("ReusableSocket"));
        let started = accept.accept(&listener, reusable);
        note!("an accept on a socket handed back: {started:?}");
        started.unwrap();
        let client = net::socket(Family::Ipv4, Type::Stream, Protocol::Default).unwrap();
        net::connect(&client, &addr).unwrap();
        net::set_recv_timeout(&client, Some(Duration::from_secs(20))).unwrap();
        let accepted = accept.wait(Some(Duration::from_secs(20)));
        note!("and its outcome: {accepted:?}");
        accepted.expect("the accept completes").unwrap();
        let (served, _) = accept.take_accepted().unwrap().unwrap();
        assert_eq!(net::send(&served, b"again", SendFlags::empty()).unwrap(), 5);
        assert_eq!(receive(&client, 5), b"again");

        // Disconnected for reuse with nothing sent, then failed: the
        // socket goes with the error.
        send.disconnect_for_reuse(served).unwrap();
        assert_eq!(receive(&client, 1), b"");
        drop(client);
        let outcome = send.wait(Some(Duration::from_secs(10)));
        note!("a disconnect for reuse: {outcome:?}");
        if outcome.is_none() {
            assert!(send.cancel().is_ok());
            finish(&send).ok();
        }
        let reusable = send.take_reusable().unwrap();
        note!("and the socket: {reusable:?}");
        let unconnected = net::socket(Family::Ipv4, Type::Stream, Protocol::Default).unwrap();
        match send.disconnect_for_reuse(unconnected) {
            Err(error) => {
                note!("a disconnect for reuse of a socket never connected: {error:?}");
                assert!(send.take_reusable().is_none());
            }
            Ok(()) => {
                let outcome = finish(&send);
                note!("a disconnect for reuse of a socket never connected, started: {outcome:?}");
                let reusable = send.take_reusable().unwrap();
                assert_eq!(reusable.is_ok(), outcome.is_ok());
            }
        }
    }

    #[test]
    fn send_file_with_buffers_and_packets() {
        use oscall::AsHandle;
        use oscall::io::windows::Packet;

        let dir = common::tmp_dir("io_windows_send_packets");
        let path = dir.join("data");
        let content: Vec<u8> = (0..20_000u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(&path, &content).unwrap();
        let file = fs::open(path.to_str().unwrap(), &OpenOptions::new().read(true)).unwrap();
        let (client, server) = tcp_pair();
        net::set_recv_timeout(&server, Some(Duration::from_secs(20))).unwrap();
        let port = CompletionPort::new().unwrap();
        port.associate_socket(&client, 7).unwrap();
        let mut send = Operation::new().unwrap();
        let receive = |len: usize| {
            let mut received = vec![0u8; len];
            let mut got = 0;
            while got < len {
                let count = net::recv(&server, &mut received[got..], RecvFlags::empty())
                    .unwrap_or_else(|error| panic!("after {got} of {len} bytes: {error:?}"));
                assert!(count > 0, "the stream ended after {got} of {len} bytes");
                got += count;
            }
            received
        };

        // A head, a part of the file, a tail: one operation.
        send.send_file_with(
            &client,
            Some(file.as_handle()),
            100,
            NonZeroU32::new(1000),
            b"<head>".to_vec(),
            b"</tail>".to_vec(),
        )
        .unwrap();
        let expected = [&b"<head>"[..], &content[100..1100], b"</tail>"].concat();
        assert!(receive(expected.len()) == expected);
        let done = collect(&port, 1);
        assert_eq!(done[0].id(), send.id());
        assert_eq!(done[0].result().unwrap(), expected.len());
        assert_eq!(
            send.take_buffers().unwrap(),
            [b"<head>".to_vec(), b"</tail>".to_vec()]
        );
        assert!(send.take_buffer().is_none());

        // The buffers alone, one of them empty.
        send.send_file_with(&client, None, 0, None, Vec::new(), b"tail only".to_vec())
            .unwrap();
        assert_eq!(receive(9), b"tail only");
        assert_eq!(collect(&port, 1)[0].result().unwrap(), 9);

        // Memory and parts of files, one after the other. The file is
        // open for overlapped operation: with one that is not, whose
        // position the sends above had moved, what came on the three
        // targets of CI was not what was asked for (.NET refuses such a
        // handle for its packets). What it is, is told below.
        let overlapped =
            windows::open(path.to_str().unwrap(), &OpenOptions::new().read(true)).unwrap();
        let packets = vec![
            Packet::memory(b"first ".to_vec()),
            Packet::file(overlapped.as_handle(), 0, NonZeroU32::new(10)),
            Packet::memory(b" then ".to_vec()).end_of_packet(),
            Packet::file(overlapped.as_handle(), 19_990, None),
        ];
        assert!(format!("{packets:?}").contains("Memory"));
        send.send_packets(&client, packets).unwrap();
        let expected = [
            &b"first "[..],
            &content[..10],
            b" then ",
            &content[19_990..],
        ]
        .concat();
        assert!(receive(expected.len()) == expected);
        assert_eq!(collect(&port, 1)[0].result().unwrap(), expected.len());
        assert_eq!(
            send.take_buffers().unwrap(),
            [b"first ".to_vec(), b" then ".to_vec()]
        );

        // The files of packets may be closed once the send is started:
        // the operation sends from duplicates of their handles. Two
        // files, their parts in turn.
        let second_path = dir.join("second");
        let second: Vec<u8> = (0..1000u32).map(|i| (i % 13) as u8 + 100).collect();
        std::fs::write(&second_path, &second).unwrap();
        let first = windows::open(path.to_str().unwrap(), &OpenOptions::new().read(true)).unwrap();
        let other = windows::open(
            second_path.to_str().unwrap(),
            &OpenOptions::new().read(true),
        )
        .unwrap();
        let packets = vec![
            Packet::file(first.as_handle(), 0, NonZeroU32::new(100)),
            Packet::file(first.as_handle(), 100, NonZeroU32::new(100)),
            Packet::file(other.as_handle(), 0, None),
            Packet::memory(b"|".to_vec()),
            Packet::file(first.as_handle(), 19_000, None),
        ];
        send.send_packets(&client, packets).unwrap();
        drop(first);
        drop(other);
        let expected = [&content[..200], &second[..], b"|", &content[19_000..]].concat();
        assert!(receive(expected.len()) == expected);
        assert_eq!(collect(&port, 1)[0].result().unwrap(), expected.len());
        assert_eq!(send.take_buffers().unwrap(), [b"|".to_vec()]);

        // The same parts of a handle that is not open for overlapped
        // operation, whose position is elsewhere: what the system sends
        // is told, and nothing is asserted of it but that it is the
        // count the operation has.
        io::seek(&file, io::SeekFrom::Start(5000)).unwrap();
        let packets = vec![
            Packet::file(file.as_handle(), 0, NonZeroU32::new(10)),
            Packet::file(file.as_handle(), 19_990, None),
        ];
        send.send_packets(&client, packets).unwrap();
        let outcome = send.wait(Some(Duration::from_secs(10)));
        note!("TransmitPackets of a file not open for overlapped operation: {outcome:?}");
        match outcome {
            Some(Ok(count)) => {
                let got = receive(count);
                let asked = [&content[..10], &content[19_990..]].concat();
                let at_position = &content[5000..(5000 + count).min(content.len())];
                note!(
                    "it sent {count} bytes: the parts asked for {}, what is at the position {}",
                    got == asked,
                    got == at_position
                );
            }
            Some(Err(_)) => {}
            None => {
                assert!(send.cancel().is_ok());
                finish(&send).ok();
            }
        }
        collect(&port, 1);

        // Not a socket to send on: it fails, at the start or as the
        // outcome.
        let unconnected = net::socket(Family::Ipv4, Type::Stream, Protocol::Default).unwrap();
        match send.send_packets(&unconnected, vec![Packet::memory(b"x".to_vec())]) {
            Err(error) => {
                note!("TransmitPackets on a socket that is not connected: {error:?}");
                assert!(send.result().is_none());
            }
            Ok(()) => {
                let outcome = finish(&send);
                note!("TransmitPackets on a socket that is not connected, started: {outcome:?}");
                assert!(outcome.is_err());
            }
        }
        assert_empty(&port);

        // Datagrams on a connected socket: each end of a packet ends one.
        // Microsoft's documentation does not say whether a socket of
        // datagrams is taken: what is sent is checked if it is.
        let (receiver, to) = udp();
        let sender = net::socket(Family::Ipv4, Type::Datagram, Protocol::Default).unwrap();
        net::connect(&sender, &to).unwrap();
        let started = send.send_packets(
            &sender,
            vec![
                Packet::memory(b"one ".to_vec()),
                Packet::memory(b"datagram".to_vec()).end_of_packet(),
                Packet::memory(b"another".to_vec()).end_of_packet(),
            ],
        );
        let outcome = started.and_then(|()| finish(&send));
        note!("TransmitPackets on a socket of datagrams: {outcome:?}");
        if outcome.is_err() {
            return;
        }
        assert_eq!(outcome.unwrap(), 19);
        net::set_recv_timeout(&receiver, Some(Duration::from_secs(20))).unwrap();
        let mut buf = [0u8; 64];
        let first = net::recv(&receiver, &mut buf, RecvFlags::empty()).unwrap();
        assert_eq!(&buf[..first], b"one datagram");
        let second = net::recv(&receiver, &mut buf, RecvFlags::empty()).unwrap();
        assert_eq!(&buf[..second], b"another");
    }

    #[test]
    fn completion_modes() {
        let port = CompletionPort::new().unwrap();
        let (read, write) = windows::pipe().unwrap();
        port.associate(&read, 1).unwrap();
        let mut operation = Operation::new().unwrap();
        assert!(!operation.completed_at_start());
        assert!(format!("{:?}", CompletionModes::SKIP_PORT_ON_SUCCESS).contains("SKIP_PORT"));

        // Without the mode, an operation that is over at once has its
        // completion queued all the same.
        assert_eq!(io::write(&write, b"there").unwrap(), 5);
        operation.read(&read, Vec::with_capacity(8), None).unwrap();
        assert!(operation.completed_at_start());
        assert_eq!(operation.result().unwrap().unwrap(), 5);
        assert_eq!(collect(&port, 1)[0].id(), operation.id());

        // With it, such an operation is told by nothing but itself.
        windows::set_completion_modes(&read, CompletionModes::SKIP_PORT_ON_SUCCESS).unwrap();
        assert_eq!(io::write(&write, b"at once").unwrap(), 7);
        operation.read(&read, Vec::with_capacity(8), None).unwrap();
        assert!(operation.completed_at_start());
        assert!(!operation.is_pending());
        assert_eq!(operation.result().unwrap().unwrap(), 7);
        let mut batch = [Completion::EMPTY; 4];
        assert_eq!(port.wait(&mut batch, Some(QUIET)).unwrap(), 0);
        assert_eq!(operation.take_buffer().unwrap(), b"at once");
        // One that has to wait is told by the port, as ever.
        operation.read(&read, Vec::with_capacity(8), None).unwrap();
        assert!(!operation.completed_at_start());
        assert!(operation.is_pending());
        assert_eq!(io::write(&write, b"later").unwrap(), 5);
        let done = collect(&port, 1);
        assert_eq!(done[0].id(), operation.id());
        // It was not complete at the start, whatever it is now.
        assert!(!operation.completed_at_start());
        assert_eq!(operation.take_buffer().unwrap(), b"later");
        // Nothing started: nothing was complete.
        drop(write);
        match operation.read(&read, Vec::with_capacity(8), None) {
            Err(_) => assert!(!operation.completed_at_start()),
            Ok(()) => {
                // The end of the pipe, as the outcome of an operation.
                let at_start = operation.completed_at_start();
                let taken = port.wait(&mut batch, Some(QUIET)).unwrap();
                note!(
                    "the end of a pipe that skips its port: complete at start {at_start}, \
                     {taken} completions"
                );
                assert!(finish(&operation).is_err());
            }
        }
        // The mode is the handle's for good: setting none takes nothing
        // away.
        let (read, write) = windows::pipe().unwrap();
        port.associate(&read, 2).unwrap();
        windows::set_completion_modes(&read, CompletionModes::SKIP_PORT_ON_SUCCESS).unwrap();
        windows::set_completion_modes(&read, CompletionModes::empty()).unwrap();
        assert_eq!(io::write(&write, b"still").unwrap(), 5);
        operation.read(&read, Vec::with_capacity(8), None).unwrap();
        assert!(operation.completed_at_start());
        assert_eq!(port.wait(&mut batch, Some(QUIET)).unwrap(), 0);

        // A handle that is not overlapped has no such modes.
        let (plain, _plain_write) = io::pipe().unwrap();
        let refused = windows::set_completion_modes(&plain, CompletionModes::SKIP_PORT_ON_SUCCESS);
        note!("completion modes of a handle that is not overlapped: {refused:?}");
        assert_eq!(refused.unwrap_err().kind(), ErrorKind::InvalidInput);

        // The synchronous calls on a handle that is not signalled any
        // more: they wait all the same, by looking.
        let (read, write) = windows::pipe().unwrap();
        windows::set_completion_modes(
            &read,
            CompletionModes::SKIP_EVENT_ON_HANDLE | CompletionModes::SKIP_PORT_ON_SUCCESS,
        )
        .unwrap();
        // The time is counted from before the thread exists: it may
        // start reading well into the 100 ms.
        let start = Instant::now();
        std::thread::scope(|scope| {
            let reader = scope.spawn(|| {
                let mut buf = [0u8; 8];
                let count = io::read(&read, &mut buf).unwrap();
                (buf[..count].to_vec(), start.elapsed())
            });
            std::thread::sleep(Duration::from_millis(100));
            assert_eq!(io::write(&write, b"looked").unwrap(), 6);
            let (data, took) = reader.join().unwrap();
            note!("a synchronous read of a handle that is not signalled took {took:?}");
            assert_eq!(data, b"looked");
            assert!(took >= Duration::from_millis(100) && took < Duration::from_secs(5));
        });
        // And an `Operation`, which has its own event, loses nothing.
        operation.read(&read, Vec::with_capacity(8), None).unwrap();
        assert!(operation.is_pending());
        assert_eq!(io::write(&write, b"own").unwrap(), 3);
        assert_eq!(finish(&operation).unwrap(), 3);

        // Sockets: a datagram that waits is received at once.
        let (receiver, to) = udp();
        let (sender, _) = udp();
        port.associate_socket(&receiver, 3).unwrap();
        windows::set_socket_completion_modes(&receiver, CompletionModes::SKIP_PORT_ON_SUCCESS)
            .unwrap();
        assert_eq!(
            net::send_to(&sender, b"datagram", &to, SendFlags::empty()).unwrap(),
            8
        );
        std::thread::sleep(QUIET);
        operation
            .recv_from(&receiver, Vec::with_capacity(64), RecvFlags::empty())
            .unwrap();
        assert!(operation.completed_at_start());
        assert_eq!(operation.result().unwrap().unwrap(), 8);
        assert_eq!(port.wait(&mut batch, Some(QUIET)).unwrap(), 0);
        // One that is cut short is a warning to the system, not a
        // success: what the port is told of it.
        assert_eq!(
            net::send_to(&sender, b"datagram", &to, SendFlags::empty()).unwrap(),
            8
        );
        std::thread::sleep(QUIET);
        operation
            .recv_from(&receiver, Vec::with_capacity(4), RecvFlags::empty())
            .unwrap();
        let at_start = operation.completed_at_start();
        let outcome = operation.result();
        let taken = port.wait(&mut batch, Some(QUIET)).unwrap();
        note!(
            "a datagram cut short on a socket that skips its port: complete at start \
             {at_start}, outcome {outcome:?}, {taken} completions"
        );
        assert_eq!(finish(&operation).unwrap(), 4);
    }

    /// A name for a pipe that no other test, and no other run, has.
    fn pipe_name(what: &str) -> String {
        static COUNT: AtomicU32 = AtomicU32::new(0);
        format!(
            r"\\.\pipe\oscall-test-{}-{}-{what}",
            std::process::id(),
            COUNT.fetch_add(1, Ordering::Relaxed)
        )
    }

    #[test]
    fn named_pipes() {
        let name = pipe_name("stream");
        let name = name.as_str();
        let both = PipeOptions::new().read(true).write(true);
        assert_eq!(PipeOptions::default(), PipeOptions::new());
        let port = CompletionPort::new().unwrap();

        // Neither end can do nothing; and there is no pipe yet.
        for options in [PipeOptions::new(), PipeOptions::new().message(true)] {
            assert_eq!(
                pipe_server(name, &options).unwrap_err().kind(),
                ErrorKind::InvalidInput
            );
            assert_eq!(
                pipe_client(name, &options).unwrap_err().kind(),
                ErrorKind::InvalidInput
            );
        }
        assert_eq!(
            pipe_client(name, &both).unwrap_err().kind(),
            ErrorKind::NotFound
        );
        assert_eq!(
            wait_pipe(name, Some(Duration::ZERO)).unwrap_err().kind(),
            ErrorKind::NotFound
        );

        let server = pipe_server(name, &both.first_instance(true).instances(2)).unwrap();
        assert!(!io::is_inheritable(&server).unwrap());
        port.associate(&server, 1).unwrap();
        // The first of its name is the first once.
        let err = pipe_server(name, &both.first_instance(true).instances(2)).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::PermissionDenied, "{err:?}");

        // Waiting for a client: in flight until one opens the pipe.
        let mut connect = Operation::new().unwrap();
        assert!(connect.connect_pipe(&server).unwrap());
        assert!(connect.is_pending());
        assert_empty(&port);
        assert!(wait_pipe(name, Some(LONG)).unwrap());
        let client = pipe_client(name, &both).unwrap();
        assert!(!io::is_inheritable(&client).unwrap());
        let done = collect(&port, 1);
        assert_eq!(done[0].id(), connect.id());
        assert_eq!(done[0].key(), 1);
        assert_eq!(done[0].result().unwrap(), 0);
        assert_eq!(connect.result().unwrap().unwrap(), 0);

        // Both ways, by operations and by the synchronous calls.
        let mut operation = Operation::new().unwrap();
        operation
            .read(&server, Vec::with_capacity(16), None)
            .unwrap();
        assert!(operation.is_pending());
        assert_eq!(io::write(&client, b"to the server").unwrap(), 13);
        assert_eq!(collect(&port, 1)[0].result().unwrap(), 13);
        assert_eq!(operation.take_buffer().unwrap(), b"to the server");
        operation
            .write(&server, b"to the client".to_vec(), None)
            .unwrap();
        collect(&port, 1);
        let mut buf = [0u8; 32];
        assert_eq!(io::read(&client, &mut buf).unwrap(), 13);
        assert_eq!(&buf[..13], b"to the client");

        // The instance has its client: no other gets in, and waiting for
        // an instance that waits times out.
        let err = pipe_client(name, &both).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ResourceBusy, "{err:?}");
        let start = Instant::now();
        assert!(!wait_pipe(name, Some(Duration::from_millis(60))).unwrap());
        // Whole: the system's own wait gives up early, and is made again.
        assert!(start.elapsed() >= Duration::from_millis(60));
        // Nor is the instance waited on again while it has one.
        let again = connect.connect_pipe(&server);
        note!("waiting for a client on an instance that has one: {again:?}");
        assert!(!again.unwrap());
        assert!(connect.result().is_none());
        assert!(!connect.is_pending());
        assert_empty(&port);

        // Disconnected, the client finds the pipe broken, and the
        // instance waits for the next.
        disconnect_pipe(&server).unwrap();
        let err = io::write(&client, b"too late").unwrap_err();
        note!("writing to a pipe the server disconnected: {err:?}");
        drop(client);
        assert!(connect.connect_pipe(&server).unwrap());
        assert!(connect.is_pending());
        // A client that comes and goes before it is seen.
        drop(pipe_client(name, &both).unwrap());
        assert_eq!(collect(&port, 1)[0].result().unwrap(), 0);
        let gone = connect.connect_pipe(&server);
        note!("waiting for a client on an instance whose client has gone: {gone:?}");
        assert_eq!(gone.unwrap_err().kind(), ErrorKind::BrokenPipe);
        assert!(connect.result().is_none());
        disconnect_pipe(&server).unwrap();

        // Disconnected, an instance takes no client until it waits for
        // one again: only a new instance has a client before that.
        let err = pipe_client(name, &both).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ResourceBusy, "{err:?}");
        assert_empty(&port);

        // A wait that is cancelled, and one that is dropped.
        assert!(connect.connect_pipe(&server).unwrap());
        assert!(connect.cancel().unwrap());
        let done = collect(&port, 1);
        assert_eq!(done[0].result().unwrap_err().kind(), ErrorKind::Canceled);
        let mut dropped = Operation::new().unwrap();
        assert!(dropped.connect_pipe(&server).unwrap());
        let start = Instant::now();
        drop(dropped);
        assert!(start.elapsed() < Duration::from_secs(4));
        collect(&port, 1);
        // The instance still takes a client.
        assert!(connect.connect_pipe(&server).unwrap());
        let client = pipe_client(name, &both).unwrap();
        assert_eq!(collect(&port, 1)[0].result().unwrap(), 0);

        // A second instance, for a second client at the same time; and no
        // third.
        let second = pipe_server(name, &both.instances(2)).unwrap();
        let err = pipe_server(name, &both.instances(2)).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ResourceBusy, "{err:?}");
        // A client that is there before the server waits for it.
        let other = pipe_client(name, &both).unwrap();
        assert!(!connect.connect_pipe(&second).unwrap());
        assert!(!connect.is_pending());
        assert!(connect.result().is_none());
        assert_empty(&port);
        assert_eq!(io::write(&other, b"second").unwrap(), 6);
        assert_eq!(io::write(&client, b"first").unwrap(), 5);
        assert_eq!(io::read(&second, &mut buf).unwrap(), 6);
        assert_eq!(io::read(&server, &mut buf).unwrap(), 5);
        // The end of a client is the end of the stream.
        drop(other);
        assert_eq!(io::read(&second, &mut buf).unwrap(), 0);
        // What is not a pipe does not wait for a client.
        let dir = common::tmp_dir("io_windows_named_pipes");
        let file = windows::open(
            dir.join("file").to_str().unwrap(),
            &OpenOptions::new().write(true).create_new(true),
        )
        .unwrap();
        assert!(connect.connect_pipe(&file).is_err());
        assert!(disconnect_pipe(&file).is_err());
    }

    #[test]
    fn named_pipes_with_security() {
        use oscall::io::windows::{SecurityDescriptor, pipe_server_with_security};

        let both = PipeOptions::new().read(true).write(true);
        let first = both.first_instance(true);

        // Text that is no descriptor, and text with a NUL.
        let err = SecurityDescriptor::from_sddl("D:(this is not SDDL").unwrap_err();
        note!("SDDL that is not: {err:?}");
        assert_eq!(
            SecurityDescriptor::from_sddl("D:\0").unwrap_err().kind(),
            ErrorKind::InvalidInput
        );

        // Everyone denied everything: the creator too.
        let deny = SecurityDescriptor::from_sddl("D:P(D;;GA;;;WD)").unwrap();
        assert!(format!("{deny:?}").starts_with("SecurityDescriptor"));
        let name = pipe_name("denied");
        let server = pipe_server_with_security(name.as_str(), &first, &deny).unwrap();
        assert!(!io::is_inheritable(&server).unwrap());
        let err = pipe_client(name.as_str(), &both).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::PermissionDenied, "{err:?}");
        // A second instance is a right the list denies as well.
        let err = pipe_server(name.as_str(), &both).unwrap_err();
        note!("a second instance of a pipe that denies everything: {err:?}");
        assert_eq!(err.kind(), ErrorKind::PermissionDenied, "{err:?}");
        drop(server);

        // Everyone allowed everything, the descriptor used twice and sent
        // to another thread.
        let allow = SecurityDescriptor::from_sddl("D:P(A;;GA;;;WD)").unwrap();
        let allow = std::thread::spawn(move || allow).join().unwrap();
        for what in ["allowed", "allowed again"] {
            let name = pipe_name(what);
            let server = pipe_server_with_security(name.as_str(), &first, &allow).unwrap();
            let client = pipe_client(name.as_str(), &both).unwrap();
            assert_eq!(io::write(&client, b"in").unwrap(), 2);
            let mut buf = [0u8; 4];
            assert_eq!(io::read(&server, &mut buf).unwrap(), 2);
        }
    }

    #[test]
    fn access_lists_built() {
        use oscall::io::windows::{
            AccessEntry, AccessRights, SecurityDescriptor, Sid, pipe_server_with_security,
        };

        // SIDs, written and read.
        assert_eq!(Sid::everyone().to_string(), "S-1-1-0");
        assert_eq!(Sid::local_system().to_string(), "S-1-5-18");
        assert_eq!(Sid::administrators().to_string(), "S-1-5-32-544");
        assert_eq!(Sid::users().to_string(), "S-1-5-32-545");
        assert_eq!(Sid::authenticated_users().to_string(), "S-1-5-11");
        assert_eq!(Sid::interactive().to_string(), "S-1-5-4");
        assert_eq!(
            Sid::administrators().as_bytes(),
            [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0]
        );
        let text = "S-1-5-21-1004336348-1177238915-682003330-512";
        let parsed: Sid = text.parse().unwrap();
        assert_eq!(parsed.to_string(), text);
        assert_eq!(format!("{parsed:?}"), format!("Sid({text})"));
        assert_eq!(Sid::parse("S-1-5-32-544").unwrap(), Sid::administrators());
        let hex = Sid::parse("S-1-0x123456789ABC-7").unwrap();
        assert_eq!(hex.to_string(), "S-1-0x123456789ABC-7");
        assert_eq!(Sid::parse("S-1-5").unwrap().as_bytes().len(), 8);
        for bad in [
            "",
            "BA",
            "S-2-5-18",
            "S-1-",
            "S-1-5-",
            "S-1-5--1",
            "S-1-5-+1",
            "S-1-5-4294967296",
            "S-1-0x12-1",
            "S-1-5-1-2-3-4-5-6-7-8-9-10-11-12-13-14-15-16",
        ] {
            let err = Sid::parse(bad).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput, "{bad:?}");
        }
        let me = Sid::current_user().unwrap();
        note!("the user of the tests: {me}");
        assert!(me.to_string().starts_with("S-1-5-"), "{me}");
        assert_eq!(Sid::parse(&me.to_string()).unwrap(), me);

        let rights = AccessRights::GENERIC_READ | AccessRights::GENERIC_WRITE;
        assert_eq!(rights.mask(), 0xC000_0000);
        assert_eq!(AccessRights::from_mask(0x1f01ff).mask(), 0x1f01ff);

        let both = PipeOptions::new().read(true).write(true);
        let first = both.first_instance(true);

        // Everyone denied everything, and allowed it after: the denial
        // comes first, and decides.
        let deny = SecurityDescriptor::from_entries(&[
            AccessEntry::allow(Sid::everyone(), AccessRights::GENERIC_ALL),
            AccessEntry::deny(Sid::everyone(), AccessRights::GENERIC_ALL),
        ])
        .unwrap();
        let name = pipe_name("built denied");
        let server = pipe_server_with_security(name.as_str(), &first, &deny).unwrap();
        let err = pipe_client(name.as_str(), &both).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::PermissionDenied, "{err:?}");
        drop(server);

        // No entry at all allows nothing.
        let nothing = SecurityDescriptor::from_entries(&[]).unwrap();
        let name = pipe_name("built empty");
        let server = pipe_server_with_security(name.as_str(), &first, &nothing).unwrap();
        let err = pipe_client(name.as_str(), &both).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::PermissionDenied, "{err:?}");
        drop(server);

        // This user allowed reading and writing; denied to another SID
        // that is not the user's.
        let mine = SecurityDescriptor::from_entries(&[
            AccessEntry::allow(me, rights),
            AccessEntry::deny(Sid::parse("S-1-5-21-1-2-3-4242").unwrap(), rights),
        ])
        .unwrap();
        let name = pipe_name("built mine");
        let server = pipe_server_with_security(name.as_str(), &first, &mine).unwrap();
        let client = pipe_client(name.as_str(), &both).unwrap();
        assert_eq!(io::write(&client, b"mine").unwrap(), 4);
        let mut buf = [0u8; 8];
        assert_eq!(io::read(&server, &mut buf).unwrap(), 4);
        drop((client, server));

        // Reading alone: a client that asks to write is refused.
        let read_only = SecurityDescriptor::from_entries(&[
            AccessEntry::allow(Sid::everyone(), AccessRights::GENERIC_READ),
            AccessEntry::allow(Sid::local_system(), AccessRights::GENERIC_ALL),
        ])
        .unwrap();
        let name = pipe_name("built read only");
        let out = PipeOptions::new().write(true).first_instance(true);
        let server = pipe_server_with_security(name.as_str(), &out, &read_only).unwrap();
        let err = pipe_client(name.as_str(), &both).unwrap_err();
        note!("a client that asks to write a pipe that lets it read: {err:?}");
        assert_eq!(err.kind(), ErrorKind::PermissionDenied, "{err:?}");
        let reader = pipe_client(name.as_str(), &PipeOptions::new().read(true));
        note!("and one that asks to read: {reader:?}");
        drop(server);
    }

    #[test]
    fn named_pipes_and_their_clients() {
        use oscall::io::windows::{
            impersonate_pipe_client, pipe_client_process_id, pipe_client_session_id,
            pipe_server_process_id, pipe_server_session_id,
        };

        /// Opens a file that exists, as the thread is.
        fn open_a_file() -> std::io::Result<std::fs::File> {
            std::fs::File::open(std::env::current_exe().unwrap())
        }
        const ERROR_BAD_IMPERSONATION_LEVEL: i32 = 1346;
        const ERROR_CANNOT_IMPERSONATE: i32 = 1368;

        let both = PipeOptions::new().read(true).write(true);
        let name = pipe_name("clients");
        let server = pipe_server(name.as_str(), &both.first_instance(true)).unwrap();
        let client = pipe_client(name.as_str(), &both).unwrap();

        // Both ends are this process.
        let me = std::process::id();
        assert_eq!(pipe_client_process_id(&server).unwrap(), me);
        assert_eq!(pipe_server_process_id(&client).unwrap(), me);
        assert_eq!(
            pipe_client_session_id(&server).unwrap(),
            pipe_server_session_id(&client).unwrap()
        );

        // Nothing read yet: nobody to act as, by Microsoft's
        // documentation.
        match impersonate_pipe_client(&server) {
            Err(error) => {
                note!("acting as a client before reading: {error:?}");
                assert_eq!(error.raw_os_error(), ERROR_CANNOT_IMPERSONATE);
            }
            Ok(impersonation) => {
                note!("acting as a client before reading: allowed");
                impersonation.revert().unwrap();
            }
        }

        // A client that lets itself be identified, and no more: the
        // thread acts as it, and may open nothing.
        assert_eq!(io::write(&client, b"who").unwrap(), 3);
        let mut buf = [0u8; 8];
        assert_eq!(io::read(&server, &mut buf).unwrap(), 3);
        let impersonation = impersonate_pipe_client(&server).unwrap();
        assert!(format!("{impersonation:?}").starts_with("Impersonation"));
        let err = open_a_file().unwrap_err();
        drop(impersonation);
        assert_eq!(
            err.raw_os_error(),
            Some(ERROR_BAD_IMPERSONATION_LEVEL),
            "{err:?}"
        );
        // Itself again.
        open_a_file().unwrap();
        drop((server, client));

        // A client that lets the server act as it: the same user, which
        // may then open what it may.
        let name = pipe_name("impersonated");
        let server = pipe_server(name.as_str(), &both.first_instance(true)).unwrap();
        let client = pipe_client(name.as_str(), &both.impersonation(true)).unwrap();
        assert_eq!(io::write(&client, b"me").unwrap(), 2);
        assert_eq!(io::read(&server, &mut buf).unwrap(), 2);
        let impersonation = impersonate_pipe_client(&server).unwrap();
        let opened = open_a_file();
        impersonation.revert().unwrap();
        opened.unwrap();
        open_a_file().unwrap();
    }

    #[test]
    fn named_pipes_of_messages() {
        let name = pipe_name("messages");
        let name = name.as_str();
        let port = CompletionPort::new().unwrap();
        let options = PipeOptions::new().read(true).write(true).message(true);
        let server = pipe_server(name, &options.first_instance(true)).unwrap();
        port.associate(&server, 1).unwrap();
        let client = pipe_client(name, &options).unwrap();
        let mut operation = Operation::new().unwrap();
        assert!(!operation.connect_pipe(&server).unwrap());

        // Each write is a message, and a read takes one, however large
        // its buffer.
        assert_eq!(io::write(&client, b"hello").unwrap(), 5);
        assert_eq!(io::write(&client, b"world!").unwrap(), 6);
        for expected in [&b"hello"[..], b"world!"] {
            operation
                .read(&server, Vec::with_capacity(64), None)
                .unwrap();
            assert_eq!(collect(&port, 1)[0].result().unwrap(), expected.len());
            assert_eq!(operation.take_buffer().unwrap(), expected);
        }
        // A buffer shorter than the message takes its start, and the
        // next read the rest.
        assert_eq!(io::write(&client, b"in two parts").unwrap(), 12);
        operation
            .read(&server, Vec::with_capacity(6), None)
            .unwrap();
        let done = collect(&port, 1);
        note!(
            "the start of a message completes with the status {:#x}, complete at start: {}",
            done[0].status(),
            operation.completed_at_start()
        );
        let capacity = done[0].result().unwrap();
        let start = operation.take_buffer().unwrap();
        assert_eq!(start.len(), capacity);
        assert!((6..12).contains(&capacity));
        operation
            .read(&server, Vec::with_capacity(64), None)
            .unwrap();
        collect(&port, 1);
        let rest = operation.take_buffer().unwrap();
        assert_eq!([start, rest].concat(), b"in two parts");
        // The other way: the client reads whole messages too.
        operation.write(&server, b"reply".to_vec(), None).unwrap();
        collect(&port, 1);
        operation.write(&server, b"again".to_vec(), None).unwrap();
        collect(&port, 1);
        let mut buf = [0u8; 64];
        assert_eq!(io::read(&client, &mut buf).unwrap(), 5);
        assert_eq!(&buf[..5], b"reply");
        assert_eq!(io::read(&client, &mut buf).unwrap(), 5);
        assert_eq!(&buf[..5], b"again");

        // The start of a message that is there, on a handle that skips
        // its port for what completes at once: a warning to the system.
        windows::set_completion_modes(&server, CompletionModes::SKIP_PORT_ON_SUCCESS).unwrap();
        assert_eq!(io::write(&client, b"a warning").unwrap(), 9);
        operation
            .read(&server, Vec::with_capacity(4), None)
            .unwrap();
        let at_start = operation.completed_at_start();
        let outcome = operation.result();
        let mut batch = [Completion::EMPTY; 4];
        let taken = port.wait(&mut batch, Some(QUIET)).unwrap();
        note!(
            "the start of a message on a pipe that skips its port: complete at start \
             {at_start}, outcome {outcome:?}, {taken} completions"
        );
        finish(&operation).unwrap();

        // One way only: a server that reads, a client that writes; and a
        // pipe of bytes is not opened for messages.
        let name = pipe_name("inbound");
        let name = name.as_str();
        let server = pipe_server(name, &PipeOptions::new().read(true)).unwrap();
        let client = pipe_client(name, &PipeOptions::new().write(true)).unwrap();
        assert_eq!(io::write(&client, b"one way").unwrap(), 7);
        assert_eq!(io::read(&server, &mut buf).unwrap(), 7);
        assert!(io::write(&server, b"no").is_err());
        drop(client);
        disconnect_pipe(&server).unwrap();
        let err = pipe_client(name, &PipeOptions::new().read(true)).unwrap_err();
        note!("a pipe the server reads, opened to read: {err:?}");
        let name = pipe_name("outbound");
        let name = name.as_str();
        let server = pipe_server(name, &PipeOptions::new().write(true)).unwrap();
        let err = pipe_client(name, &PipeOptions::new().read(true).message(true)).unwrap_err();
        note!("a pipe of bytes opened to read messages: {err:?}");
        assert_eq!(err.kind(), ErrorKind::InvalidInput, "{err:?}");
        disconnect_pipe(&server).unwrap();
        assert!(operation.connect_pipe(&server).unwrap());
        let client = pipe_client(name, &PipeOptions::new().read(true)).unwrap();
        assert_eq!(finish(&operation).unwrap(), 0);
        assert_eq!(io::write(&server, b"out").unwrap(), 3);
        assert_eq!(io::read(&client, &mut buf).unwrap(), 3);
    }

    /// The changes of an operation, as text.
    fn changes(operation: &Operation) -> Vec<(ChangeKind, String)> {
        operation
            .changes()
            .expect("the watch is complete")
            .map(|change| {
                assert_eq!(
                    String::from_utf16(change.name_wide()).unwrap().as_bytes(),
                    change.name()
                );
                (change.kind(), String::from_utf8(change.name()).unwrap())
            })
            .collect()
    }

    #[test]
    fn watch() {
        let dir = common::tmp_dir("io_windows_watch");
        let path = dir.to_str().unwrap();
        let directory =
            windows::open(path, &OpenOptions::new().read(true).directory(true)).unwrap();
        let port = CompletionPort::new().unwrap();
        port.associate(&directory, 1).unwrap();
        let names = Watch::FILE_NAMES | Watch::DIR_NAMES;
        let mut operation = Operation::new().unwrap();
        assert!(operation.changes().is_none());

        // Nothing changes: the watch is in flight.
        operation.watch(&directory, 4096, names, false).unwrap();
        assert!(operation.is_pending());
        assert!(operation.changes().is_none());
        assert_empty(&port);
        std::fs::write(dir.join("created.txt"), b"x").unwrap();
        let done = collect(&port, 1);
        assert_eq!(done[0].id(), operation.id());
        assert!(done[0].result().unwrap() > 0);
        let told = changes(&operation);
        assert_eq!(told, [(ChangeKind::Added, "created.txt".to_owned())]);
        assert!(format!("{:?}", operation.changes().unwrap().next().unwrap()).contains("created"));
        assert!(operation.take_buffer().is_none());

        // What happens between two watches is told by the second.
        std::fs::rename(dir.join("created.txt"), dir.join("renamed.txt")).unwrap();
        std::fs::create_dir(dir.join("below")).unwrap();
        std::fs::remove_file(dir.join("renamed.txt")).unwrap();
        // Not watched: the directory below, and what is written.
        std::fs::write(dir.join("below").join("deep.txt"), b"x").unwrap();
        operation.watch(&directory, 4096, names, false).unwrap();
        note!(
            "a watch with changes waiting: complete at start: {}",
            operation.completed_at_start()
        );
        collect(&port, 1);
        let told = changes(&operation);
        assert_eq!(
            told,
            [
                (ChangeKind::RenamedFrom, "created.txt".to_owned()),
                (ChangeKind::RenamedTo, "renamed.txt".to_owned()),
                (ChangeKind::Added, "below".to_owned()),
                (ChangeKind::Removed, "renamed.txt".to_owned()),
            ]
        );

        // More than the buffer holds: the changes are lost, and the watch
        // says so with a count of zero.
        for i in 0..200 {
            std::fs::write(dir.join(format!("a file with a long enough name {i}")), b"").unwrap();
        }
        operation.watch(&directory, 4096, names, false).unwrap();
        let lost = collect(&port, 1)[0].result();
        note!("a watch that more happened to than its buffer holds: {lost:?}");
        assert_eq!(lost.unwrap(), 0);
        assert_eq!(operation.changes().unwrap().count(), 0);

        // Cancelled, and dropped in flight.
        operation.watch(&directory, 4096, names, false).unwrap();
        assert!(operation.is_pending());
        assert!(operation.cancel().unwrap());
        assert_eq!(
            collect(&port, 1)[0].result().unwrap_err().kind(),
            ErrorKind::Canceled
        );
        assert!(operation.changes().is_none());
        for _ in 0..20 {
            let mut dropped = Operation::new().unwrap();
            dropped.watch(&directory, 4096, names, false).unwrap();
            let start = Instant::now();
            drop(dropped);
            assert!(start.elapsed() < Duration::from_secs(4));
            collect(&port, 1);
        }

        // The directories below, and what is written to a file, with a
        // handle of its own: the first watch of a handle says what all of
        // them are told.
        let tree = windows::open(path, &OpenOptions::new().read(true).directory(true)).unwrap();
        let everything = names | Watch::SIZE | Watch::LAST_WRITE | Watch::ATTRIBUTES;
        operation.watch(&tree, 1 << 16, everything, true).unwrap();
        assert!(operation.is_pending());
        std::fs::write(dir.join("below").join("deeper.txt"), b"some data").unwrap();
        let mut told = Vec::new();
        let deadline = Instant::now() + LONG;
        while !told.contains(&(ChangeKind::Modified, r"below\deeper.txt".to_owned())) {
            assert!(finish(&operation).unwrap() > 0);
            told.extend(changes(&operation));
            assert!(Instant::now() < deadline, "{told:?}");
            operation.watch(&tree, 1 << 16, everything, true).unwrap();
        }
        note!("a file written in a directory below: {told:?}");
        assert!(told.contains(&(ChangeKind::Added, r"below\deeper.txt".to_owned())));
        drop(operation);

        // What is not a directory is not watched.
        let mut operation = Operation::new().unwrap();
        let file = windows::open(
            dir.join("file").to_str().unwrap(),
            &OpenOptions::new().read(true).write(true).create(true),
        )
        .unwrap();
        let err = operation.watch(&file, 4096, names, false).unwrap_err();
        note!("a watch of a file: {err:?}");
        assert!(operation.result().is_none());
        // Nor is nothing watched for.
        let err = operation.watch(&tree, 4096, Watch::empty(), false);
        note!("a watch for nothing: {err:?}");
        assert!(err.is_err());
    }

    #[test]
    fn watch_extended() {
        let dir = common::tmp_dir("io_windows_watch_extended");
        let path = dir.to_str().unwrap();
        let directory =
            windows::open(path, &OpenOptions::new().read(true).directory(true)).unwrap();
        let port = CompletionPort::new().unwrap();
        port.associate(&directory, 1).unwrap();
        let filter = Watch::FILE_NAMES | Watch::SIZE | Watch::LAST_WRITE;
        let mut operation = Operation::new().unwrap();
        assert!(operation.extended_changes().is_none());

        match operation.watch_extended(&directory, 8192, filter, false) {
            Ok(()) => {}
            Err(error) => {
                // Windows 10 before 1709, or a file system that is not
                // NTFS: what the documentation says, not a failure here.
                note!("no extended records of changes here: {error:?}");
                assert!(
                    error.kind() == ErrorKind::Unsupported || error.raw_os_error() == 1,
                    "{error:?}"
                );
                return;
            }
        }
        std::fs::write(dir.join("extended.txt"), b"twelve bytes").unwrap();
        let outcome = finish(&operation);
        collect(&port, 1);
        if let Err(error) = &outcome {
            note!("an extended watch failed: {error:?}");
            assert_eq!(error.raw_os_error(), 1, "{error:?}");
            return;
        }
        assert!(outcome.unwrap() > 0);
        // Not the records of the other kind.
        assert!(operation.changes().is_none());
        let changes: Vec<_> = operation.extended_changes().unwrap().collect();
        note!("extended changes: {changes:?}");
        let added = changes
            .iter()
            .find(|change| change.kind() == ChangeKind::Added)
            .expect("the file is told as added");
        assert_eq!(added.name(), b"extended.txt");
        assert_eq!(
            String::from_utf16(added.name_wide()).unwrap(),
            "extended.txt"
        );
        assert_ne!(added.file_id(), 0);
        assert_ne!(added.parent_id(), 0);
        assert_ne!(added.parent_id(), added.file_id());
        // A file, which is no reparse point; created within the last hour.
        assert_eq!(added.attributes() & 0x10, 0);
        assert!(added.reparse_tag().is_none());
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let created = added.created().expect("a time of creation");
        assert!((created.secs - now).abs() < 3600, "{created:?}");
        note!(
            "added: size {}, allocated {}, modified {:?}, changed {:?}, accessed {:?}",
            added.size(),
            added.allocated_size(),
            added.modified(),
            added.changed(),
            added.accessed()
        );

        // The identifier of a file is the same once renamed; what changed
        // since the last watch is told by the next.
        let id = added.file_id();
        std::fs::rename(dir.join("extended.txt"), dir.join("renamed.txt")).unwrap();
        operation
            .watch_extended(&directory, 8192, filter, false)
            .unwrap();
        finish(&operation).unwrap();
        collect(&port, 1);
        let changes: Vec<_> = operation.extended_changes().unwrap().collect();
        note!("extended changes of a rename: {changes:?}");
        let to = changes
            .iter()
            .find(|change| change.kind() == ChangeKind::RenamedTo)
            .expect("the new name is told");
        assert_eq!(to.name(), b"renamed.txt");
        assert_eq!(to.file_id(), id);
        assert_eq!(to.size(), 12);

        // Cancelled.
        operation
            .watch_extended(&directory, 8192, filter, false)
            .unwrap();
        assert!(operation.cancel().unwrap());
        assert_eq!(finish(&operation).unwrap_err().kind(), ErrorKind::Canceled);
        assert!(operation.extended_changes().is_none());
        collect(&port, 1);
    }

    #[test]
    fn watch_full() {
        let dir = common::tmp_dir("io_windows_watch_full");
        let path = dir.to_str().unwrap();
        let directory =
            windows::open(path, &OpenOptions::new().read(true).directory(true)).unwrap();
        let port = CompletionPort::new().unwrap();
        port.associate(&directory, 1).unwrap();
        let filter = Watch::FILE_NAMES | Watch::SIZE;
        let mut operation = Operation::new().unwrap();
        assert!(!operation.has_full_records());

        // Full records where the system has them (Windows 11 version
        // 22H2 and later), extended ones elsewhere.
        if let Err(error) = operation.watch_full(&directory, 8192, filter, false) {
            note!("no extended records of changes here: {error:?}");
            assert!(
                error.kind() == ErrorKind::Unsupported || error.raw_os_error() == 1,
                "{error:?}"
            );
            return;
        }
        let full = operation.has_full_records();
        note!("full records of changes: {full}");
        std::fs::write(dir.join("full.txt"), b"seven b").unwrap();
        let outcome = finish(&operation);
        collect(&port, 1);
        if let Err(error) = &outcome {
            note!("a full watch failed: {error:?}");
            assert_eq!(error.raw_os_error(), 1, "{error:?}");
            return;
        }
        assert!(operation.changes().is_none());
        assert_eq!(operation.has_full_records(), full);
        let changes: Vec<_> = operation.extended_changes().unwrap().collect();
        note!("full changes: {changes:?}");
        let added = changes
            .iter()
            .find(|change| change.kind() == ChangeKind::Added)
            .expect("the file is told as added");
        assert_eq!(added.name(), b"full.txt");
        let id = added.file_id();
        assert_ne!(id, 0);
        match added.name_flags() {
            None => assert!(!full),
            Some(flags) => {
                assert!(full);
                note!("the flags of the name of a new file: {flags:#x}");
            }
        }

        // The next watch is told of what happened in between, in the
        // same form.
        std::fs::rename(dir.join("full.txt"), dir.join("FULL RENAMED.TXT")).unwrap();
        operation
            .watch_full(&directory, 8192, filter, false)
            .unwrap();
        assert_eq!(operation.has_full_records(), full);
        finish(&operation).unwrap();
        collect(&port, 1);
        let changes: Vec<_> = operation.extended_changes().unwrap().collect();
        note!("full changes of a rename: {changes:?}");
        let to = changes
            .iter()
            .find(|change| change.kind() == ChangeKind::RenamedTo)
            .expect("the new name is told");
        assert_eq!(to.file_id(), id);
        assert_eq!(to.size(), 7);
        assert_eq!(to.name_flags().is_some(), full);

        // Another kind of operation has no full records.
        operation
            .watch_full(&directory, 8192, filter, false)
            .unwrap();
        assert!(operation.cancel().unwrap());
        assert_eq!(finish(&operation).unwrap_err().kind(), ErrorKind::Canceled);
        assert!(operation.extended_changes().is_none());
        collect(&port, 1);
        let (pipe_read, pipe_write) = windows::pipe().unwrap();
        operation.write(&pipe_write, b"x".to_vec(), None).unwrap();
        finish(&operation).unwrap();
        assert!(!operation.has_full_records());
        drop((pipe_read, pipe_write));
    }

    #[test]
    fn registered_io() {
        use oscall::io::windows::rio::{self, CompletionKind, RegisteredSocket};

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
        net::listen(&listener, 1).unwrap();
        let client = rio::socket(Family::Ipv4, Type::Stream, Protocol::Default).unwrap();
        net::connect(&client, &net::local_addr(&listener).unwrap()).unwrap();
        let (server, _) = net::accept(&listener).unwrap();
        net::set_recv_timeout(&server, Some(Duration::from_secs(20))).unwrap();

        // Nothing to make, and a socket that was not made for it.
        let plain = net::socket(Family::Ipv4, Type::Stream, Protocol::Default).unwrap();
        let plain = RegisteredSocket::new(plain, 4, 64);
        note!("registered I/O on a socket that was not made for it: {plain:?}");
        drop(plain);
        let unused = rio::socket(Family::Ipv4, Type::Stream, Protocol::Default).unwrap();
        assert_eq!(
            RegisteredSocket::new(unused, 0, 64).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );

        let mut rio = RegisteredSocket::new(client, 4, 64).unwrap();
        assert_eq!((rio.slots(), rio.slot_size(), rio.in_flight()), (4, 64, 0));
        assert!(format!("{rio:?}").contains("RegisteredSocket"));
        assert_eq!(
            net::peer_addr(&rio).unwrap(),
            net::local_addr(&listener).unwrap()
        );
        assert_eq!(rio.slot(0).unwrap(), &[0u8; 64][..]);
        assert!(rio.slot(4).is_none());
        let mut nothing = [];
        assert_eq!(
            rio.complete(&mut nothing, None).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
        let mut batch = [rio::Completion::EMPTY; 4];
        // Nothing in flight: nothing to wait for.
        assert_eq!(rio.complete(&mut batch, None).unwrap(), 0);

        // A send from a slot.
        rio.slot_mut(0).unwrap()[..15].copy_from_slice(b"registered sent");
        rio.send(0, 15).unwrap();
        let done = complete(&mut rio, 1);
        assert_eq!(done[0].slot(), 0);
        assert_eq!(done[0].kind(), CompletionKind::Send);
        assert_eq!(done[0].result().unwrap(), 15);
        let mut buf = [0u8; 64];
        let mut got = 0;
        while got < 15 {
            got += net::recv(&server, &mut buf[got..], RecvFlags::empty()).unwrap();
        }
        assert_eq!(&buf[..15], b"registered sent");

        // A receive into a slot, which is the system's while in flight.
        rio.recv(1).unwrap();
        assert_eq!(rio.in_flight(), 1);
        assert!(!rio.is_free(1));
        assert!(rio.slot(1).is_none() && rio.slot_mut(1).is_none());
        assert_eq!(rio.recv(1).unwrap_err().kind(), ErrorKind::ResourceBusy);
        assert_eq!(rio.send(1, 1).unwrap_err().kind(), ErrorKind::ResourceBusy);
        assert_eq!(rio.recv(4).unwrap_err().kind(), ErrorKind::InvalidInput);
        assert_eq!(rio.send(2, 65).unwrap_err().kind(), ErrorKind::InvalidInput);
        assert_eq!(rio.complete(&mut batch, Some(Duration::ZERO)).unwrap(), 0);
        assert_eq!(
            net::send(&server, b"received", SendFlags::empty()).unwrap(),
            8
        );
        let done = complete(&mut rio, 1);
        assert_eq!(done[0].slot(), 1);
        assert_eq!(done[0].kind(), CompletionKind::Receive);
        let count = done[0].result().unwrap();
        assert!((1..=8).contains(&count), "{count}");
        assert!(b"received".starts_with(&rio.slot(1).unwrap()[..count]));
        assert_eq!(rio.in_flight(), 0);

        // Several at once, each slot its own.
        let mut rest = count;
        while rest < 8 {
            rio.recv(2).unwrap();
            let done = complete(&mut rio, 1);
            rest += done[0].result().unwrap();
        }
        for slot in 0..3 {
            rio.slot_mut(slot).unwrap()[0] = b'a' + slot as u8;
            rio.send(slot, 1).unwrap();
        }
        let mut slots: Vec<u32> = complete(&mut rio, 3)
            .iter()
            .map(|completion| {
                assert_eq!(completion.result().unwrap(), 1);
                completion.slot()
            })
            .collect();
        slots.sort_unstable();
        assert_eq!(slots, [0, 1, 2]);
        let mut got = 0;
        while got < 3 {
            got += net::recv(&server, &mut buf[got..], RecvFlags::empty()).unwrap();
        }
        assert_eq!(&buf[..3], b"abc");

        // The end of the stream is a receive of nothing.
        net::shutdown(&server, net::Shutdown::Write).unwrap();
        rio.recv(3).unwrap();
        assert_eq!(complete(&mut rio, 1)[0].result().unwrap(), 0);

        // Dropped with a receive in flight: the socket is closed, and the
        // drop waits for what that ends.
        let client = rio::socket(Family::Ipv4, Type::Stream, Protocol::Default).unwrap();
        net::connect(&client, &net::local_addr(&listener).unwrap()).unwrap();
        let (_server, _) = net::accept(&listener).unwrap();
        let mut dropped = RegisteredSocket::new(client, 2, 16).unwrap();
        dropped.recv(0).unwrap();
        let start = Instant::now();
        drop(dropped);
        assert!(start.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn registered_io_groups() {
        use oscall::io::windows::rio::{
            self, CompletionKind, Group, MessageSlots, Part, RequestCompletion, RequestFlags, Slot,
        };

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

        assert_eq!(Group::new(0).unwrap_err().kind(), ErrorKind::InvalidInput);
        let mut group = Group::new(8).unwrap();
        assert!(format!("{group:?}").contains("Group"));
        assert_eq!(
            (group.capacity(), group.reserved(), group.in_flight()),
            (8, 0, 0)
        );
        assert!(group.notification_id().is_none());
        assert_eq!(
            group.register(0, 64).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
        let data = group.register(4, 64).unwrap();
        let small = group.register(4, 32).unwrap();
        assert_ne!(data, small);
        let slot = |pool, index| Slot::new(pool, index);
        assert_eq!(group.slot(slot(data, 0)).unwrap(), &[0u8; 64][..]);
        assert!(group.slot(slot(data, 4)).is_none());
        assert!(group.slot(slot(9, 0)).is_none());

        // Two sockets on one completion queue, whose room they take.
        let (a, a_addr) = rio_udp();
        let (b, b_addr) = rio_udp();
        let a = group.add_socket(a, 2, 2, 1).unwrap();
        let b = group.add_socket(b, 2, 2, 1).unwrap();
        assert_eq!(group.reserved(), 8);
        assert_eq!(net::local_addr(&group.socket(a).unwrap()).unwrap(), a_addr);
        let (c, _) = rio_udp();
        assert_eq!(
            group.add_socket(c, 1, 0, 1).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
        assert_eq!(group.resize(7).unwrap_err().kind(), ErrorKind::InvalidInput);
        let resized = group.resize(16);
        note!("a completion queue resized: {resized:?}");
        resized.unwrap();
        assert_eq!(group.capacity(), 16);

        // A datagram from one to the other, with the forms with
        // addresses: where it goes, where it came from.
        let received = group
            .recv(
                a,
                &[Part::new(slot(data, 0), 64)],
                &MessageSlots::new().remote(slot(small, 0)),
                RequestFlags::empty(),
            )
            .unwrap();
        assert!(!group.is_free(slot(data, 0)) && !group.is_free(slot(small, 0)));
        assert!(group.slot(slot(data, 0)).is_none() && group.slot_mut(slot(small, 0)).is_none());
        assert!(group.address(slot(small, 0)).is_none());
        // What is lent is lent once; what does not exist is refused.
        let busy = group
            .recv(
                a,
                &[Part::new(slot(data, 0), 8)],
                &MessageSlots::new(),
                RequestFlags::empty(),
            )
            .unwrap_err();
        assert_eq!(busy.kind(), ErrorKind::ResourceBusy);
        for (parts, slots) in [
            (vec![Part::new(slot(data, 1), 65)], MessageSlots::new()),
            (vec![Part::at(slot(data, 1), 60, 8)], MessageSlots::new()),
            (vec![Part::new(slot(data, 9), 8)], MessageSlots::new()),
            (
                vec![Part::new(slot(data, 1), 8)],
                MessageSlots::new().remote(slot(data, 1)),
            ),
            (
                vec![Part::new(slot(data, 1), 8), Part::new(slot(data, 2), 8)],
                MessageSlots::new(),
            ),
        ] {
            let err = group
                .send(b, &parts, &slots, RequestFlags::empty())
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput, "{parts:?} {slots:?}");
        }
        assert_eq!(
            group
                .send(b, &[], &MessageSlots::new(), RequestFlags::WAITALL)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput
        );
        assert_eq!(group.in_flight(), 1);
        group.slot_mut(slot(data, 1)).unwrap()[..5].copy_from_slice(b"group");
        group.set_address(slot(small, 1), &a_addr).unwrap();
        assert_eq!(group.address(slot(small, 1)).unwrap(), a_addr);
        let sent = group
            .send(
                b,
                &[Part::new(slot(data, 1), 5)],
                &MessageSlots::new().remote(slot(small, 1)),
                RequestFlags::empty(),
            )
            .unwrap();
        assert_ne!(sent, received);
        let done = complete(&mut group, 2);
        let send = of(&done, sent);
        assert_eq!((send.socket(), send.kind()), (b, CompletionKind::Send));
        assert_eq!(send.result().unwrap(), 5);
        let recv = of(&done, received);
        assert_eq!((recv.socket(), recv.kind()), (a, CompletionKind::Receive));
        assert_eq!(recv.result().unwrap(), 5);
        assert_eq!(&group.slot(slot(data, 0)).unwrap()[..5], b"group");
        assert_eq!(group.address(slot(small, 0)).unwrap(), b_addr);
        assert_eq!(group.in_flight(), 0);

        // Deferred, then started; and a receive that does not notify,
        // which is found all the same.
        let received = group
            .recv(
                a,
                &[Part::new(slot(data, 0), 64)],
                &MessageSlots::new(),
                RequestFlags::DONT_NOTIFY,
            )
            .unwrap();
        let sent = group
            .send(
                b,
                &[Part::new(slot(data, 1), 5)],
                &MessageSlots::new().remote(slot(small, 1)),
                RequestFlags::DEFER,
            )
            .unwrap();
        std::thread::sleep(QUIET);
        let mut batch = [RequestCompletion::EMPTY; 4];
        let early = group.take(&mut batch).unwrap();
        note!("completions of a deferred send before it is committed: {early}");
        group.commit(b).unwrap();
        let done = complete(&mut group, 2 - early);
        let done: Vec<_> = batch[..early].iter().copied().chain(done).collect();
        assert_eq!(of(&done, sent).result().unwrap(), 5);
        assert_eq!(of(&done, received).result().unwrap(), 5);

        // A pool is not deregistered under a request.
        let pending = group
            .recv(
                a,
                &[Part::new(slot(data, 3), 64)],
                &MessageSlots::new(),
                RequestFlags::empty(),
            )
            .unwrap();
        assert_eq!(
            group.deregister(data).unwrap_err().kind(),
            ErrorKind::ResourceBusy
        );
        // A socket of the group that is resized, then closed with the
        // receive in flight, which ends it.
        let resized = group.resize_socket(a, 3, 3);
        note!("a request queue resized: {resized:?}");
        if resized.is_ok() {
            assert_eq!(group.reserved(), 10);
            assert_eq!(
                group.resize_socket(a, 0, 3).unwrap_err().kind(),
                ErrorKind::InvalidInput
            );
        }
        assert_eq!(
            group.resize_socket(a, 64, 64).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
        let reserved = group.reserved();
        group.close_socket(a).unwrap();
        assert!(group.socket(a).is_none());
        assert_eq!(
            group.close_socket(a).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
        assert_eq!(
            group
                .recv(a, &[], &MessageSlots::new(), RequestFlags::empty())
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput
        );
        assert_eq!(group.reserved(), reserved);
        let ended = of(&complete(&mut group, 1), pending);
        note!("a receive whose socket was closed: {:?}", ended.result());
        assert!(ended.result().is_err());
        assert!(group.reserved() < reserved);
        group.deregister(data).unwrap();
        assert_eq!(
            group.deregister(data).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
        assert!(group.slot(slot(data, 0)).is_none());

        // Control data, flags, and two parts to a request, on a socket
        // that asks for packet information.
        let data = group.register(4, 128).unwrap();
        let (c, c_addr) = rio_udp();
        net::windows::set_packet_info(&c, true).unwrap();
        // Refused, the socket is closed: another, with its own address.
        let (c, c_addr) = match group.add_socket(c, 1, 1, 2) {
            Ok(c) => (c, c_addr),
            Err(error) => {
                note!("a request queue of two parts to a request: {error:?}");
                let (c, c_addr) = rio_udp();
                net::windows::set_packet_info(&c, true).unwrap();
                (group.add_socket(c, 1, 1, 1).unwrap(), c_addr)
            }
        };
        let two = [Part::new(slot(data, 0), 4), Part::new(slot(data, 1), 64)];
        let one = [Part::new(slot(data, 0), 64)];
        let slots = MessageSlots::new()
            .remote(slot(small, 0))
            .control(slot(data, 2), 128)
            .flags(slot(small, 2));
        let received = match group.recv(c, &two, &slots, RequestFlags::empty()) {
            Ok(request) => Some(request),
            Err(error) => {
                note!("a receive into two parts: {error:?}");
                None
            }
        };
        let received = match received {
            Some(request) => request,
            None => group.recv(c, &one, &slots, RequestFlags::empty()).unwrap(),
        };
        let (sender, sender_addr) = udp();
        net::send_to(&sender, b"in two parts", &c_addr, SendFlags::empty()).unwrap();
        let done = complete(&mut group, 1);
        let outcome = of(&done, received).result();
        note!("a receive with control data: {outcome:?}");
        assert_eq!(outcome.unwrap(), 12);
        let messages: Vec<_> = group.control_messages(slot(data, 2)).unwrap().collect();
        note!("its control messages: {messages:?}");
        assert!(
            messages
                .iter()
                .any(|message| message.packet_info().is_some()),
            "{messages:?}"
        );
        note!("its flags: {:?}", group.message_flags(slot(small, 2)));
        assert_eq!(group.address(slot(small, 0)).unwrap(), sender_addr);

        // Dropped with a receive in flight.
        group
            .recv(c, &one, &MessageSlots::new(), RequestFlags::empty())
            .unwrap();
        let start = Instant::now();
        drop(group);
        assert!(start.elapsed() < Duration::from_secs(10));

        // Completions told to a port.
        let port = CompletionPort::new().unwrap();
        let mut group = Group::with_port(4, &port, 77).unwrap();
        let id = group.notification_id().unwrap();
        let data = group.register(2, 64).unwrap();
        let (d, d_addr) = rio_udp();
        let d = group.add_socket(d, 1, 1, 1).unwrap();
        let mut batch = [RequestCompletion::EMPTY; 4];
        assert_eq!(
            group.complete(&mut batch, None).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
        let received = group
            .recv(
                d,
                &[Part::new(slot(data, 0), 64)],
                &MessageSlots::new(),
                RequestFlags::empty(),
            )
            .unwrap();
        group.notify().unwrap();
        net::send_to(&sender, b"to a port", &d_addr, SendFlags::empty()).unwrap();
        let packet = collect(&port, 1)[0];
        assert_eq!((packet.key(), packet.id()), (77, id));
        assert!(group.notified(&packet));
        assert!(!group.notified(&Completion::EMPTY));
        let mut taken = group.take(&mut batch).unwrap();
        let deadline = Instant::now() + LONG;
        while taken == 0 {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(1));
            taken = group.take(&mut batch).unwrap();
        }
        assert_eq!(batch[0].request(), received);
        assert_eq!(batch[0].result().unwrap(), 9);
        assert_eq!(&group.slot(slot(data, 0)).unwrap()[..9], b"to a port");
        // Notified with nothing to tell: the packet comes with the next
        // completion.
        group.notify().unwrap();
        assert_empty(&port);
        // A packet with the same number, which the program posted, is
        // told apart from the system's by nothing: the group, which may
        // still have the system's to come, keeps the structure it names
        // when dropped.
        port.post(77, id, 0).unwrap();
        let posted = collect(&port, 1)[0];
        assert!(group.notified(&posted));
        drop(group);
    }

    #[test]
    fn unbuffered() {
        let dir = common::tmp_dir("io_windows_unbuffered");
        let path = dir.join("data");
        let path = path.to_str().unwrap();
        let options = OpenOptions::new().read(true).write(true).create(true);
        let file = windows::open_unbuffered(path, &options).unwrap();
        let sector = windows::sector_size(&file).unwrap();
        let page = mem::page_size();
        note!("a sector of the volume of the tests is {sector} bytes, a page {page}");
        assert!(sector.is_power_of_two() && sector >= 512);
        assert!(page.is_multiple_of(sector));
        assert_eq!(
            windows::open_unbuffered(path, &OpenOptions::new())
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput
        );
        let port = CompletionPort::new().unwrap();
        port.associate(&file, 1).unwrap();
        let mut operation = Operation::new().unwrap();

        // Whole pages, written and read back: whether the system does it
        // later, and how long the call that starts it takes.
        const LEN: usize = 32 << 20;
        let mut pages = Pages::new(LEN);
        for (i, chunk) in pages.slice().chunks_mut(4096).enumerate() {
            chunk.fill(i as u8);
        }
        for what in [
            "a write that extends the file",
            "a write over what is there",
        ] {
            let start = Instant::now();
            // SAFETY: the pages outlive the operation, which is waited
            // for, and nothing writes them meanwhile.
            unsafe { operation.write_kept(&file, pages.0, LEN, Some(0)) }.unwrap();
            let started = start.elapsed();
            let at_start = operation.completed_at_start();
            assert_eq!(finish(&operation).unwrap(), LEN);
            note!(
                "without the cache, {what} of {LEN} bytes: the start took {started:?}, \
                 complete at start: {at_start}, complete after {:?}",
                start.elapsed()
            );
            // Done in the call that starts it or after it, the system
            // says it will tell, and tells. A write that extends the file
            // may be done there and then, without the cache too (it was,
            // in the call, on the windows-11-arm runner); one over what
            // is there was not, on any.
            if what == "a write over what is there" {
                assert!(!at_start);
            }
            collect(&port, 1);
        }
        let mut back = Pages::new(LEN);
        let start = Instant::now();
        // SAFETY: as above; the pages are not looked at before the
        // operation is over.
        unsafe { operation.read_kept(&file, back.0, LEN, Some(0)) }.unwrap();
        let started = start.elapsed();
        let at_start = operation.completed_at_start();
        assert_eq!(finish(&operation).unwrap(), LEN);
        note!(
            "without the cache, a read of {LEN} bytes: the start took {started:?}, \
             complete at start: {at_start}, complete after {:?}",
            start.elapsed()
        );
        assert!(!at_start);
        collect(&port, 1);
        assert!(back.slice() == pages.slice());
        // The same file through the cache, for the comparison.
        let cached = windows::open(path, &options).unwrap();
        let mut plain = Operation::new().unwrap();
        let start = Instant::now();
        plain
            .read(&cached, Vec::with_capacity(LEN), Some(0))
            .unwrap();
        let started = start.elapsed();
        let at_start = plain.completed_at_start();
        assert_eq!(finish(&plain).unwrap(), LEN);
        note!(
            "through the cache, a first read of {LEN} bytes: the start took {started:?}, \
             complete at start: {at_start}, complete after {:?}",
            start.elapsed()
        );
        // And again, now that the cache has it.
        let start = Instant::now();
        let buf = plain.take_buffer().unwrap();
        plain.read(&cached, buf, Some(0)).unwrap();
        let started = start.elapsed();
        let at_start = plain.completed_at_start();
        assert_eq!(finish(&plain).unwrap(), LEN);
        note!(
            "through the cache, a second read of {LEN} bytes: the start took {started:?}, \
             complete at start: {at_start}, complete after {:?}",
            start.elapsed()
        );
        // And a little of it, read and written.
        plain
            .read(&cached, Vec::with_capacity(4096), Some(0))
            .unwrap();
        let read_at_start = plain.completed_at_start();
        assert_eq!(finish(&plain).unwrap(), 4096);
        let buf = plain.take_buffer().unwrap();
        plain.write(&cached, buf, Some(0)).unwrap();
        note!(
            "through the cache, 4096 bytes: a read is complete at start: {read_at_start}, \
             a write: {}",
            plain.completed_at_start()
        );
        assert_eq!(finish(&plain).unwrap(), 4096);
        drop(plain);

        // Dropped as soon as it is started, in flight or not: the memory
        // is there for as long as the drop takes.
        for _ in 0..8 {
            let mut dropped = Operation::new().unwrap();
            // SAFETY: the pages outlive the operation, which its drop
            // waits for.
            unsafe { dropped.read_kept(&file, back.0, LEN, Some(0)) }.unwrap();
            let start = Instant::now();
            drop(dropped);
            assert!(start.elapsed() < Duration::from_secs(4));
            collect(&port, 1);
        }

        // What breaks the rules is refused when the operation starts: an
        // address, a length or an offset that is no multiple of a sector.
        // SAFETY: the pages outlive the operations; nothing is started.
        unsafe {
            for (what, ptr, len, offset) in [
                ("address", back.0.add(1), sector, 0),
                ("length", back.0, sector + 1, 0),
                ("offset", back.0, sector, 1),
            ] {
                let refused = operation.read_kept(&file, ptr, len, Some(offset));
                note!(
                    "without the cache, a read whose {what} is no multiple of a sector: {refused:?}"
                );
                match refused {
                    Err(error) => assert_eq!(error.kind(), ErrorKind::InvalidInput),
                    Ok(()) => {
                        let outcome = finish(&operation);
                        collect(&port, 1);
                        // The address is the device's to mind, and not
                        // every one does.
                        assert_eq!(
                            what, "address",
                            "a read whose {what} is no multiple was started: {outcome:?}"
                        );
                        note!("it was started, and completed with {outcome:?}");
                    }
                }
            }
        }
        assert_empty(&port);

        // A file that ends within a sector is read short, in whole
        // sectors asked for.
        let short = dir.join("short");
        let short = short.to_str().unwrap();
        let short = windows::open_unbuffered(short, &options).unwrap();
        pages.slice()[..2 * sector].fill(b's');
        // SAFETY: as above.
        unsafe { operation.write_kept(&short, pages.0, 2 * sector, Some(0)) }.unwrap();
        assert_eq!(finish(&operation).unwrap(), 2 * sector);
        fs::set_len(&short, sector as u64 + 100).unwrap();
        // SAFETY: as above.
        unsafe { operation.read_kept(&short, back.0, 2 * sector, Some(0)) }.unwrap();
        assert_eq!(finish(&operation).unwrap(), sector + 100);
        assert!(
            back.slice()[..sector + 100]
                .iter()
                .all(|&byte| byte == b's')
        );
        // The synchronous calls follow the same rules.
        assert_eq!(
            io::read_at(&short, &mut back.slice()[..sector], 0).unwrap(),
            sector
        );

        // Pages one by one, in any order: gathered into the file, and
        // scattered out of it.
        let mut gathered = Pages::new(4 * page);
        for (i, chunk) in gathered.slice().chunks_mut(page).enumerate() {
            chunk.fill(b'a' + i as u8);
        }
        // SAFETY: the pages are within the mapping, which outlives the
        // operations.
        unsafe {
            let order = [3, 1, 0, 2].map(|i| gathered.0.add(i * page).cast_const());
            operation
                .write_gather(&file, &order, 8 * page as u64)
                .unwrap();
            assert_eq!(finish(&operation).unwrap(), 4 * page);
            collect(&port, 1);
            let mut scattered = Pages::new(4 * page);
            let order = [2, 0, 3, 1].map(|i| scattered.0.add(i * page));
            operation
                .read_scatter(&file, &order, 8 * page as u64)
                .unwrap();
            assert_eq!(finish(&operation).unwrap(), 4 * page);
            collect(&port, 1);
            // The file has the pages d, b, a, c, which went to the
            // places 2, 0, 3, 1.
            let firsts: Vec<u8> = scattered.slice().chunks(page).map(|c| c[0]).collect();
            assert_eq!(firsts, b"bcda");
            for chunk in scattered.slice().chunks(page) {
                assert!(chunk.iter().all(|&byte| byte == chunk[0]));
            }
            // No page, and a file that goes through the cache.
            let err = operation.read_scatter(&file, &[], 0).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
            let err = operation.write_gather(&file, &[], 0).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
            let refused = operation.read_scatter(&cached, &order, 0);
            note!("pages scattered out of a file that goes through the cache: {refused:?}");
            assert_eq!(refused.unwrap_err().kind(), ErrorKind::InvalidInput);
        }
        assert_empty(&port);
    }
}
