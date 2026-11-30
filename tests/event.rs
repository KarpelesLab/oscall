//! Waiting for sockets, handles, timers and child processes.
//!
//! Signals as events are in `tests/event_signals.rs`: a test that sends the
//! process a signal interrupts the waits of the others.

mod common;

use std::time::{Duration, Instant};

use oscall::ErrorKind;
use oscall::event::{self, Interest, Readiness};

/// A timeout no test is meant to reach: a wait that lasts this long has
/// lost its event. Generous, for the emulated targets of loaded machines.
const LONG: Duration = Duration::from_secs(60);
/// What a wait that must end by its timeout is given.
#[cfg(any(feature = "alloc", not(target_family = "wasm")))]
const SHORT: Duration = Duration::from_millis(30);
const ZERO: Duration = Duration::ZERO;
const BOTH: Interest = Interest::READABLE.union(Interest::WRITABLE);

/// Timeouts must not end early. The clock of the test is not exactly the
/// one the system counts on: allow them a hair.
fn assert_waited(start: Instant, timeout: Duration) {
    let elapsed = start.elapsed();
    assert!(
        elapsed + Duration::from_micros(100) >= timeout,
        "{elapsed:?} < {timeout:?}"
    );
    assert!(elapsed < LONG, "{elapsed:?}");
}

#[test]
fn flags() {
    assert!(Interest::default().is_empty());
    assert!(BOTH.contains(Interest::READABLE) && BOTH.contains(Interest::WRITABLE));
    assert!(Readiness::default().is_empty());
    assert!(!Readiness::empty().is_readable() && !Readiness::empty().is_writable());

    // A peer that is gone, or an error, makes both operations return.
    for flag in [Readiness::READABLE, Readiness::READ_CLOSED] {
        assert!(flag.is_readable() && !flag.is_writable(), "{flag:?}");
    }
    assert!(Readiness::WRITABLE.is_writable() && !Readiness::WRITABLE.is_readable());
    for flag in [Readiness::ERROR, Readiness::HANGUP] {
        assert!(flag.is_readable() && flag.is_writable(), "{flag:?}");
    }
    assert!(!Readiness::INVALID.is_readable() && !Readiness::INVALID.is_writable());
    assert_eq!(
        format!("{:?}", Readiness::READABLE | Readiness::HANGUP),
        "Readiness(READABLE | HANGUP)"
    );
}

/// Says something on the real standard error: what the test harness
/// captures is lost when a test fails on WASI, since a panic aborts there.
#[cfg(target_os = "wasi")]
fn report(what: &str, value: &dyn std::fmt::Debug) {
    let line = format!("{what}: {value:?}\n");
    let _ = oscall::io::write(oscall::io::stderr().unwrap(), line.as_bytes());
}

/// What needs no socket: on every platform that has a clock.
#[test]
fn poll_nothing() {
    // Nothing to wait for and no timeout would never return.
    assert_eq!(
        event::poll(&mut [], None).unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    let start = Instant::now();
    assert_eq!(event::poll(&mut [], Some(ZERO)).unwrap(), 0);
    assert!(start.elapsed() < LONG);
    for timeout in [
        Duration::from_micros(300),
        Duration::from_millis(3),
        Duration::from_millis(40),
    ] {
        let start = Instant::now();
        assert_eq!(event::poll(&mut [], Some(timeout)).unwrap(), 0);
        assert_waited(start, timeout);
    }
}

/// Everywhere there are sockets to create.
#[cfg(not(target_family = "wasm"))]
mod sockets {
    use std::net::{Ipv4Addr, SocketAddr};

    use oscall::event::PollEntry;
    use oscall::net::{
        self, Address, Family, OwnedSocket, Protocol, RecvFlags, SendFlags, Shutdown, Type,
    };

    use super::*;

    pub const NONE: SendFlags = SendFlags::empty();
    pub const PLAIN: RecvFlags = RecvFlags::empty();

    pub fn v4(port: u16) -> Address {
        SocketAddr::from((Ipv4Addr::LOCALHOST, port)).into()
    }

    pub fn tcp() -> OwnedSocket {
        net::socket(Family::Ipv4, Type::Stream, Protocol::Default).unwrap()
    }

    /// A UDP socket bound to a free port of the loopback.
    pub fn udp() -> OwnedSocket {
        let socket = net::socket(Family::Ipv4, Type::Datagram, Protocol::Default).unwrap();
        net::bind(&socket, &v4(0)).unwrap();
        socket
    }

    pub fn listener() -> (OwnedSocket, Address) {
        let listener = tcp();
        net::bind(&listener, &v4(0)).unwrap();
        net::listen(&listener, 64).unwrap();
        let addr = net::local_addr(&listener).unwrap();
        (listener, addr)
    }

    /// A connection over the loopback: the client's end and the server's,
    /// both non-blocking.
    pub fn tcp_pair() -> (OwnedSocket, OwnedSocket) {
        let (listener, addr) = listener();
        let client = tcp();
        net::connect(&client, &addr).unwrap();
        let (server, _) = net::accept(&listener).unwrap();
        net::set_nonblocking(&client, true).unwrap();
        net::set_nonblocking(&server, true).unwrap();
        (client, server)
    }

    /// An address nobody listens on, and the socket that keeps it so: it
    /// holds the port, bound and not listening, and Linux and Windows refuse
    /// a connection to such a port. Keep it until the test is over: a port
    /// that was just given back can be handed to a test running at the
    /// same time.
    ///
    /// macOS ignores a connection to a port that is bound and does not
    /// listen, instead of refusing it: there the port is given back, and is
    /// the last one the system gives out again.
    pub fn refusing() -> (Address, Option<OwnedSocket>) {
        let holder = tcp();
        // Nobody shares the port either (Windows would let them).
        net::set_reuse_addr(&holder, false).unwrap();
        net::bind(&holder, &v4(0)).unwrap();
        let addr = net::local_addr(&holder).unwrap();
        let holder = (!cfg!(target_os = "macos")).then_some(holder);
        (addr, holder)
    }

    /// One poll of one socket.
    fn poll_one(socket: &OwnedSocket, interest: Interest, timeout: Duration) -> Readiness {
        let mut entries = [PollEntry::new(socket, interest)];
        let ready = event::poll(&mut entries, Some(timeout)).unwrap();
        let readiness = entries[0].readiness();
        assert_eq!(ready, usize::from(!readiness.is_empty()), "{entries:?}");
        readiness
    }

    /// Reads everything the socket has, and returns how much that was.
    pub fn drain(socket: &OwnedSocket) -> usize {
        let mut buf = [0; 4096];
        let mut total = 0;
        loop {
            match net::recv(socket, &mut buf, PLAIN) {
                Ok(0) => return total,
                Ok(n) => total += n,
                Err(err) if err == ErrorKind::WouldBlock => return total,
                Err(err) => panic!("{err}"),
            }
        }
    }

    #[test]
    fn poll_entry() {
        let socket = udp();
        let mut entry = PollEntry::new(&socket, Interest::READABLE);
        assert_eq!(entry.interest(), Interest::READABLE);
        assert_eq!(entry.readiness(), Readiness::empty());
        assert_eq!(
            net::AsSocket::as_socket(&entry.socket()).as_raw(),
            socket.as_raw()
        );
        entry.set_interest(BOTH);
        assert_eq!(entry.interest(), BOTH);
        let copy = entry;
        assert_eq!(copy.interest(), BOTH);
        assert!(format!("{entry:?}").contains("PollEntry"));

        // An entry must wait for something.
        let mut entries = [
            PollEntry::new(&socket, Interest::WRITABLE),
            PollEntry::new(&socket, Interest::empty()),
        ];
        assert_eq!(
            event::poll(&mut entries, Some(ZERO)).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
        assert_eq!(entries[0].readiness(), Readiness::empty());
    }

    #[test]
    fn poll_udp() {
        let (a, b) = (udp(), udp());
        net::set_nonblocking(&a, true).unwrap();
        let to_a = net::local_addr(&a).unwrap();

        // Nothing to read; room to send.
        assert_eq!(poll_one(&a, Interest::READABLE, ZERO), Readiness::empty());
        assert_eq!(poll_one(&a, Interest::WRITABLE, LONG), Readiness::WRITABLE);
        assert_eq!(poll_one(&a, BOTH, LONG), Readiness::WRITABLE);

        assert_eq!(net::send_to(&b, b"datagram", &to_a, NONE).unwrap(), 8);
        assert_eq!(poll_one(&a, Interest::READABLE, LONG), Readiness::READABLE);
        // Level-triggered: it stays so until the datagram is read.
        assert_eq!(poll_one(&a, Interest::READABLE, ZERO), Readiness::READABLE);
        assert_eq!(
            poll_one(&a, BOTH, ZERO),
            Readiness::READABLE | Readiness::WRITABLE
        );
        // Only what was asked for is told.
        assert_eq!(poll_one(&a, Interest::WRITABLE, ZERO), Readiness::WRITABLE);
        assert_eq!(drain(&a), 8);
        assert_eq!(poll_one(&a, Interest::READABLE, ZERO), Readiness::empty());
    }

    #[test]
    fn poll_tcp() {
        let (listener, addr) = listener();
        assert_eq!(
            poll_one(&listener, Interest::READABLE, ZERO),
            Readiness::empty()
        );
        let client = tcp();
        net::connect(&client, &addr).unwrap();
        // A connection to accept makes a listener readable.
        assert_eq!(
            poll_one(&listener, Interest::READABLE, LONG),
            Readiness::READABLE
        );
        let (server, _) = net::accept(&listener).unwrap();
        assert_eq!(
            poll_one(&listener, Interest::READABLE, ZERO),
            Readiness::empty()
        );
        net::set_nonblocking(&server, true).unwrap();

        assert_eq!(poll_one(&server, BOTH, LONG), Readiness::WRITABLE);
        assert_eq!(poll_one(&client, BOTH, LONG), Readiness::WRITABLE);
        assert_eq!(
            poll_one(&server, Interest::READABLE, ZERO),
            Readiness::empty()
        );

        assert_eq!(net::send(&client, b"hello", NONE).unwrap(), 5);
        assert_eq!(
            poll_one(&server, Interest::READABLE, LONG),
            Readiness::READABLE
        );
        assert_eq!(
            poll_one(&server, BOTH, ZERO),
            Readiness::READABLE | Readiness::WRITABLE
        );
        assert_eq!(drain(&server), 5);
        assert_eq!(poll_one(&server, BOTH, ZERO), Readiness::WRITABLE);

        // Several entries, of which the call counts those that are ready.
        let mut entries = [
            PollEntry::new(&listener, Interest::READABLE),
            PollEntry::new(&client, Interest::READABLE),
            PollEntry::new(&server, Interest::WRITABLE),
            PollEntry::new(&client, Interest::WRITABLE),
        ];
        assert_eq!(event::poll(&mut entries, Some(LONG)).unwrap(), 2);
        let found: Vec<_> = entries.iter().map(PollEntry::readiness).collect();
        let (none, writable) = (Readiness::empty(), Readiness::WRITABLE);
        assert_eq!(found, [none, none, writable, writable]);
    }

    /// A socket whose buffers are full is not writable, and becomes so
    /// again when the peer reads.
    #[test]
    fn poll_not_writable() {
        let (client, server) = tcp_pair();
        let chunk = [0u8; 65536];
        let start = Instant::now();
        let mut sent = 0;
        // Until the system refuses more, and says so to poll as well: some
        // systems move data to the peer a moment after the call.
        loop {
            match net::send(&client, &chunk, NONE) {
                Ok(n) => sent += n,
                Err(err) if err == ErrorKind::WouldBlock => {
                    if poll_one(&client, Interest::WRITABLE, SHORT).is_empty() {
                        break;
                    }
                }
                Err(err) => panic!("{err}"),
            }
            assert!(start.elapsed() < LONG);
        }
        assert_eq!(poll_one(&client, BOTH, ZERO), Readiness::empty());

        let mut received = 0;
        let mut buf = vec![0; 1 << 20];
        while received < sent {
            assert!(poll_one(&server, Interest::READABLE, LONG).is_readable());
            received += net::recv(&server, &mut buf, PLAIN).unwrap();
        }
        assert_eq!(received, sent);
        assert_eq!(
            poll_one(&client, Interest::WRITABLE, LONG),
            Readiness::WRITABLE
        );
    }

    #[test]
    fn poll_timeout() {
        let socket = udp();
        // Never ready, whatever the timeout: it is the timeout that ends
        // the wait, and not early.
        for timeout in [
            Duration::from_micros(300),
            Duration::from_millis(3),
            Duration::from_millis(40),
            Duration::from_millis(250),
        ] {
            let start = Instant::now();
            assert_eq!(
                poll_one(&socket, Interest::READABLE, timeout),
                Readiness::empty()
            );
            assert_waited(start, timeout);
        }
        // A zero timeout only looks.
        let start = Instant::now();
        for _ in 0..100 {
            assert_eq!(
                poll_one(&socket, Interest::READABLE, ZERO),
                Readiness::empty()
            );
        }
        assert!(start.elapsed() < LONG);

        // A socket that is ready ends the wait before the timeout, and one
        // that becomes ready does too.
        let start = Instant::now();
        assert_eq!(
            poll_one(&socket, Interest::WRITABLE, LONG),
            Readiness::WRITABLE
        );
        assert!(start.elapsed() < LONG);

        let addr = net::local_addr(&socket).unwrap();
        let delay = Duration::from_millis(50);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                std::thread::sleep(delay);
                net::send_to(&udp(), b"late", &addr, NONE).unwrap();
            });
            let start = Instant::now();
            let mut entries = [PollEntry::new(&socket, Interest::READABLE)];
            // No timeout at all: a hang here is the failure.
            assert_eq!(event::poll(&mut entries, None).unwrap(), 1);
            assert_eq!(entries[0].readiness(), Readiness::READABLE);
            assert_waited(start, delay);
        });
    }

    #[test]
    fn poll_many() {
        const COUNT: usize = 80;
        let sockets: Vec<_> = (0..COUNT).map(|_| udp()).collect();
        let sender = udp();
        let mut entries: Vec<_> = sockets
            .iter()
            .map(|socket| PollEntry::new(socket, Interest::READABLE))
            .collect();
        assert_eq!(event::poll(&mut entries, Some(ZERO)).unwrap(), 0);

        let chosen = [0, 7, 31, 32, 33, 64, COUNT - 1];
        for &index in &chosen {
            let addr = net::local_addr(&sockets[index]).unwrap();
            net::send_to(&sender, &[index as u8], &addr, NONE).unwrap();
        }
        // The loopback delivers at once, or nearly: wait for all of them.
        let start = Instant::now();
        while event::poll(&mut entries, Some(LONG)).unwrap() < chosen.len() {
            assert!(start.elapsed() < LONG);
            std::thread::sleep(Duration::from_millis(1));
        }
        for (index, entry) in entries.iter().enumerate() {
            let expected = if chosen.contains(&index) {
                Readiness::READABLE
            } else {
                Readiness::empty()
            };
            assert_eq!(entry.readiness(), expected, "socket {index}");
        }

        // All of them at once, for both directions.
        for entry in &mut entries {
            entry.set_interest(BOTH);
            assert_eq!(entry.readiness(), Readiness::empty());
        }
        assert_eq!(event::poll(&mut entries, Some(LONG)).unwrap(), COUNT);
        for (index, entry) in entries.iter().enumerate() {
            assert!(entry.readiness().contains(Readiness::WRITABLE));
            assert_eq!(
                entry.readiness().contains(Readiness::READABLE),
                chosen.contains(&index)
            );
        }
    }

    /// A non-blocking connect is over when the socket is writable, and the
    /// socket has no error.
    #[test]
    fn poll_connect() {
        let (listener, addr) = listener();
        let client = tcp();
        net::set_nonblocking(&client, true).unwrap();
        match net::connect(&client, &addr) {
            Ok(()) => {}
            Err(err) => assert_eq!(err.kind(), ErrorKind::InProgress),
        }
        let readiness = poll_one(&client, Interest::WRITABLE, LONG);
        assert_eq!(readiness, Readiness::WRITABLE);
        assert_eq!(net::take_error(&client).unwrap(), None);
        assert_eq!(net::peer_addr(&client).unwrap(), addr);
        assert_eq!(
            poll_one(&listener, Interest::READABLE, LONG),
            Readiness::READABLE
        );
    }

    /// A non-blocking connect that fails ends the wait as well, and the
    /// socket has the reason.
    #[test]
    fn poll_connect_refused() {
        let (addr, _holder) = refusing();
        let client = tcp();
        net::set_nonblocking(&client, true).unwrap();
        let error = match net::connect(&client, &addr) {
            Err(err) if err == ErrorKind::InProgress => {
                let readiness = poll_one(&client, Interest::WRITABLE, LONG);
                eprintln!("refused connect: {readiness:?}");
                assert!(readiness.is_writable(), "{readiness:?}");
                // What each system says of it.
                #[cfg(any(target_os = "linux", target_os = "fullrust"))]
                assert!(
                    readiness.contains(Readiness::WRITABLE | Readiness::ERROR | Readiness::HANGUP)
                );
                #[cfg(target_os = "macos")]
                assert!(readiness.contains(Readiness::HANGUP), "{readiness:?}");
                #[cfg(windows)]
                assert!(
                    readiness.contains(Readiness::ERROR | Readiness::HANGUP),
                    "{readiness:?}"
                );
                net::take_error(&client)
                    .unwrap()
                    .expect("no error after a refused connect")
            }
            // Some systems know at once.
            Err(err) => err,
            Ok(()) => panic!("connected to a port nobody listens on"),
        };
        assert_eq!(error.kind(), ErrorKind::ConnectionRefused, "{error}");
    }

    /// The peer shutting down its sending side, then closing.
    #[test]
    fn poll_peer_close() {
        let (client, server) = tcp_pair();
        assert_eq!(net::send(&client, b"last", NONE).unwrap(), 4);
        net::shutdown(&client, Shutdown::Write).unwrap();

        let readiness = poll_one(&server, Interest::READABLE, LONG);
        eprintln!("peer shut down, data unread: {readiness:?}");
        assert!(readiness.is_readable(), "{readiness:?}");
        // The data sent before is still there to read.
        let mut buf = [0; 16];
        let start = Instant::now();
        let mut got = 0;
        while got < 4 {
            match net::recv(&server, &mut buf[got..], PLAIN) {
                Ok(n) => {
                    assert_ne!(n, 0);
                    got += n;
                }
                Err(err) => assert_eq!(err.kind(), ErrorKind::WouldBlock),
            }
            assert!(start.elapsed() < LONG);
        }
        assert_eq!(&buf[..4], b"last");

        // Then the end of the stream, which a reader is told of for as
        // long as it asks.
        for _ in 0..2 {
            let readiness = poll_one(&server, Interest::READABLE, LONG);
            eprintln!("peer shut down: {readiness:?}");
            assert!(readiness.is_readable(), "{readiness:?}");
            #[cfg(any(target_os = "linux", target_os = "fullrust"))]
            assert_eq!(readiness, Readiness::READABLE | Readiness::READ_CLOSED);
            #[cfg(target_os = "macos")]
            assert_eq!(readiness, Readiness::READABLE | Readiness::HANGUP);
            #[cfg(windows)]
            assert!(readiness.contains(Readiness::HANGUP), "{readiness:?}");
        }
        assert_eq!(net::recv(&server, &mut buf, PLAIN).unwrap(), 0);

        // The other direction still works, where the system can tell.
        #[cfg(any(target_os = "linux", target_os = "fullrust"))]
        assert_eq!(
            poll_one(&server, Interest::WRITABLE, LONG),
            Readiness::WRITABLE
        );
        assert_eq!(net::send(&server, b"reply", NONE).unwrap(), 5);
        net::set_nonblocking(&client, false).unwrap();
        assert_eq!(net::recv(&client, &mut buf, PLAIN).unwrap(), 5);

        // Closed for good: both operations return at once.
        drop(client);
        let readiness = poll_one(&server, BOTH, LONG);
        eprintln!("peer closed: {readiness:?}");
        assert!(
            readiness.is_readable() && readiness.is_writable(),
            "{readiness:?}"
        );
        assert_eq!(net::recv(&server, &mut buf, PLAIN).unwrap(), 0);
    }

    /// An entry that does not name an open socket: only possible by going
    /// around the borrow, and reported as `INVALID`.
    #[test]
    fn poll_invalid() {
        // SAFETY: the test knows no socket has this number (far beyond what
        // a process is given), and only polls it.
        let stale = unsafe { net::BorrowedSocket::borrow_raw(0x3fff_fff0) };
        let other = udp();
        let mut entries = [
            PollEntry::new(&stale, Interest::READABLE),
            PollEntry::new(&other, Interest::WRITABLE),
        ];
        match event::poll(&mut entries, Some(LONG)) {
            Ok(ready) => {
                assert_eq!(ready, 2, "{entries:?}");
                assert_eq!(entries[0].readiness(), Readiness::INVALID);
                assert_eq!(entries[1].readiness(), Readiness::WRITABLE);
            }
            // Windows may fail the whole call instead.
            Err(err) if cfg!(windows) => {
                eprintln!("poll of a closed socket: {err:?}");
                assert_eq!(err.kind(), ErrorKind::BadHandle);
                assert_eq!(entries[1].readiness(), Readiness::empty());
            }
            Err(err) => panic!("{err}"),
        }
    }
}

/// Handles that are not sockets, where they can be polled.
#[cfg(any(target_os = "linux", target_os = "fullrust", target_os = "macos"))]
mod handles {
    use oscall::event::PollEntry;
    use oscall::event::unix;
    use oscall::io;

    use super::*;

    fn poll_handle(
        handle: &oscall::OwnedHandle,
        interest: Interest,
        timeout: Duration,
    ) -> Readiness {
        let mut entries = [unix::poll_entry(handle, interest)];
        let ready = event::poll(&mut entries, Some(timeout)).unwrap();
        let readiness = entries[0].readiness();
        assert_eq!(ready, usize::from(!readiness.is_empty()), "{entries:?}");
        readiness
    }

    #[test]
    fn poll_pipe() {
        let (reader, writer) = io::pipe().unwrap();
        assert_eq!(
            poll_handle(&reader, Interest::READABLE, ZERO),
            Readiness::empty()
        );
        assert_eq!(
            poll_handle(&writer, Interest::WRITABLE, LONG),
            Readiness::WRITABLE
        );

        assert_eq!(io::write(&writer, b"through").unwrap(), 7);
        assert_eq!(
            poll_handle(&reader, Interest::READABLE, LONG),
            Readiness::READABLE
        );
        let mut buf = [0; 16];
        assert_eq!(io::read(&reader, &mut buf).unwrap(), 7);
        let start = Instant::now();
        assert_eq!(
            poll_handle(&reader, Interest::READABLE, SHORT),
            Readiness::empty()
        );
        assert_waited(start, SHORT);

        // The writer gone: the end of the stream, for as long as asked.
        drop(writer);
        for _ in 0..2 {
            let readiness = poll_handle(&reader, Interest::READABLE, LONG);
            assert!(readiness.contains(Readiness::HANGUP), "{readiness:?}");
            assert!(readiness.is_readable());
        }
        assert_eq!(io::read(&reader, &mut buf).unwrap(), 0);

        // The reader gone: writing fails at once.
        let (reader, writer) = io::pipe().unwrap();
        drop(reader);
        let readiness = poll_handle(&writer, Interest::WRITABLE, LONG);
        eprintln!("pipe without a reader: {readiness:?}");
        assert!(readiness.is_writable(), "{readiness:?}");
        #[cfg(any(target_os = "linux", target_os = "fullrust"))]
        assert!(readiness.contains(Readiness::ERROR), "{readiness:?}");
    }

    /// A socket is a handle here, and an entry made from it as a handle is
    /// the same entry.
    #[test]
    fn poll_socket_as_handle() {
        use oscall::net::{self, Family, Protocol, Type};
        let socket = net::socket(Family::Ipv4, Type::Datagram, Protocol::Default).unwrap();
        for mut entries in [
            [unix::poll_entry(&socket, BOTH)],
            [PollEntry::new(&socket, BOTH)],
        ] {
            assert_eq!(event::poll(&mut entries, Some(LONG)).unwrap(), 1);
            assert_eq!(entries[0].readiness(), Readiness::WRITABLE);
        }
    }
}

/// WASI: no socket can be created, but files are descriptors that can be
/// polled, on the hosts that know how.
#[cfg(target_os = "wasi")]
mod wasi {
    use oscall::event::unix;
    use oscall::fs::{self, OpenOptions};

    use super::*;

    /// Whether the host refused to poll a regular file: Node's does (libuv
    /// cannot watch one, `EPERM`); wasmtime's finds it always ready.
    fn refused(result: &oscall::Result<usize>) -> bool {
        match result {
            Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                eprintln!("this host cannot poll a file: {err}");
                true
            }
            _ => false,
        }
    }

    #[test]
    fn poll_file() {
        let dir = common::tmp_dir("event_poll_file");
        let path = dir.join("file");
        std::fs::write(&path, b"contents").unwrap();
        let file = fs::open(
            path.to_str().unwrap(),
            &OpenOptions::new().read(true).write(true),
        )
        .unwrap();
        let mut entries = [unix::poll_entry(&file, BOTH)];
        assert_eq!(entries[0].interest(), BOTH);
        let result = event::poll(&mut entries, Some(LONG));
        report("poll of a file", &(&result, &entries));
        if refused(&result) {
            assert_eq!(entries[0].readiness(), Readiness::empty());
            return;
        }
        // A regular file is always ready. A host may answer one of the two
        // subscriptions of the entry only: wasmtime answers the one to
        // write, every time (200 calls out of 200 when counted).
        assert_eq!(result.unwrap(), 1);
        let readiness = entries[0].readiness();
        assert!(
            !readiness.is_empty()
                && (Readiness::READABLE | Readiness::WRITABLE).contains(readiness),
            "{readiness:?}"
        );
        // And with no timeout.
        let result = event::poll(&mut entries, None);
        report("poll of a file, no timeout", &(&result, &entries));
        assert_eq!(result.unwrap(), 1);
        // One direction at a time, each of which is answered when there is
        // time to wait (wasmtime finds a file readable in the background:
        // never with a zero timeout, always with another).
        entries[0].set_interest(Interest::READABLE);
        for timeout in [Some(LONG), Some(Duration::from_millis(1)), None] {
            let result = event::poll(&mut entries, timeout);
            report("poll of a file, to read", &(&result, &entries));
            assert_eq!(result.unwrap(), 1);
            assert_eq!(entries[0].readiness(), Readiness::READABLE);
        }
        entries[0].set_interest(Interest::WRITABLE);
        let result = event::poll(&mut entries, Some(ZERO));
        report("poll of a file, to write", &(&result, &entries));
        assert_eq!(result.unwrap(), 1);
        assert_eq!(entries[0].readiness(), Readiness::WRITABLE);
    }

    #[test]
    fn poll_many_subscriptions() {
        let dir = common::tmp_dir("event_poll_many");
        let path = dir.join("file");
        std::fs::write(&path, b"contents").unwrap();
        let file = fs::open(path.to_str().unwrap(), &OpenOptions::new().read(true)).unwrap();
        // More subscriptions than fit on the stack: with `alloc` only.
        let mut entries = vec![unix::poll_entry(&file, Interest::READABLE); 100];
        let result = event::poll(&mut entries, Some(LONG));
        report("poll of a file, a hundred times", &(&result, &entries[0]));
        if cfg!(feature = "alloc") {
            if !refused(&result) {
                // Every entry is ready; a host need not answer them all
                // at once (wasmtime answered 4 of the 100).
                let ready = result.unwrap();
                assert!((1..=100).contains(&ready), "{ready}");
                let found = entries.iter().filter(|e| !e.readiness().is_empty());
                assert_eq!(found.count(), ready);
            }
        } else {
            assert_eq!(result.unwrap_err().kind(), ErrorKind::Unsupported);
            assert!(entries.iter().all(|e| e.readiness().is_empty()));
        }
    }

    #[test]
    fn poll_not_open() {
        // SAFETY: nothing is done with the descriptor but polling it.
        let handle = unsafe { oscall::BorrowedHandle::borrow_raw(12345) };
        let mut entries = [unix::poll_entry(&handle, Interest::READABLE)];
        let timeout = Duration::from_millis(50);
        // Hosts fail the call (wasmtime) or the subscription; Node's says
        // nothing of the descriptor at all, and the timeout passes.
        let result = event::poll(&mut entries, Some(timeout));
        report(
            "poll of a descriptor that is not open",
            &(&result, &entries),
        );
        match result {
            Ok(0) => assert_eq!(entries[0].readiness(), Readiness::empty()),
            Ok(ready) => {
                assert_eq!(ready, 1);
                let readiness = entries[0].readiness();
                assert!(
                    readiness == Readiness::INVALID || readiness == Readiness::ERROR,
                    "{readiness:?}"
                );
            }
            Err(err) => assert_eq!(err.kind(), ErrorKind::BadHandle, "{err}"),
        }
    }
}

/// The poller, as far as it goes without a socket: on every platform that
/// has one.
#[cfg(feature = "alloc")]
mod poller {
    use oscall::event::{Event, Mode, Poller};

    use super::*;

    fn is_send_sync<T: Send + Sync>() {}

    /// One wait, and the events it returned.
    pub fn wait(poller: &Poller, timeout: Option<Duration>) -> Vec<Event> {
        let mut events = [Event::EMPTY; 32];
        let count = poller.wait(&mut events, timeout).unwrap();
        events[..count].to_vec()
    }

    #[test]
    fn types() {
        is_send_sync::<Poller>();
        is_send_sync::<Event>();
        let event = Event::default();
        assert!(!event.is_wake());
        assert_eq!(event.token(), 0);
        assert_eq!(event.readiness(), Readiness::empty());
        assert!(format!("{event:?}").contains("token: 0"));
        assert_ne!(Mode::LEVEL, Mode::ONESHOT);
        assert!(format!("{:?}", Mode::ONESHOT).contains("OneShot"));
    }

    #[test]
    fn wait_times_out() {
        let poller = Poller::new().unwrap();
        assert!(format!("{poller:?}").contains("Poller"));
        // A buffer is needed, even to wait for nothing.
        assert_eq!(
            poller.wait(&mut [], Some(ZERO)).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
        let start = Instant::now();
        for _ in 0..50 {
            assert!(wait(&poller, Some(ZERO)).is_empty());
        }
        assert!(start.elapsed() < LONG);
        for timeout in [
            Duration::from_micros(300),
            Duration::from_millis(3),
            Duration::from_millis(40),
            Duration::from_millis(250),
        ] {
            let start = Instant::now();
            assert!(wait(&poller, Some(timeout)).is_empty());
            assert_waited(start, timeout);
        }
    }

    #[test]
    fn wake_before_wait() {
        let poller = Poller::new().unwrap();
        poller.wake().unwrap();
        // Pending until a wait reports it, with or without a timeout.
        let events = wait(&poller, Some(LONG));
        assert_eq!(events.len(), 1);
        assert!(events[0].is_wake());
        assert_eq!(events[0].token(), usize::MAX);
        assert_eq!(events[0].readiness(), Readiness::empty());
        assert_eq!(format!("{:?}", events[0]), "Event(wake)");
        // And reported once.
        let start = Instant::now();
        assert!(wait(&poller, Some(SHORT)).is_empty());
        assert_waited(start, SHORT);

        // Several wake-ups before a wait are one.
        for _ in 0..5 {
            poller.wake().unwrap();
        }
        let events = wait(&poller, None);
        assert_eq!(events.len(), 1);
        assert!(events[0].is_wake());
        assert!(wait(&poller, Some(SHORT)).is_empty());

        // With a zero timeout too (in a moment at most: the wake-up may
        // travel through the system).
        poller.wake().unwrap();
        let start = Instant::now();
        loop {
            let events = wait(&poller, Some(ZERO));
            if !events.is_empty() {
                assert!(events.len() == 1 && events[0].is_wake());
                break;
            }
            assert!(start.elapsed() < LONG);
        }
    }
}

/// The poller on sockets.
#[cfg(all(feature = "alloc", not(target_family = "wasm")))]
mod poller_sockets {
    use std::collections::HashSet;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use oscall::event::{Event, Mode, Poller};
    use oscall::net::{self, OwnedSocket, Shutdown};

    use super::poller::wait;
    use super::sockets::{NONE, PLAIN, drain, listener, refusing, tcp, tcp_pair, udp};
    use super::*;

    /// The tokens and readiness of the socket events of one wait.
    fn ready(poller: &Poller, timeout: Duration) -> Vec<(usize, Readiness)> {
        wait(poller, Some(timeout))
            .iter()
            .map(|event| {
                assert!(!event.is_wake());
                (event.token(), event.readiness())
            })
            .collect()
    }

    /// Waits until the poller reports something, and returns everything it
    /// says of `token` in that wait, which must be all it reports.
    fn ready_one(poller: &Poller, token: usize) -> Readiness {
        let events = ready(poller, LONG);
        assert!(!events.is_empty(), "nothing reported for {token}");
        let mut all = Readiness::empty();
        for (found, readiness) in events {
            assert_eq!(found, token);
            assert!(!readiness.is_empty());
            all |= readiness;
        }
        all
    }

    /// Waits until the poller reports `token`, whatever else it reports,
    /// and returns what it says of it.
    fn wait_for(poller: &Poller, token: usize) -> Readiness {
        let start = Instant::now();
        loop {
            for (found, readiness) in ready(poller, LONG) {
                if found == token {
                    return readiness;
                }
            }
            assert!(start.elapsed() < LONG, "nothing reported for {token}");
        }
    }

    /// Asserts that the poller has nothing to report, now and for a moment.
    fn assert_quiet(poller: &Poller) {
        let start = Instant::now();
        assert_eq!(ready(poller, SHORT), []);
        assert_waited(start, SHORT);
    }

    fn send_to(socket: &OwnedSocket, data: &[u8]) {
        let addr = net::local_addr(socket).unwrap();
        assert_eq!(net::send_to(&udp(), data, &addr, NONE).unwrap(), data.len());
    }

    #[test]
    fn register_modify_deregister() {
        let poller = Poller::new().unwrap();
        let socket = udp();
        net::set_nonblocking(&socket, true).unwrap();

        // What a registration must be.
        for (token, interest) in [(usize::MAX, BOTH), (1, Interest::empty())] {
            let err = poller.register(&socket, token, interest, Mode::LEVEL);
            assert_eq!(err.unwrap_err().kind(), ErrorKind::InvalidInput);
            let err = poller.modify(&socket, token, interest, Mode::LEVEL);
            assert_eq!(err.unwrap_err().kind(), ErrorKind::InvalidInput);
        }
        // Nothing was registered by those.
        assert_eq!(
            poller.deregister(&socket).unwrap_err().kind(),
            ErrorKind::NotFound
        );
        assert_eq!(
            poller
                .modify(&socket, 1, BOTH, Mode::LEVEL)
                .unwrap_err()
                .kind(),
            ErrorKind::NotFound
        );

        poller
            .register(&socket, 1, Interest::READABLE, Mode::LEVEL)
            .unwrap();
        // Registered twice: an error, whatever the second registration
        // asks for, and the first one stands.
        for (token, interest, mode) in [
            (1, Interest::READABLE, Mode::LEVEL),
            (9, Interest::WRITABLE, Mode::ONESHOT),
            (9, BOTH, Mode::LEVEL),
        ] {
            assert_eq!(
                poller
                    .register(&socket, token, interest, mode)
                    .unwrap_err()
                    .kind(),
                ErrorKind::AlreadyExists
            );
        }
        assert_quiet(&poller);
        assert_eq!(ready(&poller, ZERO), []);

        send_to(&socket, b"one");
        assert_eq!(ready_one(&poller, 1), Readiness::READABLE);
        // Level-triggered: again, for as long as the datagram is there.
        assert_eq!(ready_one(&poller, 1), Readiness::READABLE);
        assert_eq!(ready_one(&poller, 1), Readiness::READABLE);
        assert_eq!(drain(&socket), 3);
        assert_quiet(&poller);

        // Another token and another interest.
        poller
            .modify(&socket, 2, Interest::WRITABLE, Mode::LEVEL)
            .unwrap();
        assert_eq!(ready_one(&poller, 2), Readiness::WRITABLE);
        assert_eq!(ready_one(&poller, 2), Readiness::WRITABLE);
        // Not readable for the poller, although it is.
        send_to(&socket, b"two");
        assert!(poll_readable(&socket));
        assert_eq!(ready_one(&poller, 2), Readiness::WRITABLE);

        // Both: in one event or in two.
        poller.modify(&socket, 3, BOTH, Mode::LEVEL).unwrap();
        let start = Instant::now();
        let mut all = Readiness::empty();
        while all != Readiness::READABLE | Readiness::WRITABLE {
            all |= ready_one(&poller, 3);
            assert!(start.elapsed() < LONG, "{all:?}");
        }

        // Back to reading alone, with nothing to read.
        assert_eq!(drain(&socket), 3);
        poller
            .modify(&socket, 4, Interest::READABLE, Mode::LEVEL)
            .unwrap();
        assert_quiet(&poller);
        send_to(&socket, b"three");
        assert_eq!(ready_one(&poller, 4), Readiness::READABLE);

        poller.deregister(&socket).unwrap();
        assert_quiet(&poller);
        assert_eq!(
            poller.deregister(&socket).unwrap_err().kind(),
            ErrorKind::NotFound
        );
        // And registered anew.
        poller
            .register(&socket, 5, Interest::READABLE, Mode::LEVEL)
            .unwrap();
        assert_eq!(ready_one(&poller, 5), Readiness::READABLE);
        poller.deregister(&socket).unwrap();
    }

    /// What is registered and what is not is the same on every system, in
    /// every mode and for every interest.
    #[test]
    fn registration_contract() {
        let poller = Poller::new().unwrap();
        let other = Poller::new().unwrap();
        let (a, b) = (udp(), udp());
        let kind = |result: oscall::Result<()>| result.unwrap_err().kind();
        let cases = [
            (Interest::READABLE, Mode::LEVEL),
            (Interest::WRITABLE, Mode::LEVEL),
            (BOTH, Mode::LEVEL),
            (Interest::READABLE, Mode::ONESHOT),
            (Interest::WRITABLE, Mode::ONESHOT),
            (BOTH, Mode::ONESHOT),
        ];
        for (interest, mode) in cases {
            // Not registered: nothing to modify or to remove.
            assert_eq!(
                kind(poller.modify(&a, 1, interest, mode)),
                ErrorKind::NotFound
            );
            assert_eq!(kind(poller.deregister(&a)), ErrorKind::NotFound);
            // The failed `modify` registered nothing.
            assert_eq!(kind(poller.deregister(&a)), ErrorKind::NotFound);

            poller.register(&a, 1, interest, mode).unwrap();
            for (again, mode_again) in cases {
                assert_eq!(
                    kind(poller.register(&a, 2, again, mode_again)),
                    ErrorKind::AlreadyExists
                );
            }
            // A registration is a poller's own, and a socket's own.
            assert_eq!(
                kind(other.modify(&a, 1, interest, mode)),
                ErrorKind::NotFound
            );
            assert_eq!(kind(other.deregister(&a)), ErrorKind::NotFound);
            assert_eq!(
                kind(poller.modify(&b, 1, interest, mode)),
                ErrorKind::NotFound
            );
            assert_eq!(kind(poller.deregister(&b)), ErrorKind::NotFound);
            other.register(&a, 3, interest, mode).unwrap();
            other.deregister(&a).unwrap();

            // Modified as often as wanted, to anything.
            for (next, mode_next) in cases {
                poller.modify(&a, 4, next, mode_next).unwrap();
                assert_eq!(
                    kind(poller.register(&a, 5, next, mode_next)),
                    ErrorKind::AlreadyExists
                );
            }
            // A one-shot registration that has fired is still registered.
            poller
                .modify(&a, 6, Interest::WRITABLE, Mode::ONESHOT)
                .unwrap();
            assert_eq!(ready_one(&poller, 6), Readiness::WRITABLE);
            assert_quiet(&poller);
            assert_eq!(
                kind(poller.register(&a, 7, interest, mode)),
                ErrorKind::AlreadyExists
            );

            poller.deregister(&a).unwrap();
            assert_eq!(kind(poller.deregister(&a)), ErrorKind::NotFound);
            assert_eq!(
                kind(poller.modify(&a, 1, interest, mode)),
                ErrorKind::NotFound
            );
            assert_quiet(&poller);
        }
        // The refused registrations left nothing behind: the one that was
        // made is the one that reports.
        poller
            .register(&a, 8, Interest::READABLE, Mode::LEVEL)
            .unwrap();
        let _ = poller.register(&a, 9, Interest::WRITABLE, Mode::LEVEL);
        assert_quiet(&poller);
        send_to(&a, b"x");
        assert_eq!(ready_one(&poller, 8), Readiness::READABLE);
    }

    /// Threads that register and deregister the same socket at once: of
    /// those that register one succeeds at a time, and the table stays
    /// whole.
    #[test]
    fn registration_contract_concurrent() {
        const ROUNDS: usize = if cfg!(debug_assertions) { 300 } else { 2000 };
        let poller = Poller::new().unwrap();
        let socket = udp();
        // How many threads hold the registration: 0 or 1.
        let holders = AtomicUsize::new(0);
        std::thread::scope(|scope| {
            for thread in 0..4 {
                let (poller, socket, holders) = (&poller, &socket, &holders);
                scope.spawn(move || {
                    let mut registered = 0;
                    for round in 0..ROUNDS {
                        let mode = if round % 2 == 0 {
                            Mode::LEVEL
                        } else {
                            Mode::ONESHOT
                        };
                        match poller.register(socket, thread, BOTH, mode) {
                            Ok(()) => {
                                assert_eq!(holders.fetch_add(1, Ordering::SeqCst), 0);
                                registered += 1;
                                poller
                                    .modify(socket, thread, Interest::READABLE, mode)
                                    .unwrap();
                                assert_eq!(holders.fetch_sub(1, Ordering::SeqCst), 1);
                                poller.deregister(socket).unwrap();
                            }
                            Err(err) => assert_eq!(err.kind(), ErrorKind::AlreadyExists),
                        }
                        if round % 16 == 0 {
                            let _ = wait(poller, Some(ZERO));
                        }
                    }
                    registered
                });
            }
        });
        assert_eq!(
            poller.deregister(&socket).unwrap_err().kind(),
            ErrorKind::NotFound
        );
        poller
            .register(&socket, 1, Interest::READABLE, Mode::LEVEL)
            .unwrap();
        assert_quiet(&poller);
    }

    /// Whether the stateless poll finds the socket readable, in time.
    fn poll_readable(socket: &OwnedSocket) -> bool {
        let mut entries = [event::PollEntry::new(socket, Interest::READABLE)];
        event::poll(&mut entries, Some(LONG)).unwrap() == 1
    }

    #[test]
    fn tcp_events() {
        let poller = Poller::new().unwrap();
        let (listener, addr) = listener();
        poller
            .register(&listener, 10, Interest::READABLE, Mode::LEVEL)
            .unwrap();
        assert_quiet(&poller);

        // A connection to accept.
        let client = tcp();
        net::connect(&client, &addr).unwrap();
        assert_eq!(ready_one(&poller, 10), Readiness::READABLE);
        let (server, _) = net::accept(&listener).unwrap();
        net::set_nonblocking(&server, true).unwrap();
        assert_quiet(&poller);

        poller
            .register(&server, 11, Interest::READABLE, Mode::LEVEL)
            .unwrap();
        assert_quiet(&poller);
        assert_eq!(net::send(&client, b"hello", NONE).unwrap(), 5);
        assert_eq!(ready_one(&poller, 11), Readiness::READABLE);
        assert_eq!(drain(&server), 5);
        assert_quiet(&poller);

        // The peer stops sending: the end of the stream is to read, and is
        // told for as long as the registration asks.
        net::shutdown(&client, Shutdown::Write).unwrap();
        for _ in 0..2 {
            let readiness = ready_one(&poller, 11);
            eprintln!("poller, peer shut down: {readiness:?}");
            assert_eq!(readiness, Readiness::READABLE | Readiness::READ_CLOSED);
        }
        let mut buf = [0; 8];
        assert_eq!(net::recv(&server, &mut buf, PLAIN).unwrap(), 0);

        // Writing still works, and the poller says so.
        poller
            .modify(&server, 12, Interest::WRITABLE, Mode::LEVEL)
            .unwrap();
        let readiness = ready_one(&poller, 12);
        eprintln!("poller, peer shut down, to write: {readiness:?}");
        assert!(readiness.contains(Readiness::WRITABLE), "{readiness:?}");
        assert_eq!(net::send(&server, b"bye", NONE).unwrap(), 3);

        // The peer gone for good.
        drop(client);
        poller.modify(&server, 13, BOTH, Mode::LEVEL).unwrap();
        let readiness = ready_one(&poller, 13);
        eprintln!("poller, peer closed: {readiness:?}");
        assert!(readiness.is_readable(), "{readiness:?}");
        poller.deregister(&server).unwrap();
        poller.deregister(&listener).unwrap();
        assert_quiet(&poller);
    }

    #[test]
    fn connect() {
        let poller = Poller::new().unwrap();
        let (listener, addr) = listener();
        let client = tcp();
        net::set_nonblocking(&client, true).unwrap();
        match net::connect(&client, &addr) {
            Ok(()) => {}
            Err(err) => assert_eq!(err.kind(), ErrorKind::InProgress),
        }
        poller
            .register(&client, 20, Interest::WRITABLE, Mode::ONESHOT)
            .unwrap();
        assert_eq!(ready_one(&poller, 20), Readiness::WRITABLE);
        assert_eq!(net::take_error(&client).unwrap(), None);
        assert_eq!(net::peer_addr(&client).unwrap(), addr);
        drop(listener);
    }

    #[test]
    fn connect_refused() {
        let poller = Poller::new().unwrap();
        let (addr, _holder) = refusing();
        let client = tcp();
        net::set_nonblocking(&client, true).unwrap();
        let error = match net::connect(&client, &addr) {
            Err(err) if err == ErrorKind::InProgress => {
                poller
                    .register(&client, 21, Interest::WRITABLE, Mode::LEVEL)
                    .unwrap();
                let readiness = ready_one(&poller, 21);
                eprintln!("poller, refused connect: {readiness:?}");
                assert!(readiness.is_writable(), "{readiness:?}");
                assert!(
                    readiness.contains(Readiness::ERROR | Readiness::HANGUP),
                    "{readiness:?}"
                );
                net::take_error(&client)
                    .unwrap()
                    .expect("no error after a refused connect")
            }
            // Some systems know at once.
            Err(err) => err,
            Ok(()) => panic!("connected to a port nobody listens on"),
        };
        assert_eq!(error.kind(), ErrorKind::ConnectionRefused, "{error}");
    }

    #[test]
    fn oneshot() {
        let poller = Poller::new().unwrap();
        let (client, server) = tcp_pair();
        poller
            .register(&server, 30, Interest::READABLE, Mode::ONESHOT)
            .unwrap();
        assert_quiet(&poller);

        assert_eq!(net::send(&client, b"first", NONE).unwrap(), 5);
        assert_eq!(ready_one(&poller, 30), Readiness::READABLE);
        // Disarmed: neither the data left unread nor more data is told.
        assert_quiet(&poller);
        assert_eq!(net::send(&client, b"second", NONE).unwrap(), 6);
        assert_quiet(&poller);

        // Armed again, with what is there to read told at once, and once.
        poller
            .modify(&server, 31, Interest::READABLE, Mode::ONESHOT)
            .unwrap();
        assert_eq!(ready_one(&poller, 31), Readiness::READABLE);
        assert_quiet(&poller);
        assert_eq!(drain(&server), 11);

        // Armed with nothing to read: the event comes with the data.
        poller
            .modify(&server, 32, Interest::READABLE, Mode::ONESHOT)
            .unwrap();
        assert_quiet(&poller);
        assert_eq!(net::send(&client, b"third", NONE).unwrap(), 5);
        assert_eq!(ready_one(&poller, 32), Readiness::READABLE);
        assert_quiet(&poller);

        // Both directions are one registration, which fires once: here
        // the socket is readable and writable at once.
        poller.modify(&server, 33, BOTH, Mode::ONESHOT).unwrap();
        let events = ready(&poller, LONG);
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0].0, 33);
        assert!(
            Readiness::READABLE
                .union(Readiness::WRITABLE)
                .contains(events[0].1),
            "{events:?}"
        );
        assert_quiet(&poller);
        // And again, as often as it is armed.
        for round in 0..5 {
            poller
                .modify(&server, 40 + round, BOTH, Mode::ONESHOT)
                .unwrap();
            let events = ready(&poller, LONG);
            assert_eq!(events.len(), 1, "{events:?}");
            assert_eq!(events[0].0, 40 + round);
            assert_quiet(&poller);
        }

        // A one-shot registration that has fired is still registered, and
        // can go back to level-triggered.
        poller
            .modify(&server, 34, Interest::READABLE, Mode::LEVEL)
            .unwrap();
        assert_eq!(ready_one(&poller, 34), Readiness::READABLE);
        assert_eq!(ready_one(&poller, 34), Readiness::READABLE);
        poller
            .modify(&server, 35, Interest::READABLE, Mode::ONESHOT)
            .unwrap();
        assert_eq!(ready_one(&poller, 35), Readiness::READABLE);
        assert_quiet(&poller);
        poller.deregister(&server).unwrap();
        assert_eq!(
            poller.deregister(&server).unwrap_err().kind(),
            ErrorKind::NotFound
        );
    }

    /// More sockets than the buffer holds: every wait returns some, and
    /// all are returned in the end.
    #[test]
    fn many_sockets_small_buffer() {
        const COUNT: usize = 100;
        let poller = Poller::new().unwrap();
        let sockets: Vec<_> = (0..COUNT).map(|_| udp()).collect();
        for (token, socket) in sockets.iter().enumerate() {
            net::set_nonblocking(socket, true).unwrap();
            poller
                .register(socket, token, Interest::READABLE, Mode::LEVEL)
                .unwrap();
        }
        assert_quiet(&poller);

        let sender = udp();
        let chosen: HashSet<usize> = (0..COUNT).filter(|i| i % 3 != 1).collect();
        for &token in &chosen {
            let addr = net::local_addr(&sockets[token]).unwrap();
            net::send_to(&sender, &[token as u8], &addr, NONE).unwrap();
        }
        let mut seen = HashSet::new();
        let mut events = [Event::EMPTY; 4];
        let start = Instant::now();
        while seen.len() < chosen.len() {
            let count = poller.wait(&mut events, Some(LONG)).unwrap();
            assert!((1..=4).contains(&count), "{count}");
            for event in &events[..count] {
                let token = event.token();
                assert!(chosen.contains(&token), "{event:?}");
                assert_eq!(event.readiness(), Readiness::READABLE);
                // What is read is not reported again.
                if drain(&sockets[token]) == 1 {
                    assert!(seen.insert(token), "{token} twice");
                }
            }
            assert!(start.elapsed() < LONG);
        }
        assert_eq!(seen, chosen);
        assert_quiet(&poller);

        // All of them writable, in a buffer that holds them all.
        for (token, socket) in sockets.iter().enumerate() {
            poller
                .modify(socket, token, Interest::WRITABLE, Mode::ONESHOT)
                .unwrap();
        }
        let mut seen = HashSet::new();
        let mut events = vec![Event::EMPTY; 2 * COUNT];
        let start = Instant::now();
        while seen.len() < COUNT {
            let count = poller.wait(&mut events, Some(LONG)).unwrap();
            assert_ne!(count, 0);
            for event in &events[..count] {
                assert_eq!(event.readiness(), Readiness::WRITABLE);
                assert!(seen.insert(event.token()), "{event:?} twice");
            }
            assert!(start.elapsed() < LONG);
        }
        assert_quiet(&poller);
        for socket in &sockets {
            poller.deregister(socket).unwrap();
        }
    }

    /// Closing a registered socket (which a portable program does not do):
    /// nothing is reported of it, and the poller goes on. What is left of
    /// the registration is what the documentation says.
    #[test]
    fn close_registered() {
        /// Registers a socket that may have been given the number of one
        /// that was closed while registered. Linux has forgotten that one;
        /// macOS, and Windows if it did not see the closing, still count
        /// the number as registered, until it is deregistered.
        fn register_reused(poller: &Poller, socket: &OwnedSocket, token: usize, mode: Mode) {
            match poller.register(socket, token, Interest::READABLE, mode) {
                Ok(()) => {}
                Err(err) if cfg!(any(target_os = "linux", target_os = "fullrust")) => {
                    panic!("{err}")
                }
                Err(err) => {
                    eprintln!("the number of a closed socket: {err}");
                    assert_eq!(err.kind(), ErrorKind::AlreadyExists);
                    poller.deregister(socket).unwrap();
                    poller
                        .register(socket, token, Interest::READABLE, mode)
                        .unwrap();
                }
            }
        }

        let poller = Poller::new().unwrap();
        let other = udp();
        poller
            .register(&other, 51, Interest::READABLE, Mode::LEVEL)
            .unwrap();
        for mode in [Mode::LEVEL, Mode::ONESHOT] {
            let socket = udp();
            register_reused(&poller, &socket, 50, mode);
            // Let the poller look at the socket once. (This is what makes
            // Windows notice the closing; another socket created meanwhile
            // by another test may otherwise be mistaken for this one.)
            assert_quiet(&poller);
            drop(socket);
            assert_quiet(&poller);
        }
        // The poller still works.
        send_to(&other, b"still");
        assert_eq!(ready_one(&poller, 51), Readiness::READABLE);
        assert_eq!(drain_blocking(&other), 5);
        // And so does a new socket, whatever its number.
        let fresh = udp();
        register_reused(&poller, &fresh, 52, Mode::ONESHOT);
        assert_quiet(&poller);
        send_to(&fresh, b"new");
        assert_eq!(ready_one(&poller, 52), Readiness::READABLE);
        poller.deregister(&fresh).unwrap();
        poller.deregister(&other).unwrap();
        assert_eq!(
            poller.deregister(&fresh).unwrap_err().kind(),
            ErrorKind::NotFound
        );
    }

    /// Reads the one datagram a blocking socket is known to have.
    fn drain_blocking(socket: &OwnedSocket) -> usize {
        let mut buf = [0; 64];
        net::recv(socket, &mut buf, PLAIN).unwrap()
    }

    /// Dropping a poller with registrations, some of them being watched,
    /// leaves the sockets as they were.
    #[test]
    fn drop_with_registrations() {
        let (client, server) = tcp_pair();
        let sockets: Vec<_> = (0..40).map(|_| udp()).collect();
        for round in 0..3 {
            let poller = Poller::new().unwrap();
            for (token, socket) in sockets.iter().enumerate() {
                let mode = if token % 2 == 0 {
                    Mode::LEVEL
                } else {
                    Mode::ONESHOT
                };
                poller
                    .register(socket, token, Interest::READABLE, mode)
                    .unwrap();
            }
            poller
                .register(&server, 100, Interest::READABLE, Mode::LEVEL)
                .unwrap();
            poller.register(&client, 101, BOTH, Mode::LEVEL).unwrap();
            if round > 0 {
                // With the registrations known to the system.
                assert_eq!(wait_for(&poller, 101), Readiness::WRITABLE);
            }
            if round > 1 {
                // And with a wake-up and some of them removed.
                poller.wake().unwrap();
                for socket in &sockets[..10] {
                    poller.deregister(socket).unwrap();
                }
            }
            drop(poller);
        }
        // The sockets are untouched, and go to another poller.
        assert_eq!(net::send(&client, b"after", NONE).unwrap(), 5);
        let poller = Poller::new().unwrap();
        poller
            .register(&server, 102, Interest::READABLE, Mode::LEVEL)
            .unwrap();
        poller
            .register(&sockets[0], 103, Interest::READABLE, Mode::LEVEL)
            .unwrap();
        assert_eq!(ready_one(&poller, 102), Readiness::READABLE);
        assert_eq!(drain(&server), 5);
        send_to(&sockets[0], b"x");
        assert_eq!(ready_one(&poller, 103), Readiness::READABLE);
    }

    #[test]
    fn wake_and_events() {
        let poller = Poller::new().unwrap();
        let socket = udp();
        net::set_nonblocking(&socket, true).unwrap();
        poller
            .register(&socket, 60, Interest::READABLE, Mode::LEVEL)
            .unwrap();
        send_to(&socket, b"x");
        assert!(poll_readable(&socket));
        poller.wake().unwrap();
        // Both are reported, in one wait or in two.
        let (mut woken, mut readable) = (0, false);
        let start = Instant::now();
        while woken == 0 || !readable {
            for event in wait(&poller, Some(LONG)) {
                if event.is_wake() {
                    woken += 1;
                } else {
                    assert_eq!(event.token(), 60);
                    assert_eq!(event.readiness(), Readiness::READABLE);
                    readable = true;
                }
            }
            assert!(start.elapsed() < LONG);
        }
        assert_eq!(woken, 1);
        // The wake-up is reported once; the socket for as long as it is
        // readable.
        for event in wait(&poller, Some(LONG)) {
            assert!(!event.is_wake());
        }
        drain(&socket);
        assert_quiet(&poller);
    }

    #[test]
    fn wake_from_another_thread() {
        let poller = Poller::new().unwrap();
        let delay = Duration::from_millis(50);
        std::thread::scope(|scope| {
            for _ in 0..3 {
                let start = Instant::now();
                scope.spawn(|| {
                    std::thread::sleep(delay);
                    poller.wake().unwrap();
                });
                // No timeout: a hang here is the failure.
                let events = wait(&poller, None);
                assert_eq!(events.len(), 1);
                assert!(events[0].is_wake());
                assert_waited(start, delay);
            }
        });
        assert_quiet(&poller);

        // Many threads waking one waiter: every wake-up call is followed
        // by a wake-up event.
        let calls = AtomicUsize::new(0);
        let done = AtomicBool::new(false);
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    for _ in 0..200 {
                        calls.fetch_add(1, Ordering::SeqCst);
                        poller.wake().unwrap();
                        std::thread::yield_now();
                    }
                });
            }
            scope.spawn(|| {
                // The waiter: it stops at a wake-up that follows `done`.
                let start = Instant::now();
                loop {
                    let events = wait(&poller, Some(LONG));
                    assert!(events.len() == 1 && events[0].is_wake(), "{events:?}");
                    if done.load(Ordering::SeqCst) {
                        break;
                    }
                    assert!(start.elapsed() < LONG);
                }
            });
            // The wakers are done when the count is.
            let start = Instant::now();
            while calls.load(Ordering::SeqCst) < 800 {
                std::thread::sleep(Duration::from_millis(1));
                assert!(start.elapsed() < LONG);
            }
            std::thread::sleep(Duration::from_millis(20));
            done.store(true, Ordering::SeqCst);
            poller.wake().unwrap();
        });
    }

    /// A thread registers, modifies and deregisters while another waits.
    #[test]
    fn register_while_waiting() {
        let poller = Poller::new().unwrap();
        let socket = udp();
        net::set_nonblocking(&socket, true).unwrap();
        let delay = Duration::from_millis(50);
        std::thread::scope(|scope| {
            // Registered while the wait is on, and readable already.
            send_to(&socket, b"x");
            assert!(poll_readable(&socket));
            let start = Instant::now();
            scope.spawn(|| {
                std::thread::sleep(delay);
                poller
                    .register(&socket, 70, Interest::READABLE, Mode::LEVEL)
                    .unwrap();
            });
            let events = wait(&poller, None);
            assert_eq!(events.len(), 1);
            assert_eq!(events[0].token(), 70);
            assert_eq!(events[0].readiness(), Readiness::READABLE);
            assert_waited(start, delay);
            assert_eq!(drain(&socket), 1);

            // Registered already, and made readable while the wait is on.
            let start = Instant::now();
            scope.spawn(|| {
                std::thread::sleep(delay);
                send_to(&socket, b"y");
            });
            let events = wait(&poller, None);
            assert_eq!(events.len(), 1);
            assert_eq!(events[0].token(), 70);
            assert_waited(start, delay);
            assert_eq!(drain(&socket), 1);

            // Modified while the wait is on: to what it is ready for.
            let start = Instant::now();
            scope.spawn(|| {
                std::thread::sleep(delay);
                poller
                    .modify(&socket, 71, Interest::WRITABLE, Mode::ONESHOT)
                    .unwrap();
            });
            let events = wait(&poller, None);
            assert_eq!(events.len(), 1);
            assert_eq!(events[0].token(), 71);
            assert_eq!(events[0].readiness(), Readiness::WRITABLE);
            assert_waited(start, delay);

            // Deregistered while the wait is on: the wait ends by its
            // timeout, although the socket is readable.
            poller
                .modify(&socket, 72, Interest::READABLE, Mode::LEVEL)
                .unwrap();
            assert_quiet(&poller);
            let timeout = Duration::from_millis(300);
            let start = Instant::now();
            scope.spawn(|| {
                std::thread::sleep(delay);
                poller.deregister(&socket).unwrap();
                std::thread::sleep(delay);
                send_to(&socket, b"z");
            });
            let events = wait(&poller, Some(timeout));
            assert!(events.is_empty(), "{events:?}");
            assert_waited(start, timeout);
        });
    }

    /// One thread waits; others register sockets, send to them, wait for
    /// the waiter to have read, and deregister. Every datagram sent to a
    /// registered socket is found by the waiter.
    #[test]
    fn stress() {
        const WORKERS: usize = 4;
        const SOCKETS: usize = 8;
        const ROUNDS: usize = if cfg!(debug_assertions) { 40 } else { 200 };

        let poller = Poller::new().unwrap();
        let sockets: Vec<_> = (0..WORKERS * SOCKETS)
            .map(|_| {
                let socket = udp();
                net::set_nonblocking(&socket, true).unwrap();
                socket
            })
            .collect();
        let received: Vec<_> = sockets.iter().map(|_| AtomicUsize::new(0)).collect();
        let done = AtomicBool::new(false);
        let wakes = AtomicUsize::new(0);
        let start = Instant::now();

        std::thread::scope(|scope| {
            // The waiter. Odd tokens are one-shot, and armed again here.
            let waiter = scope.spawn(|| {
                let mut events = [Event::EMPTY; 8];
                loop {
                    let finished = done.load(Ordering::SeqCst);
                    let count = poller
                        .wait(&mut events, Some(Duration::from_millis(200)))
                        .unwrap();
                    for event in &events[..count] {
                        if event.is_wake() {
                            wakes.fetch_add(1, Ordering::SeqCst);
                            continue;
                        }
                        let token = event.token();
                        assert!(token < sockets.len(), "{event:?}");
                        let read = drain(&sockets[token]);
                        received[token].fetch_add(read, Ordering::SeqCst);
                        if token % 2 == 1 {
                            // It may have been deregistered meanwhile.
                            match poller.modify(
                                &sockets[token],
                                token,
                                Interest::READABLE,
                                Mode::ONESHOT,
                            ) {
                                Ok(()) => {}
                                Err(err) if err == ErrorKind::NotFound => {}
                                Err(err) => panic!("{err}"),
                            }
                        }
                    }
                    if finished && count == 0 {
                        break;
                    }
                    assert!(start.elapsed() < 4 * LONG, "the waiter is stuck");
                }
            });

            let workers: Vec<_> = (0..WORKERS)
                .map(|worker| {
                    let (poller, sockets, received) = (&poller, &sockets, &received);
                    scope.spawn(move || {
                        let sender = udp();
                        let mut expected = [0; SOCKETS];
                        for round in 0..ROUNDS {
                            let index = (round * 7 + worker) % SOCKETS;
                            let token = worker * SOCKETS + index;
                            let socket = &sockets[token];
                            let mode = if token % 2 == 1 {
                                Mode::ONESHOT
                            } else {
                                Mode::LEVEL
                            };
                            poller
                                .register(socket, token, Interest::READABLE, mode)
                                .unwrap();
                            let addr = net::local_addr(socket).unwrap();
                            let datagrams = 1 + round % 3;
                            for _ in 0..datagrams {
                                assert_eq!(net::send_to(&sender, b"data", &addr, NONE).unwrap(), 4);
                            }
                            expected[index] += 4 * datagrams;
                            // Until the waiter has read them all.
                            let sent = Instant::now();
                            while received[token].load(Ordering::SeqCst) < expected[index] {
                                assert!(
                                    sent.elapsed() < LONG,
                                    "socket {token}, round {round}: {} of {} read",
                                    received[token].load(Ordering::SeqCst),
                                    expected[index]
                                );
                                std::thread::yield_now();
                            }
                            if round % 5 == 0 {
                                poller.wake().unwrap();
                            }
                            poller.deregister(socket).unwrap();
                        }
                        expected
                    })
                })
                .collect();

            for (worker, handle) in workers.into_iter().enumerate() {
                let expected = handle.join().unwrap();
                for (index, &bytes) in expected.iter().enumerate() {
                    let token = worker * SOCKETS + index;
                    assert_eq!(received[token].load(Ordering::SeqCst), bytes);
                }
            }
            done.store(true, Ordering::SeqCst);
            poller.wake().unwrap();
            waiter.join().unwrap();
        });
        assert!(wakes.load(Ordering::SeqCst) >= 1);
        assert_quiet(&poller);
    }

    /// Several threads wait on one poller, with one-shot registrations: an
    /// event goes to one of them only.
    #[test]
    fn several_waiters() {
        const WAITERS: usize = 4;
        const SOCKETS: usize = 16;
        const ROUNDS: usize = if cfg!(debug_assertions) { 20 } else { 100 };

        let poller = Poller::new().unwrap();
        let sockets: Vec<_> = (0..SOCKETS)
            .map(|_| {
                let socket = udp();
                net::set_nonblocking(&socket, true).unwrap();
                socket
            })
            .collect();
        // Who is handling each socket: one thread at most, ever.
        let busy: Vec<_> = sockets.iter().map(|_| AtomicBool::new(false)).collect();
        let received = AtomicUsize::new(0);
        let done = AtomicBool::new(false);
        for (token, socket) in sockets.iter().enumerate() {
            poller
                .register(socket, token, Interest::READABLE, Mode::ONESHOT)
                .unwrap();
        }
        let start = Instant::now();
        let sent = std::thread::scope(|scope| {
            for _ in 0..WAITERS {
                scope.spawn(|| {
                    let mut events = [Event::EMPTY; 4];
                    while !done.load(Ordering::SeqCst) {
                        let count = poller
                            .wait(&mut events, Some(Duration::from_millis(100)))
                            .unwrap();
                        for event in &events[..count] {
                            if event.is_wake() {
                                continue;
                            }
                            let token = event.token();
                            assert!(
                                !busy[token].swap(true, Ordering::SeqCst),
                                "socket {token} given to two threads"
                            );
                            let read = drain(&sockets[token]);
                            received.fetch_add(read, Ordering::SeqCst);
                            busy[token].store(false, Ordering::SeqCst);
                            poller
                                .modify(&sockets[token], token, Interest::READABLE, Mode::ONESHOT)
                                .unwrap();
                        }
                        assert!(start.elapsed() < 4 * LONG);
                    }
                });
            }
            let sender = udp();
            let mut sent = 0;
            for round in 0..ROUNDS {
                for (token, socket) in sockets.iter().enumerate() {
                    if (token + round) % 3 != 0 {
                        let addr = net::local_addr(socket).unwrap();
                        sent += net::send_to(&sender, b"datagram", &addr, NONE).unwrap();
                    }
                }
                // Everything sent so far is read before more is sent: the
                // loopback does not lose datagrams unless a buffer is full.
                let waiting = Instant::now();
                while received.load(Ordering::SeqCst) < sent {
                    assert!(
                        waiting.elapsed() < LONG,
                        "round {round}: {} of {sent} read",
                        received.load(Ordering::SeqCst)
                    );
                    std::thread::yield_now();
                }
            }
            done.store(true, Ordering::SeqCst);
            for _ in 0..WAITERS {
                poller.wake().unwrap();
            }
            sent
        });
        assert_eq!(received.load(Ordering::SeqCst), sent);
        assert_ne!(sent, 0);
    }
}

/// The poller on handles that are not sockets, and edge-triggered.
#[cfg(all(
    feature = "alloc",
    any(target_os = "linux", target_os = "fullrust", target_os = "macos")
))]
mod poller_handles {
    use oscall::event::{Mode, Poller, unix};
    use oscall::io;
    use oscall::net;

    use super::poller::wait;
    use super::sockets::{NONE, drain, udp};
    use super::*;

    fn ready(poller: &Poller, timeout: Duration) -> Vec<(usize, Readiness)> {
        wait(poller, Some(timeout))
            .iter()
            .map(|event| (event.token(), event.readiness()))
            .collect()
    }

    #[test]
    fn pipe() {
        let poller = Poller::new().unwrap();
        let (reader, writer) = io::pipe().unwrap();
        unix::register(&poller, &reader, 1, Interest::READABLE, Mode::LEVEL).unwrap();
        for (token, interest) in [(usize::MAX, BOTH), (1, Interest::empty())] {
            let err = unix::register(&poller, &writer, token, interest, Mode::LEVEL);
            assert_eq!(err.unwrap_err().kind(), ErrorKind::InvalidInput);
            let err = unix::modify(&poller, &reader, token, interest, Mode::LEVEL);
            assert_eq!(err.unwrap_err().kind(), ErrorKind::InvalidInput);
        }
        assert_eq!(ready(&poller, SHORT), []);

        assert_eq!(io::write(&writer, b"through").unwrap(), 7);
        assert_eq!(ready(&poller, LONG), [(1, Readiness::READABLE)]);
        assert_eq!(ready(&poller, LONG), [(1, Readiness::READABLE)]);
        let mut buf = [0; 16];
        assert_eq!(io::read(&reader, &mut buf).unwrap(), 7);
        assert_eq!(ready(&poller, SHORT), []);

        unix::register(&poller, &writer, 2, Interest::WRITABLE, Mode::ONESHOT).unwrap();
        assert_eq!(ready(&poller, LONG), [(2, Readiness::WRITABLE)]);
        assert_eq!(ready(&poller, SHORT), []);
        unix::modify(&poller, &writer, 3, Interest::WRITABLE, Mode::ONESHOT).unwrap();
        assert_eq!(ready(&poller, LONG), [(3, Readiness::WRITABLE)]);
        assert_eq!(
            unix::register(&poller, &writer, 4, BOTH, Mode::LEVEL)
                .unwrap_err()
                .kind(),
            ErrorKind::AlreadyExists
        );
        unix::deregister(&poller, &writer).unwrap();
        assert_eq!(
            unix::deregister(&poller, &writer).unwrap_err().kind(),
            ErrorKind::NotFound
        );
        assert_eq!(
            unix::modify(&poller, &writer, 4, Interest::WRITABLE, Mode::LEVEL)
                .unwrap_err()
                .kind(),
            ErrorKind::NotFound
        );

        // The writer gone: the end of the stream, for as long as asked.
        drop(writer);
        for _ in 0..2 {
            let events = ready(&poller, LONG);
            eprintln!("poller, pipe without a writer: {events:?}");
            assert_eq!(events.len(), 1);
            assert_eq!(events[0].0, 1);
            assert!(events[0].1.is_readable());
        }
        assert_eq!(io::read(&reader, &mut buf).unwrap(), 0);
        unix::deregister(&poller, &reader).unwrap();
    }

    /// A regular file cannot be waited for on Linux.
    #[cfg(not(target_os = "macos"))]
    #[test]
    fn file() {
        let dir = common::tmp_dir("event_poller_file");
        let file = std::fs::File::create(dir.join("file")).unwrap();
        let handle = common::handle_of(&file);
        let poller = Poller::new().unwrap();
        let result = unix::register(&poller, &handle, 1, Interest::WRITABLE, Mode::LEVEL);
        assert_eq!(result.unwrap_err().kind(), ErrorKind::PermissionDenied);
        assert_eq!(ready(&poller, SHORT), []);
    }

    #[test]
    fn edge() {
        let poller = Poller::new().unwrap();
        let socket = udp();
        net::set_nonblocking(&socket, true).unwrap();
        let addr = net::local_addr(&socket).unwrap();
        let sender = udp();
        poller
            .register(&socket, 9, Interest::READABLE, unix::EDGE)
            .unwrap();
        assert_ne!(unix::EDGE, Mode::LEVEL);
        assert_eq!(ready(&poller, SHORT), []);

        net::send_to(&sender, b"one", &addr, NONE).unwrap();
        assert_eq!(ready(&poller, LONG), [(9, Readiness::READABLE)]);
        // Not again while it stays readable.
        assert_eq!(ready(&poller, SHORT), []);
        // Again when more arrives.
        net::send_to(&sender, b"two", &addr, NONE).unwrap();
        assert_eq!(ready(&poller, LONG), [(9, Readiness::READABLE)]);
        assert_eq!(ready(&poller, SHORT), []);
        assert_eq!(drain(&socket), 6);
        net::send_to(&sender, b"three", &addr, NONE).unwrap();
        assert_eq!(ready(&poller, LONG), [(9, Readiness::READABLE)]);
        poller.deregister(&socket).unwrap();
    }
}

/// The poller on WASI: a table, polled by each wait.
#[cfg(all(feature = "alloc", target_os = "wasi"))]
mod poller_wasi {
    use oscall::event::{Event, Mode, Poller, unix};
    use oscall::fs::{self, OpenOptions};

    use super::*;

    #[test]
    fn registrations() {
        let dir = common::tmp_dir("event_poller_wasi");
        let path = dir.join("file");
        std::fs::write(&path, b"contents").unwrap();
        let file = fs::open(path.to_str().unwrap(), &OpenOptions::new().read(true)).unwrap();
        let poller = Poller::new().unwrap();
        let mut events = [Event::EMPTY; 4];

        // Nothing registered, no timeout and nobody to wake: no wait.
        assert_eq!(
            poller.wait(&mut events, None).unwrap_err().kind(),
            ErrorKind::Deadlock
        );
        assert_eq!(
            unix::modify(&poller, &file, 1, Interest::READABLE, Mode::LEVEL)
                .unwrap_err()
                .kind(),
            ErrorKind::NotFound
        );
        assert_eq!(
            unix::deregister(&poller, &file).unwrap_err().kind(),
            ErrorKind::NotFound
        );
        unix::register(&poller, &file, 1, Interest::READABLE, Mode::ONESHOT).unwrap();
        assert_eq!(
            unix::register(&poller, &file, 2, Interest::READABLE, Mode::LEVEL)
                .unwrap_err()
                .kind(),
            ErrorKind::AlreadyExists
        );
        // Sockets are descriptors like any other here.
        // SAFETY: the descriptor stays open as long as `file`.
        let socket = unsafe { oscall::net::BorrowedSocket::borrow_raw(file.as_raw()) };
        assert_eq!(
            poller
                .register(&socket, 2, Interest::READABLE, Mode::LEVEL)
                .unwrap_err()
                .kind(),
            ErrorKind::AlreadyExists
        );

        let result = poller.wait(&mut events, Some(LONG));
        report("poller, a file", &(&result, &events));
        match result {
            // A regular file is always ready.
            Ok(count) => {
                assert_eq!(count, 1);
                assert_eq!(events[0].token(), 1);
                assert!(events[0].readiness().is_readable());
                // One-shot: disarmed, so that only the timeout is left.
                let start = Instant::now();
                let timeout = Duration::from_millis(30);
                let result = poller.wait(&mut events, Some(timeout));
                report("poller, a file disarmed", &(&result, &events));
                assert_eq!(result.unwrap(), 0);
                assert_waited(start, timeout);
                poller
                    .modify(&socket, 3, Interest::READABLE, Mode::LEVEL)
                    .unwrap();
                for _ in 0..2 {
                    let result = poller.wait(&mut events, None);
                    report("poller, a file armed again", &(&result, &events));
                    assert_eq!(result.unwrap(), 1);
                    assert_eq!(events[0].token(), 3);
                }
                // With a wake-up: both are reported.
                poller.wake().unwrap();
                let result = poller.wait(&mut events, None);
                report("poller, a file and a wake-up", &(&result, &events));
                // The wake-up first; what is ready besides is collected
                // with a zero timeout, with which wasmtime does not find a
                // file readable (never in 200 stateless polls, though it
                // did here once): the next wait, which has time, reports
                // it.
                let count = result.unwrap();
                assert!(events[0].is_wake());
                assert!(count == 1 || (count == 2 && !events[1].is_wake()));
                assert_eq!(poller.wait(&mut events, None).unwrap(), 1);
                assert_eq!(events[0].token(), 3);
            }
            // Unless the host cannot poll one (Node's).
            Err(err) => assert_eq!(err.kind(), ErrorKind::PermissionDenied, "{err}"),
        }
        poller.deregister(&socket).unwrap();
        let start = Instant::now();
        let timeout = Duration::from_millis(30);
        assert_eq!(poller.wait(&mut events, Some(timeout)).unwrap(), 0);
        assert_waited(start, timeout);
    }
}

/// Timeouts longer than any system counts (`Duration::MAX` is 584 billion
/// years): they are waits that last, not waits that are over at once, and
/// what the wait is for ends them. (WebAssembly has nothing here that is
/// ready, and nobody to wake.)
#[cfg(not(target_family = "wasm"))]
mod huge_timeouts {
    use super::*;

    const HUGE: [Duration; 8] = [
        Duration::MAX,
        Duration::from_secs(i64::MAX as u64),
        Duration::from_nanos(u64::MAX),
        Duration::from_secs(u32::MAX as u64 + 1),
        // Around what the systems count in: an `int` and an unsigned of
        // milliseconds (24 and 49 days), where a timeout that is cut short
        // or wraps would end at once or be over after a moment.
        Duration::from_millis(i32::MAX as u64),
        Duration::from_millis(i32::MAX as u64 + 1),
        Duration::from_millis(u32::MAX as u64),
        Duration::from_millis(u32::MAX as u64 + 1),
    ];

    #[test]
    fn poll_ready() {
        use oscall::event::PollEntry;

        let socket = sockets::udp();
        for timeout in HUGE {
            let mut entries = [PollEntry::new(&socket, Interest::WRITABLE)];
            let start = Instant::now();
            let ready = event::poll(&mut entries, Some(timeout));
            let ready = ready.map_err(|e| e.raw_os_error());
            assert_eq!(ready, Ok(1), "{timeout:?}");
            assert_eq!(entries[0].readiness(), Readiness::WRITABLE);
            assert!(start.elapsed() < LONG);
        }
    }

    /// Nothing is ready and nobody wakes: the wait lasts, where one cut
    /// short to nothing, or to a negative count, would be over at once.
    #[test]
    fn poll_lasts() {
        use oscall::event::PollEntry;
        use oscall::net::{self, SendFlags};

        /// Long enough for a thread to be in its wait.
        const SETTLE: Duration = Duration::from_millis(200);

        for timeout in HUGE {
            let socket = sockets::udp();
            let addr = net::local_addr(&socket).unwrap();
            std::thread::scope(|scope| {
                let waiter = scope.spawn(|| {
                    let mut entries = [PollEntry::new(&socket, Interest::READABLE)];
                    let start = Instant::now();
                    let ready = event::poll(&mut entries, Some(timeout));
                    let elapsed = start.elapsed();
                    let ready = ready.map_err(|e| e.raw_os_error());
                    assert_eq!(ready, Ok(1), "{timeout:?} after {elapsed:?}");
                    assert_eq!(entries[0].readiness(), Readiness::READABLE);
                    elapsed
                });
                std::thread::sleep(SETTLE);
                assert!(!waiter.is_finished(), "{timeout:?}");
                let sent = net::send_to(&sockets::udp(), b"end", &addr, SendFlags::empty());
                assert_eq!(sent.unwrap(), 3);
                let elapsed = waiter.join().unwrap();
                assert!(elapsed < LONG, "{timeout:?}: {elapsed:?}");
            });
        }
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn poller_woken() {
        use oscall::event::{Event, Poller};

        /// Long enough for a thread to be in its wait.
        const SETTLE: Duration = Duration::from_millis(200);

        for timeout in HUGE {
            let poller = Poller::new().unwrap();
            // Pending already.
            poller.wake().unwrap();
            let mut events = [Event::EMPTY; 4];
            let count = poller.wait(&mut events, Some(timeout));
            let count = count.map_err(|e| e.raw_os_error());
            assert_eq!(count, Ok(1), "{timeout:?}");
            assert!(events[0].is_wake());

            // And while it waits: the wait must not be over before.
            std::thread::scope(|scope| {
                let waiter = scope.spawn(|| {
                    let start = Instant::now();
                    let mut events = [Event::EMPTY; 4];
                    let count = poller.wait(&mut events, Some(timeout));
                    let elapsed = start.elapsed();
                    let count = count.map_err(|e| e.raw_os_error());
                    assert_eq!(count, Ok(1), "{timeout:?} after {elapsed:?}");
                    assert!(events[0].is_wake());
                    elapsed
                });
                std::thread::sleep(SETTLE);
                assert!(!waiter.is_finished(), "{timeout:?}");
                poller.wake().unwrap();
                let elapsed = waiter.join().unwrap();
                assert!(elapsed < LONG, "{timeout:?}: {elapsed:?}");
            });
        }
    }
}

/// The timers of a poller: everywhere there is one.
#[cfg(feature = "alloc")]
mod poller_timers {
    use oscall::event::{Event, Poller, Timer};
    use oscall::time::Clock;

    use super::poller::wait;
    use super::*;

    const MILLISECOND: Duration = Duration::from_millis(1);

    fn kind(result: oscall::Result<()>) -> ErrorKind {
        result.unwrap_err().kind()
    }

    fn monotonic() -> Duration {
        Clock::Monotonic.now().unwrap()
    }

    /// Waits for one event, which must be the expiry of the timer `token`
    /// and nothing else, and returns how many times it says the timer
    /// expired.
    fn expiry(poller: &Poller, token: usize) -> u64 {
        let events = wait(poller, Some(LONG));
        assert_eq!(events.len(), 1, "{events:?}");
        let event = events[0];
        assert!(event.is_timer() && !event.is_wake(), "{event:?}");
        assert_eq!(event.token(), token, "{event:?}");
        assert_eq!(event.readiness(), Readiness::empty());
        assert!(event.expirations() >= 1, "{event:?}");
        assert_eq!(
            format!("{event:?}"),
            format!("Event {{ token: {token}, timer: {} }}", event.expirations())
        );
        event.expirations()
    }

    /// Asserts that the poller has nothing to report, now and for a moment.
    pub fn assert_quiet(poller: &Poller) {
        let start = Instant::now();
        let events = wait(poller, Some(SHORT));
        assert!(events.is_empty(), "{events:?}");
        assert_waited(start, SHORT);
    }

    #[test]
    fn contract() {
        assert_eq!(
            Timer::every(MILLISECOND),
            Timer::after(MILLISECOND).repeating(MILLISECOND)
        );
        assert_ne!(Timer::after(MILLISECOND), Timer::at(MILLISECOND));
        assert_ne!(Timer::after(MILLISECOND), Timer::every(MILLISECOND));
        assert!(format!("{:?}", Timer::after(MILLISECOND)).contains("Timer"));
        // An event that is no timer's.
        assert!(!Event::EMPTY.is_timer());
        assert_eq!(Event::EMPTY.expirations(), 0);

        let poller = Poller::new().unwrap();
        // What a timer must be.
        assert_eq!(
            kind(poller.register_timer(usize::MAX, Timer::after(LONG))),
            ErrorKind::InvalidInput
        );
        assert_eq!(
            kind(poller.register_timer(1, Timer::every(ZERO))),
            ErrorKind::InvalidInput
        );
        // Nothing was registered by the calls that failed.
        assert_eq!(
            kind(poller.modify_timer(1, Timer::after(LONG))),
            ErrorKind::NotFound
        );
        assert_eq!(kind(poller.deregister_timer(1)), ErrorKind::NotFound);
        assert_eq!(
            kind(poller.deregister_timer(usize::MAX)),
            ErrorKind::NotFound
        );
        assert_eq!(
            kind(poller.modify_timer(usize::MAX, Timer::after(LONG))),
            ErrorKind::InvalidInput
        );

        // A token is one timer.
        poller.register_timer(1, Timer::after(LONG)).unwrap();
        for timer in [Timer::after(LONG), Timer::every(MILLISECOND)] {
            assert_eq!(
                kind(poller.register_timer(1, timer)),
                ErrorKind::AlreadyExists
            );
        }
        assert_eq!(
            kind(poller.modify_timer(1, Timer::after(LONG).repeating(ZERO))),
            ErrorKind::InvalidInput
        );
        // Zero is a token like another.
        poller.register_timer(0, Timer::after(LONG)).unwrap();
        poller.modify_timer(1, Timer::every(LONG)).unwrap();
        assert_quiet(&poller);
        poller.deregister_timer(1).unwrap();
        assert_eq!(kind(poller.deregister_timer(1)), ErrorKind::NotFound);
        assert_eq!(
            kind(poller.modify_timer(1, Timer::after(LONG))),
            ErrorKind::NotFound
        );
        assert_eq!(
            kind(poller.register_timer(0, Timer::after(LONG))),
            ErrorKind::AlreadyExists
        );
        poller.register_timer(1, Timer::after(LONG)).unwrap();
        assert_quiet(&poller);
        // Dropped with its timers.
    }

    #[test]
    fn one_shot() {
        let poller = Poller::new().unwrap();
        let delays = [
            ZERO,
            Duration::from_micros(300),
            Duration::from_millis(3),
            Duration::from_millis(40),
            Duration::from_millis(250),
        ];
        for (token, delay) in delays.into_iter().enumerate() {
            let start = Instant::now();
            poller.register_timer(token, Timer::after(delay)).unwrap();
            assert_eq!(expiry(&poller, token), 1);
            assert_waited(start, delay);
            // It expired once, and is registered still.
            assert_quiet(&poller);
            assert_eq!(
                kind(poller.register_timer(token, Timer::after(delay))),
                ErrorKind::AlreadyExists
            );
        }

        // A wait with no timeout ends with the timer (on WASI too, where
        // nothing else could end it).
        let delay = Duration::from_millis(20);
        let start = Instant::now();
        poller.modify_timer(0, Timer::after(delay)).unwrap();
        let mut events = [Event::EMPTY; 4];
        assert_eq!(poller.wait(&mut events, None).unwrap(), 1);
        assert!(events[0].is_timer() && events[0].token() == 0);
        assert_waited(start, delay);

        // A wait that only looks finds a timer that is due (in a moment at
        // most: the expiry may travel through the system).
        poller.modify_timer(1, Timer::after(ZERO)).unwrap();
        let start = Instant::now();
        loop {
            let events = wait(&poller, Some(ZERO));
            if !events.is_empty() {
                assert_eq!(events.len(), 1, "{events:?}");
                assert!(events[0].is_timer() && events[0].token() == 1);
                break;
            }
            assert!(start.elapsed() < LONG);
        }

        // A timeout that ends before the timer ends the wait, with nothing.
        let delay = 4 * SHORT;
        let start = Instant::now();
        poller.modify_timer(2, Timer::after(delay)).unwrap();
        assert_quiet(&poller);
        assert_eq!(expiry(&poller, 2), 1);
        assert_waited(start, delay);
        assert_quiet(&poller);
    }

    #[test]
    fn deadline() {
        let poller = Poller::new().unwrap();
        let deadline = monotonic() + Duration::from_millis(30);
        poller.register_timer(1, Timer::at(deadline)).unwrap();
        assert_eq!(expiry(&poller, 1), 1);
        // On the very clock the deadline is of: not a nanosecond early.
        let now = monotonic();
        assert!(now >= deadline, "{now:?} < {deadline:?}");

        // A deadline that has passed is due at once.
        for deadline in [ZERO, monotonic() / 2, monotonic()] {
            poller.modify_timer(1, Timer::at(deadline)).unwrap();
            assert_eq!(expiry(&poller, 1), 1);
        }
        assert_quiet(&poller);

        // Beyond what any clock reaches: never.
        poller.modify_timer(1, Timer::at(Duration::MAX)).unwrap();
        poller
            .register_timer(2, Timer::after(Duration::MAX))
            .unwrap();
        poller
            .register_timer(3, Timer::every(Duration::MAX))
            .unwrap();
        assert_quiet(&poller);
        // And they are not in the way of the others.
        let start = Instant::now();
        poller.register_timer(4, Timer::after(SHORT)).unwrap();
        assert_eq!(expiry(&poller, 4), 1);
        assert_waited(start, SHORT);
        for token in 1..=4 {
            poller.deregister_timer(token).unwrap();
        }
        assert_quiet(&poller);
    }

    #[test]
    fn periodic() {
        const PERIOD: Duration = Duration::from_millis(20);

        let poller = Poller::new().unwrap();
        let start = Instant::now();
        poller.register_timer(7, Timer::every(PERIOD)).unwrap();
        let mut total = 0;
        while total < 5 {
            total += expiry(&poller, 7);
            // The nth expiry is no earlier than n periods.
            assert_waited(start, PERIOD * total as u32);
        }
        // Not collected for five periods and a half since an expiry was:
        // one event, which counts five of them at least.
        std::thread::sleep(PERIOD * 11 / 2);
        let missed = expiry(&poller, 7);
        assert!(missed >= 5, "{missed}");
        total += missed;
        assert_waited(start, PERIOD * total as u32);
        // And the timer goes on from there, on the same schedule.
        total += expiry(&poller, 7);
        assert_waited(start, PERIOD * total as u32);

        // The first expiry need not be a period away.
        poller
            .modify_timer(7, Timer::after(ZERO).repeating(LONG))
            .unwrap();
        assert_eq!(expiry(&poller, 7), 1);
        assert_quiet(&poller);

        // A one-shot timer in its place, then nothing.
        let start = Instant::now();
        poller.modify_timer(7, Timer::after(PERIOD)).unwrap();
        assert_eq!(expiry(&poller, 7), 1);
        assert_waited(start, PERIOD);
        assert_quiet(&poller);
        poller
            .modify_timer(7, Timer::every(Duration::from_millis(2)))
            .unwrap();
        expiry(&poller, 7);
        poller.deregister_timer(7).unwrap();
        std::thread::sleep(Duration::from_millis(10));
        assert_quiet(&poller);
    }

    #[test]
    fn many_in_order() {
        const COUNT: usize = 300;
        const STEP: Duration = Duration::from_micros(100);

        let poller = Poller::new().unwrap();
        let base = monotonic() + Duration::from_millis(20);
        let deadline = |token: usize| base + STEP * token as u32;
        // Registered in an order that is not that of the deadlines.
        for index in 0..COUNT {
            let token = index * 91 % COUNT;
            poller
                .register_timer(token, Timer::at(deadline(token)))
                .unwrap();
        }
        // Reported in the order of the deadlines, through a buffer that
        // holds a few, and none before its time.
        let mut events = [Event::EMPTY; 7];
        let mut next = 0;
        while next < COUNT {
            let count = poller.wait(&mut events, Some(LONG)).unwrap();
            assert!(count > 0, "timer {next} did not expire");
            let now = monotonic();
            for event in &events[..count] {
                assert!(event.is_timer(), "{event:?}");
                assert_eq!(event.token(), next, "{event:?}");
                assert_eq!(event.expirations(), 1);
                assert!(now >= deadline(next), "{next}: {now:?}");
                next += 1;
            }
        }
        assert_quiet(&poller);

        // All due before anyone looks: still in order, and all of them.
        let base = monotonic();
        for index in 0..COUNT {
            let token = index * 91 % COUNT;
            let deadline = base + Duration::from_nanos(token as u64);
            poller.modify_timer(token, Timer::at(deadline)).unwrap();
        }
        std::thread::sleep(MILLISECOND);
        let mut next = 0;
        while next < COUNT {
            let count = poller.wait(&mut events, Some(LONG)).unwrap();
            assert!(count > 0, "timer {next} did not expire");
            for event in &events[..count] {
                assert!(event.is_timer() && event.token() == next, "{event:?}");
                next += 1;
            }
        }
        assert_quiet(&poller);

        // Timers of one deadline: in the order they were armed.
        let at = monotonic() + Duration::from_millis(10);
        for token in [5, 3, 9, 1] {
            poller.modify_timer(token, Timer::at(at)).unwrap();
        }
        poller.modify_timer(3, Timer::at(at)).unwrap();
        let mut order = Vec::new();
        while order.len() < 4 {
            let events = wait(&poller, Some(LONG));
            assert!(!events.is_empty());
            order.extend(events.iter().map(|event| {
                assert!(event.is_timer(), "{event:?}");
                event.token()
            }));
        }
        assert_eq!(order, [5, 9, 1, 3]);
        assert_quiet(&poller);
    }

    #[test]
    fn cancel_and_rearm() {
        let poller = Poller::new().unwrap();

        // Cancelled before it expires: nothing comes.
        poller.register_timer(1, Timer::after(2 * SHORT)).unwrap();
        poller.deregister_timer(1).unwrap();
        let start = Instant::now();
        assert!(wait(&poller, Some(4 * SHORT)).is_empty());
        assert_waited(start, 4 * SHORT);

        // Cancelled after it expired, before a wait collected it: nothing
        // comes either.
        for timer in [Timer::after(ZERO), Timer::every(MILLISECOND)] {
            poller.register_timer(1, timer).unwrap();
            std::thread::sleep(5 * MILLISECOND);
            poller.deregister_timer(1).unwrap();
            assert_quiet(&poller);
        }

        // Armed again once it has expired.
        poller.register_timer(1, Timer::after(MILLISECOND)).unwrap();
        assert_eq!(expiry(&poller, 1), 1);
        for delay in [SHORT, MILLISECOND, ZERO] {
            let start = Instant::now();
            poller.modify_timer(1, Timer::after(delay)).unwrap();
            assert_eq!(expiry(&poller, 1), 1);
            assert_waited(start, delay);
        }
        assert_quiet(&poller);

        // Moved later before it expires: the first deadline is void.
        let start = Instant::now();
        poller.modify_timer(1, Timer::after(SHORT)).unwrap();
        poller.modify_timer(1, Timer::after(5 * SHORT)).unwrap();
        assert_eq!(expiry(&poller, 1), 1);
        assert_waited(start, 5 * SHORT);

        // Moved sooner.
        let start = Instant::now();
        poller.modify_timer(1, Timer::after(LONG)).unwrap();
        poller.modify_timer(1, Timer::after(SHORT)).unwrap();
        assert_eq!(expiry(&poller, 1), 1);
        assert_waited(start, SHORT);
        assert!(start.elapsed() < LONG);

        // Given another schedule after it expired and before a wait
        // collected it: the old expiry is forgotten, with its count.
        poller.modify_timer(1, Timer::every(MILLISECOND)).unwrap();
        std::thread::sleep(10 * MILLISECOND);
        let start = Instant::now();
        poller.modify_timer(1, Timer::after(SHORT)).unwrap();
        assert_eq!(expiry(&poller, 1), 1);
        assert_waited(start, SHORT);
        assert_quiet(&poller);

        // The earliest of several is cancelled: the others keep their
        // time.
        let start = Instant::now();
        poller.register_timer(2, Timer::after(MILLISECOND)).unwrap();
        poller.register_timer(3, Timer::after(2 * SHORT)).unwrap();
        poller.deregister_timer(2).unwrap();
        assert_eq!(expiry(&poller, 3), 1);
        assert_waited(start, 2 * SHORT);
        assert_quiet(&poller);
    }

    /// Another thread changes the timers while this one waits.
    #[cfg(not(target_family = "wasm"))]
    #[test]
    fn changed_while_waiting() {
        let pause = Duration::from_millis(100);
        let delay = Duration::from_millis(40);
        let poller = Poller::new().unwrap();
        // One that is far, so that the system's timer is armed already.
        poller.register_timer(1, Timer::after(LONG * 20)).unwrap();

        // Registered: the wait in progress reports it, in time.
        std::thread::scope(|scope| {
            let waiter = scope.spawn(|| (wait(&poller, None), Instant::now()));
            std::thread::sleep(pause);
            let start = Instant::now();
            poller.register_timer(2, Timer::after(delay)).unwrap();
            let (events, end) = waiter.join().unwrap();
            assert_eq!(events.len(), 1, "{events:?}");
            assert!(events[0].is_timer() && events[0].token() == 2);
            let elapsed = end - start;
            assert!(elapsed + Duration::from_micros(100) >= delay, "{elapsed:?}");
        });

        // Moved sooner.
        std::thread::scope(|scope| {
            let waiter = scope.spawn(|| (wait(&poller, Some(LONG)), Instant::now()));
            std::thread::sleep(pause);
            let start = Instant::now();
            poller.modify_timer(1, Timer::after(delay)).unwrap();
            let (events, end) = waiter.join().unwrap();
            assert_eq!(events.len(), 1, "{events:?}");
            assert!(events[0].is_timer() && events[0].token() == 1);
            let elapsed = end - start;
            assert!(elapsed + Duration::from_micros(100) >= delay, "{elapsed:?}");
        });

        // Cancelled, and moved later: the wait goes on to its timeout.
        poller.modify_timer(1, Timer::after(2 * pause)).unwrap();
        poller.modify_timer(2, Timer::after(2 * pause)).unwrap();
        std::thread::scope(|scope| {
            let start = Instant::now();
            let waiter = scope.spawn(|| (wait(&poller, Some(4 * pause)), Instant::now()));
            std::thread::sleep(pause / 2);
            poller.deregister_timer(1).unwrap();
            poller.modify_timer(2, Timer::after(LONG)).unwrap();
            let (events, end) = waiter.join().unwrap();
            assert!(events.is_empty(), "{events:?}");
            let elapsed = end - start;
            assert!(
                elapsed + Duration::from_micros(100) >= 4 * pause,
                "{elapsed:?}"
            );
        });

        // Several threads wait: an expiry goes to one of them.
        poller.modify_timer(2, Timer::after(delay)).unwrap();
        std::thread::scope(|scope| {
            let waiters: Vec<_> = (0..4)
                .map(|_| scope.spawn(|| wait(&poller, Some(6 * delay))))
                .collect();
            let events: Vec<_> = waiters
                .into_iter()
                .flat_map(|waiter| waiter.join().unwrap())
                .collect();
            assert_eq!(events.len(), 1, "{events:?}");
            assert!(events[0].is_timer() && events[0].token() == 2);
        });
        assert_quiet(&poller);
    }

    /// Timers, a socket and a wake-up in one poller.
    #[cfg(not(target_family = "wasm"))]
    #[test]
    fn with_sockets_and_wake() {
        use oscall::event::Mode;
        use oscall::net;

        use super::sockets::{NONE, drain, udp};

        // The token of the socket is also a timer's.
        const TOKEN: usize = 3;

        let poller = Poller::new().unwrap();
        let socket = udp();
        net::set_nonblocking(&socket, true).unwrap();
        poller
            .register(&socket, TOKEN, Interest::READABLE, Mode::LEVEL)
            .unwrap();
        poller.register_timer(TOKEN, Timer::after(LONG)).unwrap();
        poller
            .register_timer(8, Timer::every(Duration::from_millis(5)))
            .unwrap();

        let addr = net::local_addr(&socket).unwrap();
        assert_eq!(net::send_to(&udp(), b"data", &addr, NONE).unwrap(), 4);
        poller.modify_timer(TOKEN, Timer::after(ZERO)).unwrap();
        poller.wake().unwrap();
        // Everything is reported, each for what it is, whatever the order
        // and the number of waits it takes.
        let (mut woken, mut received, mut timer, mut ticks) = (false, 0, false, 0);
        let start = Instant::now();
        while !(woken && received == 4 && timer && ticks >= 3) {
            for event in wait(&poller, Some(LONG)) {
                if event.is_wake() {
                    assert!(!woken && !event.is_timer(), "{event:?}");
                    woken = true;
                } else if event.is_timer() && event.token() == TOKEN {
                    assert!(!timer, "{event:?}");
                    assert_eq!(event.expirations(), 1);
                    timer = true;
                } else if event.is_timer() {
                    assert_eq!(event.token(), 8, "{event:?}");
                    ticks += event.expirations();
                } else {
                    assert_eq!(event.token(), TOKEN, "{event:?}");
                    assert!(event.readiness().is_readable(), "{event:?}");
                    assert_eq!(event.expirations(), 0);
                    // (An event may be of before the datagram was read.)
                    received += drain(&socket);
                }
            }
            assert!(start.elapsed() < LONG);
        }
        poller.deregister_timer(8).unwrap();
        assert_quiet(&poller);
        // The timer and the socket of one token are two registrations.
        poller.deregister_timer(TOKEN).unwrap();
        poller.deregister(&socket).unwrap();
        assert_quiet(&poller);
    }
}

/// Child processes as events of a poller. The children are the system's
/// command interpreter: `/bin/sh`, `cmd.exe`.
#[cfg(all(feature = "alloc", not(target_family = "wasm")))]
mod poller_children {
    use oscall::event::Poller;
    use oscall::process::{Child, Command, ExitStatus, Stdio};
    use oscall::{AsHandle, OwnedHandle, io};

    use super::poller::wait;
    use super::poller_timers::assert_quiet;
    use super::*;

    #[cfg(not(windows))]
    fn shell() -> String {
        "/bin/sh".to_owned()
    }
    #[cfg(windows)]
    fn shell() -> String {
        system32("cmd.exe")
    }
    #[cfg(windows)]
    fn system32(name: &str) -> String {
        format!("{}\\System32\\{name}", std::env::var("SystemRoot").unwrap())
    }

    /// The option of [`shell`] that takes a command.
    const RUN: &str = if cfg!(windows) { "/C" } else { "-c" };

    /// A child that exits at once, with `code`.
    fn exiting(code: i32) -> Child {
        let shell = shell();
        let script = format!("exit {code}");
        Command::new(&shell)
            .args(&[RUN, script.as_str()])
            .stdin(Stdio::Null)
            .stdout(Stdio::Null)
            .stderr(Stdio::Null)
            .spawn()
            .unwrap()
    }

    /// A child that runs until the pipe returned, which is its standard
    /// input, is closed, or until it is killed; and a pipe that ends when
    /// the child has exited, which is its standard output.
    fn blocked() -> (Child, OwnedHandle, OwnedHandle) {
        let (input, feed) = io::pipe().unwrap();
        let (end, output) = io::pipe().unwrap();
        #[cfg(windows)]
        let (program, args) = (system32("findstr.exe"), vec!["x"]);
        #[cfg(not(windows))]
        let (program, args) = (shell(), vec!["-c", "read line"]);
        let child = Command::new(&program)
            .args(&args)
            .stdin(Stdio::Handle(input.as_handle()))
            .stdout(Stdio::Handle(output.as_handle()))
            .stderr(Stdio::Null)
            .spawn()
            .unwrap();
        (child, feed, end)
    }

    /// Waits until the child that has the other end of `end` has exited:
    /// the pipe is closed by then, or a moment before.
    fn exited(end: OwnedHandle) {
        let mut buf = [0; 64];
        while io::read(&end, &mut buf).unwrap() > 0 {}
        std::thread::sleep(Duration::from_millis(100));
    }

    /// The status of a child whose exit was reported: it is there to
    /// collect. (On macOS, in a moment: the system tells of the exit
    /// before it lets the process be waited for.)
    fn status(child: &mut Child) -> ExitStatus {
        let start = Instant::now();
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                return status;
            }
            if !cfg!(target_os = "macos") {
                panic!("the child was reported and has not exited");
            }
            assert!(start.elapsed() < LONG);
            std::thread::yield_now();
        }
    }

    /// Waits for one event, which must be that of the child registered
    /// with `token`.
    fn exit_event(poller: &Poller, token: usize) {
        let events = wait(poller, Some(LONG));
        assert_eq!(events.len(), 1, "{events:?}");
        let event = events[0];
        assert!(!event.is_wake() && !event.is_timer(), "{event:?}");
        assert_eq!(event.token(), token, "{event:?}");
        assert!(event.readiness().is_readable(), "{event:?}");
        assert_eq!(event.expirations(), 0);
    }

    fn kind(result: oscall::Result<()>) -> ErrorKind {
        result.unwrap_err().kind()
    }

    #[test]
    fn exit() {
        let poller = Poller::new().unwrap();
        let (mut child, feed, _end) = blocked();
        assert_eq!(
            kind(poller.register_child(&child, usize::MAX)),
            ErrorKind::InvalidInput
        );
        assert_eq!(kind(poller.deregister_child(&child)), ErrorKind::NotFound);
        poller.register_child(&child, 9).unwrap();
        assert_eq!(
            kind(poller.register_child(&child, 10)),
            ErrorKind::AlreadyExists
        );
        // It runs: nothing to report.
        assert_quiet(&poller);
        assert_eq!(child.try_wait().unwrap(), None);

        // It exits: one event, and the status is there.
        drop(feed);
        exit_event(&poller, 9);
        assert!(!status(&mut child).success());
        // Reported once, and registered still.
        assert_quiet(&poller);
        assert_eq!(
            kind(poller.register_child(&child, 10)),
            ErrorKind::AlreadyExists
        );
        poller.deregister_child(&child).unwrap();
        assert_eq!(kind(poller.deregister_child(&child)), ErrorKind::NotFound);
        assert_quiet(&poller);

        // The status of the exit.
        for code in [0, 3] {
            let mut child = exiting(code);
            poller.register_child(&child, 11).unwrap();
            exit_event(&poller, 11);
            assert_eq!(status(&mut child).code(), Some(code));
            poller.deregister_child(&child).unwrap();
        }

        // Killed: an exit like another. And a thread that waits is told.
        let (mut child, _feed, _end) = blocked();
        poller.register_child(&child, 12).unwrap();
        std::thread::scope(|scope| {
            let waiter = scope.spawn(|| exit_event(&poller, 12));
            std::thread::sleep(SHORT);
            child.kill().unwrap();
            waiter.join().unwrap();
        });
        assert!(!status(&mut child).success());
        poller.deregister_child(&child).unwrap();
        assert_quiet(&poller);
    }

    #[test]
    fn exited_before_registration() {
        let poller = Poller::new().unwrap();

        // Exited, and not waited for.
        let (mut child, feed, end) = blocked();
        drop(feed);
        exited(end);
        poller.register_child(&child, 1).unwrap();
        exit_event(&poller, 1);
        assert!(!status(&mut child).success());
        assert_quiet(&poller);
        poller.deregister_child(&child).unwrap();

        // Exited, and waited for: the status is known, and the event comes
        // all the same.
        let mut child = exiting(4);
        assert_eq!(child.wait().unwrap().code(), Some(4));
        poller.register_child(&child, 2).unwrap();
        exit_event(&poller, 2);
        assert_eq!(child.try_wait().unwrap().unwrap().code(), Some(4));
        assert_quiet(&poller);
        assert_eq!(
            kind(poller.register_child(&child, 2)),
            ErrorKind::AlreadyExists
        );
        poller.deregister_child(&child).unwrap();
        assert_eq!(kind(poller.deregister_child(&child)), ErrorKind::NotFound);

        // Registered while it runs, collected without a look at the
        // poller: the event is there afterwards.
        let mut child = exiting(5);
        poller.register_child(&child, 3).unwrap();
        assert_eq!(child.wait().unwrap().code(), Some(5));
        exit_event(&poller, 3);
        poller.deregister_child(&child).unwrap();
        assert_quiet(&poller);
    }

    #[test]
    fn many() {
        const COUNT: usize = 24;

        let poller = Poller::new().unwrap();
        let mut children: Vec<Child> = (0..COUNT).map(|code| exiting(code as i32)).collect();
        for (token, child) in children.iter().enumerate() {
            poller.register_child(child, token).unwrap();
        }
        // Each is reported once, in whatever order they exit.
        let mut reported = [false; COUNT];
        let mut left = COUNT;
        let start = Instant::now();
        while left > 0 {
            for event in wait(&poller, Some(LONG)) {
                assert!(!event.is_wake() && !event.is_timer(), "{event:?}");
                assert!(event.readiness().is_readable(), "{event:?}");
                let token = event.token();
                assert!(!reported[token], "{event:?}");
                reported[token] = true;
                left -= 1;
                assert_eq!(status(&mut children[token]).code(), Some(token as i32));
            }
            assert!(start.elapsed() < LONG, "{left} children were not reported");
        }
        assert_quiet(&poller);
        for child in &children {
            poller.deregister_child(child).unwrap();
        }
        assert_quiet(&poller);
    }

    #[test]
    fn deregistered_while_running() {
        let poller = Poller::new().unwrap();
        let (mut child, feed, end) = blocked();
        poller.register_child(&child, 1).unwrap();
        assert_quiet(&poller);
        poller.deregister_child(&child).unwrap();
        // It exits with nobody to tell.
        drop(feed);
        exited(end);
        assert_quiet(&poller);
        assert!(!child.wait().unwrap().success());
        assert_quiet(&poller);

        // Registered again while it runs, in another poller as well:
        // both are told.
        let other = Poller::new().unwrap();
        let (mut child, feed, _end) = blocked();
        poller.register_child(&child, 2).unwrap();
        poller.deregister_child(&child).unwrap();
        poller.register_child(&child, 3).unwrap();
        other.register_child(&child, 4).unwrap();
        assert_quiet(&poller);
        drop(feed);
        exit_event(&poller, 3);
        exit_event(&other, 4);
        assert!(!status(&mut child).success());
        // A poller dropped with a child registered.
        drop(other);
        poller.deregister_child(&child).unwrap();
        assert_quiet(&poller);
    }

    /// Any waitable handle, on Windows: a thread's, a process's.
    #[cfg(windows)]
    #[test]
    fn windows_handles() {
        use std::os::windows::io::AsRawHandle;

        use oscall::BorrowedHandle;
        use oscall::event::windows;

        let poller = Poller::new().unwrap();
        let (stop, stopped) = std::sync::mpsc::channel::<()>();
        let thread = std::thread::spawn(move || {
            let _ = stopped.recv();
        });
        // SAFETY: the handle stays open as long as `thread` is not joined.
        let handle = unsafe { BorrowedHandle::borrow_raw(thread.as_raw_handle()) };

        assert_eq!(
            kind(windows::register(&poller, &handle, usize::MAX)),
            ErrorKind::InvalidInput
        );
        assert_eq!(
            kind(windows::modify(&poller, &handle, 1)),
            ErrorKind::NotFound
        );
        assert_eq!(
            kind(windows::deregister(&poller, &handle)),
            ErrorKind::NotFound
        );
        windows::register(&poller, &handle, 1).unwrap();
        assert_eq!(
            kind(windows::register(&poller, &handle, 2)),
            ErrorKind::AlreadyExists
        );
        // The thread runs: its handle is not signaled.
        assert_quiet(&poller);
        // Another token, while nothing has been reported.
        windows::modify(&poller, &handle, 2).unwrap();
        assert_quiet(&poller);
        drop(stop);
        exit_event(&poller, 2);
        // Reported once; armed again, it is at once: a thread that has
        // ended stays signaled.
        assert_quiet(&poller);
        for token in [3, 4] {
            windows::modify(&poller, &handle, token).unwrap();
            exit_event(&poller, token);
            assert_quiet(&poller);
        }
        windows::deregister(&poller, &handle).unwrap();
        assert_eq!(
            kind(windows::deregister(&poller, &handle)),
            ErrorKind::NotFound
        );
        // Registered when it is signaled already; deregistered before the
        // event is collected: nothing comes.
        windows::register(&poller, &handle, 5).unwrap();
        exit_event(&poller, 5);
        windows::modify(&poller, &handle, 6).unwrap();
        windows::deregister(&poller, &handle).unwrap();
        assert_quiet(&poller);
        thread.join().unwrap();

        // A child is its process handle.
        let (mut child, feed, _end) = blocked();
        poller.register_child(&child, 7).unwrap();
        assert_eq!(
            kind(windows::register(&poller, &child, 8)),
            ErrorKind::AlreadyExists
        );
        windows::modify(&poller, &child, 8).unwrap();
        assert_quiet(&poller);
        drop(feed);
        exit_event(&poller, 8);
        assert!(!status(&mut child).success());
        windows::deregister(&poller, &child).unwrap();
        assert_eq!(kind(poller.deregister_child(&child)), ErrorKind::NotFound);
        assert_quiet(&poller);
    }
}

/// Console control events as events of a poller, on Windows. An event goes
/// to every process of a group: the test runs this binary again as a child
/// with a group of its own, which sends itself the events.
#[cfg(all(windows, feature = "alloc"))]
mod poller_console {
    use oscall::event::{Event, Poller, Timer};
    use oscall::process::windows::{self, CommandExt};
    use oscall::process::{self, Command, Signals, Stdio};
    use oscall::{AsHandle, io};

    use super::*;

    /// Says what went wrong and ends the process with `code`: the parent
    /// reports both.
    fn fail(code: i32, what: &dyn std::fmt::Debug) -> ! {
        println!("step {code}: {what:?}");
        process::exit(code)
    }

    fn check(condition: bool, code: i32) {
        if !condition {
            fail(code, &"not so");
        }
    }

    /// One wait of the poller, whose events must all be those of the
    /// subscription, registered with token 3; and how many there were.
    fn events(poller: &Poller, timeout: Duration, code: i32) -> usize {
        let mut events = [Event::EMPTY; 4];
        let count = poller.wait(&mut events, Some(timeout)).unwrap();
        for event in &events[..count] {
            if event.token() != 3 || !event.readiness().is_readable() || event.is_timer() {
                fail(code, &&events[..count]);
            }
        }
        count
    }

    /// Ctrl-Break for the group of this process, which is alone in it.
    fn send() {
        windows::send_ctrl_event(windows::CTRL_BREAK, process::id()).unwrap();
    }

    /// Waits until the poller has told of an event that is there to take,
    /// and takes it. An event of the poller with nothing to take is a hint
    /// that was not needed: when the handler finds the poller just
    /// registered, both may tell of one event.
    ///
    /// Every event this process sends itself is taken so before the
    /// subscription is dropped: the system delivers it on a thread of its
    /// own, when it gets to it, and an event that finds nobody listening
    /// terminates the process.
    fn take(poller: &Poller, signals: &Signals, code: i32) {
        loop {
            if events(poller, LONG, code) == 0 {
                fail(code, &"no event");
            }
            match signals.try_next() {
                Some(windows::CTRL_BREAK) => return,
                Some(other) => fail(code, &other),
                None => {}
            }
        }
    }

    /// Lets the poller say what it still has to, hints of events that were
    /// taken already, until it is quiet: nothing is there to take.
    fn settle(poller: &Poller, signals: &Signals, code: i32) {
        while events(poller, Duration::from_millis(300), code) > 0 {}
        check(signals.try_next().is_none(), code);
    }

    /// Nothing from the poller for a moment, not even a hint.
    fn quiet(poller: &Poller, code: i32) {
        check(events(poller, Duration::from_millis(300), code) == 0, code);
    }

    /// The child: does what `OSCALL_TEST_HELPER` says, and nothing in an
    /// ordinary run.
    #[test]
    fn helper_child_process() {
        let Some(mode) = std::env::var_os("OSCALL_TEST_HELPER") else {
            return;
        };
        assert_eq!(mode, "console");
        let signals = Signals::new(&[windows::CTRL_BREAK]).unwrap();
        let poller = Poller::new().unwrap();
        // Something else in the poller.
        poller.register_timer(3, Timer::after(10 * LONG)).unwrap();
        let unknown = poller.deregister_signals(&signals).unwrap_err().kind();
        check(unknown == ErrorKind::NotFound, 10);
        poller.register_signals(&signals, 3).unwrap();
        let twice = poller.register_signals(&signals, 4).unwrap_err().kind();
        check(twice == ErrorKind::AlreadyExists, 11);
        quiet(&poller, 12);

        // An event: reported, and there to take. Then another.
        for _ in 0..3 {
            send();
            take(&poller, &signals, 13);
        }
        settle(&poller, &signals, 14);

        // Deregistered: nothing is reported, and the event is there.
        poller.deregister_signals(&signals).unwrap();
        let unknown = poller.deregister_signals(&signals).unwrap_err().kind();
        check(unknown == ErrorKind::NotFound, 15);
        send();
        quiet(&poller, 16);
        // Registered with the event pending (or about to be): reported;
        // and another poller is told as well.
        std::thread::sleep(Duration::from_millis(500));
        let other = Poller::new().unwrap();
        poller.register_signals(&signals, 3).unwrap();
        other.register_signals(&signals, 3).unwrap();
        take(&poller, &signals, 17);
        check(events(&other, LONG, 18) > 0, 18);
        settle(&poller, &signals, 19);
        settle(&other, &signals, 20);
        send();
        take(&poller, &signals, 21);
        check(events(&other, LONG, 22) > 0, 22);
        settle(&other, &signals, 23);

        // A poller dropped with the subscription registered: the handler
        // has nothing left of it.
        drop(other);
        send();
        take(&poller, &signals, 24);
        settle(&poller, &signals, 25);
        // The subscription dropped while registered, and another of the
        // same events: the registration that was left is in the way until
        // it is removed, and reports nothing.
        drop(signals);
        let signals = Signals::new(&[windows::CTRL_BREAK]).unwrap();
        send();
        check(
            signals.wait(Some(LONG)) == Ok(Some(windows::CTRL_BREAK)),
            26,
        );
        quiet(&poller, 27);
        let stale = poller.register_signals(&signals, 3).unwrap_err().kind();
        check(stale == ErrorKind::AlreadyExists, 28);
        poller.deregister_signals(&signals).unwrap();
        poller.register_signals(&signals, 3).unwrap();
        send();
        take(&poller, &signals, 29);
        // The poller dropped first, then an event, then the subscription.
        drop(poller);
        send();
        check(
            signals.wait(Some(LONG)) == Ok(Some(windows::CTRL_BREAK)),
            30,
        );
        drop(signals);
        process::exit(42);
    }

    #[test]
    fn console_events() {
        let exe = std::env::current_exe().unwrap();
        let mut env: Vec<Vec<u8>> = std::env::vars_os()
            .filter(|(name, _)| name != "OSCALL_TEST_HELPER")
            .map(|(name, value)| [name.as_encoded_bytes(), b"=", value.as_encoded_bytes()].concat())
            .collect();
        env.push(b"OSCALL_TEST_HELPER=console".to_vec());
        let (read, write) = io::pipe().unwrap();
        let mut child = Command::new(exe.as_os_str().as_encoded_bytes())
            .args(&[
                "--exact",
                "--nocapture",
                "poller_console::helper_child_process",
            ])
            .env(&env)
            .stdin(Stdio::Null)
            .stdout(Stdio::Handle(write.as_handle()))
            .stderr(Stdio::Handle(write.as_handle()))
            .new_process_group()
            .spawn()
            .unwrap();
        drop(write);
        // What it says, until it exits; and the exit is an event too.
        let poller = Poller::new().unwrap();
        poller.register_child(&child, 1).unwrap();
        let mut output = Vec::new();
        let mut buf = [0u8; 1024];
        while let Ok(read) = io::read(&read, &mut buf)
            && read > 0
        {
            output.extend_from_slice(&buf[..read]);
        }
        let mut events = [Event::EMPTY; 4];
        assert_eq!(poller.wait(&mut events, Some(LONG)).unwrap(), 1);
        assert_eq!(events[0].token(), 1);
        let status = child.try_wait().unwrap().unwrap();
        assert_eq!(
            status.code(),
            Some(42),
            "{status} {}",
            String::from_utf8_lossy(&output)
        );
        poller.deregister_child(&child).unwrap();
    }
}
