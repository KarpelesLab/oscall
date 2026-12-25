//! Sockets: TCP, UDP and Unix-domain, their addresses and their options.

mod common;

/// Everywhere there are sockets to create.
#[cfg(not(target_family = "wasm"))]
mod sockets {
    use std::io::{Read, Write};
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::time::{Duration, Instant};

    use oscall::ErrorKind;
    use oscall::io::{IoSlice, IoSliceMut};
    use oscall::net::{
        self, Address, AsSocket, BorrowedSocket, Family, OwnedSocket, Protocol, RecvFlags,
        SendFlags, Shutdown, Type, UnixAddr,
    };

    use super::common;

    /// Linux, with or without a C library.
    const LINUX: bool = cfg!(any(target_os = "linux", target_os = "fullrust"));
    const NONE: SendFlags = SendFlags::empty();
    const PLAIN: RecvFlags = RecvFlags::empty();

    fn v4(port: u16) -> Address {
        SocketAddr::from((Ipv4Addr::LOCALHOST, port)).into()
    }

    fn v6(port: u16) -> Address {
        SocketAddr::from((Ipv6Addr::LOCALHOST, port)).into()
    }

    /// The Unix-domain address of a path (as a string: `Path` is a path to
    /// oscall only with its `std` feature).
    fn unix(path: &std::path::Path) -> Address {
        UnixAddr::new(path.to_str().unwrap()).unwrap().into()
    }

    fn tcp(family: Family) -> OwnedSocket {
        net::socket(family, Type::Stream, Protocol::Default).unwrap()
    }

    fn udp(family: Family) -> OwnedSocket {
        net::socket(family, Type::Datagram, Protocol::Default).unwrap()
    }

    /// A socket of `ty` bound to a free port of the IPv6 loopback, or `None`
    /// on a host that has no IPv6 or no `::1` (containers, often). Any other
    /// failure is a failure.
    fn bound_v6(ty: Type) -> Option<OwnedSocket> {
        let socket = match net::socket(Family::Ipv6, ty, Protocol::Default) {
            Ok(socket) => socket,
            Err(err) if err == ErrorKind::Unsupported => {
                eprintln!("no IPv6 on this host: skipped");
                return None;
            }
            Err(err) => panic!("{err}"),
        };
        match net::bind(&socket, &v6(0)) {
            Ok(()) => Some(socket),
            Err(err) if err == ErrorKind::AddrNotAvailable => {
                eprintln!("no ::1 on this host: skipped");
                None
            }
            Err(err) => panic!("{err}"),
        }
    }

    /// Borrows the socket of a `std` type, without needing the `std` feature
    /// of oscall (the tests also run without it).
    #[cfg(windows)]
    fn socket_of<T: std::os::windows::io::AsRawSocket>(socket: &T) -> BorrowedSocket<'_> {
        // SAFETY: the socket stays open as long as `socket` is borrowed.
        unsafe { BorrowedSocket::borrow_raw(socket.as_raw_socket() as net::RawSocket) }
    }

    #[cfg(not(windows))]
    fn socket_of<T: std::os::fd::AsRawFd>(socket: &T) -> BorrowedSocket<'_> {
        // SAFETY: the socket stays open as long as `socket` is borrowed.
        unsafe { BorrowedSocket::borrow_raw(socket.as_raw_fd()) }
    }

    /// Calls `f` until it stops failing with one of `retry`, for a few
    /// seconds: for what the network stack does a moment after a call.
    fn eventually<T>(retry: &[ErrorKind], mut f: impl FnMut() -> oscall::Result<T>) -> T {
        let start = Instant::now();
        loop {
            match f() {
                Ok(value) => return value,
                Err(err) if retry.contains(&err.kind()) && start.elapsed().as_secs() < 20 => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(err) => panic!("{err}"),
            }
        }
    }

    /// A listener on the loopback of `family`, a client connected to it and
    /// the server's end of the connection.
    fn tcp_trio(listener: OwnedSocket) -> (OwnedSocket, OwnedSocket, OwnedSocket) {
        net::listen(&listener, 8).unwrap();
        let addr = net::local_addr(&listener).unwrap();
        let client = tcp(addr.family());
        net::connect(&client, &addr).unwrap();
        let (server, peer) = net::accept(&listener).unwrap();
        assert_eq!(peer, net::local_addr(&client).unwrap());
        assert_eq!(net::peer_addr(&server).unwrap(), peer);
        assert_eq!(net::peer_addr(&client).unwrap(), addr);
        assert_eq!(net::local_addr(&server).unwrap(), addr);
        (listener, client, server)
    }

    fn tcp_v4_trio() -> (OwnedSocket, OwnedSocket, OwnedSocket) {
        let listener = tcp(Family::Ipv4);
        net::bind(&listener, &v4(0)).unwrap();
        tcp_trio(listener)
    }

    /// Sends all of `data` and reads it back at the other end, a piece at a
    /// time: the test has one thread, and a socket holds only so much (8 KiB
    /// for a Unix-domain socket on macOS) before sending waits for a reader.
    fn echo(from: &OwnedSocket, to: &OwnedSocket, data: &[u8]) {
        let mut buf = vec![0; data.len()];
        let mut got = 0;
        for piece in data.chunks(2048) {
            let mut sent = 0;
            while sent < piece.len() {
                sent += net::send(from, &piece[sent..], NONE).unwrap();
            }
            let end = got + piece.len();
            while got < end {
                let n = net::recv(to, &mut buf[got..end], PLAIN).unwrap();
                assert_ne!(n, 0);
                got += n;
            }
        }
        assert_eq!(buf, data);
    }

    fn stream_checks(client: &OwnedSocket, server: &OwnedSocket) {
        echo(client, server, b"hello");
        echo(server, client, b"world");
        let big: Vec<u8> = (0..20_000u32).map(|i| i as u8).collect();
        echo(client, server, &big);

        // Peeking leaves the data in place.
        assert_eq!(net::send(client, b"peek", NONE).unwrap(), 4);
        let mut buf = [0; 4];
        assert_eq!(net::recv(server, &mut buf, RecvFlags::PEEK).unwrap(), 4);
        assert_eq!(&buf, b"peek");
        let mut buf = [0; 4];
        assert_eq!(net::recv(server, &mut buf, PLAIN).unwrap(), 4);
        assert_eq!(&buf, b"peek");

        // WAIT_ALL gathers what arrives in pieces.
        assert_eq!(net::send(client, b"ab", NONE).unwrap(), 2);
        assert_eq!(net::send(client, b"cd", NONE).unwrap(), 2);
        let mut buf = [0; 4];
        assert_eq!(net::recv(server, &mut buf, RecvFlags::WAIT_ALL).unwrap(), 4);
        assert_eq!(&buf, b"abcd");

        vectored_stream_checks(client, server);

        // Shutting down the write half gives the peer the end of the
        // stream, after the data; the other direction still works.
        assert_eq!(net::send(client, b"bye", NONE).unwrap(), 3);
        net::shutdown(client, Shutdown::Write).unwrap();
        let mut buf = [0; 8];
        assert_eq!(net::recv(server, &mut buf, PLAIN).unwrap(), 3);
        assert_eq!(net::recv(server, &mut buf, PLAIN).unwrap(), 0);
        assert_eq!(
            net::send(client, b"x", NONE).unwrap_err().kind(),
            ErrorKind::BrokenPipe
        );
        echo(server, client, b"still open");
        // The read half the peer has closed can be shut down all the same
        // (macOS would say the socket is not connected, and do nothing).
        net::shutdown(server, Shutdown::Read).unwrap();
        net::shutdown(server, Shutdown::Both).unwrap();
        assert_eq!(net::recv(client, &mut buf, PLAIN).unwrap(), 0);
    }

    /// Several buffers travel as their concatenation would.
    fn vectored_stream_checks(client: &OwnedSocket, server: &OwnedSocket) {
        let bufs = [
            IoSlice::new(b"hel"),
            IoSlice::new(b""),
            IoSlice::new(b"lo "),
            IoSlice::new(b"world"),
        ];
        assert_eq!(net::send_vectored(client, &bufs, NONE).unwrap(), 11);
        let (mut a, mut b, mut c) = ([0u8; 4], [0u8; 0], [0u8; 7]);
        // Peeking fills what has arrived, from the first buffer on.
        let mut bufs = [
            IoSliceMut::new(&mut a),
            IoSliceMut::new(&mut b),
            IoSliceMut::new(&mut c),
        ];
        let peeked = net::recv_vectored(server, &mut bufs, RecvFlags::PEEK).unwrap();
        assert!(peeked.len > 0 && peeked.len <= 11 && !peeked.truncated);
        assert_eq!(a[..peeked.len.min(4)], b"hell"[..peeked.len.min(4)]);
        let (mut a, mut c) = ([0u8; 4], [0u8; 7]);
        let mut bufs = [
            IoSliceMut::new(&mut a),
            IoSliceMut::new(&mut b),
            IoSliceMut::new(&mut c),
        ];
        let got = net::recv_vectored(server, &mut bufs, RecvFlags::WAIT_ALL).unwrap();
        assert_eq!((got.len, got.truncated), (11, false));
        assert_eq!((&a, &c), (b"hell", b"o world"));

        // A stream is never truncated: what does not fit stays.
        let bufs = [IoSlice::new(b"abcdef")];
        assert_eq!(net::send_vectored(client, &bufs, NONE).unwrap(), 6);
        let mut a = [0u8; 6];
        let (head, tail) = a.split_at_mut(2);
        let (mid, tail) = tail.split_at_mut(2);
        let mut bufs = [IoSliceMut::new(head), IoSliceMut::new(mid)];
        let (got, from) = net::recv_from_vectored(server, &mut bufs, RecvFlags::WAIT_ALL).unwrap();
        assert_eq!((got.len, got.truncated), (4, false));
        // A connected stream reports no address, or its peer's.
        assert!(
            from == Address::Unix(UnixAddr::unnamed()) || from == net::peer_addr(server).unwrap(),
            "{from:?}"
        );
        let mut bufs = [IoSliceMut::new(tail)];
        let got = net::recv_vectored(server, &mut bufs, RecvFlags::WAIT_ALL).unwrap();
        assert_eq!((got.len, got.truncated), (2, false));
        assert_eq!(&a, b"abcdef");

        // No buffer at all sends nothing, and more than 1024 are refused
        // before the system sees them.
        assert_eq!(net::send_vectored(client, &[], NONE).unwrap(), 0);
        let many = [IoSlice::new(b"x"); 1025];
        assert_eq!(
            net::send_vectored(client, &many, NONE).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
        assert_eq!(
            net::send_vectored(client, &many[..1024], NONE).unwrap(),
            1024
        );
        let mut all = [0u8; 1025];
        let mut bufs: Vec<IoSliceMut<'_>> = all.chunks_mut(1).map(IoSliceMut::new).collect();
        assert_eq!(
            net::recv_vectored(server, &mut bufs, PLAIN)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput
        );
        bufs.pop();
        let got = net::recv_vectored(server, &mut bufs, RecvFlags::WAIT_ALL).unwrap();
        assert_eq!((got.len, got.truncated), (1024, false));
        drop(bufs);
        assert!(all[..1024].iter().all(|&byte| byte == b'x'));
    }

    /// Datagrams made of several buffers, and the truncation `recv` hides.
    fn vectored_datagram_checks(
        a: &OwnedSocket,
        b: &OwnedSocket,
        addr_a: Address,
        addr_b: Address,
    ) {
        let bufs = [
            IoSlice::new(b"ping"),
            IoSlice::new(b"-"),
            IoSlice::new(b"pong"),
        ];
        assert_eq!(net::send_to_vectored(a, &bufs, &addr_b, NONE).unwrap(), 9);
        let (mut head, mut tail) = ([0u8; 4], [0u8; 16]);
        let mut into = [IoSliceMut::new(&mut head), IoSliceMut::new(&mut tail)];
        let (got, from) = net::recv_from_vectored(b, &mut into, PLAIN).unwrap();
        assert_eq!((got.len, got.truncated, from), (9, false, addr_a));
        assert_eq!((&head, &tail[..5]), (b"ping", &b"-pong"[..]));

        // A datagram longer than the buffers is cut, and said to be: when
        // peeked at, and when taken.
        let bufs = [IoSlice::new(b"01234"), IoSlice::new(b"56789")];
        assert_eq!(net::send_to_vectored(a, &bufs, &addr_b, NONE).unwrap(), 10);
        assert_eq!(
            net::send_to_vectored(a, &bufs[..1], &addr_b, NONE).unwrap(),
            5
        );
        let (mut head, mut tail) = ([0u8; 2], [0u8; 2]);
        let mut into = [IoSliceMut::new(&mut head), IoSliceMut::new(&mut tail)];
        let got = net::recv_vectored(b, &mut into, RecvFlags::PEEK).unwrap();
        assert_eq!((got.len, got.truncated), (4, true));
        let (got, from) = net::recv_from_vectored(b, &mut into, PLAIN).unwrap();
        assert_eq!((got.len, got.truncated, from), (4, true, addr_a));
        assert_eq!((&head, &tail), (b"01", b"23"));
        // One that fits exactly is whole.
        let mut exact = [0u8; 5];
        let got = net::recv_vectored(b, &mut [IoSliceMut::new(&mut exact)], PLAIN).unwrap();
        assert_eq!((got.len, got.truncated, &exact), (5, false, b"01234"));

        // No buffer at all is an empty datagram to send, and no room to
        // receive.
        assert_eq!(net::send_to_vectored(a, &[], &addr_b, NONE).unwrap(), 0);
        let mut buf = [0u8; 8];
        let got = net::recv_vectored(b, &mut [IoSliceMut::new(&mut buf)], PLAIN).unwrap();
        assert_eq!((got.len, got.truncated), (0, false));
        assert_eq!(net::send_to_vectored(a, &bufs, &addr_b, NONE).unwrap(), 10);
        // With no room at all macOS does not wait for a datagram: until one
        // has arrived, it answers at once that it received nothing.
        let start = Instant::now();
        let got = loop {
            let got = net::recv_vectored(b, &mut [], PLAIN).unwrap();
            let waited = !cfg!(target_os = "macos") || start.elapsed().as_secs() >= 20;
            if got.truncated || waited {
                break got;
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        assert_eq!((got.len, got.truncated), (0, true));

        let many = [IoSlice::new(b"x"); 1025];
        assert_eq!(
            net::send_to_vectored(a, &many, &addr_b, NONE)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput
        );
    }

    #[test]
    fn tcp_v4() {
        let (listener, client, server) = tcp_v4_trio();
        let addr = net::local_addr(&listener).unwrap().as_ip().unwrap();
        assert!(addr.is_ipv4() && addr.ip().is_loopback() && addr.port() != 0);
        assert_eq!(net::local_addr(&listener).unwrap().family(), Family::Ipv4);
        for socket in [&listener, &client, &server] {
            assert_eq!(net::socket_type(socket).unwrap(), Type::Stream);
        }
        stream_checks(&client, &server);
    }

    #[test]
    fn tcp_v6() {
        let Some(listener) = bound_v6(Type::Stream) else {
            return;
        };
        let (listener, client, server) = tcp_trio(listener);
        let addr = net::local_addr(&listener).unwrap().as_ip().unwrap();
        assert!(addr.is_ipv6() && addr.ip().is_loopback() && addr.port() != 0);
        assert_eq!(net::local_addr(&listener).unwrap().family(), Family::Ipv6);
        stream_checks(&client, &server);
    }

    #[test]
    fn tcp_explicit_protocol_and_flags() {
        let listener = net::socket(Family::Ipv4, Type::Stream, Protocol::Tcp).unwrap();
        net::bind(&listener, &v4(0)).unwrap();
        let (_listener, client, server) = tcp_trio(listener);

        assert_eq!(
            net::send(&client, b"direct", SendFlags::DONT_ROUTE).unwrap(),
            6
        );
        let mut buf = [0; 6];
        assert_eq!(
            net::recv(&server, &mut buf, RecvFlags::WAIT_ALL).unwrap(),
            6
        );
        assert_eq!(&buf, b"direct");

        // Out-of-band data travels beside the stream.
        assert_eq!(net::send(&client, b"!", SendFlags::OUT_OF_BAND).unwrap(), 1);
        assert_eq!(net::send(&client, b"in", NONE).unwrap(), 2);
        let mut urgent = [0; 1];
        // Until it arrives the call fails, each system in its own way.
        let start = Instant::now();
        loop {
            match net::recv(&server, &mut urgent, RecvFlags::OUT_OF_BAND) {
                Ok(n) => {
                    assert_eq!((n, &urgent), (1, b"!"));
                    break;
                }
                Err(err) if start.elapsed().as_secs() >= 20 => panic!("{err}"),
                Err(_) => std::thread::sleep(Duration::from_millis(5)),
            }
        }
        let mut buf = [0; 2];
        assert_eq!(
            net::recv(&server, &mut buf, RecvFlags::WAIT_ALL).unwrap(),
            2
        );
        assert_eq!(&buf, b"in");
    }

    fn udp_checks(a: &OwnedSocket, b: &OwnedSocket) {
        let addr_a = net::local_addr(a).unwrap();
        let addr_b = net::local_addr(b).unwrap();
        assert_eq!(net::socket_type(a).unwrap(), Type::Datagram);

        assert_eq!(net::send_to(a, b"ping", &addr_b, NONE).unwrap(), 4);
        let mut buf = [0; 16];
        let (n, from) = net::recv_from(b, &mut buf, PLAIN).unwrap();
        assert_eq!((&buf[..n], from), (&b"ping"[..], addr_a));
        assert_eq!(net::send_to(b, b"pong!", &from, NONE).unwrap(), 5);

        // Peeking at a datagram, then taking it.
        let (n, from) = net::recv_from(a, &mut buf, RecvFlags::PEEK).unwrap();
        assert_eq!((&buf[..n], from), (&b"pong!"[..], addr_b));
        let (n, from) = net::recv_from(a, &mut buf, PLAIN).unwrap();
        assert_eq!((&buf[..n], from), (&b"pong!"[..], addr_b));

        vectored_datagram_checks(a, b, addr_a, addr_b);

        // A connected datagram socket has a default destination.
        net::connect(a, &addr_b).unwrap();
        assert_eq!(net::peer_addr(a).unwrap(), addr_b);
        let bufs = [IoSlice::new(b"conn"), IoSlice::new(b"ected")];
        assert_eq!(net::send_vectored(a, &bufs, NONE).unwrap(), 9);
        assert_eq!(net::recv(b, &mut buf, PLAIN).unwrap(), 9);
        assert_eq!(&buf[..9], b"connected");
        assert_eq!(net::send(a, b"connected", NONE).unwrap(), 9);
        assert_eq!(net::recv(b, &mut buf, PLAIN).unwrap(), 9);
        assert_eq!(&buf[..9], b"connected");

        // A datagram longer than the buffer is cut, everywhere, and what is
        // cut is gone.
        assert_eq!(net::send(a, b"0123456789", NONE).unwrap(), 10);
        assert_eq!(net::send(a, b"next", NONE).unwrap(), 4);
        let mut small = [0; 4];
        assert_eq!(net::recv(b, &mut small, RecvFlags::PEEK).unwrap(), 4);
        let (n, from) = net::recv_from(b, &mut small, PLAIN).unwrap();
        assert_eq!((n, &small, from), (4, b"0123", addr_a));
        assert_eq!(net::recv(b, &mut buf, PLAIN).unwrap(), 4);
        assert_eq!(&buf[..4], b"next");

        // An empty datagram is a datagram.
        assert_eq!(net::send(a, b"", NONE).unwrap(), 0);
        assert_eq!(net::recv(b, &mut buf, PLAIN).unwrap(), 0);
    }

    #[test]
    fn udp_v4() {
        let a = net::socket(Family::Ipv4, Type::Datagram, Protocol::Udp).unwrap();
        let b = udp(Family::Ipv4);
        net::bind(&a, &v4(0)).unwrap();
        net::bind(&b, &v4(0)).unwrap();
        udp_checks(&a, &b);
    }

    #[test]
    fn udp_v6() {
        let (Some(a), Some(b)) = (bound_v6(Type::Datagram), bound_v6(Type::Datagram)) else {
            return;
        };
        udp_checks(&a, &b);
    }

    #[test]
    fn unix_stream() {
        let dir = common::tmp_dir("net-unix-stream");
        let path = dir.join("s");
        let addr = unix(&path);
        assert_eq!(addr.family(), Family::Unix);
        assert_eq!(
            addr.as_unix().unwrap().path_bytes(),
            Some(path.to_str().unwrap().as_bytes())
        );
        assert!(addr.as_ip().is_none() && !addr.as_unix().unwrap().is_unnamed());

        let listener = tcp(Family::Unix);
        assert!(
            net::local_addr(&listener)
                .unwrap()
                .as_unix()
                .unwrap()
                .is_unnamed()
        );
        net::bind(&listener, &addr).unwrap();
        assert!(path.exists());
        net::listen(&listener, 8).unwrap();
        assert_eq!(net::local_addr(&listener).unwrap(), addr);

        // The path is taken: a second socket cannot have it.
        let other = tcp(Family::Unix);
        assert_eq!(
            net::bind(&other, &addr).unwrap_err().kind(),
            ErrorKind::AddrInUse
        );

        let client = tcp(Family::Unix);
        net::connect(&client, &addr).unwrap();
        let (server, peer) = net::accept(&listener).unwrap();
        // The client was never bound: it has no name.
        assert_eq!(peer, Address::Unix(UnixAddr::unnamed()));
        assert_eq!(net::peer_addr(&client).unwrap(), addr);
        assert_eq!(net::local_addr(&server).unwrap(), addr);
        assert_eq!(net::socket_type(&server).unwrap(), Type::Stream);
        stream_checks(&client, &server);

        // Nothing listens at a path that is not a socket's.
        let missing = unix(&dir.join("missing"));
        let err = net::connect(&tcp(Family::Unix), &missing).unwrap_err();
        assert!(
            matches!(
                err.kind(),
                ErrorKind::NotFound | ErrorKind::ConnectionRefused
            ),
            "{err}"
        );

        // An unnamed address names nothing.
        let unnamed = Address::Unix(UnixAddr::unnamed());
        for result in [
            net::bind(&other, &unnamed),
            net::connect(&other, &unnamed),
            net::send_to(&other, b"x", &unnamed, NONE).map(drop),
        ] {
            assert_eq!(result.unwrap_err().kind(), ErrorKind::InvalidInput);
        }

        // std connects to the same socket.
        #[cfg(unix)]
        {
            let mut stream = std::os::unix::net::UnixStream::connect(&path).unwrap();
            let (server, _) = net::accept(&listener).unwrap();
            stream.write_all(b"from std").unwrap();
            let mut buf = [0; 8];
            assert_eq!(
                net::recv(&server, &mut buf, RecvFlags::WAIT_ALL).unwrap(),
                8
            );
            assert_eq!(&buf, b"from std");
            assert_eq!(net::send(&server, b"to std", NONE).unwrap(), 6);
            let mut buf = [0; 6];
            stream.read_exact(&mut buf).unwrap();
            assert_eq!(&buf, b"to std");
        }

        drop(listener);
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn unix_addr() {
        assert_eq!(
            UnixAddr::new("").unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
        assert_eq!(
            UnixAddr::new("a\0b").unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
        let long = "x".repeat(108);
        assert_eq!(
            UnixAddr::new(long.as_str()).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
        let addr = UnixAddr::new("dir/socket").unwrap();
        assert_eq!(addr.path_bytes(), Some(&b"dir/socket"[..]));
        assert_eq!(addr, UnixAddr::new(&b"dir/socket"[..]).unwrap());
        assert_ne!(addr, UnixAddr::new("dir/other").unwrap());
        assert_eq!(format!("{addr:?}"), "\"dir/socket\" (path)");
        let unnamed = UnixAddr::unnamed();
        assert!(unnamed.is_unnamed() && unnamed.path_bytes().is_none());
        assert_eq!(format!("{unnamed:?}"), "(unnamed)");
    }

    // Windows has Unix-domain stream sockets only.
    #[cfg(not(windows))]
    #[test]
    fn unix_datagram() {
        let dir = common::tmp_dir("net-unix-dgram");
        let addr_a = unix(&dir.join("a"));
        let addr_b = unix(&dir.join("b"));
        let a = udp(Family::Unix);
        let b = udp(Family::Unix);
        net::bind(&a, &addr_a).unwrap();
        net::bind(&b, &addr_b).unwrap();
        assert_eq!(net::socket_type(&a).unwrap(), Type::Datagram);

        assert_eq!(net::send_to(&a, b"ping", &addr_b, NONE).unwrap(), 4);
        let mut buf = [0; 16];
        let (n, from) = net::recv_from(&b, &mut buf, PLAIN).unwrap();
        assert_eq!((&buf[..n], from), (&b"ping"[..], addr_a));

        vectored_datagram_checks(&a, &b, addr_a, addr_b);

        // A sender that is not bound has no address to report.
        let c = udp(Family::Unix);
        assert_eq!(net::send_to(&c, b"anonymous", &addr_b, NONE).unwrap(), 9);
        let (n, from) = net::recv_from(&b, &mut buf, PLAIN).unwrap();
        assert_eq!(&buf[..n], b"anonymous");
        assert_eq!(from, Address::Unix(UnixAddr::unnamed()));

        net::connect(&a, &addr_b).unwrap();
        assert_eq!(net::send(&a, b"connected", NONE).unwrap(), 9);
        assert_eq!(net::recv(&b, &mut buf, PLAIN).unwrap(), 9);
    }

    /// Options by their numbers, the bytes as the system has them.
    #[cfg(any(target_os = "linux", target_os = "fullrust", target_os = "macos"))]
    #[test]
    fn raw_socket_options() {
        use oscall::net::unix;

        #[cfg(any(target_os = "linux", target_os = "fullrust"))]
        let (sol_socket, so_keepalive, so_type) = (1, 9, 3);
        #[cfg(target_os = "macos")]
        let (sol_socket, so_keepalive, so_type) = (0xffff, 0x8, 0x1008);
        let socket = net::socket(Family::Ipv4, Type::Stream, Protocol::Default).unwrap();
        let get = |name, value: &mut [u8]| {
            // SAFETY: the options yield an `int`, written alone.
            unsafe { unix::getsockopt(&socket, sol_socket, name, value) }
        };
        let mut value = [0xffu8; 8];
        assert_eq!(get(so_keepalive, &mut value).unwrap(), 4);
        assert_eq!(i32::from_ne_bytes(value[..4].try_into().unwrap()), 0);
        // SAFETY: the option takes an `int`.
        unsafe { unix::setsockopt(&socket, sol_socket, so_keepalive, &1i32.to_ne_bytes()) }
            .unwrap();
        assert_eq!(get(so_keepalive, &mut value).unwrap(), 4);
        assert_ne!(i32::from_ne_bytes(value[..4].try_into().unwrap()), 0);
        assert!(net::keepalive(&socket).unwrap());
        // SOCK_STREAM is 1 on both.
        assert_eq!(get(so_type, &mut value).unwrap(), 4);
        assert_eq!(i32::from_ne_bytes(value[..4].try_into().unwrap()), 1);
        // An option of no level.
        // SAFETY: refused.
        let error = unsafe { unix::setsockopt(&socket, 0x7fff, 1, &[0; 4]) }.unwrap_err();
        assert!(error.raw_os_error() != 0);
    }

    #[cfg(any(target_os = "linux", target_os = "fullrust", target_os = "macos"))]
    #[test]
    fn unix_pair() {
        use oscall::net::unix;

        let (a, b) = unix::pair(Type::Stream).unwrap();
        assert_eq!(net::socket_type(&a).unwrap(), Type::Stream);
        for socket in [&a, &b] {
            let local = net::local_addr(socket).unwrap();
            assert!(local.as_unix().unwrap().is_unnamed());
        }
        // Nothing to read: a blocking socket would wait, unless told not to.
        let mut buf = [0; 8];
        assert_eq!(
            net::recv(&a, &mut buf, unix::RECV_DONT_WAIT)
                .unwrap_err()
                .kind(),
            ErrorKind::WouldBlock
        );
        assert_eq!(net::send(&a, b"one", unix::SEND_DONT_WAIT).unwrap(), 3);
        assert_eq!(
            net::recv(&b, &mut buf, RecvFlags::PEEK | unix::RECV_DONT_WAIT).unwrap(),
            3
        );
        assert_eq!(net::recv(&b, &mut buf, unix::RECV_DONT_WAIT).unwrap(), 3);
        stream_checks(&a, &b);

        let (a, b) = unix::pair(Type::Datagram).unwrap();
        assert_eq!(net::socket_type(&b).unwrap(), Type::Datagram);
        assert_eq!(net::send(&a, b"one", NONE).unwrap(), 3);
        assert_eq!(net::send(&a, b"two!", NONE).unwrap(), 4);
        assert_eq!(net::recv(&b, &mut buf, PLAIN).unwrap(), 3);
        let (n, from) = net::recv_from(&b, &mut buf, PLAIN).unwrap();
        assert_eq!((n, from), (4, Address::Unix(UnixAddr::unnamed())));

        // The peer is gone: no signal, an error.
        let (a, b) = unix::pair(Type::Stream).unwrap();
        drop(b);
        default_sigpipe();
        assert_eq!(
            net::send(&a, b"x", NONE).unwrap_err().kind(),
            ErrorKind::BrokenPipe
        );
    }

    /// Whether the pipe whose read end is `read` has no write end left
    /// anywhere: reading says the end, rather than that it would wait.
    #[cfg(any(target_os = "linux", target_os = "fullrust", target_os = "macos"))]
    fn pipe_is_closed(read: &oscall::OwnedHandle) -> bool {
        oscall::io::set_nonblocking(read, true).unwrap();
        let mut buf = [0; 1];
        match oscall::io::read(read, &mut buf) {
            Ok(0) => true,
            Err(err) if err == ErrorKind::WouldBlock => false,
            other => panic!("{other:?}"),
        }
    }

    #[cfg(any(target_os = "linux", target_os = "fullrust", target_os = "macos"))]
    #[test]
    fn unix_handles() {
        use oscall::net::unix::{self, ReceivedHandles};
        use oscall::{AsHandle, OwnedHandle, io};

        fn outcome(got: ReceivedHandles) -> (usize, bool, usize, bool) {
            (got.len, got.truncated, got.handles, got.handles_truncated)
        }

        let (a, b) = unix::pair(Type::Stream).unwrap();
        let (read, write) = io::pipe().unwrap();
        let (c, d) = unix::pair(Type::Datagram).unwrap();
        let bufs = [IoSlice::new(b"take"), IoSlice::new(b" these")];
        let handles = [write.as_handle(), d.as_handle()];
        assert_eq!(
            unix::send_with_handles(&a, &bufs, &handles, NONE).unwrap(),
            10
        );
        // The sender's own handles are its own to close.
        drop((write, d));
        assert!(!pipe_is_closed(&read));

        let mut slots: [Option<OwnedHandle>; 4] = [None, None, None, None];
        let mut buf = [0u8; 32];
        let mut into = [IoSliceMut::new(&mut buf)];
        let got = unix::recv_with_handles(&b, &mut into, &mut slots, PLAIN).unwrap();
        assert_eq!(outcome(got), (10, false, 2, false));
        assert_eq!(&buf[..10], b"take these");
        assert!(slots[2].is_none() && slots[3].is_none());
        let write = slots[0].take().unwrap();
        let d = OwnedSocket::from(slots[1].take().unwrap());
        // Like every handle of oscall, they are private to the process.
        assert!(!io::is_inheritable(&write).unwrap());
        assert!(!io::is_inheritable(d.as_handle()).unwrap());
        // They are the same pipe and the same socket.
        assert_eq!(io::write(&write, b"through").unwrap(), 7);
        io::set_nonblocking(&read, false).unwrap();
        assert_eq!(io::read(&read, &mut buf).unwrap(), 7);
        assert_eq!(&buf[..7], b"through");
        assert_eq!(net::send(&c, b"datagram", NONE).unwrap(), 8);
        assert_eq!(net::recv(&d, &mut buf, PLAIN).unwrap(), 8);
        assert_eq!(net::socket_type(&d).unwrap(), Type::Datagram);
        // And the only ones left.
        drop(write);
        assert!(pipe_is_closed(&read));

        // Without handles it is `send_vectored` and `recv_vectored`.
        assert_eq!(unix::send_with_handles(&a, &bufs, &[], NONE).unwrap(), 10);
        let mut into = [IoSliceMut::new(&mut buf)];
        let got = unix::recv_with_handles(&b, &mut into, &mut slots, PLAIN).unwrap();
        assert_eq!(outcome(got), (10, false, 0, false));
        assert!(slots.iter().all(|slot| slot.is_none()));

        // More handles than slots: the first ones are delivered, the others
        // closed, and said to be. None stays open out of reach.
        let pipes: Vec<_> = (0..3).map(|_| io::pipe().unwrap()).collect();
        let handles: Vec<_> = pipes.iter().map(|(_, write)| write.as_handle()).collect();
        let one = [IoSlice::new(b"!")];
        for slots in 0..2 {
            let (a, b) = unix::pair(Type::Stream).unwrap();
            let pipes: Vec<_> = (0..3).map(|_| io::pipe().unwrap()).collect();
            let handles: Vec<_> = pipes.iter().map(|(_, write)| write.as_handle()).collect();
            assert_eq!(
                unix::send_with_handles(&a, &one, &handles, NONE).unwrap(),
                1
            );
            let reads: Vec<_> = pipes.into_iter().map(|(read, _)| read).collect();
            let mut few = [None];
            let mut into = [IoSliceMut::new(&mut buf)];
            let got = unix::recv_with_handles(&b, &mut into, &mut few[..slots], PLAIN).unwrap();
            assert_eq!(outcome(got), (1, false, slots, true));
            assert_eq!(few[0].is_some(), slots == 1);
            drop(few);
            for read in &reads {
                assert!(pipe_is_closed(read), "a handle leaked ({slots} slots)");
            }
        }

        // A receiver that asks for no handle gets the data alone.
        assert_eq!(
            unix::send_with_handles(&a, &one, &handles, NONE).unwrap(),
            1
        );
        drop(handles);
        let reads: Vec<_> = pipes.into_iter().map(|(read, _)| read).collect();
        assert_eq!(net::recv(&b, &mut buf, PLAIN).unwrap(), 1);
        for read in &reads {
            assert!(pipe_is_closed(read), "a handle leaked to recv");
        }

        // With a datagram, and one that is cut.
        let (a, b) = unix::pair(Type::Datagram).unwrap();
        let (read, write) = io::pipe().unwrap();
        let data = [IoSlice::new(b"0123456789")];
        let handles = [write.as_handle()];
        assert_eq!(
            unix::send_with_handles(&a, &data, &handles, NONE).unwrap(),
            10
        );
        drop(write);
        let mut small = [0u8; 4];
        let mut into = [IoSliceMut::new(&mut small)];
        let got = unix::recv_with_handles(&b, &mut into, &mut slots, PLAIN).unwrap();
        assert_eq!(outcome(got), (4, true, 1, false));
        assert!(!pipe_is_closed(&read));
        slots[0] = None;
        assert!(pipe_is_closed(&read));

        // As many handles as a message takes, and one too many. (A process
        // has few descriptors by default on macOS: fewer there.)
        let count = if cfg!(target_os = "macos") {
            32
        } else {
            unix::MAX_HANDLES
        };
        let (read, write) = io::pipe().unwrap();
        let many = vec![write.as_handle(); unix::MAX_HANDLES + 1];
        assert_eq!(
            unix::send_with_handles(&a, &one, &many, NONE)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput
        );
        let sent = unix::send_with_handles(&a, &one, &many[..count], NONE);
        assert_eq!(sent.map_err(|err| err.raw_os_error()), Ok(1));
        drop(many);
        drop(write);
        let mut all: Vec<Option<OwnedHandle>> = (0..count).map(|_| None).collect();
        let mut into = [IoSliceMut::new(&mut buf)];
        let got = unix::recv_with_handles(&b, &mut into, &mut all, PLAIN).unwrap();
        assert_eq!(outcome(got), (1, false, count, false));
        assert!(all.iter().all(|slot| slot.is_some()));
        assert!(!pipe_is_closed(&read));
        drop(all);
        assert!(pipe_is_closed(&read));

        // Peeking at handles is refused.
        let mut into = [IoSliceMut::new(&mut buf)];
        assert_eq!(
            unix::recv_with_handles(&b, &mut into, &mut slots, RecvFlags::PEEK)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput
        );
    }

    /// How many pidfds the process has open. No other test of this file
    /// makes one.
    #[cfg(any(target_os = "linux", target_os = "fullrust"))]
    fn open_pidfds() -> usize {
        std::fs::read_dir("/proc/self/fd")
            .unwrap()
            .filter_map(|entry| std::fs::read_link(entry.ok()?.path()).ok())
            .filter(|target| target.to_string_lossy().contains("pidfd"))
            .count()
    }

    /// The pidfd of the sender that Linux adds on a socket with
    /// `SO_PASSPIDFD` is not left open.
    #[cfg(any(target_os = "linux", target_os = "fullrust"))]
    #[test]
    fn unix_handles_pidfd() {
        use oscall::net::unix;
        use oscall::{AsHandle, OwnedHandle, io};

        const SOL_SOCKET: i32 = 1;
        const SO_PASSPIDFD: i32 = 76;
        for ty in [Type::Stream, Type::Datagram] {
            let (a, b) = unix::pair(ty).unwrap();
            // SAFETY: the option takes an `int`.
            let set =
                unsafe { unix::setsockopt(&b, SOL_SOCKET, SO_PASSPIDFD, &1i32.to_ne_bytes()) };
            if set.is_err() {
                // Before Linux 6.5.
                return;
            }
            let before = open_pidfds();
            let (read, write) = io::pipe().unwrap();
            let one = [IoSlice::new(b"!")];
            for handles in [&[][..], &[write.as_handle()][..]] {
                for _ in 0..4 {
                    assert_eq!(unix::send_with_handles(&a, &one, handles, NONE).unwrap(), 1);
                    let mut slots: [Option<OwnedHandle>; 2] = [None, None];
                    let mut buf = [0u8; 4];
                    let mut into = [IoSliceMut::new(&mut buf)];
                    let got = unix::recv_with_handles(&b, &mut into, &mut slots, PLAIN).unwrap();
                    assert_eq!((got.len, got.handles), (1, handles.len()));
                    assert!(!got.handles_truncated);
                }
            }
            assert_eq!(open_pidfds(), before, "a pidfd leaked ({ty:?})");
            drop(write);
            assert!(pipe_is_closed(&read));
        }
    }

    /// The effective user and group of this process, from the system.
    #[cfg(any(target_os = "linux", target_os = "fullrust"))]
    fn my_ids() -> (u32, u32) {
        // `Uid:` and `Gid:` list the real, effective, saved and filesystem
        // identifiers.
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let effective = |key: &str| -> u32 {
            let line = status.lines().find(|line| line.starts_with(key)).unwrap();
            line.split_whitespace().nth(2).unwrap().parse().unwrap()
        };
        (effective("Uid:"), effective("Gid:"))
    }

    #[cfg(target_os = "macos")]
    fn my_ids() -> (u32, u32) {
        unsafe extern "C" {
            fn geteuid() -> u32;
            fn getegid() -> u32;
        }
        // SAFETY: the two functions take nothing and cannot fail.
        unsafe { (geteuid(), getegid()) }
    }

    #[cfg(any(target_os = "linux", target_os = "fullrust", target_os = "macos"))]
    #[test]
    fn unix_peer_cred() {
        use oscall::net::unix;

        let (uid, gid) = my_ids();
        let pid = Some(std::process::id());
        let check = |socket: &OwnedSocket| {
            let cred = unix::peer_cred(socket).unwrap();
            assert_eq!((cred.uid, cred.gid, cred.pid), (uid, gid, pid), "{cred:?}");
        };
        let (a, b) = unix::pair(Type::Stream).unwrap();
        check(&a);
        check(&b);

        let dir = common::tmp_dir("net-unix-cred");
        let addr = unix(&dir.join("s"));
        let listener = tcp(Family::Unix);
        // Not connected: no peer.
        let err = unix::peer_cred(&listener).unwrap_err();
        assert!(
            matches!(
                err.kind(),
                ErrorKind::NotConnected | ErrorKind::InvalidInput
            ),
            "{err}"
        );
        net::bind(&listener, &addr).unwrap();
        net::listen(&listener, 8).unwrap();
        let client = tcp(Family::Unix);
        net::connect(&client, &addr).unwrap();
        let (server, _) = net::accept(&listener).unwrap();
        check(&client);
        check(&server);

        // Not a Unix-domain socket: no credentials.
        let (_listener, client, _server) = tcp_v4_trio();
        let err = unix::peer_cred(&client).unwrap_err();
        assert!(
            matches!(
                err.kind(),
                ErrorKind::NotConnected | ErrorKind::InvalidInput | ErrorKind::Unsupported
            ),
            "{err}"
        );
    }

    #[cfg(any(target_os = "linux", target_os = "fullrust"))]
    #[test]
    fn unix_abstract() {
        use oscall::net::linux;

        // Abstract names are global to the network namespace: make it ours.
        let name = format!("oscall-test-{}\0with-nul", std::process::id());
        let unix = linux::abstract_addr(name.as_bytes()).unwrap();
        assert_eq!(linux::abstract_name(&unix), Some(name.as_bytes()));
        assert!(unix.path_bytes().is_none() && !unix.is_unnamed());
        assert!(linux::abstract_name(&UnixAddr::unnamed()).is_none());
        assert!(linux::abstract_name(&UnixAddr::new("path").unwrap()).is_none());
        assert_eq!(
            linux::abstract_addr(&[b'x'; 108]).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
        linux::abstract_addr(&[b'x'; 107]).unwrap();
        let addr = Address::from(unix);

        let listener = tcp(Family::Unix);
        net::bind(&listener, &addr).unwrap();
        net::listen(&listener, 8).unwrap();
        assert_eq!(net::local_addr(&listener).unwrap(), addr);
        let client = tcp(Family::Unix);
        let client_name = format!("oscall-test-client-{}", std::process::id());
        let client_addr = Address::from(linux::abstract_addr(client_name.as_bytes()).unwrap());
        net::bind(&client, &client_addr).unwrap();
        net::connect(&client, &addr).unwrap();
        let (server, peer) = net::accept(&listener).unwrap();
        assert_eq!(peer, client_addr);
        assert_eq!(net::peer_addr(&client).unwrap(), addr);
        echo(&client, &server, b"abstract");
    }

    #[test]
    fn options() {
        let socket = tcp(Family::Ipv4);
        assert_eq!(net::take_error(&socket).unwrap(), None);
        assert_eq!(net::socket_type(&socket).unwrap(), Type::Stream);

        for value in [true, false, true] {
            net::set_reuse_addr(&socket, value).unwrap();
            assert_eq!(net::reuse_addr(&socket).unwrap(), value);
            net::set_nodelay(&socket, value).unwrap();
            assert_eq!(net::nodelay(&socket).unwrap(), value);
            net::set_keepalive(&socket, value).unwrap();
            assert_eq!(net::keepalive(&socket).unwrap(), value);
        }

        let second = Duration::from_secs(1);
        assert_eq!(net::linger(&socket).unwrap(), None);
        for (set, get) in [
            (Some(second * 5), Some(second * 5)),
            (Some(Duration::ZERO), Some(Duration::ZERO)),
            // Rounded up to the second.
            (Some(Duration::from_millis(1500)), Some(second * 2)),
            (Some(Duration::from_nanos(1)), Some(second)),
            (None, None),
        ] {
            net::set_linger(&socket, set).unwrap();
            assert_eq!(net::linger(&socket).unwrap(), get);
        }

        // The system may grant more than asked, never less than this.
        net::set_send_buffer_size(&socket, 32 * 1024).unwrap();
        assert!(net::send_buffer_size(&socket).unwrap() >= 32 * 1024);
        net::set_recv_buffer_size(&socket, 48 * 1024).unwrap();
        assert!(net::recv_buffer_size(&socket).unwrap() >= 48 * 1024);

        assert_eq!(net::send_timeout(&socket).unwrap(), None);
        assert_eq!(net::recv_timeout(&socket).unwrap(), None);
        let time = Duration::from_millis(1500);
        let reads_back = timeouts_read_back();
        net::set_send_timeout(&socket, Some(time)).unwrap();
        if reads_back {
            assert_read_back(net::send_timeout(&socket).unwrap(), time);
        }
        assert_eq!(net::recv_timeout(&socket).unwrap(), None);
        net::set_recv_timeout(&socket, Some(time * 2)).unwrap();
        if reads_back {
            assert_read_back(net::recv_timeout(&socket).unwrap(), time * 2);
            assert_read_back(net::send_timeout(&socket).unwrap(), time);
        }
        // The smallest timeout is still one: rounded up to what the system
        // can count.
        net::set_recv_timeout(&socket, Some(Duration::from_nanos(1))).unwrap();
        if reads_back {
            let tiny = net::recv_timeout(&socket).unwrap().unwrap();
            assert!(tiny > Duration::ZERO && tiny < second, "{tiny:?}");
        }
        net::set_send_timeout(&socket, None).unwrap();
        net::set_recv_timeout(&socket, None).unwrap();
        assert_eq!(net::send_timeout(&socket).unwrap(), None);
        assert_eq!(net::recv_timeout(&socket).unwrap(), None);
        // Zero would mean no timeout to the system.
        for result in [
            net::set_send_timeout(&socket, Some(Duration::ZERO)),
            net::set_recv_timeout(&socket, Some(Duration::ZERO)),
        ] {
            assert_eq!(result.unwrap_err().kind(), ErrorKind::InvalidInput);
        }

        assert!(net::ttl(&socket).unwrap() > 0);
        net::set_ttl(&socket, 42).unwrap();
        assert_eq!(net::ttl(&socket).unwrap(), 42);
        assert_eq!(
            net::set_ttl(&socket, u32::MAX).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );

        let socket = udp(Family::Ipv4);
        assert_eq!(net::socket_type(&socket).unwrap(), Type::Datagram);
        for value in [true, false] {
            net::set_broadcast(&socket, value).unwrap();
            assert_eq!(net::broadcast(&socket).unwrap(), value);
            net::set_multicast_loop_v4(&socket, value).unwrap();
            assert_eq!(net::multicast_loop_v4(&socket).unwrap(), value);
        }
        assert_eq!(net::multicast_ttl_v4(&socket).unwrap(), 1);
        net::set_multicast_ttl_v4(&socket, 7).unwrap();
        assert_eq!(net::multicast_ttl_v4(&socket).unwrap(), 7);
        net::set_ttl(&socket, 9).unwrap();
        assert_eq!(net::ttl(&socket).unwrap(), 9);
    }

    #[test]
    fn keepalive_times() {
        let second = Duration::from_secs(1);
        let (_listener, client, server) = tcp_v4_trio();
        // Before a connection and on one, from either end.
        for socket in [&tcp(Family::Ipv4), &client, &server] {
            // The system has defaults, whatever they are.
            assert!(net::keepalive_idle(socket).unwrap() >= second);
            assert!(net::keepalive_interval(socket).unwrap() >= second);
            assert!(net::keepalive_count(socket).unwrap() >= 1);

            net::set_keepalive(socket, true).unwrap();
            net::set_keepalive_idle(socket, second * 90).unwrap();
            assert_eq!(net::keepalive_idle(socket).unwrap(), second * 90);
            net::set_keepalive_interval(socket, second * 15).unwrap();
            assert_eq!(net::keepalive_interval(socket).unwrap(), second * 15);
            net::set_keepalive_count(socket, 5).unwrap();
            assert_eq!(net::keepalive_count(socket).unwrap(), 5);
            // One does not change the others.
            assert_eq!(net::keepalive_idle(socket).unwrap(), second * 90);
            // Rounded up to the second.
            net::set_keepalive_idle(socket, Duration::from_millis(1500)).unwrap();
            assert_eq!(net::keepalive_idle(socket).unwrap(), second * 2);
            net::set_keepalive_interval(socket, Duration::from_nanos(1)).unwrap();
            assert_eq!(net::keepalive_interval(socket).unwrap(), second);
            // Zero is no time and no probe.
            for result in [
                net::set_keepalive_idle(socket, Duration::ZERO),
                net::set_keepalive_interval(socket, Duration::ZERO),
                net::set_keepalive_count(socket, 0),
            ] {
                assert_eq!(result.unwrap_err().kind(), ErrorKind::InvalidInput);
            }
        }
        echo(&client, &server, b"kept alive");
    }

    /// Messages over a connection: Unix-domain on Linux, nowhere else.
    #[test]
    fn seqpacket() {
        let listener = match net::socket(Family::Unix, Type::SeqPacket, Protocol::Default) {
            Ok(socket) => socket,
            Err(err) => {
                if LINUX {
                    panic!("{err}");
                }
                assert_eq!(
                    err.kind(),
                    ErrorKind::Unsupported,
                    "{err} ({})",
                    err.raw_os_error()
                );
                return;
            }
        };
        if !LINUX {
            panic!("this system has Unix-domain SOCK_SEQPACKET after all");
        }
        assert_eq!(net::socket_type(&listener).unwrap(), Type::SeqPacket);
        let dir = common::tmp_dir("net-seqpacket");
        let addr = unix(&dir.join("s"));
        net::bind(&listener, &addr).unwrap();
        net::listen(&listener, 8).unwrap();
        let client = net::socket(Family::Unix, Type::SeqPacket, Protocol::Default).unwrap();
        net::connect(&client, &addr).unwrap();
        let (server, _) = net::accept(&listener).unwrap();
        assert_eq!(net::socket_type(&server).unwrap(), Type::SeqPacket);
        assert_eq!(net::peer_addr(&client).unwrap(), addr);

        // Each send is a message, and is received as one.
        assert_eq!(net::send(&client, b"one", NONE).unwrap(), 3);
        let bufs = [IoSlice::new(b"th"), IoSlice::new(b"ree")];
        assert_eq!(net::send_vectored(&client, &bufs, NONE).unwrap(), 5);
        assert_eq!(net::send(&client, b"0123456789", NONE).unwrap(), 10);
        let mut buf = [0; 16];
        assert_eq!(net::recv(&server, &mut buf, PLAIN).unwrap(), 3);
        assert_eq!(net::recv(&server, &mut buf, PLAIN).unwrap(), 5);
        assert_eq!(&buf[..5], b"three");
        // One that does not fit is cut like a datagram.
        let mut small = [0; 4];
        let got = net::recv_vectored(&server, &mut [IoSliceMut::new(&mut small)], PLAIN).unwrap();
        assert_eq!((got.len, got.truncated, &small), (4, true, b"0123"));
        // It is a connection: the end of it is seen.
        drop(client);
        assert_eq!(net::recv(&server, &mut buf, PLAIN).unwrap(), 0);
    }

    #[cfg(any(target_os = "linux", target_os = "fullrust"))]
    #[test]
    fn seqpacket_pair() {
        use oscall::net::unix;

        let (a, b) = unix::pair(Type::SeqPacket).unwrap();
        assert_eq!(net::socket_type(&a).unwrap(), Type::SeqPacket);
        assert_eq!(net::send(&a, b"one", NONE).unwrap(), 3);
        assert_eq!(net::send(&a, b"two!", NONE).unwrap(), 4);
        let mut buf = [0; 16];
        assert_eq!(net::recv(&b, &mut buf, PLAIN).unwrap(), 3);
        assert_eq!(net::recv(&b, &mut buf, PLAIN).unwrap(), 4);
    }

    #[cfg(any(target_os = "linux", target_os = "fullrust", target_os = "macos"))]
    #[test]
    fn reuse_port() {
        use oscall::net::unix;

        let a = udp(Family::Ipv4);
        assert!(!unix::reuse_port(&a).unwrap());
        unix::set_reuse_port(&a, true).unwrap();
        assert!(unix::reuse_port(&a).unwrap());
        net::bind(&a, &v4(0)).unwrap();
        let addr = net::local_addr(&a).unwrap();
        // A second socket that asks for it shares the address and port.
        let b = udp(Family::Ipv4);
        unix::set_reuse_port(&b, true).unwrap();
        net::bind(&b, &addr).unwrap();
        assert_eq!(net::local_addr(&b).unwrap(), addr);
        // One that does not is refused.
        let c = udp(Family::Ipv4);
        let err = net::bind(&c, &addr).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AddrInUse, "{err}");
        unix::set_reuse_port(&a, false).unwrap();
        assert!(!unix::reuse_port(&a).unwrap());

        // Listeners too.
        let a = tcp(Family::Ipv4);
        unix::set_reuse_port(&a, true).unwrap();
        net::bind(&a, &v4(0)).unwrap();
        net::listen(&a, 8).unwrap();
        let addr = net::local_addr(&a).unwrap();
        let b = tcp(Family::Ipv4);
        unix::set_reuse_port(&b, true).unwrap();
        net::bind(&b, &addr).unwrap();
        net::listen(&b, 8).unwrap();
    }

    #[cfg(any(target_os = "linux", target_os = "fullrust"))]
    #[test]
    fn linux_options() {
        use oscall::net::linux;

        let (listener, client, server) = tcp_v4_trio();
        assert!(!linux::cork(&client).unwrap());
        linux::set_cork(&client, true).unwrap();
        assert!(linux::cork(&client).unwrap());
        // What is written while corked leaves when the cork is taken out
        // (or, the kernel says, after 200 milliseconds).
        assert_eq!(net::send(&client, b"cor", NONE).unwrap(), 3);
        assert_eq!(net::send(&client, b"ked", NONE).unwrap(), 3);
        linux::set_cork(&client, false).unwrap();
        assert!(!linux::cork(&client).unwrap());
        let mut buf = [0; 6];
        assert_eq!(
            net::recv(&server, &mut buf, RecvFlags::WAIT_ALL).unwrap(),
            6
        );
        assert_eq!(&buf, b"corked");

        for value in [false, true] {
            linux::set_quickack(&server, value).unwrap();
            assert_eq!(linux::quickack(&server).unwrap(), value);
        }

        assert_eq!(linux::fastopen(&listener).unwrap(), 0);
        linux::set_fastopen(&listener, 5).unwrap();
        assert_eq!(linux::fastopen(&listener).unwrap(), 5);
        // Before listening as well.
        let fresh = tcp(Family::Ipv4);
        linux::set_fastopen(&fresh, 7).unwrap();
        assert_eq!(linux::fastopen(&fresh).unwrap(), 7);
        linux::set_fastopen(&fresh, 0).unwrap();
        assert_eq!(linux::fastopen(&fresh).unwrap(), 0);
    }

    /// Windows' own `SO_REUSEADDR`: several sockets on one port.
    #[cfg(windows)]
    #[test]
    fn windows_reuse_addr() {
        use oscall::net::windows;

        let a = udp(Family::Ipv4);
        assert!(!windows::reuse_addr(&a).unwrap());
        windows::set_reuse_addr(&a, true).unwrap();
        assert!(windows::reuse_addr(&a).unwrap());
        net::bind(&a, &v4(0)).unwrap();
        let addr = net::local_addr(&a).unwrap();
        let b = udp(Family::Ipv4);
        windows::set_reuse_addr(&b, true).unwrap();
        net::bind(&b, &addr).unwrap();
        assert_eq!(net::local_addr(&b).unwrap(), addr);
        // A socket that did not ask is refused.
        let c = udp(Family::Ipv4);
        let err = net::bind(&c, &addr).unwrap_err();
        assert_eq!(
            err.kind(),
            ErrorKind::AddrInUse,
            "{err} ({})",
            err.raw_os_error()
        );
        // It excludes what the portable option sets when turned off.
        let d = udp(Family::Ipv4);
        net::set_reuse_addr(&d, false).unwrap();
        let err = windows::set_reuse_addr(&d, true).unwrap_err();
        assert_eq!(
            err.kind(),
            ErrorKind::InvalidInput,
            "{err} ({})",
            err.raw_os_error()
        );
        windows::set_reuse_addr(&a, false).unwrap();
        assert!(!windows::reuse_addr(&a).unwrap());
    }

    /// The interface a socket is bound to, where the system tells: Windows
    /// does not.
    #[cfg(not(windows))]
    fn bound_interface(socket: &OwnedSocket) -> Option<u32> {
        Some(net::unix::bound_interface(socket).unwrap())
    }

    #[cfg(windows)]
    fn bound_interface(_: &OwnedSocket) -> Option<u32> {
        None
    }

    fn bind_interface_checks(socket: &OwnedSocket, peer: &OwnedSocket) {
        let loopback = loopback_index();
        let told = |index: u32| cfg!(not(windows)).then_some(index);
        let initial = bound_interface(socket);
        match net::bind_interface(socket, loopback) {
            Ok(()) => {}
            // qemu-user translates the socket options it knows and refuses
            // to set the others, of which this one: a kernel never says
            // that the option does not exist (it has it since Linux 5.0).
            Err(err) if LINUX && err.raw_os_error() == 92 => {
                eprintln!("the emulator has no SO_BINDTOIFINDEX: skipped");
                return;
            }
            Err(err) => panic!("{err} ({})", err.raw_os_error()),
        }
        assert_eq!(initial, told(0));
        assert_eq!(bound_interface(socket), told(loopback));
        // The loopback is the way to a loopback address.
        let to = net::local_addr(peer).unwrap();
        assert_eq!(net::send_to(socket, b"through lo", &to, NONE).unwrap(), 10);
        let mut buf = [0; 16];
        let (n, from) = net::recv_from(peer, &mut buf, PLAIN).unwrap();
        assert_eq!(&buf[..n], b"through lo");
        assert_eq!(from, net::local_addr(socket).unwrap());
        // No interface has this index. macOS says so, and Windows for an
        // IPv6 socket; Linux takes any number, and so does Windows for an
        // IPv4 socket. (On a socket of its own: Linux lets a socket that
        // is bound change its interface only with a privilege.)
        const MISSING: u32 = 0x7fff_fff0;
        let family = net::local_addr(socket).unwrap().family();
        let fresh = udp(family);
        let refused = cfg!(target_os = "macos") || (cfg!(windows) && family == Family::Ipv6);
        match net::bind_interface(&fresh, MISSING) {
            Ok(()) => {
                assert_eq!(bound_interface(&fresh), told(MISSING));
                if refused {
                    panic!("bound to an interface that does not exist");
                }
            }
            Err(err) => {
                if !refused {
                    panic!("{err} ({})", err.raw_os_error());
                }
            }
        }
        assert_eq!(bound_interface(socket), told(loopback));
        assert_eq!(
            net::bind_interface(socket, u32::MAX).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
        // Letting go of the interface is a privilege on Linux.
        match net::bind_interface(socket, 0) {
            Ok(()) => assert_eq!(bound_interface(socket), told(0)),
            Err(err) => {
                if !LINUX {
                    panic!("{err} ({})", err.raw_os_error());
                }
                assert_eq!(err.kind(), ErrorKind::PermissionDenied, "{err}");
            }
        }
    }

    #[test]
    fn bind_interface() {
        let socket = udp(Family::Ipv4);
        let peer = udp(Family::Ipv4);
        net::bind(&socket, &v4(0)).unwrap();
        net::bind(&peer, &v4(0)).unwrap();
        bind_interface_checks(&socket, &peer);
        if let (Some(socket), Some(peer)) = (bound_v6(Type::Datagram), bound_v6(Type::Datagram)) {
            bind_interface_checks(&socket, &peer);
        }
        // A stream socket, before it connects.
        let (listener, _client, _server) = tcp_v4_trio();
        let client = tcp(Family::Ipv4);
        match net::bind_interface(&client, loopback_index()) {
            Ok(()) => {
                net::connect(&client, &net::local_addr(&listener).unwrap()).unwrap();
                let (server, _) = net::accept(&listener).unwrap();
                echo(&client, &server, b"bound");
            }
            Err(err) => assert_eq!(err.raw_os_error(), 92, "{err}"),
        }
    }

    #[test]
    fn options_v6() {
        let socket = match net::socket(Family::Ipv6, Type::Datagram, Protocol::Default) {
            Ok(socket) => socket,
            Err(err) if err == ErrorKind::Unsupported => {
                eprintln!("no IPv6 on this host: skipped");
                return;
            }
            Err(err) => panic!("{err}"),
        };
        for value in [true, false, true] {
            net::set_only_v6(&socket, value).unwrap();
            assert_eq!(net::only_v6(&socket).unwrap(), value);
            net::set_multicast_loop_v6(&socket, value).unwrap();
            assert_eq!(net::multicast_loop_v6(&socket).unwrap(), value);
        }
        // macOS keeps its default to itself.
        let default = net::hop_limit(&socket).unwrap();
        assert!(default <= 255 && (default > 0 || cfg!(target_os = "macos")));
        net::set_hop_limit(&socket, 33).unwrap();
        assert_eq!(net::hop_limit(&socket).unwrap(), 33);
        assert_eq!(net::multicast_hops_v6(&socket).unwrap(), 1);
        net::set_multicast_hops_v6(&socket, 4).unwrap();
        assert_eq!(net::multicast_hops_v6(&socket).unwrap(), 4);
    }

    /// With `set_only_v6(false)` an IPv6 socket also carries IPv4.
    #[test]
    fn dual_stack() {
        let Some(probe) = bound_v6(Type::Stream) else {
            return;
        };
        drop(probe);
        let listener = tcp(Family::Ipv6);
        net::set_only_v6(&listener, false).unwrap();
        let any = SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0));
        net::bind(&listener, &any.into()).unwrap();
        net::listen(&listener, 8).unwrap();
        let port = net::local_addr(&listener).unwrap().as_ip().unwrap().port();

        let client = tcp(Family::Ipv4);
        net::connect(&client, &v4(port)).unwrap();
        let (server, peer) = net::accept(&listener).unwrap();
        let SocketAddr::V6(peer) = peer.as_ip().unwrap() else {
            panic!("{peer:?}");
        };
        assert_eq!(peer.ip().to_ipv4_mapped(), Some(Ipv4Addr::LOCALHOST));
        echo(&client, &server, b"mapped");
    }

    #[test]
    fn multicast_v4() {
        let socket = udp(Family::Ipv4);
        net::bind(&socket, &v4(0)).unwrap();
        let group = Ipv4Addr::new(239, 255, 77, 1);
        let interface = Ipv4Addr::LOCALHOST;
        net::join_multicast_v4(&socket, group, interface).unwrap();
        // Joining twice is an error; leaving what was not joined too.
        assert!(net::join_multicast_v4(&socket, group, interface).is_err());
        net::leave_multicast_v4(&socket, group, interface).unwrap();
        assert!(net::leave_multicast_v4(&socket, group, interface).is_err());
        // Not a multicast address.
        assert!(net::join_multicast_v4(&socket, Ipv4Addr::LOCALHOST, interface).is_err());
    }

    #[test]
    fn multicast_v6() {
        let Some(socket) = bound_v6(Type::Datagram) else {
            return;
        };
        // Interface-local scope: any host with `::1` has an interface for it.
        let group = Ipv6Addr::new(0xff01, 0, 0, 0, 0, 0, 0x77, 1);
        let interface = loopback_index();
        net::join_multicast_v6(&socket, group, interface).unwrap();
        assert!(net::join_multicast_v6(&socket, group, interface).is_err());
        net::leave_multicast_v6(&socket, group, interface).unwrap();
        assert!(net::leave_multicast_v6(&socket, group, interface).is_err());
        assert!(net::join_multicast_v6(&socket, Ipv6Addr::LOCALHOST, interface).is_err());
    }

    /// The index of the loopback interface.
    fn loopback_index() -> u32 {
        let mut index = None;
        net::interfaces(|interface| {
            if interface.is_loopback() && interface.is_up() && index.is_none() {
                index = Some(interface.index());
            }
        })
        .unwrap();
        index.expect("no loopback interface")
    }

    #[test]
    fn interfaces() {
        use std::net::IpAddr;

        let mut list = Vec::new();
        net::interfaces(|interface| {
            let name = interface.name().expect("a name that is not UTF-8");
            assert_eq!(name.as_bytes(), interface.name_bytes());
            assert_eq!(
                interface.flags().contains(net::InterfaceFlags::UP),
                interface.is_up()
            );
            assert_eq!(
                interface.flags().contains(net::InterfaceFlags::LOOPBACK),
                interface.is_loopback()
            );
            list.push((
                interface.index(),
                name.to_string(),
                interface.is_up(),
                interface.is_loopback(),
            ));
        })
        .unwrap();
        eprintln!("{list:?}");
        // Every interface has an index and a name of its own.
        for (at, (index, name, _, _)) in list.iter().enumerate() {
            assert!(*index != 0 && !name.is_empty(), "{list:?}");
            for (other, other_name, _, _) in &list[at + 1..] {
                assert!(index != other && name != other_name, "{list:?}");
            }
        }
        // A host has a loopback, and it is up.
        let loopback = loopback_index();
        let found = list.iter().find(|entry| entry.0 == loopback).unwrap();
        assert!(found.2 && found.3);
        // The system's other ways to name an interface agree.
        for (index, name, _, _) in &list {
            assert_eq!(system_index(name), Some(*index), "{name}");
        }

        let mut addrs = Vec::new();
        net::interface_addrs(|addr| {
            addrs.push((addr.interface(), addr.addr(), addr.prefix_len()));
        })
        .unwrap();
        eprintln!("{addrs:?}");
        for (interface, addr, prefix) in &addrs {
            // An address belongs to an interface of the list.
            let entry = list.iter().find(|entry| entry.0 == *interface);
            let (_, name, up, _) = entry.unwrap_or_else(|| panic!("{addr} on {interface}"));
            match addr {
                IpAddr::V4(addr) => {
                    assert!(*prefix <= 32, "{addr}/{prefix}");
                    // And is one of the host's: what is up can be bound.
                    if *up {
                        let bound = std::net::UdpSocket::bind((*addr, 0));
                        assert!(bound.is_ok(), "{addr} on {name}: {bound:?}");
                    }
                }
                IpAddr::V6(addr) => {
                    assert!(*prefix <= 128, "{addr}/{prefix}");
                    // A link-local address has no scope inside it.
                    if addr.segments()[0] & 0xffc0 == 0xfe80 {
                        assert_eq!(addr.segments()[1], 0, "{addr}");
                    }
                }
            }
        }
        // The loopback has the loopback addresses, with their prefixes.
        let v4 = (loopback, IpAddr::V4(Ipv4Addr::LOCALHOST), 8);
        assert!(addrs.contains(&v4), "{addrs:?}");
        if bound_v6(Type::Datagram).is_some() {
            let v6 = (loopback, IpAddr::V6(Ipv6Addr::LOCALHOST), 128);
            assert!(addrs.contains(&v6), "{addrs:?}");
        }
    }

    /// The index the system has for the interface called `name`, by another
    /// way than oscall's. `None` if the system names no interface so.
    #[cfg(any(target_os = "linux", target_os = "fullrust"))]
    fn system_index(name: &str) -> Option<u32> {
        let index = std::fs::read_to_string(format!("/sys/class/net/{name}/ifindex")).ok()?;
        index.trim().parse().ok()
    }

    #[cfg(target_os = "macos")]
    fn system_index(name: &str) -> Option<u32> {
        unsafe extern "C" {
            fn if_nametoindex(name: *const std::ffi::c_char) -> u32;
        }
        let name = std::ffi::CString::new(name).unwrap();
        // SAFETY: `name` is a C string.
        let index = unsafe { if_nametoindex(name.as_ptr()) };
        (index != 0).then_some(index)
    }

    /// `ConvertInterfaceAliasToLuid` and `ConvertInterfaceLuidToIndex`: the
    /// name oscall reports is the alias of the interface.
    #[cfg(windows)]
    fn system_index(name: &str) -> Option<u32> {
        #[link(name = "iphlpapi")]
        unsafe extern "system" {
            fn ConvertInterfaceAliasToLuid(alias: *const u16, luid: *mut u64) -> u32;
            fn ConvertInterfaceLuidToIndex(luid: *const u64, index: *mut u32) -> u32;
        }
        let alias: Vec<u16> = name.encode_utf16().chain([0]).collect();
        let (mut luid, mut index) = (0u64, 0u32);
        // SAFETY: the two functions read a NUL-terminated string and a
        // NET_LUID (64 bits), and write a NET_LUID and an index.
        unsafe {
            if ConvertInterfaceAliasToLuid(alias.as_ptr(), &mut luid) != 0
                || ConvertInterfaceLuidToIndex(&luid, &mut index) != 0
            {
                return None;
            }
        }
        Some(index)
    }

    /// The portable meaning of `set_reuse_addr`: not two listeners on one
    /// port.
    #[test]
    fn reuse_addr_does_not_share() {
        let listener = tcp(Family::Ipv4);
        net::set_reuse_addr(&listener, true).unwrap();
        net::bind(&listener, &v4(0)).unwrap();
        net::listen(&listener, 8).unwrap();
        let addr = net::local_addr(&listener).unwrap();

        let other = tcp(Family::Ipv4);
        net::set_reuse_addr(&other, true).unwrap();
        assert_eq!(
            net::bind(&other, &addr).unwrap_err().kind(),
            ErrorKind::AddrInUse
        );

        // But a server can come back on its port while connections of its
        // previous life linger.
        let client = tcp(Family::Ipv4);
        net::connect(&client, &addr).unwrap();
        let (server, _) = net::accept(&listener).unwrap();
        drop(listener);
        let again = tcp(Family::Ipv4);
        net::set_reuse_addr(&again, true).unwrap();
        net::bind(&again, &addr).unwrap();
        net::listen(&again, 8).unwrap();
        echo(&client, &server, b"still here");
    }

    #[test]
    fn nonblocking() {
        let listener = tcp(Family::Ipv4);
        net::bind(&listener, &v4(0)).unwrap();
        net::listen(&listener, 8).unwrap();
        let addr = net::local_addr(&listener).unwrap();
        net::set_nonblocking(&listener, true).unwrap();
        assert_eq!(
            net::accept(&listener).unwrap_err().kind(),
            ErrorKind::WouldBlock
        );

        // A non-blocking connect either completes at once or goes on in the
        // background.
        let client = tcp(Family::Ipv4);
        net::set_nonblocking(&client, true).unwrap();
        match net::connect(&client, &addr) {
            Ok(()) => {}
            Err(err) => assert_eq!(err.kind(), ErrorKind::InProgress),
        }
        let (server, peer) = eventually(&[ErrorKind::WouldBlock], || net::accept(&listener));
        eventually(&[ErrorKind::NotConnected], || net::peer_addr(&client));
        assert_eq!(peer, net::local_addr(&client).unwrap());
        assert_eq!(net::take_error(&client).unwrap(), None);

        let mut buf = [0; 8];
        assert_eq!(
            net::recv(&client, &mut buf, PLAIN).unwrap_err().kind(),
            ErrorKind::WouldBlock
        );
        assert_eq!(net::send(&server, b"data", NONE).unwrap(), 4);
        let n = eventually(&[ErrorKind::WouldBlock], || {
            net::recv(&client, &mut buf, PLAIN)
        });
        assert_eq!(&buf[..n], b"data");

        // Filling the socket makes sending block too.
        let chunk = [0u8; 65536];
        let start = Instant::now();
        let err = loop {
            match net::send(&client, &chunk, NONE) {
                Ok(_) => assert!(start.elapsed().as_secs() < 20),
                Err(err) => break err,
            }
        };
        assert_eq!(err.kind(), ErrorKind::WouldBlock);

        // And back to blocking: the call waits, here for its timeout.
        net::set_nonblocking(&client, false).unwrap();
        expect_timeout(&client);

        // The accepted socket is blocking although its listener is not.
        let fresh = tcp(Family::Ipv4);
        net::connect(&fresh, &addr).unwrap();
        let (accepted, _) = eventually(&[ErrorKind::WouldBlock], || net::accept(&listener));
        expect_timeout(&accepted);
        drop(fresh);
    }

    /// Whether the system gives back the socket timeouts it was given,
    /// judged with `std` alone. qemu-user 10 does not, for 64-bit ARM
    /// programs: it applies a timeout (`expect_timeout` checks that
    /// everywhere) and then reports that there is none, to `std` as to
    /// oscall. Reading the value back cannot be tested under it.
    fn timeouts_read_back() -> bool {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let time = Some(Duration::from_secs(3));
        socket.set_read_timeout(time).unwrap();
        let reads_back = socket.read_timeout().unwrap() == time;
        if !reads_back {
            eprintln!("the system does not report socket timeouts: not compared");
        }
        reads_back
    }

    /// Checks a timeout read back from the system against the one set. Linux
    /// keeps it in ticks of its clock, rounded up: with `HZ=300` 1.5 s reads
    /// back as 1.503333 s. A tick is 10 ms at the most (`HZ=100`).
    #[track_caller]
    fn assert_read_back(read: Option<Duration>, set: Duration) {
        let read = read.expect("a timeout was set");
        assert!(
            read >= set && read - set < Duration::from_millis(10),
            "{read:?} read back for {set:?}"
        );
    }

    /// Checks that a `recv` on `socket`, which has nothing to receive, waits
    /// for the receive timeout rather than fail at once.
    fn expect_timeout(socket: &OwnedSocket) {
        // Drain what may be there.
        net::set_recv_timeout(socket, Some(Duration::from_millis(200))).unwrap();
        let mut buf = [0; 4096];
        let start = Instant::now();
        let err = loop {
            let attempt = Instant::now();
            match net::recv(socket, &mut buf, PLAIN) {
                Ok(n) => assert!(n != 0 && start.elapsed().as_secs() < 20),
                Err(err) => {
                    assert!(attempt.elapsed() >= Duration::from_millis(100), "{err}");
                    break err;
                }
            }
        };
        // The one difference between systems that oscall documents.
        let expected = if cfg!(windows) {
            ErrorKind::TimedOut
        } else {
            ErrorKind::WouldBlock
        };
        assert_eq!(err.kind(), expected);
    }

    #[test]
    fn connection_refused() {
        // A port nothing listens on, and that nothing can come to listen on
        // while the test runs: a socket holds it, bound and not listening,
        // and Linux and Windows refuse a connection to such a port. (A
        // port that was only just given back is not safe: the tests of
        // this file run at the same time and bind ports of their own, and
        // Windows gives a freed port out again soon. The connection was
        // once accepted there.)
        //
        // macOS does not refuse a connection to a port that is bound and
        // does not listen: it ignores it. There the port is given back,
        // and is the last one the system gives out again.
        let holder = tcp(Family::Ipv4);
        // Nobody shares the port either (Windows would let them).
        net::set_reuse_addr(&holder, false).unwrap();
        net::bind(&holder, &v4(0)).unwrap();
        let addr = net::local_addr(&holder).unwrap();
        let holder = if cfg!(target_os = "macos") {
            drop(holder);
            None
        } else {
            Some(holder)
        };

        let client = tcp(Family::Ipv4);
        assert_eq!(
            net::connect(&client, &addr).unwrap_err().kind(),
            ErrorKind::ConnectionRefused
        );
        assert_eq!(
            net::peer_addr(&client).unwrap_err().kind(),
            ErrorKind::NotConnected
        );
        assert_eq!(
            std::net::TcpStream::connect(addr.as_ip().unwrap())
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::ConnectionRefused
        );

        // Without blocking, the refusal is read from the socket.
        let client = tcp(Family::Ipv4);
        net::set_nonblocking(&client, true).unwrap();
        let error = match net::connect(&client, &addr) {
            Err(err) if err == ErrorKind::InProgress => {
                let start = Instant::now();
                loop {
                    if let Some(err) = net::take_error(&client).unwrap() {
                        break err;
                    }
                    assert!(start.elapsed().as_secs() < 20);
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
            Err(err) => err,
            Ok(()) => panic!("connected to a port nobody listens on"),
        };
        assert_eq!(error.kind(), ErrorKind::ConnectionRefused);
        drop(holder);
    }

    #[test]
    fn errors() {
        let socket = tcp(Family::Ipv4);
        let mut buf = [0; 4];
        // Not bound: the unspecified address, on every system.
        assert_eq!(
            net::local_addr(&socket).unwrap(),
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)).into()
        );
        if let Ok(socket) = net::socket(Family::Ipv6, Type::Datagram, Protocol::Default) {
            assert_eq!(
                net::local_addr(&socket).unwrap(),
                SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)).into()
            );
        }
        assert_eq!(
            net::recv(&socket, &mut buf, PLAIN).unwrap_err().kind(),
            ErrorKind::NotConnected
        );
        let err = net::send(&socket, b"x", NONE).unwrap_err();
        assert!(
            matches!(err.kind(), ErrorKind::NotConnected | ErrorKind::BrokenPipe),
            "{err}"
        );
        // An address of the wrong family.
        assert!(net::bind(&socket, &v6(0)).is_err());

        net::bind(&socket, &v4(0)).unwrap();
        let addr = net::local_addr(&socket).unwrap();
        net::listen(&socket, 1).unwrap();
        let other = tcp(Family::Ipv4);
        assert_eq!(
            net::bind(&other, &addr).unwrap_err().kind(),
            ErrorKind::AddrInUse
        );
        // 192.0.2.0/24 is reserved for documentation: no host has it.
        let foreign = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 0));
        assert_eq!(
            net::bind(&other, &foreign.into()).unwrap_err().kind(),
            ErrorKind::AddrNotAvailable
        );

        let client = tcp(Family::Ipv4);
        net::connect(&client, &addr).unwrap();
        assert_eq!(
            net::connect(&client, &addr).unwrap_err().kind(),
            ErrorKind::AlreadyConnected
        );

        // A closed socket.
        let raw = tcp(Family::Ipv4).into_raw();
        // SAFETY: taking back the ownership `into_raw` gave away.
        drop(unsafe { OwnedSocket::from_raw(raw) });
    }

    #[test]
    fn raw_socket() {
        // Reserved to privileged processes everywhere: with them the socket
        // exists, without them the refusal is a clean one.
        match net::socket(Family::Ipv4, Type::Raw, Protocol::Icmpv4) {
            Ok(socket) => assert_eq!(net::socket_type(&socket).unwrap(), Type::Raw),
            Err(err) => assert_eq!(err.kind(), ErrorKind::PermissionDenied),
        }
        match net::socket(Family::Ipv6, Type::Raw, Protocol::Icmpv6) {
            Ok(socket) => assert_eq!(net::socket_type(&socket).unwrap(), Type::Raw),
            Err(err) => assert!(
                matches!(
                    err.kind(),
                    ErrorKind::PermissionDenied | ErrorKind::Unsupported
                ),
                "{err}"
            ),
        }
        // A combination no system has.
        assert_eq!(
            net::socket(Family::Unix, Type::Stream, Protocol::Udp)
                .unwrap_err()
                .kind(),
            ErrorKind::Unsupported
        );
    }

    #[test]
    fn ownership() {
        let socket = tcp(Family::Ipv4);
        let raw = socket.as_raw();
        let borrowed = socket.as_socket();
        assert_eq!(borrowed.as_raw(), raw);
        assert_eq!(borrowed.as_socket().as_raw(), raw);
        assert_eq!(AsSocket::as_socket(&&socket).as_raw(), raw);
        assert!(format!("{socket:?}").starts_with("OwnedSocket("));
        assert!(format!("{borrowed:?}").starts_with("BorrowedSocket("));
        // A borrowed socket is as good as its owner.
        net::set_nodelay(&borrowed, true).unwrap();
        assert!(net::nodelay(&socket).unwrap());

        assert_eq!(socket.into_raw(), raw);
        // SAFETY: `raw` is open and its ownership was just released.
        let socket = unsafe { OwnedSocket::from_raw(raw) };
        assert!(net::nodelay(&socket).unwrap());

        // Where a socket is a descriptor, it is a handle too.
        #[cfg(not(windows))]
        {
            use oscall::{AsHandle, BorrowedHandle, OwnedHandle};

            assert_eq!(socket.as_handle().as_raw(), raw);
            assert_eq!(BorrowedHandle::from(socket.as_socket()).as_raw(), raw);
            assert_eq!(BorrowedSocket::from(socket.as_handle()).as_raw(), raw);
            let handle = OwnedHandle::from(socket);
            assert_eq!(handle.as_raw(), raw);
            let socket = OwnedSocket::from(handle);
            assert!(net::nodelay(&socket).unwrap());
        }
    }

    /// oscall's sockets are the system's: `std` talks to them, and oscall
    /// drives `std`'s.
    #[test]
    fn std_interop() {
        // An oscall client and a std listener.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        assert_eq!(net::local_addr(&socket_of(&listener)).unwrap(), addr.into());
        let client = tcp(Family::Ipv4);
        net::connect(&client, &addr.into()).unwrap();
        let (mut stream, peer) = listener.accept().unwrap();
        assert_eq!(net::local_addr(&client).unwrap(), peer.into());
        assert_eq!(net::send(&client, b"to std", NONE).unwrap(), 6);
        let mut buf = [0; 6];
        stream.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"to std");
        stream.write_all(b"from std").unwrap();
        let mut buf = [0; 8];
        assert_eq!(
            net::recv(&client, &mut buf, RecvFlags::WAIT_ALL).unwrap(),
            8
        );
        assert_eq!(&buf, b"from std");
        // Vectored I/O is the same thing on the wire.
        let bufs = [IoSlice::new(b"to "), IoSlice::new(b"std")];
        assert_eq!(net::send_vectored(&client, &bufs, NONE).unwrap(), 6);
        stream.read_exact(&mut buf[..6]).unwrap();
        assert_eq!(&buf[..6], b"to std");
        let bufs = [
            std::io::IoSlice::new(b"from"),
            std::io::IoSlice::new(b" std"),
        ];
        // One system call for both, or a short write.
        let sent = stream.write_vectored(&bufs).unwrap();
        stream.write_all(&b"from std"[sent..]).unwrap();
        let (mut head, mut tail) = ([0u8; 5], [0u8; 3]);
        let mut into = [IoSliceMut::new(&mut head), IoSliceMut::new(&mut tail)];
        let got = net::recv_vectored(&client, &mut into, RecvFlags::WAIT_ALL).unwrap();
        assert_eq!((got.len, got.truncated), (8, false));
        assert_eq!((&head, &tail), (b"from ", b"std"));
        // Options read the same from both sides.
        stream.set_nodelay(true).unwrap();
        assert!(net::nodelay(&socket_of(&stream)).unwrap());
        net::set_nodelay(&socket_of(&stream), false).unwrap();
        assert!(!stream.nodelay().unwrap());
        let time = Duration::from_millis(2500);
        if timeouts_read_back() {
            net::set_recv_timeout(&socket_of(&stream), Some(time)).unwrap();
            assert_read_back(stream.read_timeout().unwrap(), time);
            stream.set_write_timeout(Some(time)).unwrap();
            assert_read_back(net::send_timeout(&socket_of(&stream)).unwrap(), time);
            net::set_recv_timeout(&socket_of(&stream), None).unwrap();
        }
        net::set_ttl(&socket_of(&stream), 17).unwrap();
        assert_eq!(stream.ttl().unwrap(), 17);
        // And std accepts on behalf of oscall.
        let other = tcp(Family::Ipv4);
        net::connect(&other, &addr.into()).unwrap();
        let (accepted, peer) = net::accept(&socket_of(&listener)).unwrap();
        assert_eq!(peer, net::local_addr(&other).unwrap());
        echo(&other, &accepted, b"accepted by oscall");

        // A std client and an oscall listener.
        let listener = tcp(Family::Ipv4);
        net::bind(&listener, &v4(0)).unwrap();
        net::listen(&listener, 8).unwrap();
        let addr = net::local_addr(&listener).unwrap().as_ip().unwrap();
        let mut stream = std::net::TcpStream::connect(addr).unwrap();
        let (server, peer) = net::accept(&listener).unwrap();
        assert_eq!(peer.as_ip().unwrap(), stream.local_addr().unwrap());
        assert_eq!(
            net::peer_addr(&server).unwrap().as_ip().unwrap(),
            stream.local_addr().unwrap()
        );
        stream.write_all(b"hello").unwrap();
        let mut buf = [0; 5];
        assert_eq!(
            net::recv(&server, &mut buf, RecvFlags::WAIT_ALL).unwrap(),
            5
        );
        assert_eq!(&buf, b"hello");
        net::shutdown(&server, Shutdown::Write).unwrap();
        assert_eq!(stream.read(&mut buf).unwrap(), 0);

        // Datagrams, with a v6 address if the host has one.
        let std_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let ours = udp(Family::Ipv4);
        net::bind(&ours, &v4(0)).unwrap();
        let our_addr = net::local_addr(&ours).unwrap().as_ip().unwrap();
        std_udp.send_to(b"vectored", our_addr).unwrap();
        let (mut head, mut tail) = ([0u8; 3], [0u8; 3]);
        let mut into = [IoSliceMut::new(&mut head), IoSliceMut::new(&mut tail)];
        let (got, from) = net::recv_from_vectored(&ours, &mut into, PLAIN).unwrap();
        assert_eq!((got.len, got.truncated), (6, true));
        assert_eq!((&head, &tail), (b"vec", b"tor"));
        assert_eq!(from.as_ip().unwrap(), std_udp.local_addr().unwrap());
        let bufs = [IoSlice::new(b"re"), IoSlice::new(b"ply")];
        net::send_to_vectored(&ours, &bufs, &from, NONE).unwrap();
        let mut buf = [0; 16];
        let (n, from) = std_udp.recv_from(&mut buf).unwrap();
        assert_eq!((&buf[..n], from), (&b"reply"[..], our_addr));
        std_udp.send_to(b"datagram", our_addr).unwrap();
        let (n, from) = net::recv_from(&ours, &mut buf, PLAIN).unwrap();
        assert_eq!(&buf[..n], b"datagram");
        assert_eq!(from.as_ip().unwrap(), std_udp.local_addr().unwrap());
        net::send_to(&ours, b"reply", &from, NONE).unwrap();
        let (n, from) = std_udp.recv_from(&mut buf).unwrap();
        assert_eq!((&buf[..n], from), (&b"reply"[..], our_addr));

        if let Some(ours) = bound_v6(Type::Datagram) {
            let our_addr = net::local_addr(&ours).unwrap().as_ip().unwrap();
            let std_udp = std::net::UdpSocket::bind("[::1]:0").unwrap();
            std_udp.send_to(b"six", our_addr).unwrap();
            let (n, from) = net::recv_from(&ours, &mut buf, PLAIN).unwrap();
            assert_eq!(&buf[..n], b"six");
            assert_eq!(from.as_ip().unwrap(), std_udp.local_addr().unwrap());
        }
    }

    /// The conversions the `std` feature adds.
    #[cfg(feature = "std")]
    #[test]
    fn std_conversions() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let listener = OwnedSocket::from(listener);
        assert_eq!(net::local_addr(&listener).unwrap(), addr.into());

        let client = tcp(Family::Ipv4);
        net::connect(&client, &addr.into()).unwrap();
        let mut client = std::net::TcpStream::from(client);
        assert_eq!(client.peer_addr().unwrap(), addr);

        let listener = std::net::TcpListener::from(listener);
        let (stream, _) = listener.accept().unwrap();
        let server = OwnedSocket::from(stream);
        client.write_all(b"converted").unwrap();
        let mut buf = [0; 9];
        assert_eq!(
            net::recv(&server, &mut buf, RecvFlags::WAIT_ALL).unwrap(),
            9
        );

        let socket = udp(Family::Ipv4);
        net::bind(&socket, &v4(0)).unwrap();
        let addr = net::local_addr(&socket).unwrap().as_ip().unwrap();
        let socket = std::net::UdpSocket::from(socket);
        assert_eq!(socket.local_addr().unwrap(), addr);
        let socket = OwnedSocket::from(socket);
        assert_eq!(net::local_addr(&socket).unwrap(), addr.into());

        #[cfg(windows)]
        {
            use std::os::windows::io as stdio;
            use std::os::windows::io::AsRawSocket;

            let raw = socket.as_raw();
            let borrowed = stdio::AsSocket::as_socket(&socket);
            assert_eq!(borrowed.as_raw_socket() as net::RawSocket, raw);
            assert_eq!(BorrowedSocket::from(borrowed).as_raw(), raw);
            let borrowed = stdio::BorrowedSocket::from(socket.as_socket());
            assert_eq!(borrowed.as_raw_socket() as net::RawSocket, raw);
            let owned = stdio::OwnedSocket::from(socket);
            assert_eq!(owned.as_raw_socket() as net::RawSocket, raw);
            assert_eq!(OwnedSocket::from(owned).as_raw(), raw);
        }
        #[cfg(not(windows))]
        {
            use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};

            let raw = socket.as_raw();
            assert_eq!(socket.as_fd().as_raw_fd(), raw);
            assert_eq!(socket.as_socket().as_fd().as_raw_fd(), raw);
            assert_eq!(BorrowedSocket::from(socket.as_fd()).as_raw(), raw);
            assert_eq!(BorrowedFd::from(socket.as_socket()).as_raw_fd(), raw);
            let owned = OwnedFd::from(socket);
            assert_eq!(owned.as_raw_fd(), raw);
            assert_eq!(OwnedSocket::from(owned).as_raw(), raw);
        }
    }

    /// Restores the default action of `SIGPIPE`, which is to kill the
    /// process: Rust's runtime ignores the signal, and would hide a send
    /// that raises it. (Without a C library there is no runtime to have
    /// changed it, and nothing to call.)
    fn default_sigpipe() {
        #[cfg(unix)]
        {
            unsafe extern "C" {
                fn signal(signal: i32, handler: usize) -> usize;
            }
            // SAFETY: SIGPIPE is 13 on Linux and macOS, and 0 is SIG_DFL.
            unsafe { signal(13, 0) };
        }
    }

    /// Sending to a peer that is gone is an error, never a signal.
    #[test]
    fn send_after_peer_closed() {
        let (_listener, client, server) = tcp_v4_trio();
        default_sigpipe();
        drop(server);
        // The first sends may be taken: the refusal comes back from the
        // peer's system.
        let start = Instant::now();
        let err = loop {
            match net::send(&client, b"anyone?", NONE) {
                Ok(_) => {
                    assert!(start.elapsed().as_secs() < 20);
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(err) => break err,
            }
        };
        assert!(
            matches!(
                err.kind(),
                ErrorKind::BrokenPipe | ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted
            ),
            "{err}"
        );

        // The same on a socket accepted from a listener, and on one that
        // std created.
        let (_listener, client, server) = tcp_v4_trio();
        drop(client);
        let start = Instant::now();
        let err = loop {
            match net::send(&server, b"anyone?", NONE) {
                Ok(_) => {
                    assert!(start.elapsed().as_secs() < 20);
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(err) => break err,
            }
        };
        assert!(
            matches!(
                err.kind(),
                ErrorKind::BrokenPipe | ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted
            ),
            "{err}"
        );
    }
}

/// WASI preview 1 has no way to create a socket, and the test runner gives
/// the program none: the contract is `Unsupported`, and the four calls that
/// exist reach the host.
#[cfg(target_os = "wasi")]
mod wasi {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::time::Duration;

    use oscall::ErrorKind;
    use oscall::io::{IoSlice, IoSliceMut};
    use oscall::net::{
        self, Address, AsSocket, BorrowedSocket, Family, OwnedSocket, Protocol, RecvFlags,
        SendFlags, Shutdown, Type, UnixAddr,
    };

    use super::common;

    fn unsupported<T: std::fmt::Debug>(result: oscall::Result<T>) {
        assert_eq!(result.unwrap_err().kind(), ErrorKind::Unsupported);
    }

    #[test]
    fn no_sockets() {
        for family in [Family::Ipv4, Family::Ipv6, Family::Unix] {
            for ty in [Type::Stream, Type::Datagram, Type::Raw, Type::SeqPacket] {
                unsupported(net::socket(family, ty, Protocol::Default));
            }
        }
    }

    #[test]
    fn calls() {
        // Not an open descriptor: what reaches the host fails there.
        // SAFETY: nothing is done with the descriptor but failing calls.
        let socket = unsafe { BorrowedSocket::borrow_raw(12345) };
        assert_eq!(socket.as_socket().as_raw(), 12345);
        // A host need not implement everything: Node's refuses the receive
        // flags and shutting down the read half (`ENOTSUP`) before it looks
        // at the descriptor.
        let bad = |result: oscall::Result<()>| {
            let err = result.unwrap_err();
            assert!(
                matches!(err.kind(), ErrorKind::BadHandle | ErrorKind::Unsupported),
                "{err}"
            );
        };
        let mut buf = [0; 8];
        bad(net::accept(&socket).map(drop));
        bad(net::send(&socket, b"x", SendFlags::empty()).map(drop));
        bad(net::recv(&socket, &mut buf, RecvFlags::PEEK | RecvFlags::WAIT_ALL).map(drop));
        let out = [IoSlice::new(b"x"), IoSlice::new(b"y")];
        bad(net::send_vectored(&socket, &out, SendFlags::empty()).map(drop));
        let (mut head, mut tail) = ([0u8; 2], [0u8; 2]);
        let mut into = [IoSliceMut::new(&mut head), IoSliceMut::new(&mut tail)];
        bad(net::recv_vectored(&socket, &mut into, RecvFlags::empty()).map(drop));
        bad(net::shutdown(&socket, Shutdown::Both));
        bad(net::shutdown(&socket, Shutdown::Read));
        bad(net::shutdown(&socket, Shutdown::Write));
        // These two are calls every host has.
        assert_eq!(
            net::set_nonblocking(&socket, true).unwrap_err().kind(),
            ErrorKind::BadHandle
        );
        assert_eq!(
            net::socket_type(&socket).unwrap_err().kind(),
            ErrorKind::BadHandle
        );

        // What WASI cannot express does not reach it.
        let v4 = Address::from(SocketAddr::from((Ipv4Addr::LOCALHOST, 80)));
        let unix = Address::from(UnixAddr::new("socket").unwrap());
        unsupported(net::bind(&socket, &v4));
        unsupported(net::bind(&socket, &unix));
        unsupported(net::connect(&socket, &v4));
        unsupported(net::listen(&socket, 1));
        unsupported(net::local_addr(&socket));
        unsupported(net::peer_addr(&socket));
        unsupported(net::send(&socket, b"x", SendFlags::OUT_OF_BAND));
        unsupported(net::send_to(&socket, b"x", &v4, SendFlags::empty()));
        unsupported(net::recv(&socket, &mut buf, RecvFlags::OUT_OF_BAND));
        unsupported(net::recv_from(&socket, &mut buf, RecvFlags::empty()));
        unsupported(net::take_error(&socket));
        unsupported(net::send_vectored(&socket, &out, SendFlags::OUT_OF_BAND));
        unsupported(net::send_to_vectored(
            &socket,
            &out,
            &v4,
            SendFlags::empty(),
        ));
        unsupported(net::recv_vectored(
            &socket,
            &mut into,
            RecvFlags::OUT_OF_BAND,
        ));
        unsupported(net::recv_from_vectored(
            &socket,
            &mut into,
            RecvFlags::empty(),
        ));
        // More buffers than any system takes are refused before that.
        let many = [IoSlice::new(b"x"); 1025];
        assert_eq!(
            net::send_vectored(&socket, &many, SendFlags::empty())
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput
        );

        unsupported(net::set_reuse_addr(&socket, true));
        unsupported(net::reuse_addr(&socket));
        unsupported(net::set_nodelay(&socket, true));
        unsupported(net::nodelay(&socket));
        unsupported(net::set_keepalive(&socket, true));
        unsupported(net::keepalive(&socket));
        unsupported(net::set_keepalive_idle(&socket, Duration::from_secs(9)));
        unsupported(net::keepalive_idle(&socket));
        unsupported(net::set_keepalive_interval(&socket, Duration::from_secs(9)));
        unsupported(net::keepalive_interval(&socket));
        unsupported(net::set_keepalive_count(&socket, 3));
        unsupported(net::keepalive_count(&socket));
        unsupported(net::interfaces(|_| panic!("an interface")));
        unsupported(net::interface_addrs(|_| panic!("an address")));
        unsupported(net::bind_interface(&socket, 1));
        unsupported(net::set_broadcast(&socket, true));
        unsupported(net::broadcast(&socket));
        unsupported(net::set_linger(&socket, None));
        unsupported(net::linger(&socket));
        unsupported(net::set_send_buffer_size(&socket, 4096));
        unsupported(net::send_buffer_size(&socket));
        unsupported(net::set_recv_buffer_size(&socket, 4096));
        unsupported(net::recv_buffer_size(&socket));
        let second = Some(Duration::from_secs(1));
        unsupported(net::set_send_timeout(&socket, second));
        unsupported(net::send_timeout(&socket));
        unsupported(net::set_recv_timeout(&socket, second));
        unsupported(net::recv_timeout(&socket));
        unsupported(net::set_ttl(&socket, 1));
        unsupported(net::ttl(&socket));
        unsupported(net::set_hop_limit(&socket, 1));
        unsupported(net::hop_limit(&socket));
        unsupported(net::set_only_v6(&socket, true));
        unsupported(net::only_v6(&socket));
        let (group, any) = (Ipv4Addr::new(239, 1, 2, 3), Ipv4Addr::UNSPECIFIED);
        unsupported(net::join_multicast_v4(&socket, group, any));
        unsupported(net::leave_multicast_v4(&socket, group, any));
        unsupported(net::set_multicast_loop_v4(&socket, true));
        unsupported(net::multicast_loop_v4(&socket));
        unsupported(net::set_multicast_ttl_v4(&socket, 1));
        unsupported(net::multicast_ttl_v4(&socket));
        let group = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0x77);
        unsupported(net::join_multicast_v6(&socket, group, 0));
        unsupported(net::leave_multicast_v6(&socket, group, 0));
        unsupported(net::set_multicast_loop_v6(&socket, true));
        unsupported(net::multicast_loop_v6(&socket));
        unsupported(net::set_multicast_hops_v6(&socket, 1));
        unsupported(net::multicast_hops_v6(&socket));
    }

    /// A descriptor is a socket only if the host says so; a file is not one.
    #[test]
    fn not_a_socket() {
        use oscall::{AsHandle, OwnedHandle};
        use std::os::fd::IntoRawFd;

        let dir = common::tmp_dir("net-wasi");
        let file = std::fs::File::create(dir.join("file")).unwrap();
        // SAFETY: the descriptor is open and its ownership was just released.
        let handle = unsafe { OwnedHandle::from_raw(file.into_raw_fd()) };
        let raw = handle.as_raw();
        let socket = OwnedSocket::from(handle);
        assert_eq!(socket.as_raw(), raw);
        assert_eq!(socket.as_handle().as_raw(), raw);
        assert_eq!(
            net::socket_type(&socket).unwrap_err().kind(),
            ErrorKind::BadHandle
        );
        let mut buf = [0; 8];
        assert!(net::recv(&socket, &mut buf, RecvFlags::empty()).is_err());
        assert!(net::send(&socket, b"x", SendFlags::empty()).is_err());
        assert!(net::accept(&socket).is_err());
        drop(OwnedHandle::from(socket));
    }
}
