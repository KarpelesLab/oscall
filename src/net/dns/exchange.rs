//! One question asked of the servers of a [`Config`], to its end: in
//! turn, over UDP and over TCP when the answer is cut, without blocking.
//! What waits is the caller: [`Exchange::socket`], [`Exchange::interest`]
//! and [`Exchange::deadline`] say for what.

use core::net::SocketAddr;
use core::time::Duration;

use super::Config;
use super::message::{self, Header, MAX_UDP, Name, QueryFlags};
use crate::event::Interest;
use crate::net::{
    self, AsSocket, BorrowedSocket, Family, OwnedSocket, Protocol, RecvFlags, SendFlags, Type,
};
use crate::time::Clock;
use crate::{Error, ErrorKind, Result};

/// What a message is read into on the stack: more than any datagram
/// brings with the size EDNS says is welcome.
pub(crate) const BUFFER: usize = 4096;

/// How many datagrams that are not the answer one call reads before it
/// gives the caller its turn back: whoever floods the socket keeps
/// neither the caller nor the exchange past its deadline.
const NOISE: usize = 64;

pub(crate) fn now() -> Result<Duration> {
    Clock::Monotonic.now()
}

/// A message: on the stack, or on the heap when it is longer.
pub(crate) struct Buf {
    stack: [u8; BUFFER],
    #[cfg(feature = "alloc")]
    heap: alloc::vec::Vec<u8>,
    len: usize,
}

impl Buf {
    pub(crate) fn new() -> Self {
        Self {
            stack: [0; BUFFER],
            #[cfg(feature = "alloc")]
            heap: alloc::vec::Vec::new(),
            len: 0,
        }
    }

    /// Room for a message of `len` bytes, which is the message from now
    /// on. Fails with `MessageTooLong` past what the stack holds, without
    /// the `alloc` feature.
    fn room(&mut self, len: usize) -> Result<()> {
        if len > BUFFER {
            #[cfg(feature = "alloc")]
            {
                self.heap.clear();
                self.heap
                    .try_reserve_exact(len)
                    .map_err(|_| ErrorKind::OutOfMemory)?;
                self.heap.resize(len, 0);
            }
            #[cfg(not(feature = "alloc"))]
            return Err(ErrorKind::MessageTooLong.into());
        }
        self.len = len;
        Ok(())
    }

    /// A copy of `msg`.
    #[cfg(feature = "alloc")]
    pub(crate) fn from_message(msg: &[u8]) -> Result<Self> {
        let mut buf = Self::new();
        buf.room(msg.len())?;
        buf.as_mut_slice().copy_from_slice(msg);
        Ok(buf)
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        if self.len <= BUFFER {
            &self.stack[..self.len]
        } else {
            #[cfg(feature = "alloc")]
            return &self.heap[..self.len];
            #[cfg(not(feature = "alloc"))]
            &[]
        }
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        if self.len <= BUFFER {
            &mut self.stack[..self.len]
        } else {
            #[cfg(feature = "alloc")]
            return &mut self.heap[..self.len];
            #[cfg(not(feature = "alloc"))]
            &mut []
        }
    }
}

/// The socket that was waited on when the last call began, and is no
/// longer: kept open until the next call, for a caller that registered it
/// with a poller to deregister it first.
#[derive(Default)]
pub(crate) struct Retired {
    socket: Option<OwnedSocket>,
    waiting: bool,
}

impl Retired {
    /// A call begins: what was retired before is closed.
    pub(crate) fn begin(&mut self, waiting: bool) {
        self.socket = None;
        self.waiting = waiting;
    }

    /// Only a socket the caller could have registered needs to stay open.
    fn put(&mut self, socket: OwnedSocket) {
        if self.waiting {
            self.socket = Some(socket);
            self.waiting = false;
        }
    }

    pub(crate) fn socket(&self) -> Option<BorrowedSocket<'_>> {
        self.socket.as_ref().map(AsSocket::as_socket)
    }
}

/// Where a TCP exchange is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// Sending the query: this many bytes of it are sent.
    Sending(usize),
    /// Reading the length: this many bytes of it are read.
    Length(usize),
    /// Reading the message: this many bytes of it are read.
    Body(usize),
}

enum State {
    /// Between two servers.
    Idle,
    Udp(OwnedSocket),
    Tcp(OwnedSocket, Phase),
    /// Answered: the message is in the buffer, and this is its header.
    Done(Header),
}

/// What a message says to the exchange.
enum Verdict {
    /// Not the response: something else to skip.
    Noise,
    /// The answer, whole.
    Answer(Header),
    /// The whole of it is to be had over TCP.
    Cut,
    /// The same question again, without EDNS.
    WithoutEdns,
    /// The server failed, or said nothing that is DNS.
    Failed,
}

pub(crate) struct Exchange {
    servers: [SocketAddr; super::MAX_SERVERS],
    server_count: u8,
    /// The server asked first.
    first: u8,
    timeout: Duration,
    /// How many turns there are (servers times attempts), and which one
    /// this is.
    turns: u16,
    turn: u16,
    tcp_only: bool,
    trust_ad: bool,
    flags: QueryFlags,
    pub(crate) name: Name,
    pub(crate) qtype: u16,
    id: u16,
    state: State,
    /// Whether the TCP exchange follows a datagram that was cut.
    after_cut: bool,
    deadline: Duration,
    /// The query, after its length: what TCP sends.
    query: [u8; 2 + MAX_UDP],
    query_len: usize,
    /// What went wrong last: a system error, or a server that answered
    /// without an answer.
    error: Option<Error>,
    failed: bool,
    pub(crate) buf: Buf,
}

impl Exchange {
    /// An exchange that will ask `config`'s servers for the records
    /// `qtype` of `name`. Nothing is sent before [`advance`](Self::advance).
    pub(crate) fn new(config: &Config, name: Name, qtype: u16) -> Result<Self> {
        let count = config.servers().len().max(1) as u8;
        let first = if config.rotate() {
            let mut byte = [0u8];
            crate::rand::fill(&mut byte)?;
            byte[0] % count
        } else {
            0
        };
        Ok(Self {
            servers: config.servers,
            server_count: count,
            first,
            timeout: config.timeout(),
            turns: u16::from(count) * u16::from(config.attempts()),
            turn: 0,
            tcp_only: config.use_tcp(),
            trust_ad: config.trust_ad(),
            flags: QueryFlags {
                edns: config.edns(),
                authentic: config.trust_ad(),
            },
            name,
            qtype,
            id: 0,
            state: State::Idle,
            after_cut: false,
            deadline: Duration::ZERO,
            query: [0; 2 + MAX_UDP],
            query_len: 0,
            error: None,
            failed: false,
            buf: Buf::new(),
        })
    }

    pub(crate) fn trust_ad(&self) -> bool {
        self.trust_ad
    }

    /// The header of the answer, once there is one.
    pub(crate) fn answer(&self) -> Option<&Header> {
        match &self.state {
            State::Done(header) => Some(header),
            _ => None,
        }
    }

    /// The socket to wait on, while there is one.
    pub(crate) fn socket(&self) -> Option<BorrowedSocket<'_>> {
        self.owned_socket().map(AsSocket::as_socket)
    }

    pub(crate) fn owned_socket(&self) -> Option<&OwnedSocket> {
        match &self.state {
            State::Udp(socket) | State::Tcp(socket, _) => Some(socket),
            _ => None,
        }
    }

    /// What to wait for on [`socket`](Self::socket).
    pub(crate) fn interest(&self) -> Interest {
        match self.state {
            State::Tcp(_, Phase::Sending(_)) => Interest::WRITABLE,
            _ => Interest::READABLE,
        }
    }

    /// When to call [`advance`](Self::advance) whatever the socket says,
    /// on the monotonic clock.
    pub(crate) fn deadline(&self) -> Duration {
        self.deadline
    }

    fn server(&self) -> SocketAddr {
        let index =
            (usize::from(self.first) + usize::from(self.turn)) % usize::from(self.server_count);
        self.servers[index]
    }

    /// Writes the query with a new identifier.
    fn write_query(&mut self) -> Result<()> {
        let mut id = [0u8; 2];
        // An identifier nobody can guess.
        crate::rand::fill(&mut id)?;
        self.id = u16::from_ne_bytes(id);
        let (prefix, body) = self.query.split_at_mut(2);
        let body: &mut [u8; MAX_UDP] = body.try_into().map_err(|_| ErrorKind::Other)?;
        self.query_len = message::write_query(body, self.id, &self.name, self.qtype, self.flags);
        prefix.copy_from_slice(&(self.query_len as u16).to_be_bytes());
        Ok(())
    }

    /// Ends the turn of the server: the next one, or the same question
    /// asked differently, starts at the next call of the loop.
    fn end_turn(&mut self, retired: &mut Retired) {
        self.turn += 1;
        self.set_state(State::Idle, retired);
    }

    fn set_state(&mut self, state: State, retired: &mut Retired) {
        match core::mem::replace(&mut self.state, state) {
            State::Udp(socket) | State::Tcp(socket, _) => retired.put(socket),
            _ => {}
        }
    }

    /// Sends the query to `server` from a socket of its own: its port is
    /// one the system picks, and being connected it takes datagrams from
    /// that server alone.
    fn start_udp(&mut self, server: SocketAddr, retired: &mut Retired) -> Result<()> {
        self.write_query()?;
        let socket = socket_for(&server, Type::Datagram)?;
        net::set_nonblocking(&socket, true)?;
        net::connect(&socket, &server.into())?;
        net::send(
            &socket,
            &self.query[2..2 + self.query_len],
            SendFlags::empty(),
        )?;
        self.set_state(State::Udp(socket), retired);
        Ok(())
    }

    /// Connects to `server` over TCP, where the query will travel after
    /// its length.
    fn start_tcp(&mut self, server: SocketAddr, retired: &mut Retired) -> Result<()> {
        self.write_query()?;
        let socket = socket_for(&server, Type::Stream)?;
        // Not blocking: a connection that nobody answers would take minutes.
        net::set_nonblocking(&socket, true)?;
        match net::connect(&socket, &server.into()) {
            Ok(()) => {}
            Err(error) if matches!(error.kind(), ErrorKind::InProgress | ErrorKind::WouldBlock) => {
            }
            Err(error) => return Err(error),
        }
        self.set_state(State::Tcp(socket, Phase::Sending(0)), retired);
        Ok(())
    }

    /// What the message in the buffer says.
    fn judge(&mut self, over_tcp: bool) -> Verdict {
        let msg = self.buf.as_slice();
        let Some(mut header) = message::parse_header(msg, self.id, &self.name, self.qtype) else {
            return Verdict::Noise;
        };
        if header.truncated {
            return match header.rcode {
                // The name does not exist, cut or not.
                message::RCODE_NAME_ERROR => {
                    header.forget_records();
                    Verdict::Answer(header)
                }
                // Cut again, over TCP: there is no third way to ask.
                message::RCODE_OK if !over_tcp => Verdict::Cut,
                _ => Verdict::Failed,
            };
        }
        if message::check(msg, &mut header).is_none() {
            // A name error needs nothing of what follows.
            if header.rcode == message::RCODE_NAME_ERROR {
                header.forget_records();
                return Verdict::Answer(header);
            }
            return Verdict::Failed;
        }
        match header.rcode {
            message::RCODE_OK | message::RCODE_NAME_ERROR => Verdict::Answer(header),
            // A server that does not know EDNS says the query is
            // malformed, without an `OPT` of its own (RFC 6891, section
            // 7).
            message::RCODE_FORMAT_ERROR if self.flags.edns && !header.edns => Verdict::WithoutEdns,
            _ => Verdict::Failed,
        }
    }

    /// The error of an exchange that went through every turn.
    fn exhausted(&mut self) -> Error {
        match (self.error.take(), self.failed) {
            (Some(error), _) => error,
            (None, true) => ErrorKind::Other.into(),
            (None, false) => ErrorKind::TimedOut.into(),
        }
    }

    /// A TCP exchange that did not end with an answer: after a datagram
    /// that was cut, the server failed (it does not speak TCP); with TCP
    /// alone, what went wrong is the error of its turn.
    fn tcp_failed(&mut self, error: Error, retired: &mut Retired) {
        if self.after_cut {
            self.failed = true;
        } else if error.kind() != ErrorKind::TimedOut {
            self.error = Some(error);
        }
        self.end_turn(retired);
    }

    /// Does what can be done without waiting, and says whether the
    /// exchange is over: `Ok(true)` with an answer in the buffer
    /// ([`answer`](Self::answer)), an error when every turn passed
    /// without one. `Ok(false)`: wait for [`socket`](Self::socket) or the
    /// [`deadline`](Self::deadline).
    ///
    /// A socket that is not waited on any more is given to `retired`.
    pub(crate) fn advance(&mut self, retired: &mut Retired) -> Result<bool> {
        self.step(retired).inspect_err(|_| {
            // Errors that end the whole exchange (such as a TCP message
            // too large for the buffer) can leave a socket in use.
            self.set_state(State::Idle, retired);
        })
    }

    fn step(&mut self, retired: &mut Retired) -> Result<bool> {
        let mut noise = 0;
        loop {
            let now = now()?;
            match &mut self.state {
                State::Done(_) => return Ok(true),
                State::Idle => {
                    if self.turn >= self.turns {
                        return Err(self.exhausted());
                    }
                    let server = self.server();
                    self.deadline = now.saturating_add(self.timeout);
                    self.after_cut = false;
                    let started = if self.tcp_only {
                        self.start_tcp(server, retired)
                    } else {
                        self.start_udp(server, retired)
                    };
                    match started {
                        Ok(()) => {}
                        // No sockets at all: no turn will do better.
                        Err(error) if error.kind() == ErrorKind::Unsupported => return Err(error),
                        Err(error) => {
                            self.error = Some(error);
                            self.end_turn(retired);
                        }
                    }
                }
                State::Udp(socket) => {
                    let received = net::recv(&*socket, &mut self.buf.stack, RecvFlags::empty());
                    match received {
                        Ok(len) => {
                            self.buf.len = len;
                            match self.judge(false) {
                                // The deadline holds while datagrams
                                // keep coming, as when none does.
                                Verdict::Noise if now >= self.deadline => {
                                    self.end_turn(retired);
                                }
                                Verdict::Noise => {
                                    noise += 1;
                                    if noise >= NOISE {
                                        return Ok(false);
                                    }
                                }
                                Verdict::Answer(header) => {
                                    self.set_state(State::Done(header), retired);
                                    return Ok(true);
                                }
                                Verdict::Cut => {
                                    let server = self.server();
                                    self.deadline = now.saturating_add(self.timeout);
                                    match self.start_tcp(server, retired) {
                                        Ok(()) => self.after_cut = true,
                                        Err(_) => {
                                            self.failed = true;
                                            self.end_turn(retired);
                                        }
                                    }
                                }
                                Verdict::WithoutEdns => {
                                    self.flags.edns = false;
                                    let server = self.server();
                                    if let Err(error) = self.start_udp(server, retired) {
                                        self.error = Some(error);
                                        self.end_turn(retired);
                                    }
                                }
                                Verdict::Failed => {
                                    self.failed = true;
                                    self.end_turn(retired);
                                }
                            }
                        }
                        Err(error) if retry(error) => {
                            if now >= self.deadline {
                                self.end_turn(retired);
                            } else {
                                return Ok(false);
                            }
                        }
                        Err(error) => {
                            self.error = Some(error);
                            self.end_turn(retired);
                        }
                    }
                }
                State::Tcp(..) => match self.tcp_step(now, retired) {
                    Ok(true) => {}
                    Ok(false) => return Ok(false),
                    Err(error) if error.kind() == ErrorKind::MessageTooLong => return Err(error),
                    Err(error) => self.tcp_failed(error, retired),
                },
            }
        }
    }

    /// One step of TCP: `Ok(true)` when something was done (the state
    /// changed, or more is to be done at once), `Ok(false)` to wait.
    fn tcp_step(&mut self, now: Duration, retired: &mut Retired) -> Result<bool> {
        let State::Tcp(socket, phase) = &mut self.state else {
            return Ok(true);
        };
        let result = match *phase {
            Phase::Sending(sent) => {
                let rest = self
                    .query
                    .get(sent..2 + self.query_len)
                    .ok_or(ErrorKind::Other)?;
                net::send(&*socket, rest, SendFlags::empty()).map(|count| {
                    *phase = if sent + count == 2 + self.query_len {
                        Phase::Length(0)
                    } else {
                        Phase::Sending(sent + count)
                    };
                })
            }
            Phase::Length(read) => {
                let mut prefix = [0u8; 2];
                prefix[..read].copy_from_slice(&self.buf.stack[..read]);
                match net::recv(&*socket, &mut prefix[read..], RecvFlags::empty()) {
                    Ok(0) => return Err(ErrorKind::ConnectionReset.into()),
                    Ok(count) => {
                        self.buf.stack[..read + count].copy_from_slice(&prefix[..read + count]);
                        if read + count == 2 {
                            let len = usize::from(u16::from_be_bytes(prefix));
                            self.buf.room(len)?;
                            *phase = Phase::Body(0);
                        } else {
                            *phase = Phase::Length(read + count);
                        }
                        Ok(())
                    }
                    Err(error) => Err(error),
                }
            }
            Phase::Body(read) => {
                let to = self.buf.as_mut_slice();
                let total = to.len();
                if read == total {
                    Ok(())
                } else {
                    match net::recv(&*socket, &mut to[read..], RecvFlags::empty()) {
                        // The server closed before the end of what it
                        // announced.
                        Ok(0) => return Err(ErrorKind::ConnectionReset.into()),
                        Ok(count) => {
                            *phase = Phase::Body(read + count);
                            Ok(())
                        }
                        Err(error) => Err(error),
                    }
                }
            }
        };
        match result {
            Ok(()) => {}
            Err(error) if retry(error) || error.kind() == ErrorKind::NotConnected => {
                // Not connected yet, or nothing to read yet; or the
                // connection failed, which the socket keeps.
                if let Some(error) = net::take_error(&*socket)? {
                    return Err(error);
                }
                if now >= self.deadline {
                    return Err(ErrorKind::TimedOut.into());
                }
                return Ok(false);
            }
            Err(error) => return Err(error),
        }
        if *phase == Phase::Body(self.buf.len) {
            match self.judge(true) {
                Verdict::Answer(header) => self.set_state(State::Done(header), retired),
                Verdict::WithoutEdns => {
                    self.flags.edns = false;
                    self.start_tcp(self.server(), retired)?;
                }
                _ => return Err(ErrorKind::Other.into()),
            }
        } else if now >= self.deadline {
            // A server that sends a little at a time, but never stops
            // long enough for a read to wait, has the same time as one
            // that sends nothing.
            return Err(ErrorKind::TimedOut.into());
        }
        Ok(true)
    }
}

fn socket_for(server: &SocketAddr, ty: Type) -> Result<OwnedSocket> {
    let family = if server.is_ipv4() {
        Family::Ipv4
    } else {
        Family::Ipv6
    };
    net::socket(family, ty, Protocol::Default)
}

/// Whether a failed call on a socket only means "not now".
fn retry(error: Error) -> bool {
    matches!(
        error.kind(),
        ErrorKind::WouldBlock | ErrorKind::Interrupted | ErrorKind::TimedOut
    )
}

#[cfg(all(test, not(target_family = "wasm")))]
mod tests {
    use super::*;

    extern crate std;
    use std::net::UdpSocket;

    /// A server on the loopback, the exchange that asks it, and the
    /// address the query came from.
    fn asked(timeout: Duration) -> (UdpSocket, Exchange, std::net::SocketAddr) {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let config = Config::new(&[server.local_addr().unwrap()])
            .unwrap()
            .with_timeout(timeout)
            .with_attempts(1);
        let name = Name::from_text(b"flood.test").unwrap();
        let mut exchange = Exchange::new(&config, name, 1).unwrap();
        let mut retired = Retired::default();
        retired.begin(false);
        assert_eq!(exchange.advance(&mut retired), Ok(false));
        let mut query = [0u8; 512];
        let (_, client) = server.recv_from(&mut query).unwrap();
        (server, exchange, client)
    }

    /// Sends `count` datagrams that are not DNS, and waits for them to
    /// be there.
    fn flood(server: &UdpSocket, client: std::net::SocketAddr, count: usize) {
        for _ in 0..count {
            server.send_to(&[0xff; 5], client).unwrap();
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }

    /// How many datagrams `socket` still has.
    fn waiting<S: AsSocket + ?Sized>(socket: &S) -> usize {
        let mut buf = [0u8; 16];
        let mut count = 0;
        while net::recv(socket, &mut buf, RecvFlags::empty()).is_ok() {
            count += 1;
        }
        count
    }

    /// Datagrams that are not the answer are read a few at a time, and
    /// none keeps the exchange past its deadline.
    #[test]
    fn noise_has_limits() {
        let (server, mut exchange, client) = asked(Duration::from_secs(60));
        flood(&server, client, NOISE + 10);
        let mut retired = Retired::default();
        retired.begin(true);
        assert_eq!(exchange.advance(&mut retired), Ok(false));
        assert_eq!(waiting(exchange.owned_socket().unwrap()), 10);

        let (server, mut exchange, client) = asked(Duration::from_millis(200));
        std::thread::sleep(std::time::Duration::from_millis(300));
        flood(&server, client, 20);
        let mut retired = Retired::default();
        retired.begin(true);
        let error = exchange.advance(&mut retired).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::TimedOut);
        // One was read: the deadline had passed.
        assert_eq!(waiting(&retired.socket().unwrap()), 19);
    }
}
