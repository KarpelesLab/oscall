//! Signals as events of a `Poller`, and every kind of event at once.
//!
//! These tests are not with the others of `oscall::event` because they send
//! the process signals. A signal for a process is handled by whichever of
//! its threads the system picks, and a handler that runs in a thread ends
//! the wait that thread is in (`ErrorKind::Interrupted`): in a binary of
//! their own, one at a time ([`lock`]), they interrupt no test but
//! themselves, and wait again when they are.
//!
//! The signal is `SIGUSR1`, which the process sends to itself and which
//! reaches no other. Console control events, on Windows, go to a whole
//! group of processes: `tests/event.rs` has them, in a child process.
#![cfg(all(feature = "alloc", not(target_family = "wasm")))]

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use oscall::ErrorKind;
use oscall::event::{Event, Interest, Mode, Poller, Timer};
use oscall::net::{self, Family, OwnedSocket, Protocol, RecvFlags, SendFlags, Type};
use oscall::process::{Child, Command, ExitStatus, Stdio};

/// A timeout no test is meant to reach: a wait that lasts this long has
/// lost its event. Generous, for the emulated targets of loaded machines.
const LONG: Duration = Duration::from_secs(60);
/// What a wait that must end by its timeout is given.
const SHORT: Duration = Duration::from_millis(30);

/// One test at a time: signals are the whole process's.
fn lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// One wait, made again when a signal handler ran in this thread, and how
/// many events it wrote.
fn wait_into(poller: &Poller, events: &mut [Event], timeout: Duration) -> usize {
    loop {
        match poller.wait(events, Some(timeout)) {
            Ok(count) => return count,
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) => panic!("{error:?}"),
        }
    }
}

/// One wait, and the events it returned.
fn wait(poller: &Poller, timeout: Duration) -> Vec<Event> {
    let mut events = [Event::EMPTY; 32];
    let count = wait_into(poller, &mut events, timeout);
    events[..count].to_vec()
}

/// Asserts that the poller has nothing to report, now and for a moment.
fn assert_quiet(poller: &Poller) {
    let events = wait(poller, SHORT);
    assert!(events.is_empty(), "{events:?}");
}

/// Signals as events of a poller.
#[cfg(any(target_os = "linux", target_os = "fullrust", target_os = "macos"))]
mod signals {
    use oscall::event::{self, Readiness, unix as event_unix};
    use oscall::process::unix::{self, SignalExt};
    use oscall::process::{self, Signal, Signals};

    use super::*;

    pub fn usr1() -> Signal {
        Signal::from_raw(unix::SIGUSR1)
    }

    /// Sends the signal to this process: a thread of it runs the handler,
    /// perhaps this one before the call returns, perhaps another a little
    /// later.
    pub fn raise() {
        unix::send_signal(process::id(), unix::SIGUSR1).unwrap();
    }

    /// Waits for one event, which must be that of the signals registered
    /// with `token`.
    fn signal_event(poller: &Poller, token: usize) {
        let events = wait(poller, LONG);
        assert_eq!(events.len(), 1, "{events:?}");
        let event = events[0];
        assert!(!event.is_wake() && !event.is_timer(), "{event:?}");
        assert_eq!(event.token(), token, "{event:?}");
        assert!(event.readiness().is_readable(), "{event:?}");
        assert_eq!(event.expirations(), 0);
        assert!(format!("{event:?}").contains("readiness"), "{event:?}");
    }

    /// Waits until the signal has been delivered, without taking it.
    fn delivered(signals: &Signals) {
        let mut entries = [event_unix::poll_entry(signals, Interest::READABLE)];
        loop {
            match event::poll(&mut entries, Some(LONG)) {
                Ok(ready) => break assert_eq!(ready, 1),
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                Err(error) => panic!("{error:?}"),
            }
        }
    }

    #[test]
    fn events() {
        let _guard = lock();
        let signals = Signals::new(&[usr1()]).unwrap();
        let poller = Poller::new().unwrap();

        assert_eq!(
            poller
                .register_signals(&signals, usize::MAX)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput
        );
        assert_eq!(
            poller.deregister_signals(&signals).unwrap_err().kind(),
            ErrorKind::NotFound
        );
        poller.register_signals(&signals, 5).unwrap();
        assert_eq!(
            poller.register_signals(&signals, 6).unwrap_err().kind(),
            ErrorKind::AlreadyExists
        );
        // It is the handle of the subscription that is registered.
        assert_eq!(
            event_unix::register(&poller, &signals, 6, Interest::READABLE, Mode::LEVEL)
                .unwrap_err()
                .kind(),
            ErrorKind::AlreadyExists
        );
        assert_quiet(&poller);

        // A signal: an event, and the signal to take.
        raise();
        signal_event(&poller, 5);
        assert_eq!(signals.try_next(), Some(usr1()));
        assert_eq!(signals.try_next(), None);
        assert_quiet(&poller);

        // Reported when it arrives, not for as long as it waits to be
        // taken; and again when another arrives.
        raise();
        signal_event(&poller, 5);
        assert_quiet(&poller);
        raise();
        signal_event(&poller, 5);
        assert_eq!(signals.try_next(), Some(usr1()));
        assert_eq!(signals.try_next(), None);
        assert_quiet(&poller);

        // Deregistered: no event, and the signal is there to take.
        poller.deregister_signals(&signals).unwrap();
        assert_eq!(
            poller.deregister_signals(&signals).unwrap_err().kind(),
            ErrorKind::NotFound
        );
        raise();
        delivered(&signals);
        assert_quiet(&poller);

        // Registered with a signal pending: reported at once. And with a
        // second poller, which is told as well.
        let other = Poller::new().unwrap();
        poller.register_signals(&signals, 7).unwrap();
        other.register_signals(&signals, 8).unwrap();
        signal_event(&poller, 7);
        signal_event(&other, 8);
        assert_eq!(signals.try_next(), Some(usr1()));
        assert_eq!(signals.try_next(), None);
        raise();
        signal_event(&poller, 7);
        signal_event(&other, 8);
        assert_eq!(signals.try_next(), Some(usr1()));
        assert_eq!(signals.try_next(), None);
        assert_quiet(&poller);
        assert_quiet(&other);

        // A thread that waits is told.
        std::thread::scope(|scope| {
            let waiter = scope.spawn(|| signal_event(&poller, 7));
            std::thread::sleep(SHORT);
            raise();
            waiter.join().unwrap();
        });
        assert_eq!(signals.try_next(), Some(usr1()));
        assert_eq!(signals.try_next(), None);

        // With a timer and a wake-up: each is told for what it is.
        poller.register_timer(7, Timer::after(SHORT)).unwrap();
        poller.wake().unwrap();
        raise();
        let (mut woken, mut timer, mut signal) = (false, false, false);
        let start = Instant::now();
        while !(woken && timer && signal) {
            for event in wait(&poller, LONG) {
                if event.is_wake() {
                    woken = true;
                } else if event.is_timer() {
                    assert_eq!(event.token(), 7, "{event:?}");
                    assert_eq!(event.readiness(), Readiness::empty());
                    timer = true;
                } else {
                    assert_eq!(event.token(), 7, "{event:?}");
                    assert!(event.readiness().is_readable(), "{event:?}");
                    signal = true;
                }
            }
            assert!(start.elapsed() < LONG);
        }
        assert_eq!(signals.try_next(), Some(usr1()));
        assert_eq!(signals.try_next(), None);
        poller.deregister_timer(7).unwrap();

        // A poller dropped with the subscription registered; then the
        // subscription deregistered, and dropped.
        drop(other);
        raise();
        signal_event(&poller, 7);
        assert_eq!(signals.try_next(), Some(usr1()));
        assert_eq!(signals.try_next(), None);
        poller.deregister_signals(&signals).unwrap();
        drop(signals);
        assert_quiet(&poller);
    }
}

/// A UDP socket bound to a free port of the loopback, which does not block.
fn udp() -> OwnedSocket {
    let socket = net::socket(Family::Ipv4, Type::Datagram, Protocol::Default).unwrap();
    let loopback = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0));
    net::bind(&socket, &loopback.into()).unwrap();
    net::set_nonblocking(&socket, true).unwrap();
    socket
}

/// Reads everything the socket has, and returns how much that was.
fn drain(socket: &OwnedSocket) -> usize {
    let mut buf = [0; 4096];
    let mut total = 0;
    loop {
        match net::recv(socket, &mut buf, RecvFlags::empty()) {
            Ok(0) => return total,
            Ok(n) => total += n,
            Err(err) if err == ErrorKind::WouldBlock => return total,
            Err(err) if err == ErrorKind::Interrupted => {}
            Err(err) => panic!("{err}"),
        }
    }
}

/// A child that exits at once, with `code`: the system's command
/// interpreter.
fn exiting(code: i32) -> Child {
    #[cfg(windows)]
    let (shell, run) = (
        format!(
            "{}\\System32\\cmd.exe",
            std::env::var("SystemRoot").unwrap()
        ),
        "/C",
    );
    #[cfg(not(windows))]
    let (shell, run) = ("/bin/sh".to_owned(), "-c");
    let script = format!("exit {code}");
    Command::new(&shell)
        .args(&[run, script.as_str()])
        .stdin(Stdio::Null)
        .stdout(Stdio::Null)
        .stderr(Stdio::Null)
        .spawn()
        .unwrap()
}

/// The status of a child whose exit was reported: it is there to collect.
/// (On macOS, in a moment: the system tells of the exit before it lets the
/// process be waited for.)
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

/// Waits until `counter` is more than `before`.
fn until_more(counter: &AtomicUsize, before: usize, what: &str) {
    let start = Instant::now();
    while counter.load(Ordering::SeqCst) <= before {
        assert!(start.elapsed() < LONG, "{what}");
        std::thread::sleep(Duration::from_micros(200));
    }
}

/// Everything a poller waits for, at once, with several threads waiting:
/// timers, a socket, child processes, wake-ups and, where there are some,
/// signals.
#[test]
fn stress() {
    const WAITERS: usize = 3;
    const TIMERS: usize = 60;
    const CHILDREN: usize = 6;
    const DATAGRAMS: usize = 100;
    const ROUNDS: usize = 20;
    const PERIOD: Duration = Duration::from_millis(3);

    // The token of the periodic timer; the one-shot timers have
    // `1..=TIMERS`, which are also tokens of what is not a timer.
    const TICK: usize = 0;
    const SOCKET: usize = 1;
    const SIGNALS: usize = 2;
    const CHILD: usize = 1000;

    let _guard = lock();
    #[cfg(not(windows))]
    let signals = oscall::process::Signals::new(&[signals::usr1()]).unwrap();

    let poller = Poller::new().unwrap();
    let socket = udp();
    let fired: Vec<_> = (0..=TIMERS).map(|_| AtomicUsize::new(0)).collect();
    let exits: Vec<_> = (0..CHILDREN).map(|_| AtomicUsize::new(0)).collect();
    let ticks = AtomicUsize::new(0);
    let received = AtomicUsize::new(0);
    let wakes = AtomicUsize::new(0);
    let taken = AtomicUsize::new(0);
    let done = AtomicBool::new(false);

    poller
        .register(&socket, SOCKET, Interest::READABLE, Mode::LEVEL)
        .unwrap();
    #[cfg(not(windows))]
    poller.register_signals(&signals, SIGNALS).unwrap();
    let start = Instant::now();
    poller.register_timer(TICK, Timer::every(PERIOD)).unwrap();

    std::thread::scope(|scope| {
        let waiters: Vec<_> = (0..WAITERS)
            .map(|_| {
                scope.spawn(|| {
                    // A buffer smaller than what may be ready.
                    let mut events = [Event::EMPTY; 3];
                    loop {
                        let finished = done.load(Ordering::SeqCst);
                        let count = wait_into(&poller, &mut events, Duration::from_millis(100));
                        for event in &events[..count] {
                            let token = event.token();
                            if event.is_wake() {
                                wakes.fetch_add(1, Ordering::SeqCst);
                            } else if event.is_timer() && token == TICK {
                                ticks.fetch_add(event.expirations() as usize, Ordering::SeqCst);
                            } else if event.is_timer() {
                                assert_eq!(event.expirations(), 1, "{event:?}");
                                fired[token].fetch_add(1, Ordering::SeqCst);
                            } else if token == SOCKET {
                                received.fetch_add(drain(&socket), Ordering::SeqCst);
                            } else if token == SIGNALS {
                                #[cfg(not(windows))]
                                while signals.try_next().is_some() {
                                    taken.fetch_add(1, Ordering::SeqCst);
                                }
                                #[cfg(windows)]
                                panic!("{event:?}");
                            } else {
                                assert!(event.readiness().is_readable(), "{event:?}");
                                exits[token - CHILD].fetch_add(1, Ordering::SeqCst);
                            }
                        }
                        if finished && count == 0 {
                            break;
                        }
                        assert!(start.elapsed() < 4 * LONG, "a waiter is stuck");
                    }
                })
            })
            .collect();

        // One-shot timers: most expire once; every third is moved while
        // it may be expiring; every fifth is far and cancelled.
        let timers = scope.spawn(|| {
            for (token, fired) in fired.iter().enumerate().skip(1) {
                if token % 5 == 0 {
                    poller.register_timer(token, Timer::after(LONG)).unwrap();
                    continue;
                }
                let delay = Duration::from_millis(token as u64 % 7);
                poller.register_timer(token, Timer::after(delay)).unwrap();
                if token % 3 == 0 {
                    // Unless it has expired and was collected, it expires
                    // once, on the new schedule; if it was, it expires
                    // again.
                    std::thread::sleep(Duration::from_micros(300));
                    let moved = fired.load(Ordering::SeqCst);
                    poller
                        .modify_timer(token, Timer::after(Duration::from_millis(2)))
                        .unwrap();
                    until_more(fired, moved, "a timer that was moved");
                }
            }
            for token in (5..=TIMERS).step_by(5) {
                poller.deregister_timer(token).unwrap();
            }
            for (token, fired) in fired.iter().enumerate().skip(1) {
                if token % 5 != 0 {
                    until_more(fired, 0, "a timer");
                }
            }
        });

        let sender = scope.spawn(|| {
            let from = udp();
            let addr = net::local_addr(&socket).unwrap();
            for sent in 0..DATAGRAMS {
                let data = b"data";
                assert_eq!(
                    net::send_to(&from, data, &addr, SendFlags::empty()).unwrap(),
                    4
                );
                if sent % 10 == 0 {
                    until_more(&received, 4 * sent, "a datagram");
                }
            }
            until_more(&received, 4 * DATAGRAMS - 1, "the datagrams");
        });

        let children = scope.spawn(|| {
            for (index, exits) in exits.iter().enumerate() {
                let mut child = exiting(index as i32);
                poller.register_child(&child, CHILD + index).unwrap();
                until_more(exits, 0, "the exit of a child");
                assert_eq!(status(&mut child).code(), Some(index as i32));
                poller.deregister_child(&child).unwrap();
            }
        });

        let wakers = scope.spawn(|| {
            for _ in 0..ROUNDS {
                let before = wakes.load(Ordering::SeqCst);
                poller.wake().unwrap();
                until_more(&wakes, before, "a wake-up");
            }
        });

        // Each signal sent is taken by a waiter: none is lost, even if
        // several are one event.
        #[cfg(not(windows))]
        let raisers = scope.spawn(|| {
            for _ in 0..ROUNDS {
                let before = taken.load(Ordering::SeqCst);
                signals::raise();
                until_more(&taken, before, "a signal");
            }
        });

        timers.join().unwrap();
        sender.join().unwrap();
        children.join().unwrap();
        wakers.join().unwrap();
        #[cfg(not(windows))]
        raisers.join().unwrap();
        // The waiters end when nothing comes any more.
        poller.deregister_timer(TICK).unwrap();
        done.store(true, Ordering::SeqCst);
        for waiter in waiters {
            waiter.join().unwrap();
        }
    });

    // Timers expire once, but those that were moved, which may have
    // expired on both schedules; the cancelled ones never.
    for (token, fired) in fired.iter().enumerate().skip(1) {
        let fired = fired.load(Ordering::SeqCst);
        match token {
            token if token % 5 == 0 => assert_eq!(fired, 0, "timer {token}"),
            token if token % 3 == 0 => assert!((1..=2).contains(&fired), "timer {token}"),
            _ => assert_eq!(fired, 1, "timer {token}"),
        }
    }
    // The periodic timer never ran ahead of its schedule.
    let ticks = ticks.load(Ordering::SeqCst);
    assert!(ticks >= 1);
    let elapsed = start.elapsed();
    assert!(
        elapsed + Duration::from_micros(100) >= PERIOD * ticks as u32,
        "{ticks} periods in {elapsed:?}"
    );
    assert_eq!(received.load(Ordering::SeqCst), 4 * DATAGRAMS);
    for (index, exits) in exits.iter().enumerate() {
        assert_eq!(exits.load(Ordering::SeqCst), 1, "child {index}");
    }
    assert!(wakes.load(Ordering::SeqCst) >= ROUNDS);
    #[cfg(not(windows))]
    {
        assert!(taken.load(Ordering::SeqCst) >= 1);
        poller.deregister_signals(&signals).unwrap();
    }
    #[cfg(windows)]
    assert_eq!(taken.load(Ordering::SeqCst), 0);
    poller.deregister(&socket).unwrap();
    for token in (1..=TIMERS).filter(|token| token % 5 != 0) {
        poller.deregister_timer(token).unwrap();
    }
    assert_quiet(&poller);
}
