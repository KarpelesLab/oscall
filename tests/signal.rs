//! `oscall::process::Signals`: signals and console control events.
//!
//! Dispositions belong to the whole process and the harness runs the tests
//! in parallel threads: every test that listens takes [`lock`]. On Linux
//! and macOS the process sends itself the signals it listens to, which
//! reach no other process. On Windows a console control event goes to
//! every process of a group, or of a console: the tests that send one do
//! it from, or to, a child that has a group or a console of its own.

use oscall::process::Signal;
#[cfg(any(windows, target_family = "wasm"))]
use oscall::process::Signals;

/// There are no signals on WebAssembly.
#[test]
#[cfg(target_family = "wasm")]
fn unsupported() {
    use oscall::ErrorKind;

    for list in [
        &[Signal::INTERRUPT, Signal::TERMINATE, Signal::HANGUP][..],
        &[],
    ] {
        let error = Signals::new(list).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Unsupported, "{error:?}");
    }
}

#[test]
fn names() {
    assert_eq!(format!("{:?}", Signal::INTERRUPT), "Signal::INTERRUPT");
    assert_eq!(format!("{:?}", Signal::TERMINATE), "Signal::TERMINATE");
    assert_eq!(format!("{:?}", Signal::HANGUP), "Signal::HANGUP");
    assert_ne!(Signal::INTERRUPT, Signal::TERMINATE);
    assert_ne!(Signal::INTERRUPT, Signal::HANGUP);
    assert_ne!(Signal::TERMINATE, Signal::HANGUP);
}

/// One test that listens at a time.
#[cfg(not(target_family = "wasm"))]
fn lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// What is the same wherever there is something to listen to.
#[cfg(not(target_family = "wasm"))]
mod portable {
    use std::time::{Duration, Instant};

    use oscall::ErrorKind;
    use oscall::process::{Signal, Signals};

    use super::lock;

    #[test]
    fn nothing_pending() {
        let _guard = lock();
        let all = [Signal::INTERRUPT, Signal::TERMINATE, Signal::HANGUP];
        let signals = Signals::new(&all).unwrap();
        assert!(format!("{signals:?}").contains("Signals"));
        assert_eq!(signals.try_next(), None);
        assert_eq!(signals.wait(Some(Duration::ZERO)), Ok(None));
        let timeout = Duration::from_millis(40);
        let start = Instant::now();
        assert_eq!(signals.wait(Some(timeout)), Ok(None));
        // Two clocks are involved: the system's monotonic one, and the
        // one `Instant` reads.
        let elapsed = start.elapsed();
        assert!(elapsed + Duration::from_millis(2) >= timeout, "{elapsed:?}");
        assert!(elapsed < Duration::from_secs(20), "{elapsed:?}");
        assert_eq!(signals.try_next(), None);
    }

    #[test]
    fn one_subscription_per_signal() {
        let _guard = lock();
        let empty = Signals::new(&[]).unwrap_err();
        assert_eq!(empty.kind(), ErrorKind::InvalidInput, "{empty:?}");

        // Twice the same is once.
        let first = Signals::new(&[Signal::INTERRUPT, Signal::INTERRUPT]).unwrap();
        for list in [
            &[Signal::INTERRUPT][..],
            &[Signal::TERMINATE, Signal::INTERRUPT],
            &[Signal::HANGUP, Signal::TERMINATE, Signal::INTERRUPT],
        ] {
            let error = Signals::new(list).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::ResourceBusy, "{error:?}");
        }
        // The failures left nothing behind: the others are free.
        let second = Signals::new(&[Signal::TERMINATE, Signal::HANGUP]).unwrap();
        let error = Signals::new(&[Signal::HANGUP]).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::ResourceBusy, "{error:?}");
        drop(first);
        let third = Signals::new(&[Signal::INTERRUPT]).unwrap();
        drop(second);
        drop(third);
        let all = [Signal::INTERRUPT, Signal::TERMINATE, Signal::HANGUP];
        drop(Signals::new(&all).unwrap());
        drop(Signals::new(&all).unwrap());
    }
}

#[cfg(not(any(windows, target_family = "wasm")))]
mod unix {
    use std::sync::Arc;
    use std::time::Duration;

    use oscall::process::unix::{self, SignalExt};
    use oscall::process::{self, Signal, Signals};
    use oscall::{AsHandle, ErrorKind, io};

    use super::lock;

    /// Far longer than any delivery takes, even emulated.
    const LONG: Duration = Duration::from_secs(60);

    fn usr1() -> Signal {
        Signal::from_raw(unix::SIGUSR1)
    }

    fn usr2() -> Signal {
        Signal::from_raw(unix::SIGUSR2)
    }

    /// Whether the test runs under qemu-user, which shows by the kernel
    /// being of another architecture than the program. (The emulator
    /// answers `uname` for the program's sake, but leaves this file
    /// alone; a kernel older than 6.1 does not have it, and the name of
    /// the process is then the only clue, when the emulator was started by
    /// hand.) `OSCALL_TEST_EMULATED=0` runs everything all the same.
    fn emulated() -> bool {
        if let Some(forced) = std::env::var_os("OSCALL_TEST_EMULATED") {
            return forced != "0";
        }
        let program = std::env::consts::ARCH;
        if let Ok(kernel) = std::fs::read_to_string("/proc/sys/kernel/arch") {
            let kernel = kernel.trim();
            // A 64-bit kernel runs the 32-bit programs of its family.
            let native = match program {
                "x86" => kernel == "x86_64" || (kernel.starts_with('i') && kernel.ends_with("86")),
                "arm" => kernel.starts_with("arm") || kernel == "aarch64",
                program => kernel == program,
            };
            return !native;
        }
        std::fs::read_to_string("/proc/self/comm").is_ok_and(|name| name.starts_with("qemu"))
    }

    /// Says which test starts, on the standard error output itself: the
    /// harness shows what a test printed only once it has returned, and a
    /// signal that goes wrong takes the whole process away.
    fn mark(test: &str) {
        if let Some(stderr) = io::stderr() {
            let _ = io::write(stderr, format!("[signal test: {test}]\n").as_bytes());
        }
    }

    /// Waits until no signal of the set has come for a while: those that
    /// were sent are then all delivered. A signal sent to the process is
    /// delivered to one of its threads when that thread next runs, which
    /// on macOS can be well after `kill` has returned and the sender is
    /// gone; one that arrives once its subscription is dropped meets the
    /// previous action, and the default one terminates the tests.
    fn quiesce(signals: &Signals) {
        loop {
            match signals.wait(Some(Duration::from_millis(250))) {
                Ok(None) => return,
                Ok(Some(_)) => {}
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                Err(error) => panic!("{error:?}"),
            }
        }
    }

    /// Sends the signal to this process: one of its threads runs the
    /// handler, perhaps this one before the call returns, perhaps another
    /// a little later.
    fn raise(signal: Signal) {
        unix::send_signal(process::id(), signal.as_raw()).unwrap();
    }

    #[test]
    fn numbers() {
        assert_eq!(Signal::INTERRUPT.as_raw(), unix::SIGINT);
        assert_eq!(Signal::TERMINATE.as_raw(), unix::SIGTERM);
        assert_eq!(Signal::HANGUP.as_raw(), unix::SIGHUP);
        assert_eq!(Signal::from_raw(unix::SIGINT), Signal::INTERRUPT);
        assert_eq!(usr1().as_raw(), unix::SIGUSR1);
        assert_eq!(format!("{:?}", Signal::from_raw(99)), "Signal(99)");
        assert_eq!(unix::SIGPIPE, 13);
        assert_eq!(unix::SIGALRM, 14);
        assert_eq!(unix::SIGWINCH, 28);
        let chld = if cfg!(target_os = "macos") { 20 } else { 17 };
        assert_eq!(unix::SIGCHLD, chld);
    }

    #[test]
    fn receive() {
        let _guard = lock();
        mark("receive");
        let signals = Signals::new(&[usr1()]).unwrap();
        assert_eq!(signals.try_next(), None);
        raise(usr1());
        assert_eq!(signals.wait(Some(LONG)), Ok(Some(usr1())));
        // Reported once.
        assert_eq!(signals.try_next(), None);
        assert_eq!(signals.wait(Some(Duration::from_millis(10))), Ok(None));
        // And again, as many times as it comes.
        for _ in 0..10 {
            raise(usr1());
            assert_eq!(signals.wait(Some(LONG)), Ok(Some(usr1())));
            assert_eq!(signals.try_next(), None);
        }
    }

    /// The three every system has.
    #[test]
    fn portable_signals() {
        let _guard = lock();
        mark("portable_signals");
        let all = [Signal::INTERRUPT, Signal::TERMINATE, Signal::HANGUP];
        let signals = Signals::new(&all).unwrap();
        for signal in all {
            raise(signal);
            assert_eq!(signals.wait(Some(LONG)), Ok(Some(signal)));
            assert_eq!(signals.try_next(), None);
        }
        // Each has its own flag: all three are reported, in some order.
        for signal in all {
            raise(signal);
        }
        let mut seen = Vec::new();
        while seen.len() < all.len() {
            let signal = signals
                .wait(Some(LONG))
                .unwrap()
                .expect("a signal was lost");
            assert!(!seen.contains(&signal), "{signal:?} twice");
            seen.push(signal);
        }
        assert_eq!(signals.wait(Some(Duration::from_millis(10))), Ok(None));
    }

    /// Deliveries nobody asked about in between merge into one report.
    #[test]
    fn coalescing() {
        let _guard = lock();
        mark("coalescing");
        let signals = Signals::new(&[usr1(), usr2()]).unwrap();
        for _ in 0..5 {
            raise(usr1());
        }
        raise(usr2());
        let mut first = 0;
        let mut second = 0;
        // The handlers may still be running in other threads: wait for
        // them, then for a moment with nothing.
        while let Some(signal) = signals.wait(Some(Duration::from_millis(200))).unwrap() {
            if signal == usr1() {
                first += 1;
            } else {
                assert_eq!(signal, usr2());
                second += 1;
            }
        }
        assert!((1..=5).contains(&first), "{first}");
        assert_eq!(second, 1);
    }

    #[test]
    fn refused() {
        let _guard = lock();
        mark("refused");
        const SIGSEGV: i32 = 11;
        let numbers = [
            0,
            -1,
            unix::SIGKILL,
            unix::SIGSTOP,
            SIGSEGV,
            // Out of range on macOS, the C library's on Linux.
            32,
            33,
            34,
            65,
            1000,
            i32::MAX,
            i32::MIN,
        ];
        for number in numbers {
            let error = Signals::new(&[Signal::from_raw(number)]).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidInput, "{number}: {error:?}");
            // A valid one before it is let go of.
            let error = Signals::new(&[usr1(), Signal::from_raw(number)]).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidInput, "{number}: {error:?}");
        }
        for number in [0, -1, unix::SIGKILL, unix::SIGSTOP, 32, 33, 34, 65, 1000] {
            let error = unix::ignore_signal(number).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidInput, "{number}: {error:?}");
            let error = unix::default_signal(number).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidInput, "{number}: {error:?}");
        }
        drop(Signals::new(&[usr1()]).unwrap());
    }

    /// Dropping the subscription puts back what was there: here, a signal
    /// that was ignored is ignored again, and does not terminate the
    /// process as it would by default.
    #[test]
    fn previous_disposition() {
        let _guard = lock();
        mark("previous_disposition");
        unix::ignore_signal(unix::SIGUSR2).unwrap();
        raise(usr2());

        // Time for the system to be done with it: a signal that is
        // ignored may still be on its way to a thread, which is to throw
        // it away, when a handler appears and receives it instead.
        std::thread::sleep(Duration::from_millis(50));
        let signals = Signals::new(&[usr2()]).unwrap();
        // What came before is not kept.
        assert_eq!(signals.wait(Some(Duration::from_millis(20))), Ok(None));
        // The disposition is the subscription's while it exists.
        for result in [
            unix::ignore_signal(unix::SIGUSR2),
            unix::default_signal(unix::SIGUSR2),
        ] {
            let error = result.unwrap_err();
            assert_eq!(error.kind(), ErrorKind::ResourceBusy, "{error:?}");
        }
        raise(usr2());
        assert_eq!(signals.wait(Some(LONG)), Ok(Some(usr2())));
        drop(signals);

        // Ignored again: still alive after this.
        raise(usr2());
        std::thread::sleep(Duration::from_millis(50));
        let signals = Signals::new(&[usr2()]).unwrap();
        assert_eq!(signals.wait(Some(Duration::from_millis(20))), Ok(None));
        drop(signals);
        raise(usr2());
        // Not while it is on its way: it is ignored, so nothing tells
        // when it has come.
        std::thread::sleep(Duration::from_millis(500));
        unix::default_signal(unix::SIGUSR2).unwrap();
    }

    /// The handle is readable while something may be pending, and not
    /// once `try_next` has found nothing. (Reading it is for this test
    /// only: it does not block.)
    #[test]
    fn handle() {
        let _guard = lock();
        mark("handle");
        let signals = Signals::new(&[usr1()]).unwrap();
        assert!(!io::is_inheritable(signals.as_handle()).unwrap());
        let mut buf = [0u8; 8];
        let error = io::read(&signals, &mut buf).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::WouldBlock, "{error:?}");

        raise(usr1());
        assert_eq!(signals.wait(Some(LONG)), Ok(Some(usr1())));
        assert_eq!(signals.try_next(), None);
        let error = io::read(&signals, &mut buf).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::WouldBlock, "{error:?}");

        raise(usr1());
        // The handler has run once the flag is set, a moment after the
        // handle became readable.
        let start = std::time::Instant::now();
        let n = loop {
            match io::read(&signals, &mut buf) {
                Ok(n) => break n,
                Err(error) if error.kind() == ErrorKind::WouldBlock => {
                    assert!(start.elapsed() < LONG, "the handle never became readable");
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(error) => panic!("{error:?}"),
            }
        };
        assert!(n > 0);
        assert_eq!(signals.wait(Some(LONG)), Ok(Some(usr1())));
    }

    /// Once `try_next` has found nothing the handle is not readable, even
    /// when the signal was reported before its handler, which runs in
    /// another thread as often as not, had woken the handle: a
    /// level-triggered poller is not woken again for nothing.
    #[test]
    fn handle_settles() {
        let _guard = lock();
        mark("handle_settles");
        // Threads for the handler to run in, which take their time to
        // wake up.
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let sleepers: Vec<_> = (0..8)
            .map(|_| {
                let stop = stop.clone();
                std::thread::spawn(move || {
                    while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                })
            })
            .collect();
        let signals = Signals::new(&[usr1(), usr2()]).unwrap();
        let mut buf = [0u8; 8];
        for round in 0..5000 {
            let signal = if round % 2 == 0 { usr1() } else { usr2() };
            raise(signal);
            assert_eq!(signals.wait(Some(LONG)), Ok(Some(signal)), "round {round}");
            assert_eq!(signals.try_next(), None, "round {round}");
            let read = io::read(&signals, &mut buf).map_err(|error| error.kind());
            assert_eq!(read, Err(ErrorKind::WouldBlock), "round {round}");
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        for sleeper in sleepers {
            sleeper.join().unwrap();
        }
    }

    /// The handle is waited for with sockets and other handles.
    #[test]
    fn polled() {
        use oscall::event::{self, Interest};

        // The handler of a signal may run in this very thread while it
        // waits: the wait is then interrupted, and made again.
        fn retry<T>(mut call: impl FnMut() -> oscall::Result<T>) -> oscall::Result<T> {
            loop {
                match call() {
                    Err(error) if error.kind() == ErrorKind::Interrupted => {}
                    result => return result,
                }
            }
        }

        let _guard = lock();
        mark("polled");
        let signals = Signals::new(&[usr1(), usr2()]).unwrap();
        let mut entries = [event::unix::poll_entry(&signals, Interest::READABLE)];
        let short = Some(Duration::from_millis(10));
        assert_eq!(retry(|| event::poll(&mut entries, short)), Ok(0));
        raise(usr1());
        raise(usr2());
        assert_eq!(retry(|| event::poll(&mut entries, Some(LONG))), Ok(1));
        assert!(entries[0].readiness().is_readable());
        // Until `try_next` finds nothing, the handle stays readable.
        let mut seen = Vec::new();
        while seen.len() < 2 {
            assert_eq!(retry(|| event::poll(&mut entries, Some(LONG))), Ok(1));
            while let Some(signal) = signals.try_next() {
                assert!(!seen.contains(&signal));
                seen.push(signal);
            }
        }
        // `try_next` has returned `None`: the handle is not readable any
        // more, even if a signal was taken before its handler had woken
        // the handle.
        assert_eq!(retry(|| event::poll(&mut entries, short)), Ok(0));

        #[cfg(feature = "alloc")]
        {
            use oscall::event::{Event, Mode, Poller};

            let poller = Poller::new().unwrap();
            event::unix::register(&poller, &signals, 7, Interest::READABLE, Mode::LEVEL).unwrap();
            let mut events = [Event::EMPTY; 4];
            assert_eq!(retry(|| poller.wait(&mut events, short)), Ok(0));
            for _ in 0..20 {
                raise(usr2());
                assert_eq!(retry(|| poller.wait(&mut events, Some(LONG))), Ok(1));
                assert_eq!(events[0].token(), 7);
                assert!(events[0].readiness().is_readable());
                assert_eq!(signals.try_next(), Some(usr2()));
                assert_eq!(signals.try_next(), None);
                assert_eq!(retry(|| poller.wait(&mut events, short)), Ok(0));
            }
            event::unix::deregister(&poller, &signals).unwrap();
        }
    }

    /// A thread that sleeps in `wait` is woken by a signal that any
    /// thread receives.
    #[test]
    fn wait_in_another_thread() {
        let _guard = lock();
        mark("wait_in_another_thread");
        let signals = Arc::new(Signals::new(&[usr1()]).unwrap());
        for _ in 0..20 {
            let waiter = {
                let signals = signals.clone();
                std::thread::spawn(move || signals.wait(Some(LONG)))
            };
            std::thread::sleep(Duration::from_millis(5));
            raise(usr1());
            assert_eq!(waiter.join().unwrap(), Ok(Some(usr1())));
        }
        // Several waiters: each report goes to one of them, and signals
        // sent close together may make one report. Send until all are
        // served.
        let waiters: Vec<_> = (0..4)
            .map(|_| {
                let signals = signals.clone();
                std::thread::spawn(move || signals.wait(Some(LONG)))
            })
            .collect();
        while !waiters.iter().all(|waiter| waiter.is_finished()) {
            raise(usr1());
            std::thread::sleep(Duration::from_millis(2));
        }
        for waiter in waiters {
            assert_eq!(waiter.join().unwrap(), Ok(Some(usr1())));
        }
        // More were sent than were waited for.
        quiesce(&signals);
    }

    /// Many signals in a row: sent and awaited one at a time, none is
    /// lost.
    #[test]
    fn stress_in_turn() {
        let _guard = lock();
        mark("stress_in_turn");
        let signals = Signals::new(&[usr1(), usr2()]).unwrap();
        for round in 0..2000 {
            let signal = if round % 3 == 0 { usr2() } else { usr1() };
            raise(signal);
            assert_eq!(signals.wait(Some(LONG)), Ok(Some(signal)), "round {round}");
        }
        assert_eq!(signals.wait(Some(Duration::from_millis(10))), Ok(None));
    }

    /// Two subscriptions used at once from two threads: each gets every
    /// one of its signals, whichever thread the handlers run in. The one
    /// way they are aware of each other is the one any signal handler has
    /// on a wait: it can interrupt it.
    #[test]
    fn stress_two_subscriptions() {
        let _guard = lock();
        mark("stress_two_subscriptions");
        let threads: Vec<_> = [usr1(), usr2()]
            .into_iter()
            .map(|signal| {
                std::thread::spawn(move || {
                    let signals = Signals::new(&[signal]).unwrap();
                    let mut interrupted = 0;
                    for round in 0..1000 {
                        raise(signal);
                        // The signal of the other subscription is not of
                        // this set: when its handler runs in this thread
                        // the wait is interrupted, as documented, and made
                        // again. This thread's own signal still comes.
                        let got = loop {
                            match signals.wait(Some(LONG)) {
                                Err(error) if error.kind() == ErrorKind::Interrupted => {
                                    interrupted += 1;
                                    assert!(interrupted <= 1000, "interrupted without end");
                                }
                                got => break got,
                            }
                        };
                        assert_eq!(got, Ok(Some(signal)), "round {round}");
                    }
                    assert_eq!(signals.try_next(), None);
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
    }

    /// Several threads send at once while one receives: reports merge,
    /// but once the senders are done the last deliveries are reported,
    /// and the subscription still works.
    #[test]
    fn stress_from_several_threads() {
        const SENDERS: usize = 4;
        const SENT: usize = 500;

        let _guard = lock();
        mark("stress_from_several_threads");
        let signals = Arc::new(Signals::new(&[usr1(), usr2()]).unwrap());
        let receiver = {
            let signals = signals.clone();
            std::thread::spawn(move || {
                let mut counts = [0usize; 2];
                // Until nothing has come for a while.
                while let Some(signal) = signals.wait(Some(Duration::from_secs(2))).unwrap() {
                    counts[usize::from(signal == usr2())] += 1;
                }
                counts
            })
        };
        let senders: Vec<_> = (0..SENDERS)
            .map(|sender| {
                std::thread::spawn(move || {
                    for round in 0..SENT {
                        raise(if (sender + round) % 2 == 0 {
                            usr1()
                        } else {
                            usr2()
                        });
                    }
                })
            })
            .collect();
        for sender in senders {
            sender.join().unwrap();
        }
        let counts = receiver.join().unwrap();
        for count in counts {
            assert!((1..=SENDERS * SENT / 2).contains(&count), "{counts:?}");
        }
        assert_eq!(signals.try_next(), None);
        for signal in [usr1(), usr2()] {
            raise(signal);
            assert_eq!(signals.wait(Some(LONG)), Ok(Some(signal)));
        }
    }

    /// Subscribing and unsubscribing while the signal keeps coming: a
    /// delivery never finds the default action, which would terminate
    /// the process, because the signal is ignored when nobody listens.
    ///
    /// (This is the test that showed what macOS does when a signal
    /// becomes ignored during a delivery, and why oscall leaves its
    /// handler in place there instead: see `Signals`.)
    ///
    /// Not under qemu-user, which reads the handler of a signal twice
    /// when it delivers one, without a lock: if the disposition changes
    /// to "ignore" in between, it calls address 1 (seen with
    /// qemu-aarch64, qemu-arm and qemu-riscv64, in qemu's own trace of
    /// the program: `SIGSEGV`, `si_addr=0x1`, right after the
    /// `rt_sigaction` of another thread). The kernel reads it once. Every
    /// other test here runs under the emulator.
    #[test]
    fn stress_subscribe() {
        if emulated() {
            eprintln!("skipped: the emulator cannot change dispositions under load");
            return;
        }
        let _guard = lock();
        mark("stress_subscribe");
        unix::ignore_signal(unix::SIGUSR1).unwrap();
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let sender = {
            let stop = stop.clone();
            std::thread::spawn(move || {
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    raise(usr1());
                }
            })
        };
        for _ in 0..2000 {
            let signals = Signals::new(&[usr1()]).unwrap();
            assert_eq!(signals.wait(Some(LONG)), Ok(Some(usr1())));
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        sender.join().unwrap();
        // The default action is not put back while the sender's last
        // signals are on their way: it would take them.
        quiesce(&Signals::new(&[usr1()]).unwrap());
        unix::default_signal(unix::SIGUSR1).unwrap();
    }

    /// The same for a signal that does nothing by default, with its
    /// disposition set by hand in between: on macOS neither the end of a
    /// subscription nor these calls may put "ignore" or "default" in the
    /// place of a handler while the signal is being delivered, or the
    /// process dies of it. Not under qemu-user, for the reason above.
    #[test]
    fn stress_ignored_by_default() {
        if emulated() {
            eprintln!("skipped: the emulator cannot change dispositions under load");
            return;
        }
        let _guard = lock();
        mark("stress_ignored_by_default");
        let winch = Signal::from_raw(unix::SIGWINCH);
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let sender = {
            let stop = stop.clone();
            std::thread::spawn(move || {
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    raise(winch);
                }
            })
        };
        for round in 0..2000 {
            let signals = Signals::new(&[winch]).unwrap();
            assert_eq!(signals.wait(Some(LONG)), Ok(Some(winch)), "round {round}");
            drop(signals);
            match round % 4 {
                1 => unix::default_signal(unix::SIGWINCH).unwrap(),
                3 => unix::ignore_signal(unix::SIGWINCH).unwrap(),
                _ => {}
            }
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        sender.join().unwrap();
        unix::default_signal(unix::SIGWINCH).unwrap();
    }

    /// A child the system collected itself, because SIGCHLD is ignored:
    /// its status is lost, and it is never signalled again.
    #[test]
    #[cfg(feature = "alloc")]
    fn collected_child() {
        use oscall::process::unix::ChildExt;
        use oscall::process::{Command, Stdio};

        const ECHILD: i32 = 10;

        let _guard = lock();
        mark("collected_child");
        unix::ignore_signal(unix::SIGCHLD).unwrap();
        let spawned = Command::new("/bin/sh")
            .args(&["-c", "exit 3"])
            .stdin(Stdio::Null)
            .spawn();
        let mut child = match spawned {
            Ok(child) => child,
            Err(error) => {
                unix::default_signal(unix::SIGCHLD).unwrap();
                panic!("{error:?}");
            }
        };
        let start = std::time::Instant::now();
        while process::exists(child.id()) != Ok(false) && start.elapsed() < LONG {
            std::thread::sleep(Duration::from_millis(2));
        }
        let results = [
            child.try_wait().map(drop),
            child.wait().map(drop),
            child.wait().map(drop),
            child.try_wait().map(drop),
        ];
        let kill = child.kill();
        let signal = child.send_signal(0);
        let term = child.send_signal(unix::SIGTERM);
        unix::default_signal(unix::SIGCHLD).unwrap();
        for result in results {
            assert_eq!(result.unwrap_err().raw_os_error(), ECHILD);
        }
        assert_eq!(kill, Ok(()));
        for result in [signal, term] {
            let error = result.unwrap_err();
            assert_eq!(error.kind(), ErrorKind::NoSuchProcess, "{error:?}");
        }
    }

    /// A signal from another process, and the one the system sends when a
    /// child exits.
    #[test]
    #[cfg(feature = "alloc")]
    fn from_a_child() {
        use oscall::process::{Command, Stdio};

        let _guard = lock();
        mark("from_a_child");
        // Not SIGCHLD on macOS: once it has had a handler there, oscall
        // does not really ignore it again (see `Signals`), and the test
        // above needs that.
        let expected = if cfg!(target_os = "macos") { 1 } else { 2 };
        let all = [usr1(), Signal::from_raw(unix::SIGCHLD)];
        let signals = Signals::new(&all[..expected]).unwrap();
        let mut child = Command::new("/bin/sh")
            .args(&["-c", "kill -s USR1 $PPID"])
            .stdin(Stdio::Null)
            .spawn()
            .unwrap();
        let mut seen = Vec::new();
        while seen.len() < expected {
            let signal = signals
                .wait(Some(LONG))
                .unwrap()
                .expect("a signal was lost");
            if !seen.contains(&signal) {
                seen.push(signal);
            }
        }
        assert!(child.wait().unwrap().success());
    }
}

/// Other code of the process that changes a disposition behind oscall's
/// back, as C's `system` does: it saves the action, ignores the signal,
/// and later puts the action back. The tests that play it run in a child
/// process, where the default action of a signal can be let happen.
/// (Not under fullrust, where there is no libc to play it with.)
#[cfg(unix)]
mod foreign {
    use std::os::unix::process::ExitStatusExt;
    use std::time::Duration;

    use oscall::process::unix::{self, SignalExt};
    use oscall::process::{self, Signal, Signals};

    /// Room for the C library's `struct sigaction`, whatever it is.
    #[repr(C, align(16))]
    struct Saved([u8; 1024]);

    const SIG_IGN: usize = 1;

    unsafe extern "C" {
        fn sigaction(signal: i32, new: *const Saved, old: *mut Saved) -> i32;
        fn signal(signal: i32, handler: usize) -> usize;
    }

    fn save(number: i32) -> Saved {
        let mut saved = Saved([0; 1024]);
        // SAFETY: the buffer is larger than the structure the library
        // writes.
        assert_eq!(
            unsafe { sigaction(number, std::ptr::null(), &raw mut saved) },
            0
        );
        saved
    }

    fn restore(number: i32, saved: &Saved) {
        // SAFETY: the buffer holds a structure the library wrote.
        assert_eq!(unsafe { sigaction(number, saved, std::ptr::null_mut()) }, 0);
    }

    fn ignore(number: i32) {
        // SAFETY: no memory is involved.
        unsafe { signal(number, SIG_IGN) };
    }

    fn raise(number: i32) {
        unix::send_signal(process::id(), number).unwrap();
    }

    /// The subscription ends while the other code has the signal ignored;
    /// the other code then puts oscall's handler back, with nobody to
    /// listen.
    fn orphan(number: i32) {
        let signals = Signals::new(&[Signal::from_raw(number)]).unwrap();
        let saved = save(number);
        ignore(number);
        drop(signals);
        restore(number, &saved);
    }

    /// The child: does what `OSCALL_TEST_HELPER` says, and nothing in an
    /// ordinary run.
    #[test]
    fn helper_child_process() {
        let Some(mode) = std::env::var_os("OSCALL_TEST_HELPER") else {
            return;
        };
        let usr1 = unix::SIGUSR1;
        match mode.to_str().unwrap() {
            // The signal had its default action, which is to terminate:
            // that is what it does again.
            "default" => {
                orphan(usr1);
                raise(usr1);
                std::thread::sleep(Duration::from_secs(20));
                process::exit(9);
            }
            // The signal was ignored: it is again.
            "ignored" => {
                unix::ignore_signal(usr1).unwrap();
                orphan(usr1);
                for _ in 0..3 {
                    raise(usr1);
                    std::thread::sleep(Duration::from_millis(20));
                }
                process::exit(7);
            }
            // A new subscription takes over from the orphan, and ends as
            // the first should have: with the default action.
            "again" => {
                orphan(usr1);
                let signals = Signals::new(&[Signal::from_raw(usr1)]).unwrap();
                raise(usr1);
                if signals.wait(Some(Duration::from_secs(20))) != Ok(Some(Signal::from_raw(usr1))) {
                    process::exit(8);
                }
                drop(signals);
                raise(usr1);
                std::thread::sleep(Duration::from_secs(20));
                process::exit(9);
            }
            mode => panic!("unknown helper mode {mode}"),
        }
    }

    /// Runs this binary as the helper `mode`. `None` where the system
    /// cannot execute it.
    fn helper(mode: &str) -> Option<std::process::ExitStatus> {
        const ENOEXEC: i32 = 8;
        let exe = std::env::current_exe().unwrap();
        let result = std::process::Command::new(&exe)
            .args(["--exact", "--nocapture", "foreign::helper_child_process"])
            .env("OSCALL_TEST_HELPER", mode)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
        match result {
            Ok(status) => Some(status),
            Err(error) if error.raw_os_error() == Some(ENOEXEC) => {
                eprintln!("skipped: the system cannot execute {}", exe.display());
                None
            }
            Err(error) => panic!("cannot run {}: {error}", exe.display()),
        }
    }

    #[test]
    fn orphaned_handler() {
        // Another test makes the system collect the children itself.
        let _guard = super::lock();
        let Some(status) = helper("default") else {
            return;
        };
        assert_eq!(status.signal(), Some(unix::SIGUSR1), "{status}");
        let status = helper("ignored").unwrap();
        assert_eq!(status.code(), Some(7), "{status}");
        let status = helper("again").unwrap();
        assert_eq!(status.signal(), Some(unix::SIGUSR1), "{status}");
    }
}

/// The child half of the Windows tests, which run this binary again: does
/// what the `OSCALL_TEST_HELPER` variable says, and nothing in an ordinary
/// run.
#[test]
#[cfg(windows)]
fn helper_child_process() {
    use std::time::Duration;

    use oscall::process::{self, windows};

    let Some(mode) = std::env::var_os("OSCALL_TEST_HELPER") else {
        return;
    };
    let long = Some(Duration::from_secs(60));
    match mode.to_str().unwrap() {
        // Tells the parent when it listens, and exits when told to stop.
        "break" => {
            let signals = Signals::new(&[windows::CTRL_BREAK, Signal::INTERRUPT]).unwrap();
            println!("ready");
            match signals.wait(long) {
                Ok(Some(windows::CTRL_BREAK)) => process::exit(42),
                other => {
                    println!("{other:?}");
                    process::exit(1);
                }
            }
        }
        // Alone on a console of its own: Ctrl-C for every process of it.
        "interrupt" => {
            let step = |code: i32, result: oscall::Result<()>| {
                if let Err(error) = result {
                    println!("{error:?}");
                    process::exit(code);
                }
            };
            step(10, windows::set_ctrl_c_ignored(false));
            let signals = Signals::new(&[windows::CTRL_BREAK, Signal::INTERRUPT]).unwrap();
            step(11, windows::send_ctrl_event(Signal::INTERRUPT, 0));
            match signals.wait(long) {
                Ok(Some(Signal::INTERRUPT)) => {}
                other => {
                    println!("{other:?}");
                    process::exit(12);
                }
            }
            // Ignored, nothing comes.
            step(13, windows::set_ctrl_c_ignored(true));
            step(14, windows::send_ctrl_event(Signal::INTERRUPT, 0));
            match signals.wait(Some(Duration::from_millis(300))) {
                Ok(None) => {}
                other => {
                    println!("{other:?}");
                    process::exit(15);
                }
            }
            // Ctrl-Break is not affected.
            step(16, windows::send_ctrl_event(windows::CTRL_BREAK, 0));
            match signals.wait(long) {
                Ok(Some(windows::CTRL_BREAK)) => process::exit(43),
                other => {
                    println!("{other:?}");
                    process::exit(17);
                }
            }
        }
        mode => panic!("unknown helper mode {mode}"),
    }
}

#[cfg(windows)]
mod windows {
    use oscall::ErrorKind;
    use oscall::process::windows;
    use oscall::process::{Signal, Signals};

    use super::lock;

    #[test]
    fn events() {
        let _guard = lock();
        assert_ne!(windows::CTRL_BREAK, windows::CTRL_LOGOFF);
        let all = [
            Signal::INTERRUPT,
            Signal::TERMINATE,
            Signal::HANGUP,
            windows::CTRL_BREAK,
            windows::CTRL_LOGOFF,
        ];
        for (index, event) in all.iter().enumerate() {
            assert!(!all[..index].contains(event));
        }
        let signals = Signals::new(&all).unwrap();
        assert_eq!(signals.try_next(), None);
        let error = Signals::new(&[windows::CTRL_BREAK]).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::ResourceBusy, "{error:?}");
        drop(signals);
        drop(Signals::new(&[windows::CTRL_BREAK]).unwrap());

        // Only two events can be generated.
        for event in [Signal::TERMINATE, Signal::HANGUP, windows::CTRL_LOGOFF] {
            let error = windows::send_ctrl_event(event, 0).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidInput, "{error:?}");
        }
    }
}

/// What needs a child process, in a console process group or a console of
/// its own.
#[cfg(all(windows, feature = "alloc"))]
mod windows_children {
    use std::time::{Duration, Instant};

    use oscall::process::windows::{self, ChildExt, CommandExt};
    use oscall::process::{Child, Command, ExitStatus, Signals, Stdio};
    use oscall::{AsHandle, ErrorKind, OwnedHandle, io};

    use super::lock;

    fn wait(child: &mut Child) -> ExitStatus {
        let start = Instant::now();
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                return status;
            }
            if start.elapsed() > Duration::from_secs(120) {
                child.kill().unwrap();
                panic!("the child did not exit");
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// This test binary as the helper `mode`, configured by `configure`,
    /// and what it writes.
    fn helper(
        mode: &str,
        configure: impl for<'a> FnOnce(Command<'a>) -> Command<'a>,
    ) -> (Child, OwnedHandle) {
        let exe = std::env::current_exe().unwrap();
        let mut env: Vec<Vec<u8>> = std::env::vars_os()
            .filter(|(name, _)| name != "OSCALL_TEST_HELPER")
            .map(|(name, value)| [name.as_encoded_bytes(), b"=", value.as_encoded_bytes()].concat())
            .collect();
        env.push(format!("OSCALL_TEST_HELPER={mode}").into_bytes());
        let (read, write) = io::pipe().unwrap();
        let command = Command::new(exe.as_os_str().as_encoded_bytes())
            .args(&["--exact", "--nocapture", "helper_child_process"])
            .env(&env)
            .stdin(Stdio::Null)
            .stdout(Stdio::Handle(write.as_handle()))
            .stderr(Stdio::Handle(write.as_handle()));
        let child = configure(command).spawn().unwrap();
        (child, read)
    }

    /// Reads until `text` has been seen, or to the end.
    fn read_until(handle: &OwnedHandle, text: &str) -> String {
        let mut out = Vec::new();
        let mut buf = [0u8; 1024];
        while !String::from_utf8_lossy(&out).contains(text) {
            match io::read(handle, &mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => out.extend_from_slice(&buf[..n]),
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    /// Ctrl-Break for the group of a child that listens: it is told, and
    /// this process, which is not of the group, is not.
    #[test]
    fn ctrl_break_for_a_child() {
        let _guard = lock();
        let own = Signals::new(&[windows::CTRL_BREAK]).unwrap();
        let (mut child, output) = helper("break", |command| command.new_process_group());
        let seen = read_until(&output, "ready");
        assert!(seen.contains("ready"), "{seen:?}");
        child.send_ctrl_break().unwrap();
        let status = wait(&mut child);
        let rest = read_until(&output, "\u{0}");
        assert_eq!(status.code(), Some(42), "{status} {seen:?} {rest:?}");
        assert_eq!(own.try_next(), None);
        let error = child.send_ctrl_break().unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput, "{error:?}");
    }

    /// A program that does not listen is terminated by Ctrl-Break, with
    /// the status the system has for it.
    #[test]
    fn ctrl_break_by_default() {
        const STATUS_CONTROL_C_EXIT: i32 = 0xc000_013a_u32 as i32;

        let (read, _write) = io::pipe().unwrap();
        let program = format!(
            "{}\\System32\\findstr.exe",
            std::env::var("SystemRoot").unwrap()
        );
        let mut child = Command::new(&program)
            .args(&["x"])
            .new_process_group()
            .stdin(Stdio::Handle(read.as_handle()))
            .stdout(Stdio::Null)
            .stderr(Stdio::Null)
            .spawn()
            .unwrap();
        // Until the program has started, nothing in it is listening for
        // the event, not even the system's default handler.
        std::thread::sleep(Duration::from_millis(500));
        assert_eq!(child.try_wait().unwrap(), None);
        windows::send_ctrl_event(windows::CTRL_BREAK, child.id()).unwrap();
        let status = wait(&mut child);
        assert_eq!(status.code(), Some(STATUS_CONTROL_C_EXIT), "{status}");
    }

    /// Ctrl-C can only be sent to a whole console: the child has one of
    /// its own, and sends it to itself.
    #[test]
    fn ctrl_c_in_a_console_of_its_own() {
        let (mut child, output) = helper("interrupt", |command| command.new_console());
        let status = wait(&mut child);
        let seen = read_until(&output, "\u{0}");
        assert_eq!(status.code(), Some(43), "{status} {seen:?}");
    }
}
