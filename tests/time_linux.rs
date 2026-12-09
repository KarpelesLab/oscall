//! `oscall::time::linux`: timers that send a signal, with the plain
//! handler of `process::linux::set_signal_handler`.
#![cfg(any(target_os = "linux", target_os = "fullrust"))]

use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use oscall::ErrorKind;
use oscall::process::linux::{HandlerFlags, set_signal_handler};
use oscall::process::{Signal, Signals, unix};
use oscall::time::linux::SignalTimer;
use oscall::time::{self, Clock};

/// A real-time signal no other test of this binary uses, and that no C
/// library keeps.
const SIGNAL: i32 = 40;
static RECEIVED: AtomicU32 = AtomicU32::new(0);

extern "C" fn count(signal: i32) {
    if signal == SIGNAL {
        RECEIVED.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn a_timer_interrupts_its_thread() {
    // SAFETY: the handler touches an atomic, and nothing else.
    unsafe { set_signal_handler(SIGNAL, count, HandlerFlags::empty()) }.unwrap();
    let thread = oscall::thread::id() as u32;
    let timer = SignalTimer::for_thread(Clock::Monotonic, SIGNAL, thread).unwrap();
    assert_eq!(timer.remaining().unwrap(), None);

    let before = RECEIVED.load(Ordering::SeqCst);
    let start = Instant::now();
    timer.arm(Duration::from_millis(20), None).unwrap();
    assert!(timer.remaining().unwrap().is_some());
    // The sleep is cut short by the handler, which nothing restarts.
    let error = time::sleep(Duration::from_secs(10)).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Interrupted);
    assert!(start.elapsed() < Duration::from_secs(5));
    assert_eq!(RECEIVED.load(Ordering::SeqCst), before + 1);
    // Once: disarmed.
    assert_eq!(timer.remaining().unwrap(), None);

    // Periodic, at a deadline of its clock, then disarmed.
    let deadline = Clock::Monotonic.now().unwrap() + Duration::from_millis(5);
    timer
        .arm_at(deadline, Some(Duration::from_millis(5)))
        .unwrap();
    let mut interrupted = 0;
    while interrupted < 3 {
        if time::sleep(Duration::from_secs(10)).is_err() {
            interrupted += 1;
        }
    }
    timer.disarm().unwrap();
    assert_eq!(timer.remaining().unwrap(), None);
    assert!(RECEIVED.load(Ordering::SeqCst) >= before + 4);
    let _ = timer.overruns().unwrap();

    // Not a thread of this process.
    let error = SignalTimer::for_thread(Clock::Monotonic, SIGNAL, 0x3fff_ffff).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
    unix::default_signal(SIGNAL).unwrap();
}

#[test]
fn handlers_are_refused_where_oscall_or_libc_has_the_signal() {
    for signal in [0, 33, 65] {
        // SAFETY: refused, and installed nowhere.
        let error = unsafe { set_signal_handler(signal, count, HandlerFlags::RESTART) };
        assert_eq!(
            error.unwrap_err().kind(),
            ErrorKind::InvalidInput,
            "{signal}"
        );
    }
    let signal = 41;
    let signals = Signals::new(&[<Signal as unix::SignalExt>::from_raw(signal)]).unwrap();
    // SAFETY: as above.
    let error = unsafe { set_signal_handler(signal, count, HandlerFlags::empty()) };
    assert_eq!(error.unwrap_err().kind(), ErrorKind::ResourceBusy);
    drop(signals);
    // SAFETY: the handler only counts the signal it is for, which is not
    // this one.
    unsafe { set_signal_handler(signal, count, HandlerFlags::ON_STACK | HandlerFlags::RESET) }
        .unwrap();
    unix::default_signal(signal).unwrap();

    // A timer for the process, whose signal a subscription takes.
    let signals = Signals::new(&[<Signal as unix::SignalExt>::from_raw(signal)]).unwrap();
    let timer = SignalTimer::new(Clock::Monotonic, signal).unwrap();
    timer.arm(Duration::ZERO, None).unwrap();
    let got = signals.wait(Some(Duration::from_secs(10))).unwrap();
    assert_eq!(got, Some(<Signal as unix::SignalExt>::from_raw(signal)));
}
