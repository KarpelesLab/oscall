//! A separate integration-test process owns the dispositions changed
//! here. Each test uses a different signal and sends only to its thread.

#![cfg(any(target_os = "linux", target_os = "fullrust", target_os = "macos"))]

use std::sync::atomic::{AtomicI32, Ordering};

use oscall::ErrorKind;
use oscall::process::unix::SignalExt;
use oscall::process::unix::signals::*;
use oscall::process::{Signal, Signals};

#[test]
fn signal_numbers_and_sets() {
    let mut set = SignalSet::new(&[SIGUSR1, SIGUSR1]).unwrap();
    assert_eq!(set.iter().collect::<Vec<_>>(), [SIGUSR1]);
    assert!(!set.insert(SIGUSR1).unwrap());
    assert!(set.insert(SIGINT).unwrap());
    assert_eq!(set.iter().collect::<Vec<_>>(), [SIGINT, SIGUSR1]);
    assert!(set.remove(SIGINT));
    assert!(!set.remove(SIGINT));
    assert!(set.remove(SIGUSR1));
    assert_eq!(set, SignalSet::empty());
    let all = SignalSet::full();
    for signal in [SIGUSR1, SIGUSR2, SIGIO, SIGTSTP, SIGALRM, SIGTERM] {
        assert!(all.contains(signal));
    }
    for signal in [SIGKILL, SIGSTOP] {
        assert_eq!(disposition(signal).unwrap(), Disposition::Default);
    }
    for signal in [
        SIGKILL, SIGSTOP, SIGSEGV, SIGBUS, SIGFPE, SIGTRAP, SIGSYS, SIGILL,
    ] {
        assert!(!all.contains(signal));
        assert_eq!(
            set.insert(signal).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
    }
    for signal in [i32::MIN, -1, 0, 32, 33, 34, 65, i32::MAX] {
        assert!(!all.contains(signal));
        assert!(!set.remove(signal));
        assert_eq!(
            set.insert(signal).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
        assert_eq!(raise(signal).unwrap_err().kind(), ErrorKind::InvalidInput);
        assert_eq!(
            disposition(signal).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
    }
    assert!(set.is_empty());
    #[cfg(target_os = "macos")]
    assert!(!all.contains(35));
    #[cfg(any(target_os = "linux", target_os = "fullrust"))]
    assert!(all.contains(35) && all.contains(64));
}

#[test]
fn synchronous_delivery() {
    default_signal(SIGUSR1).unwrap();
    let set = SignalSet::new(&[SIGUSR1]).unwrap();
    let original = unblock(&set).unwrap();
    let previous = mask().unwrap();
    assert!(!previous.contains(SIGUSR1));
    for invalid in [&set, &SignalSet::empty()] {
        assert_eq!(wait(invalid).unwrap_err().kind(), ErrorKind::InvalidInput);
    }
    assert_eq!(block(&set).unwrap(), previous);
    let blocked = mask().unwrap();
    assert!(blocked.contains(SIGUSR1));
    raise(SIGUSR1).unwrap();
    assert!(pending().unwrap().contains(SIGUSR1));
    assert_eq!(wait(&set).unwrap(), SIGUSR1);
    assert!(!pending().unwrap().contains(SIGUSR1));
    assert_eq!(mask().unwrap(), blocked);
    assert_eq!(unblock(&set).unwrap(), blocked);
    assert_eq!(mask().unwrap(), previous);
    assert_eq!(set_mask(&original).unwrap(), previous);
    assert_eq!(mask().unwrap(), original);
}

#[cfg(any(target_os = "linux", target_os = "fullrust"))]
#[test]
fn timed_wait_and_upper_half_of_mask() {
    use std::time::Duration;

    // Use numbers available even under qemu-user, which can leave the
    // highest real-time signals unmapped.
    let set = SignalSet::new(&[35, 40]).unwrap();
    let original = block(&set).unwrap();
    assert_eq!(wait_timeout(&set, Duration::ZERO).unwrap(), None);
    assert_eq!(wait_timeout(&set, Duration::from_millis(2)).unwrap(), None);
    raise(40).unwrap();
    assert!(pending().unwrap().contains(40));
    assert_eq!(wait_timeout(&set, Duration::ZERO).unwrap(), Some(40));
    assert_eq!(wait_timeout(&set, Duration::ZERO).unwrap(), None);
    set_mask(&original).unwrap();
}

#[test]
fn handlers_and_suspend() {
    static DELIVERED: AtomicI32 = AtomicI32::new(0);
    extern "C" fn record(signal: i32) {
        // Check both the implicit block and the explicit sa_mask, including
        // when Signals has temporarily replaced and restored this action.
        let masked = mask().is_ok_and(|set| set.contains(signal) && set.contains(SIGALRM));
        DELIVERED.store(if masked { signal } else { -1 }, Ordering::SeqCst);
    }

    let set = SignalSet::new(&[SIGUSR2]).unwrap();
    let original = unblock(&SignalSet::new(&[SIGUSR2, SIGALRM]).unwrap()).unwrap();
    ignore_signal(SIGUSR2).unwrap();
    assert_eq!(disposition(SIGUSR2).unwrap(), Disposition::Ignored);
    default_signal(SIGUSR2).unwrap();
    assert_eq!(disposition(SIGUSR2).unwrap(), Disposition::Default);
    let mask_during_handler = SignalSet::new(&[SIGALRM]).unwrap();
    // SAFETY: record only queries the thread mask and stores to an atomic.
    // This test owns SIGUSR2.
    unsafe {
        set_signal_handler_masked(SIGUSR2, record, HandlerFlags::RESTART, &mask_during_handler)
            .unwrap();
    }
    assert_eq!(disposition(SIGUSR2).unwrap(), Disposition::Handler);

    let signal = Signal::from_raw(SIGUSR2);
    let listener = Signals::new(&[signal]).unwrap();
    // SAFETY: same handler and signal as above.
    let error = unsafe { set_signal_handler(SIGUSR2, record, HandlerFlags::empty()) }.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::ResourceBusy);
    raise(SIGUSR2).unwrap();
    assert_eq!(listener.try_next(), Some(signal));
    assert_eq!(DELIVERED.load(Ordering::SeqCst), 0);
    drop(listener);

    let before = block(&set).unwrap();
    raise(SIGUSR2).unwrap();
    assert!(pending().unwrap().contains(SIGUSR2));
    assert_eq!(DELIVERED.load(Ordering::SeqCst), 0);
    suspend(&before).unwrap();
    assert_eq!(DELIVERED.load(Ordering::SeqCst), SIGUSR2);
    assert!(mask().unwrap().contains(SIGUSR2));
    assert!(!mask().unwrap().contains(SIGALRM));
    default_signal(SIGUSR2).unwrap();
    set_mask(&original).unwrap();
}
