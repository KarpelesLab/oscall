//! `sync` on macOS: the `ulock` system calls, through the entry points
//! `libSystem` exports for libc++ and `libdispatch` (and that Rust's `std`
//! uses too).
//!
//! `__ulock_wait2`, which takes its timeout in nanoseconds, exists since
//! macOS 11, the oldest version supported. The documented equivalent,
//! `os_sync_wait_on_address`, needs macOS 14.4.

use core::ffi::{c_int, c_void};
use core::sync::atomic::{AtomicU32, Ordering};
use core::time::Duration;

use crate::sys::errno;
use crate::{Error, Result};

// xnu: bsd/sys/ulock.h
/// Wait while the 32-bit value at the address is the given one.
const UL_COMPARE_AND_WAIT: u32 = 1;
/// Wake every waiter, not one.
const ULF_WAKE_ALL: u32 = 0x0000_0100;
/// Return errors as negative values instead of setting `errno`.
const ULF_NO_ERRNO: u32 = 0x0100_0000;

/// The longest timeout given to the system: 292 years. The kernel adds the
/// timeout to its clock, and has not always checked that the sum fits in
/// 64 bits: a longer one could be over at once. Longer than this is
/// forever.
const MAX_TIMEOUT_NANOS: u64 = i64::MAX as u64;

unsafe extern "C" {
    /// `timeout` is in nanoseconds, 0 for none. Returns the number of other
    /// waiters, or a negative error number with `ULF_NO_ERRNO`.
    fn __ulock_wait2(
        operation: u32,
        addr: *mut c_void,
        value: u64,
        timeout: u64,
        value2: u64,
    ) -> c_int;
    fn __ulock_wake(operation: u32, addr: *mut c_void, wake_value: u64) -> c_int;
}

/// Whether the wait ended otherwise than by its timeout.
pub(crate) fn wait(atomic: &AtomicU32, expected: u32, timeout: Option<Duration>) -> Result<bool> {
    // In nanoseconds, zero for none.
    let nanos = match timeout {
        None => 0,
        // The system call takes 0 to mean no timeout: compare here.
        Some(Duration::ZERO) => return Ok(atomic.load(Ordering::SeqCst) != expected),
        Some(timeout) => match u64::try_from(timeout.as_nanos()) {
            Ok(nanos) if nanos <= MAX_TIMEOUT_NANOS => nanos,
            // Nobody waits that long: no timeout.
            _ => 0,
        },
    };
    // SAFETY: the kernel reads the atomic, which is borrowed.
    let ret = unsafe {
        __ulock_wait2(
            UL_COMPARE_AND_WAIT | ULF_NO_ERRNO,
            atomic.as_ptr().cast(),
            expected.into(),
            nanos,
            0,
        )
    };
    if ret >= 0 {
        // Woken, or the value was not the expected one.
        return Ok(true);
    }
    match -ret {
        // A signal handler ran: a spurious wake-up.
        errno::EINTR => Ok(true),
        errno::ETIMEDOUT => Ok(false),
        code => Err(Error::from_raw_os_error(code)),
    }
}

pub(crate) fn wake(atomic: &AtomicU32, all: bool) {
    let flags = if all { ULF_WAKE_ALL } else { 0 };
    loop {
        // SAFETY: the kernel only uses the address as a key.
        let ret = unsafe {
            __ulock_wake(
                UL_COMPARE_AND_WAIT | ULF_NO_ERRNO | flags,
                atomic.as_ptr().cast(),
                0,
            )
        };
        // The one loop: an interrupted wake has woken nobody, and the caller
        // has no error to act on (libc++ does the same). The other failure
        // is ENOENT: there was no waiter.
        if ret != -errno::EINTR {
            return;
        }
    }
}
