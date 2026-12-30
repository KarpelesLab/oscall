//! Address waits and named semaphores on Windows.

use core::ffi::c_void;
use core::sync::atomic::AtomicU32;
use core::time::Duration;

use crate::path::with_wide;
use crate::sys::io::WaitForSingleObject;
use crate::sys::time::{to_units, unbiased};
use crate::sys::{cvt, dll, last_error};
use crate::{BorrowedHandle, ErrorKind, OwnedHandle, Result};

const INFINITE: u32 = u32::MAX;
const ERROR_TIMEOUT: i32 = 1460;

// kernel32 does not export these: they live in the API set, which resolves
// to kernelbase.dll.
dll!("api-ms-win-core-synch-l1-2-0.dll" {
    fn WaitOnAddress(
        address: *const c_void,
        compare: *const c_void,
        size: usize,
        milliseconds: u32,
    ) -> i32;
    fn WakeByAddressSingle(address: *const c_void);
    fn WakeByAddressAll(address: *const c_void);
});

/// Whether the wait ended otherwise than by its timeout.
pub(crate) fn wait(atomic: &AtomicU32, expected: u32, timeout: Option<Duration>) -> Result<bool> {
    // `deadline` is on the unbiased interrupt time, the clock
    // `Clock::Monotonic` reads; `None` when there is no timeout to honour.
    let (milliseconds, deadline) = match timeout {
        None => (INFINITE, None),
        Some(timeout) => {
            let ms = timeout.as_nanos().div_ceil(1_000_000);
            match u32::try_from(ms) {
                Ok(ms) if ms != INFINITE => {
                    (ms, Some(unbiased().saturating_add(to_units(timeout))))
                }
                // More than the 49 days the function counts.
                _ => (INFINITE - 1, None),
            }
        }
    };
    // SAFETY: the function reads four bytes at each address: the atomic,
    // which is borrowed, and `expected`.
    let woken = unsafe {
        WaitOnAddress(
            atomic.as_ptr().cast(),
            (&raw const expected).cast(),
            size_of::<u32>(),
            milliseconds,
        )
    };
    if woken != 0 {
        // Woken, or the value was not the expected one.
        return Ok(true);
    }
    let error = last_error();
    if error.raw_os_error() == ERROR_TIMEOUT {
        // The function counts in timer ticks, and reports its timeout up to
        // one tick early (and after 49 days if it was shortened). A timeout
        // that has not really passed is a spurious wake-up: the caller
        // waits again for what is left.
        Ok(deadline.is_none_or(|deadline| unbiased() < deadline))
    } else {
        Err(error)
    }
}

pub(crate) fn wake(atomic: &AtomicU32, all: bool) {
    let address = atomic.as_ptr().cast::<c_void>().cast_const();
    // SAFETY: the functions only use the address as a key.
    unsafe {
        if all {
            WakeByAddressAll(address);
        } else {
            WakeByAddressSingle(address);
        }
    }
}

dll!("kernel32.dll" {
    fn CreateSemaphoreW(
        security: *const c_void,
        initial: i32,
        maximum: i32,
        name: *const u16,
    ) -> *mut c_void;
    fn OpenSemaphoreW(access: u32, inherit: i32, name: *const u16) -> *mut c_void;
    fn ReleaseSemaphore(handle: *mut c_void, count: i32, previous: *mut i32) -> i32;
});

const ERROR_ALREADY_EXISTS: i32 = 183;
const SYNCHRONIZE: u32 = 0x0010_0000;
const SEMAPHORE_MODIFY_STATE: u32 = 0x0002;
const WAIT_OBJECT_0: u32 = 0;
const WAIT_TIMEOUT: u32 = 258;

pub(crate) fn create_semaphore(
    name: &[u8],
    initial: i32,
    maximum: i32,
) -> Result<(OwnedHandle, bool)> {
    if name.is_empty() || maximum <= 0 || !(0..=maximum).contains(&initial) {
        return Err(ErrorKind::InvalidInput.into());
    }
    with_wide(name, |wide| {
        // SAFETY: default security, and the name is NUL-terminated.
        let handle =
            unsafe { CreateSemaphoreW(core::ptr::null(), initial, maximum, wide.as_ptr()) };
        // Capture the last error even on success, before any other call.
        let error = last_error();
        if handle.is_null() {
            return Err(error);
        }
        // SAFETY: both creation and opening give us a new handle.
        let handle = unsafe { OwnedHandle::from_raw(handle) };
        Ok((handle, error.raw_os_error() != ERROR_ALREADY_EXISTS))
    })
}

pub(crate) fn open_semaphore(name: &[u8]) -> Result<OwnedHandle> {
    if name.is_empty() {
        return Err(ErrorKind::InvalidInput.into());
    }
    with_wide(name, |wide| {
        let access = SYNCHRONIZE | SEMAPHORE_MODIFY_STATE;
        // SAFETY: the name is NUL-terminated.
        let handle = unsafe { OpenSemaphoreW(access, 0, wide.as_ptr()) };
        if handle.is_null() {
            return Err(last_error());
        }
        // SAFETY: the new handle belongs to the caller.
        Ok(unsafe { OwnedHandle::from_raw(handle) })
    })
}

pub(crate) fn release_semaphore(handle: BorrowedHandle<'_>, count: i32) -> Result<i32> {
    if count <= 0 {
        return Err(ErrorKind::InvalidInput.into());
    }
    let mut previous = 0;
    // SAFETY: the handle stays open and the call writes one LONG.
    cvt(unsafe { ReleaseSemaphore(handle.as_raw(), count, &raw mut previous) })?;
    Ok(previous)
}

pub(crate) fn wait_semaphore(
    handle: BorrowedHandle<'_>,
    timeout: Option<Duration>,
) -> Result<bool> {
    let deadline = timeout.map(|t| unbiased().saturating_add(to_units(t)));
    loop {
        // Round up from 100 ns units, reserving INFINITE for None. Even
        // when the timeout is zero, try to take a permit once.
        let ms = deadline.map_or(INFINITE, |end| {
            let left = end.saturating_sub(unbiased());
            left.div_ceil(10_000).min(u64::from(INFINITE - 1)) as u32
        });
        // SAFETY: the handle stays open throughout the wait.
        match unsafe { WaitForSingleObject(handle.as_raw(), ms) } {
            WAIT_OBJECT_0 => return Ok(true),
            // A tick early, or the first 49 days of a longer timeout.
            WAIT_TIMEOUT if deadline.is_some_and(|end| unbiased() < end) => continue,
            WAIT_TIMEOUT => return Ok(false),
            _ => return Err(last_error()),
        }
    }
}
