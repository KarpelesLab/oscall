//! `rand` on WebAssembly without a system, with the `wasm-random-fill`
//! feature: the host's `oscall.random_fill`.
//!
//! The import has the shape of WASI's `random_get`: it fills `len` bytes at
//! `ptr` in the module's memory and returns 0, or a WASI error number. It is
//! never asked for more than 65536 bytes at once, the most that the Web
//! Crypto API's `crypto.getRandomValues` fills in one call, so that a host
//! can pass the request straight on.

use core::mem::MaybeUninit;

use crate::{Error, Result};

#[link(wasm_import_module = "oscall")]
unsafe extern "C" {
    fn random_fill(buf: *mut u8, len: usize) -> i32;
}

/// The most bytes asked of the host at once.
const CHUNK: usize = 65536;

pub(crate) fn fill(buf: &mut [MaybeUninit<u8>]) -> Result<()> {
    for chunk in buf.chunks_mut(CHUNK) {
        // SAFETY: the host writes exactly `chunk.len()` bytes, or fails.
        let errno = unsafe { random_fill(chunk.as_mut_ptr().cast(), chunk.len()) };
        if errno != 0 {
            return Err(Error::from_raw_os_error(errno));
        }
    }
    Ok(())
}
