//! The operating system's random number generator.
//!
//! [`fill`] and [`fill_uninit`] write bytes from the system's
//! cryptographically secure generator: unpredictable, and suitable for keys.
//!
//! | System | Source |
//! |---|---|
//! | Linux | `getrandom` |
//! | macOS | `getentropy`, 256 bytes at a time |
//! | Windows | `ProcessPrng` (`bcryptprimitives.dll`) |
//! | WASI | `random_get` |
//! | WebAssembly without WASI | the host's `oscall.random_fill`, with the `wasm-random-fill` feature |
//!
//! On WebAssembly without WASI (`wasm32-unknown-unknown`) there is no system
//! to ask, and these functions fail with
//! [`Unsupported`](crate::ErrorKind::Unsupported), unless the
//! `wasm-random-fill` feature is on. The module then imports a function from
//! its host, which the host must provide or the module does not instantiate:
//!
//! - module `oscall`, name `random_fill`, type `(i32, i32) -> i32`;
//! - it fills the `len` bytes at `ptr` in the module's memory (the second
//!   and first argument), and returns 0, or a WASI error number;
//! - it is never asked for more than 65536 bytes at once.
//!
//! In a browser, Node, Deno or a worker, the Web Crypto API provides it:
//!
//! ```js
//! const { instance } = await WebAssembly.instantiate(bytes, {
//!   oscall: {
//!     random_fill(ptr, len) {
//!       const view = new Uint8Array(instance.exports.memory.buffer, ptr >>> 0, len >>> 0);
//!       // getRandomValues refuses views of shared memory: fill a copy there.
//!       if (view.buffer instanceof ArrayBuffer) crypto.getRandomValues(view);
//!       else view.set(crypto.getRandomValues(new Uint8Array(view.length)));
//!       return 0;
//!     },
//!   },
//! });
//! ```
//!
//! `scripts/wasm-run.mjs` in the repository is a complete example. The
//! feature has no effect on any other target.
//!
//! Each call reaches the system: nothing is buffered in the process. A
//! program that wants many small random values should seed its own generator
//! from one call.

use core::mem::MaybeUninit;

use crate::Result;
use crate::sys;

/// Fills `buf` with random bytes.
///
/// The whole buffer is filled or an error is returned: where the system
/// hands out bytes in pieces, this function asks again for the rest. This is
/// one of the few places oscall loops, because a partly filled buffer is of
/// no use to anybody.
///
/// On Linux, early in the boot of a system that has not gathered entropy
/// yet, the call blocks until the generator is ready; a signal handler
/// running in the meantime makes it fail with
/// [`Interrupted`](crate::ErrorKind::Interrupted). Once the generator is
/// ready the call neither blocks nor is interrupted. Elsewhere it does not
/// fail.
///
/// Fails with [`Unsupported`](crate::ErrorKind::Unsupported) on WebAssembly
/// without WASI, unless the `wasm-random-fill` feature is on: see the
/// [module](self). The error the host returns is passed on.
pub fn fill(buf: &mut [u8]) -> Result<()> {
    let len = buf.len();
    // SAFETY: initialised bytes are valid `MaybeUninit<u8>`s, and the
    // backends only ever write initialised bytes through the slice.
    let buf = unsafe { core::slice::from_raw_parts_mut(buf.as_mut_ptr().cast(), len) };
    sys::rand::fill(buf)
}

/// Fills `buf` with random bytes, and returns it as initialised.
///
/// This is [`fill`] for a buffer that has not been initialised: it saves
/// zeroing memory that is about to be overwritten.
pub fn fill_uninit(buf: &mut [MaybeUninit<u8>]) -> Result<&mut [u8]> {
    sys::rand::fill(buf)?;
    let len = buf.len();
    // SAFETY: the backend initialised every byte of `buf`.
    Ok(unsafe { core::slice::from_raw_parts_mut(buf.as_mut_ptr().cast(), len) })
}
