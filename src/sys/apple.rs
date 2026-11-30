//! macOS: `libSystem`. The system call numbers and conventions below it are
//! private to Apple and change between releases.

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!("oscall does not support this architecture on macOS");

#[cfg_attr(not(test), expect(dead_code))]
pub(crate) const NAME: &str = "apple";
