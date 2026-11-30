//! Windows: `kernel32`, `ntdll` and `ws2_32`.

#[cfg(not(any(
    target_arch = "x86",
    target_arch = "x86_64",
    target_arch = "arm",
    target_arch = "aarch64",
)))]
compile_error!("oscall does not support this architecture on Windows");

#[cfg_attr(not(test), expect(dead_code))]
pub(crate) const NAME: &str = "windows";
