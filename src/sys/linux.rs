//! Linux and fullrust: raw system calls, with or without a libc in the process.

#[cfg(not(any(
    target_arch = "x86",
    target_arch = "x86_64",
    target_arch = "arm",
    target_arch = "aarch64",
    target_arch = "riscv32",
    target_arch = "riscv64",
)))]
compile_error!("oscall does not support this architecture on Linux");

#[cfg_attr(not(test), expect(dead_code))]
pub(crate) const NAME: &str = "linux";
