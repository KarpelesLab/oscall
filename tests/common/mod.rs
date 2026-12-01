//! Helpers shared by the integration tests (`mod common;`).
#![allow(dead_code)]

use std::path::PathBuf;

/// A fresh, empty directory for the test `name`, which must be unique among
/// the tests of the crate.
///
/// It is a relative path under `target/`: the only place every platform can
/// write to (on WASI, only the current directory is accessible).
pub fn tmp_dir(name: &str) -> PathBuf {
    let dir = PathBuf::from("target").join("oscall-tests").join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Borrows the handle of a `std` file, without needing the `std` feature of
/// oscall (the tests also run without it).
pub fn handle_of(file: &std::fs::File) -> oscall::BorrowedHandle<'_> {
    #[cfg(windows)]
    let raw = std::os::windows::io::AsRawHandle::as_raw_handle(file);
    #[cfg(not(windows))]
    let raw = std::os::fd::AsRawFd::as_raw_fd(file);
    // SAFETY: the handle stays open as long as `file` is borrowed.
    unsafe { oscall::BorrowedHandle::borrow_raw(raw) }
}

/// Whether the test runs under qemu-user, which shows by the kernel being
/// of another architecture than the program. (The emulator answers `uname`
/// for the program's sake, but leaves this file alone; a kernel older than
/// 6.1 does not have it, and the name of the process is then the only
/// clue, when the emulator was started by hand.) `OSCALL_TEST_EMULATED=0`
/// says it is not, whatever it looks like, and any other value that it is.
#[cfg(any(target_os = "linux", target_os = "fullrust"))]
pub fn emulated() -> bool {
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

/// Writes a line to the standard error output of the process, past the
/// capture of the test harness (which only takes what `print!` and its
/// kin write): a test that skips something says so even when it passes.
pub fn note(line: &str) {
    use std::io::Write;
    let _ = writeln!(std::io::stderr().lock(), "{line}");
}

/// What may explain that a process has no use of the capabilities of its
/// user namespace: the switch of Ubuntu's AppArmor restriction, and the
/// AppArmor profile the process runs under. For the message of a test that
/// skips for that reason.
#[cfg(any(target_os = "linux", target_os = "fullrust"))]
pub fn confinement() -> String {
    let read = |path: &str| match std::fs::read_to_string(path) {
        Ok(text) => text.trim().trim_end_matches('\0').to_owned(),
        Err(_) => "unknown".to_owned(),
    };
    format!(
        "kernel.apparmor_restrict_unprivileged_userns is {}, the profile of the process is {}",
        read("/proc/sys/kernel/apparmor_restrict_unprivileged_userns"),
        read("/proc/self/attr/current"),
    )
}
