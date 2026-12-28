//! How much memory there is: `mem::physical_memory`, and what each
//! system says of its memory and of that of the process, in its
//! extension module.
//!
//! The figures change under the tests, with everything else the machine
//! runs: what is checked is what holds whatever they are, and what a
//! structure read at the wrong offsets would break. The one test of each
//! system that watches a figure move does it with tens of megabytes,
//! and asks for half of them.

mod common;

use oscall::mem;

/// What the tests that watch the memory of the process grow map and
/// write to.
#[allow(dead_code)]
const TOUCHED: usize = 32 << 20;

/// Maps `TOUCHED` bytes and writes to every page of them.
#[cfg(not(target_family = "wasm"))]
fn touched() -> mem::Mapping {
    let map = mem::Mapping::anonymous(TOUCHED, mem::Protection::READ_WRITE).unwrap();
    // The smallest page of any system: no page is skipped.
    for offset in (0..TOUCHED).step_by(4096) {
        // SAFETY: inside the writable mapping, which nothing else uses.
        unsafe { map.as_ptr().add(offset).write_volatile(1) };
    }
    map
}

/// Whether what the system says of its memory is not to be believed: a
/// 32-bit program under qemu-user may be given the counts of the 64-bit host
/// cut to 32 bits each, which no unit makes up for.
fn cut_short() -> bool {
    #[cfg(all(
        any(target_os = "linux", target_os = "fullrust"),
        target_pointer_width = "32"
    ))]
    if common::emulated() {
        common::note("skipped: qemu-user may cut the counts of sysinfo to 32 bits");
        return true;
    }
    false
}

#[test]
fn physical_memory() {
    if cfg!(target_family = "wasm") {
        let error = mem::physical_memory().unwrap_err();
        assert_eq!(error.kind(), oscall::ErrorKind::Unsupported, "{error:?}");
        return;
    }
    let total = mem::physical_memory().unwrap();
    if cut_short() {
        return;
    }
    // A machine that runs tests has more than a megabyte, and less than
    // the 64 bits of an address can reach.
    assert!(total > 1 << 20 && total < 1 << 60, "{total}");
    // It does not change from one call to the next.
    assert_eq!(mem::physical_memory().unwrap(), total);
}

#[cfg(any(target_os = "linux", target_os = "fullrust"))]
mod linux {
    use oscall::mem::{self, linux};

    /// The value of a line of `/proc/meminfo`, in bytes.
    fn meminfo(name: &str) -> u64 {
        let text = std::fs::read_to_string("/proc/meminfo").unwrap();
        let line = text
            .lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix(':'))
            .unwrap_or_else(|| panic!("no {name} in /proc/meminfo"));
        let kib = line.trim().strip_suffix("kB").unwrap().trim();
        kib.parse::<u64>().unwrap() * 1024
    }

    #[test]
    fn system_memory() {
        let page = mem::page_size() as u64;
        let memory = linux::system_memory().unwrap();
        assert!(format!("{memory:?}").starts_with("SystemMemory"));
        if super::cut_short() {
            return;
        }
        assert_eq!(memory.total, mem::physical_memory().unwrap());
        // The kernel counts pages, whatever unit it answers in.
        assert_eq!(memory.total % page, 0, "{memory:?}");
        assert_eq!(memory.swap_total % page, 0, "{memory:?}");
        assert!(memory.free <= memory.total, "{memory:?}");
        assert!(memory.shared <= memory.total, "{memory:?}");
        assert!(memory.buffers <= memory.total, "{memory:?}");
        assert!(memory.swap_free <= memory.swap_total, "{memory:?}");
        assert!(memory.high_total <= memory.total, "{memory:?}");
        assert!(memory.high_free <= memory.high_total, "{memory:?}");
        // The two totals are what the kernel writes in its file, which
        // do not move: the structure is read where the kernel wrote it.
        assert_eq!(memory.total, meminfo("MemTotal"), "{memory:?}");
        assert_eq!(memory.swap_total, meminfo("SwapTotal"), "{memory:?}");
    }

    #[test]
    fn meminfo_is_the_file() {
        let memory = linux::meminfo().unwrap();
        assert!(format!("{memory:?}").starts_with("MemInfo"));
        // The totals do not move: they are the lines of the file, and
        // what `sysinfo` says.
        assert_eq!(memory.total, meminfo("MemTotal"), "{memory:?}");
        assert_eq!(memory.swap_total, meminfo("SwapTotal"), "{memory:?}");
        assert!(memory.total > 0 && memory.total % 1024 == 0, "{memory:?}");
        assert!(memory.free <= memory.total, "{memory:?}");
        assert!(memory.buffers <= memory.total, "{memory:?}");
        assert!(memory.cached <= memory.total, "{memory:?}");
        assert!(memory.swap_free <= memory.swap_total, "{memory:?}");
        // Every kernel since Linux 3.14 has the line, and the function
        // has it when the file does.
        let text = std::fs::read_to_string("/proc/meminfo").unwrap();
        let listed = text.lines().any(|line| line.starts_with("MemAvailable:"));
        assert_eq!(memory.available.is_some(), listed, "{memory:?}");
        if let Some(available) = memory.available {
            assert!(available > 0 && available <= memory.total, "{memory:?}");
        }
        if super::cut_short() {
            return;
        }
        let system = linux::system_memory().unwrap();
        assert_eq!(memory.total, system.total, "{memory:?} {system:?}");
        assert_eq!(memory.swap_total, system.swap_total, "{memory:?}");
    }

    #[test]
    fn process_memory() {
        let page = mem::page_size() as u64;
        let before = linux::process_memory().unwrap();
        assert!(format!("{before:?}").starts_with("ProcessMemory"));
        assert!(before.resident > 0, "{before:?}");
        assert!(before.resident <= before.virtual_size, "{before:?}");
        assert!(before.shared <= before.resident + 64 * page, "{before:?}");
        assert!(before.text > 0 && before.text <= before.virtual_size);
        assert!(before.data <= before.virtual_size, "{before:?}");
        assert_eq!(before.virtual_size % page, 0, "{before:?}");

        let map = super::touched();
        let after = linux::process_memory().unwrap();
        let half = super::TOUCHED as u64 / 2;
        // Under qemu-user the file is the emulator's: it reserved the
        // addresses of a 32-bit program at once, and a mapping of the
        // program adds none.
        if super::common::emulated() {
            super::common::note("skipped: the virtual size is the emulator's");
        } else {
            assert!(
                after.virtual_size >= before.virtual_size + half,
                "{before:?} {after:?}"
            );
        }
        assert!(
            after.resident >= before.resident + half,
            "{before:?} {after:?}"
        );
        assert!(after.data >= before.data + half, "{before:?} {after:?}");
        drop(map);
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use oscall::mem::{self, macos};

    #[test]
    fn vm_statistics() {
        let total = mem::physical_memory().unwrap();
        let stats = macos::vm_statistics().unwrap();
        assert!(format!("{stats:?}").starts_with("VmStatistics"));
        // The kernel's page is the program's, or four of them for an
        // x86_64 program that is translated on Apple silicon.
        let page = stats.page_size;
        assert!(page == 4096 || page == 16384, "{stats:?}");
        assert!(page >= mem::page_size() as u64, "{stats:?}");
        if cfg!(target_arch = "aarch64") {
            assert_eq!(page, mem::page_size() as u64);
        }
        // Each amount is a number of pages, of a memory that holds it.
        for (name, bytes) in [
            ("free", stats.free),
            ("active", stats.active),
            ("inactive", stats.inactive),
            ("wired", stats.wired),
            ("purgeable", stats.purgeable),
            ("speculative", stats.speculative),
            ("compressor", stats.compressor),
            ("throttled", stats.throttled),
            ("external", stats.external),
            ("internal", stats.internal),
        ] {
            assert_eq!(bytes % page, 0, "{name}: {stats:?}");
            assert!(bytes <= total, "{name}: {stats:?} of {total}");
        }
        assert_eq!(stats.compressed % page, 0, "{stats:?}");
        if let Some(swapped) = stats.swapped {
            assert_eq!(swapped % page, 0, "{stats:?}");
        }
        // A system that runs has memory in use, some of it its own.
        assert!(stats.active > 0 && stats.wired > 0, "{stats:?}");
        assert!(stats.internal > 0 && stats.external > 0, "{stats:?}");
        // Speculative pages are counted among the free ones.
        assert!(stats.speculative <= stats.free, "{stats:?}");
        // It has faulted, and filled pages with zeroes: this process did
        // both to start.
        assert!(stats.faults > 0 && stats.zero_fills > 0, "{stats:?}");
        assert!(stats.hits <= stats.lookups, "{stats:?}");
    }

    #[test]
    fn swap_usage() {
        let swap = macos::swap_usage().unwrap();
        assert!(format!("{swap:?}").starts_with("SwapUsage"));
        assert!(swap.used <= swap.total, "{swap:?}");
        assert!(swap.available <= swap.total, "{swap:?}");
        assert!(swap.page_size.is_power_of_two(), "{swap:?}");
    }

    #[test]
    fn process_memory() {
        let before = macos::process_memory().unwrap();
        assert!(format!("{before:?}").starts_with("ProcessMemory"));
        assert_eq!(before.page_size as usize, mem::page_size(), "{before:?}");
        let page = u64::from(before.page_size);
        assert!(before.regions > 0, "{before:?}");
        assert!(before.virtual_size > 0, "{before:?}");
        assert_eq!(before.virtual_size % page, 0, "{before:?}");
        assert!(before.resident > 0 && before.resident_peak > 0);
        assert!(before.internal > 0 && before.footprint > 0, "{before:?}");

        let map = super::touched();
        let after = macos::process_memory().unwrap();
        let half = super::TOUCHED as u64 / 2;
        // What was written to is the process's to answer for, in memory
        // or compressed.
        assert!(
            after.footprint >= before.footprint + half,
            "{before:?} {after:?}"
        );
        assert!(
            after.internal + after.compressed >= before.internal + before.compressed + half,
            "{before:?} {after:?}"
        );
        assert!(after.regions > 0, "{after:?}");
        drop(map);
    }
}

#[cfg(windows)]
mod windows {
    use oscall::mem::{self, windows};

    #[test]
    fn system_memory() {
        let page = mem::page_size() as u64;
        let memory = windows::system_memory().unwrap();
        assert!(format!("{memory:?}").starts_with("SystemMemory"));
        assert_eq!(memory.total, mem::physical_memory().unwrap());
        assert_eq!(memory.total % page, 0, "{memory:?}");
        assert!(memory.load <= 100, "{memory:?}");
        assert!(memory.available <= memory.total, "{memory:?}");
        assert!(memory.commit_limit > 0, "{memory:?}");
        assert!(memory.commit_available <= memory.commit_limit, "{memory:?}");
        // The address space of this process holds this test at least,
        // and is no more than 64 bits reach.
        assert!(memory.virtual_total > 1 << 30, "{memory:?}");
        assert!(
            memory.virtual_available <= memory.virtual_total,
            "{memory:?}"
        );
        if cfg!(target_pointer_width = "32") {
            assert!(memory.virtual_total <= 1 << 32, "{memory:?}");
        }
    }

    #[test]
    fn performance() {
        let info = windows::performance().unwrap();
        assert!(format!("{info:?}").starts_with("Performance"));
        assert_eq!(info.page_size, mem::page_size(), "{info:?}");
        assert!(info.physical_total > 0, "{info:?}");
        assert!(info.physical_available <= info.physical_total, "{info:?}");
        assert!(info.commit_total > 0 && info.commit_limit > 0, "{info:?}");
        assert!(info.kernel_total > 0, "{info:?}");
        assert!(info.kernel_paged <= info.kernel_total, "{info:?}");
        assert!(info.kernel_nonpaged <= info.kernel_total, "{info:?}");
        // This process, its threads and its handles are counted.
        assert!(info.processes > 0 && info.handles > 0, "{info:?}");
        assert!(info.threads >= info.processes, "{info:?}");
    }

    #[test]
    fn process_memory() {
        let before = windows::process_memory().unwrap();
        assert!(format!("{before:?}").starts_with("ProcessMemory"));
        assert!(before.working_set > 0, "{before:?}");
        assert!(before.working_set <= before.working_set_peak, "{before:?}");
        assert!(before.paged_pool <= before.paged_pool_peak, "{before:?}");
        assert!(
            before.nonpaged_pool <= before.nonpaged_pool_peak,
            "{before:?}"
        );
        assert!(before.pagefile_usage > 0 && before.private_usage > 0);
        assert!(
            before.pagefile_usage <= before.pagefile_usage_peak,
            "{before:?}"
        );
        assert!(before.page_faults > 0, "{before:?}");

        // Committed memory is counted when it is committed, and stays so
        // whatever the system does with the pages.
        let map = super::touched();
        let after = windows::process_memory().unwrap();
        let half = super::TOUCHED as u64 / 2;
        assert!(
            after.private_usage >= before.private_usage + half,
            "{before:?} {after:?}"
        );
        assert!(
            after.pagefile_usage >= before.pagefile_usage + half,
            "{before:?} {after:?}"
        );
        assert!(
            after.pagefile_usage_peak >= before.pagefile_usage + half,
            "{before:?} {after:?}"
        );
        assert!(after.working_set > 0, "{after:?}");
        drop(map);
    }
}
