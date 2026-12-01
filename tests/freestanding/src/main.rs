//! oscall with nothing under it: no libc, no `std`, no allocator. The
//! program starts at `_start`, calls a little of every module, prints one
//! line per module and exits with 0, or says what failed and exits with 1.
//!
//! It is how oscall runs on a Linux target Rust has no `std` for (riscv32),
//! and a check on every other one that the Linux backend needs nothing from
//! a libc:
//!
//! ```sh
//! cd tests/freestanding
//! RUSTFLAGS="-C linker=rust-lld -C linker-flavor=ld.lld -C relocation-model=static" \
//!     cargo run --target x86_64-unknown-linux-gnu
//! # A target with no prebuilt `core`:
//! RUSTFLAGS="-C linker=rust-lld -C linker-flavor=ld.lld -C relocation-model=static" \
//!     cargo +nightly build -Zbuild-std=core --target riscv32gc-unknown-linux-gnu
//! qemu-riscv32 target/riscv32gc-unknown-linux-gnu/debug/oscall-freestanding
//! ```
//!
//! An argument names the directory to make files in (`/tmp` by default).
#![no_std]
#![no_main]
// The functions below that stand in for libc's `memcpy` and friends must not
// be compiled into calls to themselves.
#![no_builtins]

#[cfg(not(target_os = "linux"))]
compile_error!("this program is for Linux: it makes its own entry point");

use core::fmt::{self, Write};
use core::sync::atomic::AtomicU32;
use core::time::Duration;

use oscall::raw::linux::{check, errno, nr, syscall, syscall0, syscall6};
use oscall::time::Clock;
use oscall::{ErrorKind, event, fs, io, mem, net, process, rand, sync, thread, time};

// The kernel starts the program here, with the stack pointer at `argc`.
// The stack is aligned as the C convention wants before Rust code runs.
#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".globl _start",
    ".type _start, @function",
    "_start:",
    "xor ebp, ebp",
    "mov rdi, rsp",
    "and rsp, -16",
    "call {main}",
    "ud2",
    main = sym main,
);

#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".globl _start",
    ".type _start, %function",
    "_start:",
    "mov x29, #0",
    "mov x30, #0",
    "mov x0, sp",
    "bl {main}",
    "brk #1",
    main = sym main,
);

#[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
core::arch::global_asm!(
    ".globl _start",
    ".type _start, @function",
    "_start:",
    ".option push",
    ".option norelax",
    "lla gp, __global_pointer$",
    ".option pop",
    "mv a0, sp",
    "andi sp, sp, -16",
    "call {main}",
    "unimp",
    main = sym main,
);

#[cfg(not(any(
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_arch = "riscv32",
    target_arch = "riscv64",
)))]
compile_error!("no entry point written for this architecture");

/// What the compiler expects of a C library: it calls these for copies and
/// comparisons it does not expand in line.
mod libc {
    use core::ffi::{c_char, c_int, c_void};

    #[unsafe(no_mangle)]
    unsafe extern "C" fn memcpy(dest: *mut c_void, src: *const c_void, n: usize) -> *mut c_void {
        let (to, from) = (dest.cast::<u8>(), src.cast::<u8>());
        let mut i = 0;
        while i < n {
            // SAFETY: the caller gives two ranges of `n` bytes.
            unsafe { *to.add(i) = *from.add(i) };
            i += 1;
        }
        dest
    }

    #[unsafe(no_mangle)]
    unsafe extern "C" fn memmove(dest: *mut c_void, src: *const c_void, n: usize) -> *mut c_void {
        if (dest as usize) <= (src as usize) {
            // SAFETY: as for `memcpy`; copying forwards never overwrites a
            // byte that is still to be read.
            return unsafe { memcpy(dest, src, n) };
        }
        let (to, from) = (dest.cast::<u8>(), src.cast::<u8>());
        let mut i = n;
        while i > 0 {
            i -= 1;
            // SAFETY: the caller gives two ranges of `n` bytes.
            unsafe { *to.add(i) = *from.add(i) };
        }
        dest
    }

    #[unsafe(no_mangle)]
    unsafe extern "C" fn memset(dest: *mut c_void, byte: c_int, n: usize) -> *mut c_void {
        let to = dest.cast::<u8>();
        let mut i = 0;
        while i < n {
            // SAFETY: the caller gives a range of `n` bytes.
            unsafe { *to.add(i) = byte as u8 };
            i += 1;
        }
        dest
    }

    #[unsafe(no_mangle)]
    unsafe extern "C" fn memcmp(a: *const c_void, b: *const c_void, n: usize) -> c_int {
        let (a, b) = (a.cast::<u8>(), b.cast::<u8>());
        let mut i = 0;
        while i < n {
            // SAFETY: the caller gives two ranges of `n` bytes.
            let (x, y) = unsafe { (*a.add(i), *b.add(i)) };
            if x != y {
                return c_int::from(x) - c_int::from(y);
            }
            i += 1;
        }
        0
    }

    #[unsafe(no_mangle)]
    unsafe extern "C" fn bcmp(a: *const c_void, b: *const c_void, n: usize) -> c_int {
        // SAFETY: the same contract.
        unsafe { memcmp(a, b, n) }
    }

    #[unsafe(no_mangle)]
    unsafe extern "C" fn strlen(s: *const c_char) -> usize {
        let mut n = 0;
        // SAFETY: the caller gives a NUL-terminated string.
        while unsafe { *s.add(n) } != 0 {
            n += 1;
        }
        n
    }
}

/// Standard output, unbuffered.
struct Out;

impl Write for Out {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let Some(out) = io::stdout() else {
            return Ok(());
        };
        let mut bytes = s.as_bytes();
        while !bytes.is_empty() {
            match io::write(out, bytes) {
                Ok(n) => bytes = &bytes[n..],
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(_) => return Err(fmt::Error),
            }
        }
        Ok(())
    }
}

/// A string built on the stack.
struct Text<const N: usize> {
    bytes: [u8; N],
    len: usize,
}

impl<const N: usize> Text<N> {
    fn new() -> Self {
        Self {
            bytes: [0; N],
            len: 0,
        }
    }

    fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

impl<const N: usize> Write for Text<N> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let end = self.len + s.len();
        self.bytes
            .get_mut(self.len..end)
            .ok_or(fmt::Error)?
            .copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}

macro_rules! say {
    ($($arg:tt)*) => {{
        let _ = writeln!(Out, $($arg)*);
    }};
}

fn fail(line: u32, what: &str, detail: fmt::Arguments<'_>) -> ! {
    say!("FAILED at line {line}: {what}: {detail}");
    process::exit(1)
}

/// Exits unless the condition holds.
macro_rules! ensure {
    ($cond:expr) => {
        if !$cond {
            fail(line!(), stringify!($cond), format_args!("is false"));
        }
    };
}

/// The value of a `Result`, or exits with the error.
macro_rules! ok {
    ($result:expr) => {
        match $result {
            Ok(value) => value,
            Err(error) => fail(
                line!(),
                stringify!($result),
                format_args!("{error} ({:?})", error.kind()),
            ),
        }
    };
}

/// Exits unless the result is that kind of error.
macro_rules! fails_with {
    ($result:expr, $kind:expr) => {
        match $result {
            Err(error) if error.kind() == $kind => {}
            Err(error) => fail(
                line!(),
                stringify!($result),
                format_args!("{error} ({:?})", error.kind()),
            ),
            Ok(_) => fail(line!(), stringify!($result), format_args!("succeeded")),
        }
    };
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    say!("PANIC: {info}");
    process::exit(101)
}

/// The prebuilt `core` of a target that unwinds names this function in its
/// unwinding tables. Nothing unwinds here (the profile says `panic =
/// "abort"`), so nothing ever calls it.
#[unsafe(no_mangle)]
extern "C" fn rust_eh_personality() {}

/// # Safety
///
/// `stack` must be the stack pointer the kernel started the program with.
unsafe extern "C" fn main(stack: *const usize) -> ! {
    // SAFETY: the kernel puts `argc`, then `argc` pointers to NUL-terminated
    // strings, then a null pointer, where the stack pointer is at entry.
    let dir = unsafe {
        let argc = *stack;
        let argv = stack.add(1).cast::<*const core::ffi::c_char>();
        if argc > 1 {
            core::ffi::CStr::from_ptr(*argv.add(1)).to_bytes()
        } else {
            b"/tmp"
        }
    };

    say!(
        "oscall, freestanding, on {}-bit {}",
        usize::BITS,
        if cfg!(target_arch = "x86_64") {
            "x86_64"
        } else if cfg!(target_arch = "aarch64") {
            "aarch64"
        } else {
            "riscv"
        }
    );
    raw();
    memory();
    clocks();
    random();
    pipes();
    files(dir);
    threads();
    waiting();
    polling();
    sockets();
    processes();
    ring();
    say!("all passed");
    process::exit(0)
}

fn raw() {
    // SAFETY: getpid takes nothing and cannot fail.
    let pid = unsafe { syscall0(nr::GETPID) };
    ensure!(check(pid) == Ok(process::id() as usize));
    ensure!(pid > 0);

    // Six arguments: one in every argument register.
    #[cfg(target_pointer_width = "32")]
    let mmap = nr::MMAP2;
    #[cfg(target_pointer_width = "64")]
    let mmap = nr::MMAP;
    // SAFETY: a new private, anonymous mapping, wherever the kernel likes.
    let addr = ok!(check(unsafe {
        syscall6(mmap, 0, 8192, 3, 0x22, -1i32 as usize, 0)
    }));
    ensure!(addr.is_multiple_of(4096));
    // SAFETY: the mapping is two readable and writable pages nothing else
    // knows of.
    unsafe {
        let p = addr as *mut u8;
        p.add(8191).write(7);
        ensure!(p.add(8191).read() == 7);
        ensure!(p.read() == 0);
    }
    // SAFETY: unmapping the mapping made above.
    ok!(unsafe { syscall!(MUNMAP, addr, 8192) });

    // SAFETY: -1 is never an open descriptor.
    let error = unsafe { syscall!(CLOSE, -1i32) };
    ensure!(error.map_err(|e| e.raw_os_error()) == Err(errno::EBADF));
    say!("ok raw: pid {pid}");
}

fn memory() {
    let page = mem::page_size();
    ensure!(page.is_power_of_two() && page >= 4096);
    let len = 4 * page;
    let ptr = ok!(mem::map_anonymous(len, mem::Protection::READ_WRITE));
    ensure!(ptr.addr().is_multiple_of(page));
    // SAFETY: a fresh mapping of `len` bytes that only this function knows.
    unsafe {
        ensure!(ptr.add(len - 1).read() == 0);
        ptr.add(len - 1).write(42);
        ok!(mem::protect(ptr, len, mem::Protection::READ));
        ensure!(ptr.add(len - 1).read() == 42);
        ok!(mem::advise(ptr, len, mem::Advice::WillNeed));
        ok!(mem::unmap(ptr, len));
    }
    let mapping = ok!(mem::Mapping::reserve(16 * page));
    ensure!(!mapping.as_ptr().is_null());
    drop(mapping);
    say!("ok mem: pages of {page} bytes");
}

fn clocks() {
    let now = ok!(time::now());
    // After 2023, before 2100.
    ensure!(now.secs > 1_700_000_000 && now.secs < 4_102_444_800);
    ensure!(now.nanos < 1_000_000_000);

    for clock in [
        Clock::Monotonic,
        Clock::Boottime,
        Clock::ProcessCpu,
        Clock::ThreadCpu,
    ] {
        let mut last = ok!(clock.now());
        for _ in 0..1000 {
            let next = ok!(clock.now());
            ensure!(next >= last);
            last = next;
        }
        let resolution = ok!(clock.resolution());
        ensure!(resolution > Duration::ZERO && resolution < Duration::from_secs(1));
    }

    let pause = Duration::from_millis(20);
    let start = ok!(Clock::Monotonic.now());
    ok!(time::sleep(pause));
    let elapsed = ok!(Clock::Monotonic.now()) - start;
    ensure!(elapsed >= pause && elapsed < Duration::from_secs(5));

    let deadline = ok!(Clock::Monotonic.now()) + pause;
    ok!(time::sleep_until(deadline));
    ensure!(ok!(Clock::Monotonic.now()) >= deadline);
    say!("ok time: {}.{:09} since 1970", now.secs, now.nanos);
}

fn random() {
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    ok!(rand::fill(&mut a));
    ok!(rand::fill(&mut b));
    ensure!(a != b && a != [0u8; 32]);
    say!("ok rand");
}

fn pipes() {
    let (reader, writer) = ok!(io::pipe());
    ensure!(ok!(io::write(&writer, b"through a pipe")) == 14);
    let mut buf = [0u8; 32];
    ensure!(ok!(io::read(&reader, &mut buf)) == 14);
    ensure!(&buf[..14] == b"through a pipe");

    let copy = ok!(io::duplicate(&writer));
    ensure!(!ok!(io::is_inheritable(&copy)));
    ok!(io::write(&copy, b"x"));
    ok!(io::set_nonblocking(&reader, true));
    ensure!(ok!(io::read(&reader, &mut buf)) == 1);
    fails_with!(io::read(&reader, &mut buf), ErrorKind::WouldBlock);

    // Vectored, and the end of the stream once every writer is closed.
    let parts = [io::IoSlice::new(b"two "), io::IoSlice::new(b"parts")];
    ensure!(ok!(io::write_vectored(&writer, &parts)) == 9);
    drop(writer);
    drop(copy);
    ok!(io::set_nonblocking(&reader, false));
    ensure!(ok!(io::read(&reader, &mut buf)) == 9);
    ensure!(ok!(io::read(&reader, &mut buf)) == 0);
    fails_with!(
        io::seek(&reader, io::SeekFrom::Start(0)),
        ErrorKind::NotSeekable
    );
    say!("ok io");
}

fn files(dir: &[u8]) {
    let mut name = Text::<256>::new();
    ensure!(
        write!(
            name,
            "{}/oscall-freestanding-{}",
            core::str::from_utf8(dir).unwrap_or("/tmp"),
            process::id()
        )
        .is_ok()
    );
    let dir = name.as_bytes();
    ok!(fs::create_dir(dir));
    ensure!(ok!(fs::metadata(dir)).is_dir());
    fails_with!(fs::create_dir(dir), ErrorKind::AlreadyExists);

    let dir_handle = ok!(fs::open(
        dir,
        &fs::OpenOptions::new().read(true).directory(true)
    ));
    let options = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true);
    let file = ok!(fs::open_at(&dir_handle, "data", &options));
    fails_with!(
        fs::open_at(&dir_handle, "data", &options),
        ErrorKind::AlreadyExists
    );
    fails_with!(
        fs::open_at(&dir_handle, "nothing", &fs::OpenOptions::new().read(true)),
        ErrorKind::NotFound
    );

    ensure!(ok!(io::write(&file, b"0123456789")) == 10);
    ensure!(ok!(io::seek(&file, io::SeekFrom::Current(0))) == 10);
    ensure!(ok!(io::seek(&file, io::SeekFrom::Start(2))) == 2);
    let mut buf = [0u8; 16];
    ensure!(ok!(io::read(&file, &mut buf)) == 8);
    ensure!(&buf[..8] == b"23456789");

    // Offsets and sizes that do not fit in 32 bits: the calls that carry
    // them are the ones that differ most between architectures.
    let far = (5u64 << 30) + 123;
    ensure!(ok!(io::write_at(&file, b"far", far)) == 3);
    ensure!(ok!(io::read_at(&file, &mut buf, far + 1)) == 2);
    ensure!(&buf[..2] == b"ar");
    ensure!(ok!(io::seek(&file, io::SeekFrom::End(-3))) == far);
    let metadata = ok!(fs::handle_metadata(&file));
    ensure!(metadata.is_file() && metadata.len() == far + 3);
    ok!(fs::set_len(&file, far + 4096));
    ensure!(ok!(fs::metadata_at(&dir_handle, "data")).len() == far + 4096);
    ok!(fs::set_len(&file, 10));
    ensure!(ok!(io::seek(&file, io::SeekFrom::End(0))) == 10);

    let modified = time::Timestamp {
        secs: 1_000_000_000,
        nanos: 5,
    };
    ok!(fs::set_handle_times(
        &file,
        fs::FileTimes::new().modified(modified)
    ));
    ensure!(ok!(fs::handle_metadata(&file)).modified() == modified);
    ok!(fs::sync_all(&file));
    ensure!(ok!(fs::try_lock(&file, fs::LockKind::Exclusive)));
    ok!(fs::unlock(&file));
    drop(file);

    ok!(fs::rename_at(&dir_handle, "data", &dir_handle, "renamed"));
    ok!(fs::symlink_at("renamed", &dir_handle, "link"));
    ensure!(ok!(fs::symlink_metadata_at(&dir_handle, "link")).is_symlink());
    ensure!(ok!(fs::read_link_at(&dir_handle, "link", &mut buf)) == 7);
    ensure!(&buf[..7] == b"renamed");

    let mut listing = ok!(fs::Dir::open(dir));
    let mut seen = 0;
    while let Some(entry) = ok!(listing.next()) {
        match entry.name() {
            b"renamed" | b"link" => seen += 1,
            b"." | b".." => {}
            _ => ensure!(false),
        }
    }
    ensure!(seen == 2);
    drop(listing);

    let space = ok!(fs::space(dir));
    ensure!(space.total() >= space.free());
    let mut cwd = [0u8; 1024];
    ensure!(ok!(fs::current_dir(&mut cwd)) > 0);

    ok!(fs::remove_file_at(&dir_handle, "link"));
    ok!(fs::remove_file_at(&dir_handle, "renamed"));
    drop(dir_handle);
    ok!(fs::remove_dir(dir));
    fails_with!(fs::metadata(dir), ErrorKind::NotFound);
    say!("ok fs: 5 GiB offsets");
}

fn threads() {
    let id = thread::id();
    // The first thread of a process has the process's id.
    ensure!(id == u64::from(process::id()));
    thread::yield_now();
    let cpus = ok!(thread::available_parallelism());
    ensure!(cpus >= 1);
    ok!(thread::set_name("freestanding"));
    let mut buf = [0u8; 32];
    ensure!(ok!(thread::name(&mut buf)) == "freestanding");
    let mut mask = [0usize; 1024 / usize::BITS as usize];
    ok!(thread::linux::affinity(&mut mask));
    ensure!(mask.iter().any(|word| *word != 0));
    let nice = ok!(thread::linux::nice());
    ensure!((-20..=19).contains(&nice));

    // Threads made with `clone`: here nothing has a runtime, and they are
    // threads like the first one.
    static SEEN: [AtomicU32; 3] = [const { AtomicU32::new(0) }; 3];
    fn work(arg: usize) {
        // Formatting with `core`, a system call, and a wake-up.
        let mut text = Text::<32>::new();
        let _ = write!(text, "{}", thread::id());
        let id = text
            .as_bytes()
            .iter()
            .fold(0u32, |id, digit| id * 10 + u32::from(digit - b'0'));
        SEEN[arg].store(id, core::sync::atomic::Ordering::Release);
        sync::wake_all(&SEEN[arg]);
    }
    let mut ids = [0u32; 3];
    for (arg, id) in ids.iter_mut().enumerate() {
        // SAFETY: `work` runs `core` and oscall only, and what it writes
        // to is static.
        let thread = ok!(unsafe { thread::linux::spawn_raw(64 * 1024, work, arg) });
        *id = thread.id();
        if arg == 2 {
            // Detached: it unmaps its own stack as it leaves.
            drop(thread);
            while SEEN[arg].load(core::sync::atomic::Ordering::Acquire) == 0 {
                let _ = ok!(sync::wait(&SEEN[arg], 0, Some(Duration::from_millis(10))));
            }
        } else {
            ok!(thread.join());
        }
        ensure!(SEEN[arg].load(core::sync::atomic::Ordering::Acquire) == *id);
        ensure!(u64::from(*id) != thread::id());
    }
    say!("ok thread: {cpus} processors, threads {ids:?}");
}

fn waiting() {
    let word = AtomicU32::new(1);
    // Not the expected value: returns at once.
    ensure!(ok!(sync::wait(&word, 0, None)) == sync::WaitOutcome::Woken);
    let start = ok!(Clock::Monotonic.now());
    let pause = Duration::from_millis(20);
    ensure!(ok!(sync::wait(&word, 1, Some(pause))) == sync::WaitOutcome::TimedOut);
    ensure!(ok!(Clock::Monotonic.now()) - start >= pause);
    sync::wake_one(&word);
    sync::wake_all(&word);
    say!("ok sync");
}

fn polling() {
    let (reader, writer) = ok!(io::pipe());
    let mut entries = [
        event::unix::poll_entry(&reader, event::Interest::READABLE),
        event::unix::poll_entry(&writer, event::Interest::WRITABLE),
    ];
    ensure!(ok!(event::poll(&mut entries, Some(Duration::ZERO))) == 1);
    ensure!(!entries[0].readiness().is_readable());
    ensure!(entries[1].readiness().is_writable());

    let start = ok!(Clock::Monotonic.now());
    let pause = Duration::from_millis(20);
    ensure!(ok!(event::poll(&mut entries[..1], Some(pause))) == 0);
    ensure!(ok!(Clock::Monotonic.now()) - start >= pause);

    ok!(io::write(&writer, b"x"));
    ensure!(ok!(event::poll(&mut entries, None)) == 2);
    ensure!(entries[0].readiness().is_readable());
    say!("ok event");
}

fn sockets() {
    use core::net::{Ipv4Addr, SocketAddr};

    let loopback = net::Address::Ip(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));

    // Datagrams to oneself.
    let udp = ok!(net::socket(
        net::Family::Ipv4,
        net::Type::Datagram,
        net::Protocol::Default
    ));
    ok!(net::bind(&udp, &loopback));
    let bound = ok!(net::local_addr(&udp));
    ensure!(bound.as_ip().is_some_and(|addr| addr.port() != 0));
    ensure!(
        ok!(net::send_to(
            &udp,
            b"datagram",
            &bound,
            net::SendFlags::empty()
        )) == 8
    );
    let mut buf = [0u8; 32];
    let (n, from) = ok!(net::recv_from(&udp, &mut buf, net::RecvFlags::empty()));
    ensure!(&buf[..n] == b"datagram" && from == bound);

    // A stream, from connection to end of stream.
    let listener = ok!(net::socket(
        net::Family::Ipv4,
        net::Type::Stream,
        net::Protocol::Default
    ));
    ok!(net::set_reuse_addr(&listener, true));
    ensure!(ok!(net::reuse_addr(&listener)));
    ok!(net::bind(&listener, &loopback));
    ok!(net::listen(&listener, 4));
    let address = ok!(net::local_addr(&listener));
    let client = ok!(net::socket(
        net::Family::Ipv4,
        net::Type::Stream,
        net::Protocol::Default
    ));
    ok!(net::connect(&client, &address));
    let (server, peer) = ok!(net::accept(&listener));
    ensure!(peer == ok!(net::local_addr(&client)));
    ensure!(ok!(net::peer_addr(&client)) == address);
    ok!(net::set_nodelay(&client, true));
    ensure!(ok!(net::nodelay(&client)));
    ensure!(ok!(net::send(&client, b"stream", net::SendFlags::empty())) == 6);
    ensure!(ok!(net::recv(&server, &mut buf, net::RecvFlags::empty())) == 6);
    ensure!(&buf[..6] == b"stream");
    ok!(net::shutdown(&client, net::Shutdown::Write));
    ensure!(ok!(net::recv(&server, &mut buf, net::RecvFlags::empty())) == 0);

    // Readiness of a socket, with a timeout carried in a 64-bit `timespec`.
    let mut entries = [event::PollEntry::new(&client, event::Interest::READABLE)];
    ensure!(ok!(event::poll(&mut entries, Some(Duration::from_millis(5)))) == 0);
    ok!(net::send(&server, b"!", net::SendFlags::empty()));
    ensure!(ok!(event::poll(&mut entries, Some(Duration::from_secs(5)))) == 1);
    say!("ok net");
}

fn processes() {
    // What the kernel kept of how the program was started: its name, and
    // the directory it may have been given.
    let mut buf = [0u8; 4096];
    let mut args = ok!(process::args(&mut buf));
    ensure!(
        args.next()
            .is_some_and(|name| name.ends_with(b"oscall-freestanding"))
    );
    ensure!(args.count() <= 1);
    let mut buf = [0u8; 4096];
    match process::vars(&mut buf) {
        Ok(vars) => {
            for (name, _) in vars {
                ensure!(!name.is_empty() && !name[1..].contains(&b'='));
            }
        }
        // More of an environment than this program has room for.
        Err(error) => ensure!(error.kind() == ErrorKind::BufferTooSmall),
    }
    let pid = process::id();
    ensure!(ok!(process::exists(pid)));
    ensure!(process::parent_id() != pid);
    // Spend a little processor time, so that there is some to report.
    let start = ok!(Clock::ProcessCpu.now());
    let mut value = 1u32;
    while ok!(Clock::ProcessCpu.now()) - start < Duration::from_millis(20) {
        for i in 0..10_000 {
            value = core::hint::black_box(value.wrapping_mul(1_664_525).wrapping_add(i));
        }
    }
    let usage = ok!(process::resource_usage());
    ensure!(usage.user_time() + usage.system_time() >= Duration::from_millis(10));
    // Not asserted on: the kernel counts the pages of a process per
    // processor and in batches, and a program this small can stay under
    // the batch, so that the peak it reports is zero.
    let _ = usage.max_resident_memory();
    let limit = ok!(process::unix::limit(process::unix::Resource::OpenFiles));
    let _ = limit;
    // Linux's own: a descriptor of this process, and an attribute of it.
    let me = ok!(process::linux::pidfd_open(pid));
    ok!(process::linux::pidfd_send_signal(&me, 0));
    ensure!(!ok!(process::linux::is_child_subreaper()));
    ok!(process::linux::set_child_subreaper(true));
    ensure!(ok!(process::linux::is_child_subreaper()));
    // Whatever whoever started this chose.
    let _ = ok!(process::linux::no_new_privileges());
    // Who the thread is and what it may do: calls whose names, or whose
    // structures, differ between architectures.
    let capabilities = ok!(process::linux::capabilities());
    ensure!(capabilities.permitted.is_superset(capabilities.effective));
    ensure!(process::linux::user_id() != u32::MAX);
    ensure!(process::linux::effective_group_id() != u32::MAX);
    let mut groups = [0u32; 256];
    let count = ok!(process::linux::groups(&mut []));
    ensure!(count > groups.len() || ok!(process::linux::groups(&mut groups)) == count);
    ensure!(ok!(process::linux::system_name()).system() == b"Linux");
    // A system call filter, written and not installed, and what a filter
    // would be asked first.
    use process::linux::seccomp;
    let mut buf = [seccomp::Instruction::default(); seccomp::len_for(1)];
    let denied = [oscall::raw::linux::nr::GETPPID];
    let program = ok!(seccomp::deny_list(
        &mut buf,
        &denied,
        seccomp::Action::Errno(1)
    ));
    ensure!(program.len() == seccomp::len_for(1));
    ensure!(program[1].k == seccomp::AUDIT_ARCH);
    // Mounting is not for a program that is not root, or is in a
    // container: nothing is mounted either way.
    ensure!(
        oscall::fs::linux::mount("none", "/", "", oscall::fs::linux::MountFlags::empty(), "")
            .is_err()
    );
    say!("ok process");
}

/// io_uring, where there is one: its queues are mapped with `mmap2` on a
/// 32-bit target, and its entries have 64-bit members whatever the target.
fn ring() {
    use io::linux::{CURRENT_POSITION, Ring, Sqe, Timespec};

    let mut ring = match Ring::new(4) {
        Ok(ring) => ring,
        // An emulator without it, a system call filter, a limit on locked
        // memory: not this program's to decide.
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::Unsupported | ErrorKind::PermissionDenied | ErrorKind::OutOfMemory
            ) =>
        {
            say!("skipped io_uring: {error}");
            return;
        }
        Err(error) => fail(line!(), "Ring::new", format_args!("{error}")),
    };
    ensure!(ring.sq_entries() == 4 && ring.cq_entries() == 8);
    ok!(ring.push(Sqe::nop().user_data(u64::MAX - 7)));
    ensure!(ok!(ring.wait(1, None)) == 1);
    let Some(done) = ring.pop() else {
        fail(line!(), "ring.pop()", format_args!("nothing completed"))
    };
    ensure!(done.user_data() == u64::MAX - 7);
    ensure!(ok!(done.result()) == 0);

    // A read that completes later, and a timeout that does not get to.
    let (reader, writer) = ok!(io::pipe());
    let mut buf = [0u8; 16];
    let time = Timespec::from(Duration::from_secs(60));
    // SAFETY: `buf` and `time` live, and `buf` is not used, until both
    // completions are taken, below; a failure exits the process.
    unsafe {
        ok!(ring.push(Sqe::read(&reader, buf.as_mut_ptr(), 16, CURRENT_POSITION).user_data(1)));
        ok!(ring.push(Sqe::timeout(&raw const time, 0).user_data(2)));
    }
    ensure!(ok!(ring.submit()) == 2);
    ensure!(ring.ready() == 0);
    ensure!(ok!(io::write(&writer, b"ring")) == 4);
    ok!(ring.push(Sqe::timeout_remove(2).user_data(3)));
    let mut seen = 0;
    while seen < 3 {
        let Some(done) = ring.pop() else {
            ok!(ring.wait(1, None));
            continue;
        };
        seen += 1;
        match done.user_data() {
            1 => ensure!(ok!(done.result()) == 4),
            2 => fails_with!(done.result(), ErrorKind::Canceled),
            3 => ensure!(ok!(done.result()) == 0),
            _ => fail(line!(), "user_data", format_args!("{done:?}")),
        }
    }
    ensure!(&buf[..4] == b"ring");
    ensure!(ring.in_flight() == 0);
    say!("ok io_uring");
}
