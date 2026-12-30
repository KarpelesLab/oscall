# oscall

[![CI](https://github.com/KarpelesLab/oscall/actions/workflows/ci.yml/badge.svg)](https://github.com/KarpelesLab/oscall/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/oscall.svg)](https://crates.io/crates/oscall)
[![docs.rs](https://img.shields.io/docsrs/oscall)](https://docs.rs/oscall)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A low-level, cross-platform interface to operating system services: files,
memory mapping, networking, time, processes and more.

oscall talks to the operating system directly and has **no dependencies**:

| OS | Backend | Architectures |
|---|---|---|
| Linux | raw system calls, no libc | x86_64, x86, aarch64, arm, riscv64, riscv32 |
| [fullrust](https://github.com/KarpelesLab/fullrust) | the same raw system calls | x86_64, x86, aarch64, armv7 |
| macOS | `libSystem` | x86_64, aarch64 |
| Windows | `kernel32`, `ntdll`, `ws2_32` | x86_64, x86, aarch64 |
| WebAssembly | WASI preview 1 | wasm32 |

The crate supports three feature configurations.

| Cargo features | What you get |
|---|---|
| `default-features = false` | `no_std` with `core` alone, including directory listing with `fs::Dir` |
| `default-features = false, features = ["alloc"]` | Also enables APIs that allocate, including `process::Command`, `event::Poller` and the DNS cache |
| `std` (default) | Enables `alloc`, conversions to and from standard types and borrowing a `std::fs::File` as a handle |

On Linux, a child inherits the current environment with `std`. With
`alloc` alone it inherits the startup environment from `/proc/self/environ`.
Use `Command::env` to supply the environment explicitly.

On WebAssembly without WASI, the `wasm-random-fill` feature lets
`rand` use a `random_fill` function the host provides (`crypto.getRandomValues`
in a browser): see the `rand` module.

## What it covers

| Module | |
|---|---|
| `mem` | page size, anonymous and file mappings, protection, reservations; the physical memory of the system; per system, the memory statistics of the system and of the process |
| `io` | read/write on any handle, positional and vectored, pipes, standard handles; per system, I/O that completes later: io_uring, with its multishot operations, provided buffers and zero-copy sends (`io::linux`), overlapped I/O and completion ports (`io::windows`), POSIX asynchronous I/O for files (`io::macos`) |
| [`io::unix`](src/io.rs) | descriptor duplication and replacement, `ioctl`, sparse file extents |
| [`io::unix::termios`](src/io/unix/termios.rs) | Linux, fullrust and macOS terminal attributes, raw and canonical modes, baud rates, flow control, queues, job control and window size |
| [`io::unix::pty`](src/io/unix/pty.rs) | PTY pairs, slave lookup, packet mode, controlling terminals, `login_tty` and `forkpty` |
| `fs` | files, metadata, directories, links, locks, copy, directory-relative operations |
| `time`, `rand` | clocks, sleep, the system random generator |
| `sync`, `thread` | wait/wake on an address, named semaphores on Windows, the current thread; per system: creating threads, the priority of a thread (nice value, quality of service class, priority) and its I/O priority |
| `net` | sockets: IPv4, IPv6, Unix-domain; options; interfaces; name resolution, with a DNS client of its own where the system has none |
| `event` | `poll`, and a `Poller` over epoll, kqueue or an I/O completion port: sockets, timers, signals, child processes |
| `process` | arguments and environment; spawning children, wait, kill, termination requests, scheduling priority (`getpriority`, `setpriority`); per system: background state and native priority class, limits and identity of a child, `fork`, Linux namespaces, cgroups, capabilities and system call filters, Windows job objects |
| [`process::unix`](src/process.rs) | process groups, creating and querying sessions, resource limits and child setup |
| [`process::unix::accounts`](src/process/unix/accounts.rs) | user and group lookups by name or ID, local file enumeration, current IDs and group membership |
| [`process::unix::signals`](src/process/unix/signals.rs) | per-thread masks, pending signals, synchronous waits, thread-directed delivery and process-wide handlers |

Every function behaves the same on every system; what one system alone has is
in an extension module named after it (`fs::unix`, `net::linux`, ...). On
WebAssembly, what WASI lacks fails with `ErrorKind::Unsupported`.

```rust
use oscall::{fs, io};

let options = fs::OpenOptions::new().write(true).create(true);
let file = fs::open("hello.txt", &options)?;
io::write(&file, b"hello\n")?;
```

### Unix terminals and accounts

On Linux, fullrust and macOS, `openpty` creates a pair of private handles.
The master drives the terminal. Programs connected to the slave can use
the same termios calls as on a physical terminal.

```rust
use oscall::io::unix::{pty, termios};

fn main() -> oscall::Result<()> {
    let size = termios::Winsize { ws_row: 24, ws_col: 80, ..Default::default() };
    let (master, slave) = pty::openpty(None, Some(&size))?;
    assert_eq!(termios::tcgetwinsize(&slave)?, size);
    let mut path = [0; 128];
    let len = pty::ptsname(&master, &mut path)?;
    println!("{}", String::from_utf8_lossy(&path[..len]));
    Ok(())
}
```

For a new session with the slave as its controlling terminal, see the
[`forkpty` example and child safety requirements](src/io/unix/pty.rs).
`forkpty` requires `alloc`. Opening and configuring a pair works with
`core` alone.

Account lookups borrow a caller-provided buffer. Linux and fullrust
read `/etc/passwd` and `/etc/group` directly, so accounts available only
through NSS plugins are outside their scope. macOS uses native lookups
that can consult local files or directory services. The `Users` and
`Groups` cursors enumerate local files on all three systems.

The API may still change between 0.x releases. The design is in
[docs/design.md](docs/design.md), the internals in
[docs/internals.md](docs/internals.md).

## License

MIT
