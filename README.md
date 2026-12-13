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
| `mem` | page size, anonymous and file mappings, protection, reservations |
| `io` | read/write on any handle, positional and vectored, pipes, standard handles; per system, I/O that completes later: io_uring, with its multishot operations, provided buffers and zero-copy sends (`io::linux`), overlapped I/O and completion ports (`io::windows`), POSIX asynchronous I/O for files (`io::macos`) |
| [`io::unix::termios`](src/io/unix/termios.rs) | Linux, fullrust and macOS terminal attributes, raw and canonical modes, baud rates, flow control, queues, job control and window size |
| `fs` | files, metadata, directories, links, locks, copy, directory-relative operations |
| `time`, `rand` | clocks, sleep, the system random generator |
| `sync`, `thread` | wait/wake on an address; the current thread; creating threads, per system |
| `net` | sockets: IPv4, IPv6, Unix-domain; options; interfaces; name resolution, with a DNS client of its own where the system has none |
| `event` | `poll`, and a `Poller` over epoll, kqueue or an I/O completion port: sockets, timers, signals, child processes |
| `process` | arguments and environment; spawning children, wait, kill, termination requests; per system: limits and identity of a child, `fork`, Linux namespaces, cgroups, capabilities and system call filters, Windows job objects |

Every function behaves the same on every system; what one system alone has is
in an extension module named after it (`fs::unix`, `net::linux`, ...). On
WebAssembly, what WASI lacks fails with `ErrorKind::Unsupported`.

```rust
use oscall::{fs, io};

let options = fs::OpenOptions::new().write(true).create(true);
let file = fs::open("hello.txt", &options)?;
io::write(&file, b"hello\n")?;
```

The API may still change between 0.x releases. The design is in
[docs/design.md](docs/design.md), the internals in
[docs/internals.md](docs/internals.md).

## License

MIT
