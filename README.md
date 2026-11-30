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
| Linux | raw system calls, no libc | x86_64, x86, aarch64, arm, riscv64 |
| [fullrust](https://github.com/KarpelesLab/fullrust) | the same raw system calls | x86_64, x86, aarch64, armv7 |
| macOS | `libSystem` | x86_64, aarch64 |
| Windows | `kernel32`, `ntdll`, `ws2_32` | x86_64, x86, aarch64 |
| WebAssembly | WASI preview 1 | wasm32 |

It is `no_std`; the default `std` feature only adds conversions to and from
`std` types.

**Status: under construction.** The design and the
roadmap are in [docs/plan.md](docs/plan.md).

## License

MIT
