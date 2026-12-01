# oscall: design

oscall is the layer between a program and the operating system: one API for
files, memory, networking, time, threads and processes that behaves the same
on Linux, macOS and Windows, that works in a
[fullrust](https://github.com/KarpelesLab/fullrust) binary, where there is no
libc at all, and that compiles to WebAssembly, where it offers what WASI has.

[internals.md](internals.md) describes how the crate is put together.

It sits below `std`: no buffering, no hidden allocation, no global state. Every
call maps onto one OS operation, or onto the few that are needed to give the
same result everywhere.

## Design rules

1. **No dependencies.** Not `libc`, not `windows-sys`, not `rustix`. Every
   system call number, structure layout and import is declared in this crate.
   That is what lets one source tree build for fullrust, where `libc` cannot
   link, and it keeps the crate usable at the very bottom of a dependency graph.
2. **`no_std` first.** The core needs neither `std` nor an allocator. `alloc`
   adds the calls that must allocate (long paths, directory listings); `std`
   (default) adds conversions only: `std::io::Error`, `OwnedFd`/`OwnedHandle`,
   `Path`.
3. **Two layers.**
   - `sys`: the raw platform layer, one backend per system. The module is
     private, and what a direct call to the system needs is public as
     `oscall::raw`, one sub-module per system and `unsafe` where the system
     is: the system call itself, its numbers and the error numbers on Linux;
     `errno`, `GetLastError`, `NTSTATUS` and path conversions elsewhere,
     where the functions are the system libraries' own. Handles convert to
     and from the system's raw handles, so anything oscall lacks can be done
     next to it, on the same handles and with the same errors.
   - Everything else: portable and safe wherever the operation allows it,
     built only on `sys`.
4. **Portable by default, platform-specific by name.** A portable function
   behaves the same on every OS. What only one OS offers lives in an extension
   module named after it (`oscall::mem::linux::remap`), never as a portable
   function that fails elsewhere. WebAssembly is the one exception: it lacks
   whole subsystems (memory mapping, sockets, processes), and there the
   portable functions fail with `ErrorKind::Unsupported`.
5. **Errors are the OS's own.** `Error` holds the raw code (`errno`, or
   `GetLastError`/`WSAGetLastError`/`NTSTATUS`) and maps it to a portable
   `ErrorKind` on request. Nothing is lost in translation and no thread-local
   `errno` is involved on Linux.

## Backends

### Linux and fullrust: raw system calls

One backend serves both, selected with
`any(target_os = "linux", target_os = "fullrust")`. fullrust is not
`cfg(unix)`, so nothing in the crate may be gated on `cfg(unix)`.

- System calls are made with inline assembly (`syscall`, `int 0x80`, `svc 0`,
  `ecall`): one small module per architecture, `syscall0`..`syscall6`. Stable
  inline assembly covers all six architectures on Rust 1.95.
- The system call numbers and kernel structures are per architecture. The
  tables are generated from the kernel headers by a script kept in the
  repository, and committed.
- 32-bit targets use the 64-bit time and offset calls (`clock_gettime64`,
  `statx`, `_llseek`/`pread64`, ...) so that the API is identical to 64-bit.
- Known hazards to design around:
  - `arm` in Thumb mode and `x86` with PIC reserve `r7`/`ebx`, which the
    system call convention needs: the assembly must save and restore them.
  - `clock_gettime` is only fast through the vDSO, and with no libc there is
    no dynamic linker to find it: oscall reads `AT_SYSINFO_EHDR` from
    `/proc/self/auxv`, checks that the image is readable before reading it,
    parses it with bounds-checked code and calls its `clock_gettime`,
    falling back to the system call whenever any of that fails or the
    function does not answer. riscv32 has no clock in its vDSO.
  - When a libc is present in the process (plain Linux targets), oscall
    bypasses it. That is fine for most calls, but not for what libc keeps
    state about: thread creation and the program break are left alone;
    children are created with `clone(CLONE_VM | CLONE_VFORK)` and run nothing
    but system calls until `execve` (without `CLONE_VM` when the child
    changes its user or group, which the kernel records on the memory;
    `process::unix::fork` exists, is `unsafe`, and leaves its child the
    same rule); signal handlers are installed with
    oscall's own restorer, only record the signal, and the previous
    disposition is put back when the subscription ends.

### macOS: libSystem

The kernel's system call interface is private and changes between releases;
`libSystem` is the supported boundary, and every Rust binary already links it.
oscall declares the functions it uses in its own `extern "C"` blocks, with the
structure layouts for x86_64 and aarch64. The backend is gated on
`target_os = "macos"`; iOS and the other Apple systems can share it later.

### Windows: kernel32, ntdll, ws2_32

Imports are declared with `#[link(kind = "raw-dylib")]`, so no import library
and no `windows-sys` is needed, on MSVC and GNU toolchains alike. Paths are
UTF-8 in the API and converted to UTF-16 at the call (on the stack when short,
on the heap with `alloc`). Sockets are a separate handle type from files, as
they are in the OS.

### WebAssembly: WASI preview 1, or nothing

On `wasm32-wasip1` (and `wasm32-wasip2`, through its preview 1 adapter) oscall
declares the `wasi_snapshot_preview1` imports itself. Files, clocks, random
numbers and polling work; the rest fails with `Unsupported`.

On `wasm32-unknown-unknown` there is no system interface: the crate compiles,
and everything that needs a system fails with `Unsupported`.

## Non-goals

- **Creating threads.** A thread made behind the back of the runtime (libc's,
  or fullrust's `std`) has no thread-local storage that runtime knows about,
  and Rust code cannot run on it soundly. `std::thread` owns thread creation;
  oscall covers what the current thread can do (identity, yielding,
  affinity) and the wait/wake primitive locks are built from.
- **Environment and arguments.** They belong to the runtime that received
  them at startup; `std::env` is the interface.

## Targets

| | x86_64 | x86 | aarch64 | arm | riscv64 | riscv32 |
|---|---|---|---|---|---|---|
| Linux | tested | tested | tested | tested (qemu) | tested (qemu) | tested (qemu)¹ |
| fullrust | tested | tested | tested (qemu) | tested (qemu) | —² | — |
| macOS | tested | — | tested | — | — | — |
| Windows | tested | tested | tested | best effort³ | — | — |

1. Rust has no `std` build for riscv32 Linux (tier 3), so it is tested with
   a nightly toolchain that builds one (`-Zbuild-std`), outside the stable
   path: a CI job that reports without blocking lints the target, runs a
   program with no libc at all (`tests/freestanding`) and runs the whole
   test-suite as static musl binaries, all under qemu-user
   (`scripts/riscv32.sh`; musl 1.2.6 or later, qemu 10). Its
   vDSO has no clock: reading one is a system call there.

"qemu" is qemu-user, which emulates a program and answers its system calls
itself: it has no `clone3` (checked up to the sources of qemu 11.2), creates
no process in a new namespace and has no `seccomp`. What it cannot run is run
elsewhere, on a kernel of the architecture: arm natively on GitHub's arm64
runners, whose processor and kernel run 32-bit programs, and riscv64,
riscv32 and arm in virtual machines (`scripts/vm.sh`, a CI job that reports
without blocking). See [Testing](#testing).
2. fullrust has no RISC-V target yet. Since the Linux backend is the same,
   supporting it will only need the CI entry.
3. 32-bit ARM Windows is tier 3 in Rust and no longer shipped by Microsoft.
   Nothing in the crate excludes it; nothing tests it.

"—" means the OS does not exist on that architecture.

WebAssembly: `wasm32-wasip1` is tested (wasmtime); `wasm32-wasip2` and
`wasm32-unknown-unknown` are type-checked.

## What exists

Every module below is implemented on every backend, with integration tests
that run on every tested target.

| Module | Contents |
|---|---|
| `oscall` | `Error`, `ErrorKind`, `Result`; `OwnedHandle`, `BorrowedHandle`, `AsHandle`; `AsPath` |
| `oscall::mem` | page size; anonymous and file mappings, anywhere, at a free address or inside a placeholder (`MapOptions`); shared memory with a handle; protect, reserve/commit/decommit, advise, flush, lock; executable memory and the instruction cache; an owning `Mapping` |
| `oscall::io` | read/write, positional and vectored I/O, seek, pipes (blocking or not), duplicate, standard handles, inheritance |
| `oscall::fs` | open, metadata, permissions, times, locks, links, rename, copy, space, preallocation, directory listing, and the same operations relative to a directory handle |
| `oscall::time` | wall clock, monotonic, boot-time and CPU clocks (through the vDSO on Linux), sleep |
| `oscall::rand` | the system random generator |
| `oscall::sync` | wait/wake on an address (futex, `os_sync_wait_on_address`, `WaitOnAddress`) |
| `oscall::thread` | the current thread: id, yield, parallelism, name |
| `oscall::net` | sockets (IPv4, IPv6, Unix-domain), addresses, options, vectored I/O, interfaces |
| `oscall::event` | stateless `poll`, and a `Poller` (epoll, kqueue, I/O completion port with AFD) that waits for sockets, timers (one-shot and periodic), signals, child processes that exit, and wake-ups from other threads |
| `oscall::process` | ids, exit, spawning children, wait, kill, resource usage, termination requests (signals, console events); setting a child up and containing it is per system, in the extensions |
| `oscall::raw` | the escape hatch, per system: `raw::linux` (`syscall0`..`syscall6`, `syscall!`, `check`, the system call numbers `nr`, `errno`), `raw::apple` (`errno`, `last_error`, `cvt`), `raw::windows` (`last_error`, `cvt`, `nt_error`, `with_wide`, `wide_to_wtf8`, `dll!`), `raw::wasi` (`errno`, `cvt`), and `raw::with_cstr` |

What only one family of systems has is in extension modules named after it:
`mem::linux` (remap, huge pages, populating, more advice, locking
everything), `mem::macos` (`MAP_JIT`, regions), `mem::windows` (regions),
`mem::unix` (access patterns), `io::linux` (io_uring: the ring and its two
queues, typed entries for reads, writes, sockets, timeouts, cancelling,
polling, opening and closing, the raw entry for the rest, registered
buffers, files and event descriptors), `io::windows` (handles and pipes
opened for overlapped operation, a completion port, and an operation that
owns the memory the system writes to), `fs::unix` (owners, FIFOs),
`fs::linux` (mounting by type, bind mounts, remounting, propagation, moving
and unmounting, `pivot_root`, `chroot`), `net::unix`
(socket pairs, handle passing, peer credentials), `net::linux`,
`net::windows`, `event::unix` (polling any handle), `event::windows` (waiting
for any waitable handle), `thread::linux` and
`thread::windows` (affinity), `process::unix` (signals, groups and sessions,
limits of the process and of a child, the user, groups and file creation
mask of a child, `fork`), `process::linux` (namespaces and the maps of a
user namespace, process descriptors, starting a child in new namespaces or
in a cgroup, `prctl` attributes, a signal for the child whose parent goes
away; capabilities: the sets of a thread, the bounding and ambient sets,
the secure bits, and what a child keeps of them; `seccomp`: filters and
strict mode for a thread, a filter for a child, and a writer of allow and
deny lists; the user and groups of the calling thread; `uname`),
`process::windows` (console groups and events, job objects: limits
on memory, processor time and the number of processes, accounting,
terminating a whole tree, also when the parent ends).

## Not there yet

- **A portable interface for completion-based I/O.** Each system's own is
  there: io_uring in `io::linux`, overlapped I/O and completion ports in
  `io::windows`. Nothing portable is made of them ("submit operations with
  a token, wait for completions"), because there is no promise such an
  interface could keep on the three systems:
  - **macOS has nothing to make it of.** A queue of readiness (kqueue) and
    calls that do not wait emulate completion for sockets and pipes, but a
    file is always ready and reading it takes as long as the storage
    takes: the emulation would do, in the thread that submits or in the
    one that waits, what the other two systems do in the kernel while the
    thread goes on. The alternatives are not there either: POSIX AIO
    reports by signal on macOS (`kevent` refuses the `EVFILT_AIO` filter
    with `EPERM`) and runs 16 operations at a time for a process
    (`kern.aioprocmax`; both measured on the CI runners of the two
    architectures), and a pool of threads is what oscall does not create.
  - **Linux has io_uring only where it is allowed.** Docker's default
    system call filter answers `EPERM`, as does
    `kernel.io_uring_disabled` by the kernel's documentation; qemu-user
    answers `ENOSYS` (the first and the last measured). A portable function may not fail for want of a feature, so
    the emulation above would have to stand behind it on Linux too, and a
    program could not tell which one it runs on: its file reads would
    complete in the kernel on one machine and block the caller in a
    container on the same machine.
  - **Windows completes on handles made for it, and only those.** A
    handle is overlapped from its creation and belongs to one port for its
    whole life: the handles `fs::open` and `io::pipe` return are refused by
    a port (measured), and an overlapped file has no position. "Any
    handle", which io_uring takes, is not an operand all three have.
  - **The outcomes differ where they do work.** A send on a stream
    completes on Windows when everything was taken and on Linux with what
    fitted; the end of a file is a count of zero on Linux and an error on
    Windows, at the start or at completion as the system chooses;
    Linux looks a handle up when an entry is submitted and Windows when
    the call is made.

  What the three have in common is waiting until a socket is ready and
  then doing the operation, which is `event::Poller`. A program that wants
  completions takes the extension of its system, and falls back on the
  poller where io_uring is refused.
- **More of io_uring**: the submission queue polled by a kernel thread
  (`SQPOLL`), buffers the kernel picks from (provided buffers), multishot
  operations, zero-copy sends, and the operations that have no typed
  constructor (`Sqe::from_raw` makes them). Options that change the size
  of the entries (`SQE128`, `CQE32`) cannot be asked for.
- **More of overlapped I/O**: operations on memory the caller keeps
  (an `Operation` owns its buffer, a `Vec<u8>`), vectored and datagram
  operations with addresses (`WSARecvFrom`, `WSASendTo`), sending files,
  `FILE_SKIP_COMPLETION_PORT_ON_SUCCESS`, and named pipes that wait for a
  client to connect.
- **Name resolution.** Not an operating system service on Linux; out of scope.
- **Mapping over an arbitrary mapping** (`MAP_FIXED` proper) and **address
  hints**: Windows has neither. `MapOptions::at` fails when the address is
  taken, and `MapOptions::in_placeholder` replaces part of a placeholder,
  which is what every system can do.
- **Asking what is mapped at an address on Linux**, which has no system
  call for it short of reading `/proc/self/maps`: `mem::windows::query` and
  `mem::macos::query` are extensions for that reason.
- **Large pages on Windows**: they need a privilege
  (`SeLockMemoryPrivilege`) no test can be given.
- **A child that ends with its parent, on macOS.** Linux has the parent
  death signal and Windows a job that is closed with its last handle; macOS
  has nothing the parent can set on a child, which has to watch for its
  parent itself. There is therefore no portable form either.
- **Containing a child's resources portably.** Limits are `RLIMIT_*` values
  on Linux and macOS and job limits on Windows, which do not count the
  same things; a tree of processes is only held together by a Windows job
  (and by Linux cgroups).
- **Opening a file for execution on Windows.** Mapping a file as code needs
  a handle opened with `FILE_EXECUTE`, which `fs::OpenOptions` cannot ask
  for: such a handle has to come from elsewhere for now.

- **What is left of a container on Linux.** `process::linux` and
  `fs::linux` have the namespaces, the cgroup of a child, capabilities,
  system call filters and mounts a container is made of. Not there: the
  mount API of Linux 5.2 (`fsopen`, `fsmount`, `open_tree`, `move_mount`,
  `mount_setattr`, and with it recursive read-only and mounts whose
  identifiers are mapped) and listing what is mounted; the offsets of a
  time namespace; anything that manages cgroups (they are files: `fs` reads
  and writes them); the notification of a supervisor by a filter
  (`SECCOMP_RET_USER_NOTIF`); file capabilities; Landlock.
  `raw::linux` makes those calls meanwhile.
- **A root directory as an option of `Command`.** Building a root is a
  sequence of mounts that depends on what is built and can fail half-way,
  where the child of `spawn` makes a fixed list of system calls. The way is
  a helper program that sets itself up and runs what it contains:
  `fs::linux` says how.
- **An identity for the whole process on Linux.** `process::linux` changes
  the user, the groups and the capabilities of the calling *thread*, which
  is what the kernel does; a C library tells every thread, with a signal
  it reserves. oscall cannot do that behind the runtime's back, and offers
  what is safe: a child, which has one thread.

0.1.0 is the first release with every module on every backend. The API may
still change between 0.x releases, as what uses it shows what is missing.

## Testing

- Every portable function has tests that run on all tested targets: natively
  on the Linux, macOS and Windows runners (x86_64 and aarch64 each), as static
  musl binaries under qemu-user for arm and riscv64, and with the fullrust
  action for its four targets. riscv32 runs the same tests with a nightly
  toolchain, in a job that does not block.
- `tests/freestanding` is a program with no libc and no `std` (its own entry
  point, `core` and oscall only) that calls a little of every module: the
  proof that the Linux backend needs nothing else, on the host and on
  riscv32.
- Where `std` offers the same operation, tests compare oscall's result with
  `std`'s (same file contents, same metadata, same error kind).
- What depends on the environment (user namespaces, a writable cgroup
  hierarchy, a system call an emulator or a container's filter lacks) is
  tested where the environment has it, and elsewhere the test says what it
  skipped and why. `tests/process_linux_single.rs` has no test harness: it
  must be a process with a single thread. io_uring is such a thing too:
  its tests skip where there is none, and CI makes that a failure on the
  runners that do have it (`OSCALL_REQUIRE_IO_URING`), so that they cannot
  all skip unnoticed.
- Two kinds of runs exist to have that environment, and in them a test that
  would skip for want of it fails (`OSCALL_REQUIRE_PRIVILEGED`):
  - **A privileged container** (`scripts/privileged.sh`, part of
    `scripts/check.sh`, and a CI job on the x86_64 and arm64 runners): root
    with every capability, a cgroup hierarchy to write, no system call
    filter. x86_64 and i686 as musl and fullrust binaries, aarch64 and
    armv7 as musl binaries, all natively.
  - **A virtual machine** (`scripts/vm.sh`, a CI job that reports without
    blocking): a kernel built for the purpose and nothing in user space
    but the tests, for riscv64, riscv32 and arm.
- **Where the `clone3` path of `spawn` has run**, which is assembly per
  architecture: x86_64, i686 and aarch64 in the ordinary jobs (a time
  namespace) and in the privileged container (a cgroup); arm natively on
  the arm64 runners, in both; riscv64 in its virtual machine (a time
  namespace and a cgroup); riscv32 and arm in theirs (a cgroup: their
  32-bit kernels have no time namespaces). The other way into a cgroup,
  for where there is no `clone3`, runs in the same places, in a helper
  whose own system call filter takes `clone3` away.
- The tests of `process::linux` and `fs::linux` run no program but
  themselves (a helper mode of the test binary): they also run where there
  is no shell.
- The MSRV (1.95) is checked on every push.
