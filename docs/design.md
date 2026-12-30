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
2. **`no_std` first.** With default features disabled, the crate uses
   `core` alone. For example, `fs::Dir` carries its own directory buffer.
   The `alloc` feature adds APIs such as `event::Poller` and `process::Command`.
   The default `std` feature enables `alloc`, standard type conversions and
   file handle interoperability. On Linux it also lets child processes
   inherit the current environment instead of the one at startup, and on
   macOS it has the environment read under the lock of `std`.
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

   A portable function does what the systems do, and no more: where one
   system tells less than the others, it says so rather than making up
   the rest behind the caller's back. Work oscall would do to give every
   system the same answer (a copy of a listing kept and compared, a call
   emulated) is a separate function or type, which says what it costs and
   is chosen by the program: `fs::Watcher` tells what the system tells,
   and `fs::NamedWatcher` keeps a listing to name what it does not.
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
numbers, polling, the arguments and the environment work, as do the sockets
the host opened for the module (accepting, sending, receiving, shutting
down). The rest fails with `Unsupported`, because preview 1 has no call for
it: memory mapping, creating, binding or connecting a socket and its
addresses and options, name resolution, processes and signals, threads,
pipes, duplicating a handle, locks, permissions, the space of a filesystem,
a current directory and canonical paths, the boot-time clock. Every call of preview 1 was gone
through: `sys/wasi/mod.rs` lists each with what uses it, and the five that
nothing uses (`fd_advise`, `fd_renumber`, `fd_tell`, `fd_fdstat_set_rights`,
`proc_raise`) with the reason.

On `wasm32-unknown-unknown` there is no system interface: the crate compiles,
and everything that needs a system fails with `Unsupported`. The one
exception is opt-in: with the `wasm-random-fill` feature, `rand` imports
`oscall.random_fill` (the shape of WASI's `random_get`, at most 64 KiB a call)
and the host provides it, with `crypto.getRandomValues` in a browser. It is a
feature and not the default because an import the host does not provide stops
the module from instantiating at all. A raw import keeps rule 1:
`wasm-bindgen` would wire it up by itself, but it is a dependency.

## Non-goals

- **A portable function that creates a thread.** Threads are created per
  system: `thread::macos::spawn` and `thread::windows::spawn` are safe and
  their threads are whole, `thread::linux::spawn_raw` is `unsafe` and its
  thread may only run code that needs no runtime. The reason is what a
  thread is on Linux, as read in the sources of each runtime:
  - The kernel's `clone` gives a thread a stack and a value for the
    thread-pointer register, and nothing else. What that register points
    to (thread-local storage, and what a runtime keeps there) is the
    runtime's to build. glibc and musl build it in `pthread_create` and
    offer no way to build it for a thread made otherwise. The `std` of
    fullrust builds it in its own `clone` wrapper, which is a hidden
    symbol: it exports nothing a thread could be created or adopted
    with, and its allocator finds the heap of the thread through that
    block on every call, so that a thread which has the block of its
    creator shares a heap that takes no lock, and one with no block
    faults at its first allocation.
  - So a thread oscall makes on Linux cannot allocate (fullrust; with
    glibc the allocator's per-thread cache is the same hazard), cannot
    call `std`, cannot have a `thread_local!`, cannot panic. That is the
    contract of `spawn_raw`, which holds on the six architectures and
    under fullrust, and which no safe function can ask of its caller.
  - Importing `pthread_create` where the target has a C library
    (`target_env = "gnu"` or `"musl"`) would make whole threads there. It
    was weighed and left out: fullrust has no such function, so the
    result would still not be portable; a program that links oscall
    without a C library (`tests/freestanding`, which is how riscv32 is
    reached) would no longer link; and "no libc on Linux" is the property
    the rest of the crate is built on.
  - macOS and Windows have no such split: `pthread_create` and
    `CreateThread` are the system's, the thread they make has everything,
    and `std` adopts a thread it did not create when the thread first
    asks it something.

  A portable function would have to hold to the weakest of the three
  contracts, and be `spawn_raw` under another name. A program that wants
  threads everywhere has `std::thread`, the runtime's own way in.
- **Setting an environment variable, or changing the arguments.** Reading
  them is there (`process::args`, `process::vars`). The environment a
  running program changes is a structure of its runtime: the C library's
  `environ`, which `setenv` reallocates under readers that take no lock
  (why `std::env::set_var` is `unsafe`), or the private map of fullrust's
  `std`. Nothing outside the runtime can change it soundly, and on Linux
  oscall cannot even find it: what it reads there is what the kernel
  kept, the environment the process was *started* with. A child is given
  its environment by `Command::env`.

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
`wasm32-unknown-unknown` are type-checked, and `rand` with
`wasm-random-fill` is tested on `wasm32-unknown-unknown` under Node.

## What exists

Every module below is implemented on every backend, with integration tests
that run on every tested target.

| Module | Contents |
|---|---|
| `oscall` | `Error` (with its `errno` name), `ErrorKind`, `Result`; `OwnedHandle`, `BorrowedHandle`, `AsHandle`; `AsPath` |
| `oscall::mem` | page size; anonymous and file mappings, anywhere, at a free address, near an address if the system will, or inside a placeholder (`MapOptions`); shared memory with a handle; protect, reserve/commit/decommit, advise, flush, lock; executable memory and the instruction cache; an owning `Mapping`, with atomic views of memory others write too; the physical memory of the system (`physical_memory`), the one figure of memory every system counts alike |
| `oscall::io` | read/write, positional and vectored I/O, seek, pipes (blocking or not), duplicate, standard handles, inheritance |
| `oscall::fs` | open, metadata, permissions, times, locks on a whole file and on ranges of its bytes, links, rename, copy, space, preallocation, directory listing, the same operations relative to a directory handle (`..` included), an open confined beneath a directory (`open_beneath`: `openat2` with `RESOLVE_BENEATH` on Linux, a walk of the path elsewhere), and a watch of the entries of a directory (`Watcher`: inotify, a kqueue's `EVFILT_VNODE`, `NtNotifyChangeDirectoryFile`), by name or by a `Rescan` that says to list it again, or by name alone with `NamedWatcher` (`alloc`), which keeps a listing and tells the difference where the system tells a `Rescan` |
| `oscall::time` | wall clock, monotonic, boot-time and CPU clocks (through the vDSO on Linux), sleep |
| `oscall::rand` | the system random generator |
| `oscall::sync` | wait/wake on an address (futex, `os_sync_wait_on_address`, `WaitOnAddress`) |
| `oscall::thread` | the current thread: id, yield, parallelism, name; creating threads is per system, in the extensions |
| `oscall::net` | sockets (IPv4, IPv6, Unix-domain), addresses, options, vectored I/O, interfaces; name resolution by the system's resolver (`resolve`, `reverse`), and a DNS client of oscall's own (`net::dns`) |
| `oscall::event` | stateless `poll`, and a `Poller` (epoll, kqueue, I/O completion port with AFD) that waits for sockets, timers (one-shot and periodic), signals, child processes that exit, and wake-ups from other threads |
| `oscall::process` | ids, exit, the arguments and the environment the process was started with, spawning children, wait, kill, resource usage, termination requests (signals, console events); setting a child up and containing it is per system, in the extensions |
| `oscall::raw` | the escape hatch, per system: `raw::linux` (`syscall0`..`syscall6`, `syscall!`, `check`, the system call numbers `nr`, `errno`), `raw::apple` (`errno`, `last_error`, `cvt`), `raw::windows` (`last_error`, `cvt`, `nt_error`, `with_wide`, `wide_to_wtf8`, `dll!`), `raw::wasi` (`errno`, `cvt`), and `raw::with_cstr` |

What only one family of systems has is in extension modules named after it:
`mem::linux` (remap, huge pages, populating, more advice, locking
everything; what is mapped, as a list and at an address, and which pages
are in memory; the memory and swap of the system as `sysinfo` counts
them, which has no "available", and as `/proc/meminfo` does, which has
it and is text to parse, and that of the process from
`/proc/self/statm`), `mem::macos` (`MAP_JIT`, regions; the pages of the
system by use and its paging counters with `host_statistics64`, its swap
space with `vm.swapusage`, and the footprint and resident memory of the
process with `task_info`), `mem::windows` (regions, large pages; the
memory of the system with `GlobalMemoryStatusEx` and `GetPerformanceInfo`,
and the working set and committed memory of the process with
`GetProcessMemoryInfo`),
`mem::unix` (access patterns, mapping over whatever an address holds),
`io::unix` (descriptor duplication and replacement, `ioctl`, also for the
requests that make a descriptor, and the data and holes of sparse files),
`io::unix::pty` (opening a master and slave, packet mode, controlling
terminals, `login_tty` and `forkpty`),
`io::unix::termios` (terminal settings, line editing, raw mode, input
and output speeds in baud, flow control, draining and flushing queues,
serial breaks, foreground process groups, session IDs and window size),
`io::linux` (io_uring: the ring and its two
queues, also with a kernel thread that submits, with entries of twice the
size, with completions of mixed sizes, without the array of indexes,
started disabled and restricted, and resized; typed entries for reads,
writes, also vectored into registered buffers, sockets and messages,
binding and listening, zero-copy sends, timeouts and their updates,
cancelling one or many, polling and its updates, epoll, files and names,
`openat2`, lengths, ranges written out and extended attributes, pipes,
`splice`, futexes, one or several, waiting for a child, messages to
another ring and driver commands, with the multishot forms of accepting,
receiving, receiving messages (and a checked reader of what the kernel
puts in their buffers), polling and timing out; direct descriptors, made
by accepting, opening, creating a socket or a pipe, and given a number;
groups of buffers the kernel picks from, provided by entries or in a ring
that owns them, received into a bundle at a time or used in pieces, and a
ring of buffers the program fills and the kernel sends from, one or a
bundle at a time; the raw entry for the rest; registered buffers, cloned
from another ring, files, tables of files that are updated and the range
allocated from, event descriptors, personalities, busy polling by the
devices the kernel tracks or by those named (`net::linux::napi_id`), the
clock of waits and a region the waits read their arguments from,
cancelling in the calling thread, the workers and the ring's own
descriptor),
`io::windows` (handles and pipes
opened for overlapped operation, files opened without the system's cache,
named pipes and their servers, with an access list from its text or
built from typed entries with an owner, a group and inheritance, and a server that acts as its client; a
completion port and what a handle tells it; an operation that owns the
memory the system writes to, or is given memory the caller keeps: reads
and writes, into one buffer or into pages, receives and sends with one
buffer or several and with addresses, datagrams with their control data
(read, and built for sends), accepting and connecting, sending a file on
a socket with what comes before and after it, and sequences of buffers
and parts of files (`TransmitPackets`), with their flags and a socket
handed back for reuse, waiting for the client of a pipe, and for changes
in a directory, in plain, extended or full records; an operation on
memory the caller pins, with room of its own for what the system needs
besides, which does not allocate; and registered I/O, `RIO`, on a socket
that owns its queues and its registered slots, or on a group of sockets
that share a completion queue and pools of slots), `io::macos` (POSIX
asynchronous I/O for files: an operation that owns the memory of a read, a
write or a flush, or is given memory the caller keeps, several started
with one call, waiting for one of several, being told by a signal that a
poller waits for, cancelling, and the limits of the system; and a control
block in memory the caller pins, which allocates nothing, alone or several
started with one call),
`fs::unix` (owners, FIFOs and every other special file, devices among
them, permission checks for the real user, extended attributes; the
system's own open flags and `O_NONBLOCK`, times set to the time of the
call or on a symbolic link itself, and the files a filesystem counts;
the owner, FIFOs, special files and checks under a directory too; the
current directory set to a directory handle, `fchdir`, which Windows, whose
current directory is a path, cannot do without looking the handle's path
up again), `fs::windows` (file
attributes, the right to execute a file that is opened),
`fs::linux` (mounting by type, bind mounts, remounting, propagation, moving
and unmounting, `pivot_root`, `chroot`; and the same on handles: a
filesystem configured in steps and mounted nowhere, a tree opened or
copied, attached and moved, the settings of a whole tree changed at once,
and mounts that map the owners of files; what is mounted, by the calls
that list mounts and describe one, in the caller's mount namespace or
another, and being told when mounts are attached and detached; handles of
a path alone, `O_PATH`, a
symbolic link's own among them, read and linked through the handle, and
their permissions and times changed by the portable calls, and files created
without a name, `O_TMPFILE`, named once complete or never; being told what
happens to files, by `inotify` and by `fanotify`, with marks of files,
mounts and filesystems, events with open handles or with file handles,
and permission events answered, with a record of the audit subsystem and
the rule of the answer or without; file handles, asked for and opened;
extended attributes of a path under a directory handle, a link's own
among them, `getxattrat` and its kin, Linux 6.13),
`net::unix`
(socket pairs, handle passing, peer credentials, any option by its
numbers), `net::linux`,
`net::windows` (Windows' own `SO_REUSEADDR`, and the control data a
datagram is received with: packet information, also with the scope,
type of service, ECN, the time to live or hop limit, ICMP errors),
`event::unix` (polling any handle), `event::macos` (being told what
happens to a file or a directory, kqueue's `EVFILT_VNODE`),
`event::windows` (waiting for any waitable handle),
`sync::windows` (named counting semaphores shared between processes),
`time::linux` (POSIX timers that signal the
process or one of its threads), `thread::linux` (affinity, the nice value of a
thread, its I/O priority, and that of a process group or of a user's
threads, and `spawn_raw`: a thread made with `clone` on a stack with a
guard page, joined or detached, for code that needs no runtime; where the
stack is, for those threads and the first one),
`thread::macos` and `thread::windows` (creating threads, from a closure or
from a function and a number without allocating, with a name and a stack
size, joined or detached; where the stack is; a quality of service class,
the background state of the thread and the disk I/O policy of the thread
or of the process on macOS; a
priority, affinity, the background mode and the I/O priority of the thread
on Windows, where `fs::windows` has the I/O priority hint of a file
handle), `process::unix` (signals, groups and sessions,
limits of the process and of a child, the nice value of a process, of a
process group or of the processes of a user, the user, groups and file creation
mask of a child, `fork`), `process::unix::accounts` (the user and the groups
of the process, user and group records,
membership and local file cursors), `process::macos` (the background state
of a process), `process::unix::signals` (thread masks,
pending signals, synchronous waits, timed waits on Linux and fullrust,
delivery and handlers), `process::linux` (namespaces, the maps of a
user namespace and the clock offsets of a time namespace, process
descriptors, the identifiers of namespaces,
starting a child in new
namespaces or
in a cgroup, `prctl` attributes, a signal for the child whose parent goes
away; capabilities: the sets of a thread, the bounding and ambient sets,
the secure bits, what a child keeps of them, and those of a program
file; `seccomp`: filters and
strict mode for a thread, a filter for a child, a writer of allow and
deny lists, and a supervisor that answers the calls a filter hands it,
for a thread or for a child; Landlock: rulesets for files, ports and
scopes, for a thread, every thread of the process or a child;
`ptrace`: a child traced from its start, a thread taken while it runs, its
stops, registers (the floating-point ones as structures of each
architecture, and those whose length the processor decides, `xsave`'s
with the tiles of AMX, SVE's with the array of SME and `ZT0`, and
RISC-V's vectors, named where the processor put them), memory
and system calls, which the tracer may change,
hardware breakpoints and watchpoints, the filters of the tracee, and the
calls a filter hands to a tracer; a wait that
reports stops, for one child or any; the memory and the handles of
another process; the user and groups of the calling thread; `uname`),
`process::windows` (console groups and events, job objects: limits
on memory, processor time and the number of processes, accounting,
terminating a whole tree, also when the parent ends; the privileges of
the process's access token: looking one up, whether it is held, enabling
and disabling it; the priority class of the process and of one there is
a handle to, and background mode).

## Left out, and why

What follows was looked at and is not in the crate: each entry says why,
and what a program does instead. Most are a difference between the systems
that no portable form can hide, a rule of this document, or hardware there
was none of to test against.

- **A portable interface for completion-based I/O.** Each system's own is
  there: io_uring in `io::linux`, overlapped I/O and completion ports in
  `io::windows`, POSIX asynchronous I/O in `io::macos`. Nothing portable is
  made of them, and the question was asked twice.

  The wide one, "submit any operation on any handle with a token, wait for
  completions", has no operand the three share. macOS takes what has
  positions and refuses pipes and sockets. Windows completes on handles
  made for it, and only those: a handle is overlapped from its creation and
  belongs to one port for its whole life, and the handles `fs::open` and
  `io::pipe` return are refused by a port. And a send on a stream completes
  on Windows when everything was taken, on Linux with what fitted.

  The narrow one is what all three do have: reading and writing a file at
  an offset, and flushing it, on a handle opened for the purpose, each
  submitted with a token and collected with a timeout. The outcomes can be
  made the same (the end of a file is a count of zero on Linux and macOS
  and an error on Windows, which a backend translates; a cancelled
  operation is `Canceled` on all three). What cannot is what "submitted"
  means. All of this was measured, on the CI runners and under
  `scripts/check.sh`, except where it says otherwise:
  - **Linux has io_uring only where it is allowed.** Docker's default
    system call filter answers `EPERM`, as does
    `kernel.io_uring_disabled` by the kernel's documentation; qemu-user
    answers `ENOSYS`. A portable function may not fail for want of a
    feature, so something would have to stand behind it there, and nothing
    that does completes later. The kernel's older interface (`io_setup`,
    `io_submit`) passes Docker's filter and is missing from qemu-user
    (`ENOSYS`), and it does a buffered operation inside the call that
    submits it: `io_submit` of a read of an empty pipe returned when the
    pipe was written to, 300 ms later, and that of a file with the read
    done. (It is documented to run in the background for files opened
    with `O_DIRECT`, which wants aligned buffers and offsets and which not
    every file system has; that was not tried.) What is left is to do the
    operation in the caller, when it submits or when it waits: then nothing
    proceeds between the two, and the timeout of a wait cannot bound a
    read, which takes as long as the storage takes. A program could not
    tell which of the two it has: its reads would run in the kernel on one
    machine and block it in a container on the same machine.
  - **Windows does the work in the call that starts it.** On a file opened
    for overlapped operation as `fs::open` opens files, a write of 256 MB
    took 0.7 to 1 s *to start*, and was complete when the start returned;
    so with a write that extends the file and one that does not, with a
    read (66 ms) of what the cache held, on x86_64 and on aarch64. A read
    of what the cache does not hold is pending, and nothing tells a
    program which it will be. Without the cache
    (`FILE_FLAG_NO_BUFFERING`, `io::windows::open_unbuffered`) reads and
    writes do complete later (32 MiB: 0.3 to 6 ms to start, 5 to 528 ms
    to complete), but a write that extends the file is done in the call
    all the same (all of its 7.6 to 119 ms), and the offsets, the lengths and the
    addresses of the memory must be multiples of a sector, which is
    `O_DIRECT` and its alignment again: not a rule a portable function
    could hide. And flushing has no overlapped form: `FlushFileBuffers`
    waits.
  - **macOS runs them in the background, sixteen at a time.** A process
    has 16 operations (`kern.aioprocmax`), everything in it that uses
    asynchronous I/O together and counting those that are over and were
    not collected, and the system 90 (`kern.aiomax`): one more is refused,
    where a ring takes thousands. Up to macOS 15 the refusal is `EAGAIN`
    whatever its cause, a closed handle included, so that "try again
    later" and "never" look the same; and four threads run the operations
    of every process of the machine. Nothing queues completions (`kevent`
    refuses `EVFILT_AIO`): a wait names the operations it waits for. And
    flushing wants a handle open for writing, and is `fsync` (by the
    kernel's sources) where `fs::sync_all` is `F_FULLFSYNC`.

  One call would thus block for the length of the operation on Windows,
  return at once on macOS for sixteen operations and be refused for the
  seventeenth, and do one or the other on Linux as the container has it.
  That difference is the only thing such an interface is for.

  What the three have in common is waiting until a socket is ready and
  then doing the operation, which is `event::Poller`. A program that wants
  completions takes the extension of its system, and falls back on the
  poller where io_uring is refused.
- **libdispatch's I/O on macOS** (`dispatch_io`, `dispatch_read`,
  `dispatch_write`): looked at, and left out. What the system declares of
  it takes blocks. Variants that take a function and a context are in
  `libSystem` too (`dispatch_read_f`, `dispatch_io_read_f` and the others:
  found on macOS 15 and 26) and are private to libdispatch (its sources
  declare them in a private header; that the SDK has none for them was
  not checked on the runners): nothing to build on. A block can be made without a
  compiler that knows them (one made by hand in a test was called by
  `dispatch_read`, with its data), so the public functions could be
  called. What cannot be had is the shape of the rest of this crate: the
  outcome goes to code that libdispatch runs on a thread of its pool, as
  an object of the library's to copy out of and release. The program's
  code would run there, which no module of oscall does to it, or oscall
  would keep a queue of outcomes and something for a poller to wait on:
  state of the process and threads behind a call. What libdispatch does
  on those threads is `read` and `pread`, which a program with threads
  does with `io`; what the kernel does itself is `io::macos`.
- **More of io_uring.** What `io::linux` leaves to `Sqe::from_raw`, or
  out:
  - *Receiving without a copy* (`IORING_OP_RECV_ZC`, Linux 6.15): the
    kernel puts the data in memory shared with the program, straight
    from a queue of a network card that splits headers from data, which
    an administrator gives the ring (`IORING_REGISTER_ZCRX_IFQ`,
    `CAP_NET_ADMIN`). Neither the loopback interface nor any card at hand
    does that: nothing to test it against.
  - *Bundles and buffers in pieces are counted, not told.* A completion
    of a bundle names its first buffer and the count of bytes:
    `BufRing::take_bundle` finds the others in the order it put them in
    the ring, and takes each but the last to be full, which is how the
    kernel fills them (`net.c` of Linux 6.18, which no longer goes on
    after a buffer it mapped short; on an older kernel the count can be
    smaller than what was used, which leaves buffers unaccounted for, never
    one the kernel writes). A completion of an `IncBufRing` does not say
    where its piece starts: it is counted from the pieces before, which
    holds for one entry at a time, of length 0, whose completions are taken
    in order (a worker of the kernel commits the length it was asked for,
    not the one it read): that is the `unsafe` contract of
    `IncBufRing::take`. Sending from a `SendBufRing` is counted the same
    way and has the same contract: the kernel takes off the ring all the
    buffers it picks for a send when it picks them, and says the bytes it
    sent; those it picked and did not send (a send that failed or ended
    short) are the program's again with the next completion, which names
    a buffer after them, or with `SendBufRing::reclaim`, which asks the
    kernel where its head is. With two entries sending from one group,
    the buffers before the one a completion names could be another's.
  - *What a registered ring descriptor cannot be made*: safe against use
    from another thread. The registration belongs to the thread, a `Ring`
    can be sent, and nothing in a process without thread-local storage
    tells one thread from another short of a system call, which is what
    the registration is there to save. `register_ring_fd` says so, and
    another thread gets an error (measured: `EINVAL`), unless it has
    registered a ring of its own at the same index.
  - *Options of the ring* that change who owns the memory: `NO_MMAP`,
    whose point is `REGISTERED_FD_ONLY`, a ring with no descriptor, which
    every part of `io::linux` that names the ring by its handle would lose
    (`AsHandle`, `msg_ring`, `Setup::attach_wq`, the drop of a `BufRing`);
    `IOPOLL`, which wants a block device with polled queues (none at hand,
    and opening one wants root); submission entries of mixed sizes
    (`SQE_MIXED`), which came after Linux 6.18, the kernel at hand.
    `NO_SQARRAY` is there (`Setup::no_sqarray`), and resizing
    (`Ring::resize`) for a ring that has it and defers its work: the
    kernel does not say where the array of indexes of resized queues is,
    nor fill it. Entries of twice the size are there too (`Setup::sqe128`,
    `Setup::cqe32`): the ring learns the sizes when it is made and indexes
    by them, `push_wide` and `pop_wide` carry the other halves, and the
    ordinary calls work on such a ring. A second ring type, or a constant
    parameter, would have doubled the interface for the sake of one
    operation (`uring_cmd`). What could be executed of it: every
    combination of the two sizes with no-operations, the second half of a
    completion with the kernel's `IORING_NOP_CQE32` (Linux 6.18), and the
    commands of sockets, which fit an ordinary entry. No device at hand
    takes a command of 80 bytes (NVMe, ublk): that the second half of an
    *entry* reaches a driver is by the kernel's sources only. Completions
    of mixed sizes (`Setup::cqe_mixed`, Linux 6.18) go through the same
    `pop_wide`, which reads the size of each from its flags.
  - *Regions of memory* (`IORING_REGISTER_MEM_REGION`, Linux 6.13): the
    one use there is of them, arguments of a wait read from memory
    registered with a ring that started disabled, is
    `Ring::register_wait_region`, with a page of the program's own that
    the kernel pins, which needs no offset to map (the offset of a region
    the kernel allocates is not in its interface). A region for other
    uses, or of more than the one argument `wait` writes, has no use yet.
  - *A setup option the kernel lacks is `InvalidInput`*, not
    `Unsupported`: there is no ring to ask yet. For everything else the
    ring asks once, when it is made (`IORING_REGISTER_PROBE`), and
    `Ring::push` refuses an operation the kernel does not have before it
    is queued; a registration the kernel answers `EINVAL` to is
    `Unsupported` when an operation (or, for Linux 6.12, a feature) of
    the same release is missing too. What neither covers is a *flag* of an
    operation the kernel has (the multishot forms, cancelling by handle,
    bundles, updating a link timeout): `InvalidInput` in the completion, as
    the kernel says.
- **More of overlapped I/O.** What `io::windows` leaves out:
  - *Registered I/O.* `rio::RegisteredSocket` (one socket) and
    `rio::Group` (several sockets on one completion queue, pools of
    slots, the forms with addresses, several parts to a request, deferred
    requests and those that do not notify, completions to a port,
    resizing) register memory of their own, or memory the program brings
    (large pages, a mapping: `RegisteredSocket::with_memory`,
    `Group::register_memory`). Microsoft's documentation makes undefined
    a buffer deregistered or freed under a request, so those are
    `unsafe`, as the kept forms are: the program answers for the memory
    until it is given back, and the object that has it waits for its
    requests when dropped, for as long as it takes, rather than leak
    what is not its own. Not there: one slot lent to several sends at once (the system
    only reads it; a group lends a slot to one request at a time, which
    is simpler to track); a group used by several threads at once
    (Microsoft's documentation has one thread on a queue at a time:
    `&mut self`); and a receive queue and a send queue that are not the
    same completion queue. The rule that the completion queue has room
    for every request of every socket is the group's, from the
    documentation of `RIOCreateRequestQueue`; nothing was measured of
    several parts to a request, which the documentation has at one on
    Windows 8 and does not say beyond.
  - *Control data on a send* is built (`ControlBuilder`: packet
    information, `IP_TOS`, `IPV6_TCLASS`, `IP_ECN`, `IPV6_ECN`, or any
    message), and the options of a receive are set, with typed readers
    of their messages: packet information, the type of service, ECN, the
    time to live or hop limit (`set_recv_hop_limit`, `IP_RECVTTL` and
    `IPV6_HOPLIMIT`), packet information with the scope
    (`set_packet_info_ex`, `IP_PKTINFO_EX`) and ICMP errors
    (`set_recv_errors`, `IP_RECVERR`). The last two are in the SDK's
    headers and not in Microsoft's documentation of the options, so the
    type of their messages is taken to be the name of the option until a
    run on CI says otherwise. Left with `raw` and `ControlMessage::data`:
    the options Windows has besides (`IP_RECVIF`,
    `IP_ORIGINAL_ARRIVAL_IF`, the redirect records of WFP, the
    coalescing of UDP), which no one has asked for, and a hop limit on a
    send, which Microsoft's documentation does not have among the
    messages of `WSASendMsg`. Which messages a send is allowed is the
    system's to say; the tests report what it took.
  - *`TF_REUSE_SOCKET` on memory the caller keeps, for an `Operation`*:
    a kept send (`send_file_kept`, `send_packets_kept`) and then
    `disconnect_for_reuse` do it in two operations; one form for each
    combination was not worth its names. A `PinnedOperation` has
    `send_packets_and_reuse`. The size of each send of `TransmitFile`
    and `TransmitPackets` is left to the system, and so is data sent
    with `ConnectEx` or received with `AcceptEx`.
  - *Scattered reads and gathered writes* (`ReadFileScatter`,
    `WriteFileGather`) are there on an `Operation`, which keeps the
    array of pages in its allocation, and on a `PinnedOperation`, which
    keeps it in its room (`ScatterRoom`).
  - *Access lists* built from typed entries have an owner and a group
    (`SecurityDescriptor::from_parts`) and the inheritance of each entry
    (`AccessEntry::inheritance`), and the descriptor goes to a call
    oscall does not make (`as_raw`: a directory created with it). Not
    built: the system list (auditing, labels of integrity, which want
    `SeSecurityPrivilege` or concern the integrity of processes) and the
    entries with conditions or of objects (`XA`, `OA`...), whose
    conditions are a language of their own to encode: SDDL has them
    (`SecurityDescriptor::from_sddl`). A list is always protected from
    its parent's entries, as one for a new object wants.
- **More of name resolution.** `net::resolve` asks the system's resolver
  on macOS and Windows, and on Linux, where the kernel has none and the C
  library's is out of reach, a resolver of oscall's own, which follows
  the `hosts` line of `/etc/nsswitch.conf` (`files`, `dns`, `myhostname`
  with `_gateway` and `_outbound`, and `resolve`, which is
  `systemd-resolved` over varlink) and sorts by RFC 6724 (`dns::sort`,
  with `/etc/gai.conf` and the state of the addresses the kernel gives).
  `net::dns` has records of every type, EDNS, the options of
  `resolv.conf` with `sortlist`, `LOCALDOMAIN` and `RES_OPTIONS`, a
  `Query` that does not block, IDNA as UTS #46 has it (`to_ascii`,
  `to_unicode`) and a `Cache` the program keeps; `net::service_port`
  and `net::service_name` give services by name. Not there:
  - *DNSSEC validation, and DNS over TLS or HTTPS*: they need the
    cryptography of signatures and TLS, which a crate without
    dependencies (rule 1) would have to carry itself, and that is not
    this crate's business. The `AD` bit a server sets is passed on with
    `trust-ad`, and that is all.
  - *The other sources of `nsswitch.conf`* (`mdns4_minimal`, `mymachines`,
    `ldap`, `wins`...) are taken as not installed: each is a protocol or
    a service of its own. `systemd-resolved` is not asked over D-Bus:
    varlink is its interface for name lookups (what `nss-resolve` itself
    uses), it answers the same, and D-Bus would be a second protocol,
    with its own authentication and message format, for nothing more.
  - *Of RFC 6724*, on macOS and Windows, rules 3, 4 and 7 (deprecated
    addresses, home addresses, native transport) and the policy of the
    system: their resolvers apply them to what they return, and
    `dns::sort` there would need `SIOCGIFAFLAG_IN6` and
    `GetAdaptersAddresses` for what only a program sorting the answers
    of its own `dns::Config` would see. On Linux the kernel tells
    (netlink) and `/etc/gai.conf` is read; a tunnel run by a program
    (a `tun` device: Teredo, VPNs) is not known as one.
  - *Of `resolv.conf`*: options other than `ndots`, `timeout`,
    `attempts`, `rotate` (a server drawn at random: the C libraries'
    turn kept between calls would be global state), `edns0`,
    `single-request(-reopen)`, `use-vc`, `no-aaaa`, `trust-ad` and
    `no-tld-query` (`inet6` has gone from glibc, `no-reload` means
    nothing to a resolver that reads the file at every call).
    `sortlist`, `LOCALDOMAIN` and `RES_OPTIONS` are read; the variables
    from the environment the process was started with, which on Linux
    is all there is to read.
  - *Of IDNA*: `to_ascii` and `to_unicode` are the ToASCII and
    ToUnicode of UTS #46 (Unicode 16.0, nontransitional), with its
    mapping, NFC, and the IDNA2008 checks on hyphens, leading marks,
    joiners (CONTEXTJ) and the bidirectional rule of RFC 5893; Unicode's
    conformance tests pass. The tables are generated from the Unicode
    Character Database by `scripts/gen-idna.py` (169 KB of source, some
    68 KB in a binary that uses them). Left out: the CONTEXTO rules,
    which UTS #46 does not ask for, and the deprecated transitional
    processing. `net::resolve` still takes ASCII only, as the systems
    differ.
  - *A cache inside `net::resolve`*: there would be state kept between
    calls, which the crate has none of; `dns::Cache` is the program's.
  - *A lookup that does not block through the system resolvers of macOS
    and Windows*: their asynchronous forms (`GetAddrInfoExW`,
    `getaddrinfo_async_start`) share no shape. A `dns::Query` does not
    block on any system.
  - *Services by name* are there (`net::service_port`,
    `net::service_name`), from the `services` file of each system read
    by oscall: `getservbyname` returns a structure the C library or
    Winsock keeps for the thread or the process, and compares names in
    its own way. Not followed: Winsock's `DataBasePath` in the registry,
    and the sources of `services` in `nsswitch.conf` other than `files`.
- **Where the stack of a thread is, on Linux, for a thread oscall did not
  make.** `thread::linux::stack_bounds` answers for the threads of
  `spawn_raw`, whose stacks oscall records, and for the first thread, from
  its `[stack]` mapping and `RLIMIT_STACK`. The kernel keeps nothing for
  the others: the C library or the runtime that made the thread knows
  (`pthread_getattr_np`), and oscall calls neither. `mem::linux::query`
  on the address of a local variable gives the mapping the stack is in,
  which is not the stack when the kernel has merged it with a neighbour.
- **A portable priority for a thread or a process.** A nice value (Linux,
  per thread there), a quality of service class (macOS) and a priority
  within a priority class (Windows) are three scales with no meaning in
  common: each is in its extension. So are those of a process: a nice
  value on Linux and macOS (`process::unix::nice`, which on Linux is
  still one thread's, or that of every thread of a group or of a user),
  a priority class on Windows (`process::windows::priority_class`), and
  the two states for work nobody waits for, which throttle different
  things (`process::macos::set_background`,
  `process::windows::set_background_mode`).
- **A portable I/O priority.** Linux has a class and a level per thread,
  which only some I/O schedulers look at (`ioprio_set`); macOS a policy
  per thread or per process, which says whose requests are delayed behind
  whose (`setiopolicy_np`); Windows a hint per thread and per file handle,
  and a background mode that lowers the memory priority with it. Neither
  the scales nor what they are attached to match, and "low" would promise
  something else on each: `thread::linux::set_io_priority`,
  `thread::macos::set_io_policy`, `thread::windows::set_io_priority` and
  `set_background`, `fs::windows::set_io_priority_hint`.
- **Mapping over an arbitrary mapping, portably** (`MAP_FIXED` proper):
  Windows replaces nothing but a placeholder, and a mapping cannot be
  turned back into one. It is `mem::unix::MapOptionsExt::replace_at` on
  Linux and macOS; `MapOptions::in_placeholder`, which replaces part of a
  placeholder, is what every system can do. (Hints are portable:
  `MapOptions::hint` is a preference on all three, which Windows, having
  none, honours by asking for the address and then for none.)
- **A portable `mem::query`.** Each system now says what is mapped at an
  address (`mem::linux::query`, `mem::macos::query`,
  `mem::windows::query`), and nothing portable is made of the three,
  because what they answer about is not the same thing:
  - *What a region is.* Windows answers for the pages from the one asked
    about to the end of those that are like it *within one allocation*:
    two mappings side by side are two answers, and the start of the
    answer is the address asked, not the start of anything. Linux and
    macOS answer with an entry of the kernel's map, which starts before
    the address, and which the kernel merges with its neighbours when it
    can and splits when a part of it changes: two mappings side by side
    are one region or two as the kernel had it, and one mapping is
    several once part of it is protected. The base and the length of the
    same memory differ on the three; only "is this page mapped, and how
    may it be accessed" could be the same.
  - *What a page is.* Windows tells reserved from committed from free,
    and a placeholder is reserved; on Linux and macOS a reservation is a
    mapping without access, which nothing tells from memory that was
    protected so. Windows reports a page that is copied when written as
    writable and a guard page as what it becomes; macOS has two
    protections, the current one and the most it can be given.
  - *What it costs, and whether it can be asked at all.* One call on
    Windows and macOS. Linux has no call: the question is put to
    `/proc/self/maps`, by an `ioctl` since Linux 6.11 (open, ask, close)
    and before that, as under qemu-user, by reading the file until the
    address is passed, which takes the longer the more mappings the
    process has. And `/proc` may not be mounted (the
    first process of a machine, a `chroot`), or may be refused to a
    process that is not dumpable: a portable function may not fail for
    want of that.

  A program that asks is one that knows which system it is on.
- **A child that ends with its parent, on macOS.** Linux has the parent
  death signal and Windows a job that is closed with its last handle; macOS
  has nothing the parent can set on a child, which has to watch for its
  parent itself. There is therefore no portable form either.
- **Containing a child's resources portably.** Limits are `RLIMIT_*` values
  on Linux and macOS and job limits on Windows, which do not count the
  same things; a tree of processes is only held together by a Windows job
  (and by Linux cgroups).
- **What is left of a container on Linux.** `process::linux` and
  `fs::linux` have the namespaces, the cgroup of a child, capabilities,
  system call filters with their supervisors and their tracers, Landlock,
  `ptrace`, and mounts, by paths and by handles, listed and described, in
  any mount namespace, and watched, with the files on them (`fanotify`,
  its permission events, and `inotify`), that a container is made of. Not
  there: anything that manages cgroups (they are files: `fs` reads and
  writes them); a tracer that follows every thread of a process (the
  requests are there, `ptrace` says how; which threads exist is the
  program's to keep, from the events it waits for, and a list kept by
  oscall would be one more thing to agree with them); and hardware
  breakpoints on RISC-V, whose kernel gives a tracer none. `raw::linux`
  makes those calls meanwhile.
- **Who holds a lock, and more of locking.** `fs::lock_range` and its
  kin are what the three systems share: a lock on a range of bytes that
  belongs to the open file, taken, tried and released by the range it was
  taken on. Left out: asking who is in the way (`F_OFD_GETLK` on Linux and
  macOS names a range and a kind and no holder, an open file having none
  to name; Windows has no such question); the record locks of POSIX
  (`F_SETLK`), which belong to the process, and which closing any handle
  of the file releases, whoever opened it; unlocking a part of a range,
  and converting a lock in place, which Windows does not do; a wait with
  a timeout, which macOS alone has (`F_OFD_SETLKWTIMEOUT`). A zero length
  is refused rather than given one of its two meanings (the rest of the
  file on Linux and macOS, no byte on Windows).
- **More of watching a directory.** `fs::Watcher` is what the three
  systems can all keep to: the entries of one directory, a change by the
  entry's name where the system tells it, and a `Rescan` (list the
  directory again) where it does not. Left out:
  - *Names on macOS, from the system.* `EVFILT_VNODE` on a directory
    says that its entries changed, not which, and nothing of what is
    written inside them, so `Watcher` tells a `Rescan` there. The names
    are made up by `fs::NamedWatcher`, chosen by the program, at the cost
    `Watcher` does not have: a listing kept on the heap (`alloc`), a
    listing of the whole directory behind every rescan, and names that are
    still not what Linux and Windows say (a rename is a removal and a
    creation; a file replaced under the same name is told only where the
    listing has file identifiers; one created and removed between two
    listings is not told). FSEvents, which names paths, is a framework
    (CoreServices) with a run loop or a dispatch queue of its own, and
    changes reported late and in batches: the `libdispatch` reasoning
    above.
  - *A tree.* inotify watches one directory (a tree is a watch for each
    directory, and those created between a look and a watch are missed);
    Windows watches a tree in one call, and macOS's kqueue a descriptor at
    a time. `io::windows::Operation::watch` has the subtree, and
    `fs::linux::inotify` the watches.
  - *Waiting for it with the others.* On Linux and macOS the handle is
    readable when changes wait (`event::unix`); on Windows the watch is in
    the read, which does not return before the system is done with the
    caller's buffer, and nothing is pending between reads to wait for.
    Keeping a watch in flight would need memory of the watcher's own that
    does not move, which is a `Box` (`alloc`); a program that wants one on
    a completion port has `io::windows::Operation::watch`.
  - *Attributes, times, permissions*: `IN_ATTRIB` and
    `FILE_NOTIFY_CHANGE_ATTRIBUTES` and `NOTE_ATTRIB` are not told of the
    same things (the last of the directory alone), and are not asked for.
- **Extended attributes as a portable thing.** Linux and macOS have them
  (`fs::unix`), with names that mean different things; Windows has
  alternate data streams, which are files within a file, opened and read
  like files, and not values: nothing is made of them.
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
  all skip unnoticed. What came after Linux 5.10 is tested where the
  kernel has it and skipped, by name, where it is older; a kernel that
  should have a thing and refuses it is a failure. The privileged
  container and the virtual machines run these tests too: the first is
  where they execute for fullrust, the second for riscv64, riscv32 and
  arm on kernels of their own.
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
- **Where the rest of a container has run.** The mounts by handles need
  the capability to mount: as root of a user namespace on a developer
  machine, as root in the privileged container and in the virtual
  machines, and nowhere else (GitHub's runners deny it to the root of a
  user namespace, Docker's default filter to everyone, and qemu-user has
  none of the calls). A mount that maps identifiers to those of other
  users, a file capability with a root that is someone else's, and a
  program that gets capabilities from its file, take the root of the
  system: the privileged container and the virtual machines. The clocks
  of a time namespace are moved wherever a child can be created in one,
  GitHub's runners included (not on the 32-bit kernels of arm and riscv,
  which have none, nor under Docker's default filter, which has no
  `clone3`); the child that has to make its time namespace itself, for
  having a copy of its parent's memory, is refused that on GitHub's
  runners like any other use of a capability, and runs in the other
  places. The supervisor of a filter needs nothing but `seccomp`: it runs
  in every job that is not emulated, fullrust in a container included,
  and the listener of a child comes back by the same path in all of them,
  from a child that is the first process of a namespace too.
- **Where tracing, Landlock and the listing of mounts have run.** None
  of them needs privilege, and none exists under qemu-user, where their
  tests say so and skip.
  - `ptrace`, with the registers of the architecture checked against
    what the kernel says of a system call: x86_64 and i686 natively and
    under Docker's default filter, which lets it through, aarch64
    natively on the arm64 runners, arm natively there in the privileged
    container and on its own kernel in a virtual machine, riscv64 and
    riscv32 in theirs. A single step is taken on the x86_64 and aarch64
    kernels, by their 32-bit programs too, and refused by the kernels
    of the three virtual machines. The floating-point registers, a
    hardware watchpoint and a system call changed by
    `PTRACE_SET_SYSCALL_INFO` (6.16) are tested in the same places: the
    watchpoint by the debug registers on x86_64 and i686 and by the
    register sets on aarch64; the requests of 32-bit ARM are built and
    not tested, and RISC-V has no watchpoint to set. The filters of a
    tracee are shown only to root with no filter of its own: the
    privileged container and the virtual machines. `tests/process_linux_trace.rs`
    has no harness: a tracer and its tracee are threads, the first of
    their processes here.
  - The memory of another process in the same places; its handles
    (`pidfd_getfd`) where no container's filter stands in the way: the
    runners themselves, the privileged container, the virtual machines.
  - Landlock wherever the kernel runs it, Docker's default filter
    included: files, ports and signals are refused to a helper process
    that restricted itself, and to a child restricted by its command.
    The kernels of the virtual machines are built with it. Every thread
    restricted at once where the kernel is Linux 7.0 or later (Landlock
    version 8), and refused, as the kernel does, before.
  - `statmount` and `listmount` on what is mounted where the tests run
    (Linux 6.8), compared with `/proc/self/mountinfo`, and on mounts
    made for the purpose wherever the mounts by handles run; in the
    mount namespace of a child, by its identifier (6.11) and by a handle
    (6.18), wherever a child can be made in one; mounts watched by
    `fanotify` (6.15) and by `/proc/self/mountinfo` where the mounts by
    handles run;
    `open_tree_attr` there too, on a kernel that has it (6.15), as
    those of the runners, of the developer machine and of the virtual
    machines are.
  - What is mapped (`mem::linux`) on every Linux target, qemu-user
    included, where the file is read as text for want of the `ioctl`;
    the `ioctl` on the kernels that have it (6.11), the 32-bit ones of
    the virtual machines among them. A unit test asks both ways and
    compares.
- **Name resolution never leaves the machine**: the DNS client is tested
  against a name server the test runs on a loopback address (UDP and TCP,
  answers that are cut, noise, silence, failures, several servers), on
  every target that has sockets; the reader of messages is given malformed
  and random ones in unit tests; and the system's resolver is asked for
  `localhost` and for addresses only.
- **Where `thread::linux::spawn_raw` has run**, which is assembly per
  architecture: x86_64 and i686 natively, aarch64, arm and riscv64 under
  qemu-user and natively where CI has the processor, the four fullrust
  targets, and riscv32 in `tests/freestanding`, a program with no runtime
  at all. Where its stack is, and where the first thread's is, in the
  same jobs (the emulator writes the `/proc/self/maps` of its guest
  itself: where it names no `[stack]`, the test of the first thread says
  it skipped).
- The MSRV (1.95) is checked on every push.
