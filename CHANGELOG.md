# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.2](https://github.com/KarpelesLab/oscall/compare/v0.1.1...v0.1.2) - 2026-12-06

### Other

- net tests: a timeout reads back in ticks of the clock of Linux
- permissions, times and fchdir on handles of a path, O_TMPFILE | O_EXCL
- permissions and times of a handle of a path on Linux, and unix::fchdir
- :linux: a file without a name that can never be given one (O_TMPFILE | O_EXCL)
- :linux tests: a name with `..` is a name in the parent, for link_handle too
- open_beneath, an open that cannot leave its directory
- `..` is the parent in the paths of the `_at` functions
- handles of a path and unnamed files in fs::linux
- :linux: handles of a path alone, and files without a name
- fs::unix under a directory, and why not extended attributes there
- owners, FIFOs and access checks under a directory
- io tests: an unbuffered write that extends the file may be done in the call

## [0.1.1](https://github.com/KarpelesLab/oscall/compare/v0.1.0...v0.1.1) - 2026-12-01

### Other

- sync tests: a wake-up may cross a wait with nothing left to wait for
- process tests: the hidden variables of Windows are not compared
- a detached raw thread tells the kernel to clear nothing
- a wait for a named pipe keeps its timeout; three tests that assumed a timing
- more of asynchronous I/O on macOS and Windows; large pages, privileges and the right to execute on Windows
- process, thread, net: arguments and environment, threads per system, name resolution
- the rest of io_uring, and where each part of it ran
- a single step is the kernel's to take, whatever the program
- mounts listed, Landlock, ptrace, and what is mapped
- what qemu-user does with the mount calls, and with a wait
- POSIX asynchronous I/O on macOS, and why nothing portable is made of it
- mounts by handles, supervised filters, file capabilities, clock offsets
- process tests: the ambient capability test says so when its helper cannot run
- a privileged container and virtual machines for what CI could not run
- mounts, capabilities, seccomp, and the identity of a thread
- ErrorKind::Canceled comes after Other
- process tests: a process's own peak memory may read 0 on Linux too
- completion-based I/O, per system: io_uring and overlapped I/O
- on macOS the first group given to a child was lost; tests for what was not tested
- the signal tests wait for their signals to have come before the default action returns

## [0.1.0](https://github.com/KarpelesLab/oscall/compare/v0.0.2...v0.1.0) - 2026-12-01

The first release with every module implemented on every backend (Linux and
fullrust, macOS, Windows, WASI).

### Added

- `process::unix::CommandExt`: resource limits, identity, umask, process
  group and session for a child; `process::windows::CommandExt`: a new
  process group
- `process::windows::Job`: job objects, and creating a child in one
- `process::unix::fork`

## [0.0.2](https://github.com/KarpelesLab/oscall/compare/v0.0.1...v0.0.2) - 2026-12-01

### Other

- :linux: namespaces, user maps, pidfds, cgroups, prctl
- Cargo.lock is not committed
- Stdio is non-exhaustive

## [0.0.1](https://github.com/KarpelesLab/oscall/compare/v0.0.0...v0.0.1) - 2026-11-30

### Other

- event tests: the port that refuses connections is held for as long as the test lasts
- net tests: hold the port a connection must be refused on
- a child's peak memory may read 0 on Linux; what dropping a Signals means for a signal on its way
- the handle of a Signals is not left readable with nothing to take
- shared memory, regions, and what Linux and macOS add
- the console test takes every event it sends before the subscription ends
- executable memory everywhere, and the instruction cache
- timers, signals and child processes as sources of a poller
- riscv32 Linux runs: linted, a libc-free program, and the whole test-suite under qemu
- clocks are read through the vDSO on Linux
- a mapping at a chosen address, or inside a placeholder
- the layer oscall is built on, public
- how a change lands
- a program that was just written may be busy, and the test that runs one tries again
- the signal handler never outlives its subscription for good, and macOS never ignores in place of a handler
- a batch file is refused however its name is spelled
- Describe what exists in the README and the plan
- recognise qemu-user started by binfmt_misc in the signal tests
- what binding to an interface that does not exist does, and that Windows cannot tell the one it bound
- a timeout too long to count is not one that has passed
- Build with fullrust without its ecosystem patches
- resource usage of the process and of a child, and resource limits
- macOS keeps the signal handler where a signal was ignored
- refuse batch files and nameless environment entries; a child collected by other code is finished
- Signals, to receive signals and console control events
- overlapped handles on Windows, newer functions on macOS
- the documented calls where macOS has them
- sync, time: a timeout no system counts is a wait that lasts
- set_name cannot pass an unterminated name, on macOS
- a Timestamp whose nanoseconds are out of range is not computed with
- io, fs: never return while an operation is pending, on Windows
- listing the interfaces and their addresses
- keep-alive times, binding to an interface, SOCK_SEQPACKET and the options one system has
- :unix: passing handles between processes, and who the peer is
- vectored send and receive, and whether a datagram was cut
- find_program, process groups and sessions, exists and kill by identifier
- refuse big-endian targets
- the same registration contract on every system
- Add event: stateless poll and a Poller on every backend
- stop on a lint failure in the default mode
- a writer that does not wait cannot starve a reader that does, on Windows
- say what copy does to a file that exists, and less about WASI hosts
- let runs on master finish instead of cancelling them on the next push
- long paths on Windows
- set_nonblocking, for pipes
- copy, space, allocate, and owners, FIFOs and more metadata on Unix
- directory-relative operations (open_at, metadata_at, rename_at...)
- refuse a handle that cannot be one; plain STARTUPINFOW without a handle list
- Add process: ids, exit, abort, spawning children, wait, kill, signals
- peer_addr of a socket whose connection failed is NotConnected on macOS
- make shutdown after the peer's close work on macOS
- name an unbound socket on Windows too, and echo in pieces in tests
- Add net: sockets, addresses and options on every backend
- skip doc-tests on the cross-compiled Linux targets
- report a name buffer that is too small as BufferTooSmall
- never report a timeout early on Windows
- Add thread: id, yield, parallelism, name, and affinity extensions
- Add sync: wait on an address and wake
- Add rand: fill buffers from the system random generator
- Add time: wall clock, monotonic and CPU clocks, sleep
- vectored I/O with no buffer on macOS, and what WASI hosts do
- Add fs: open, metadata, permissions, times, locks, links, directories
- Add ErrorKind::BufferTooSmall
- io tests: use a handle value that is not a Windows pseudo-handle
- Add io: read, write, positional and vectored I/O, seek, pipes, standard handles
- skip the release-plz pull request
- make copy-on-write views writable on Windows; lock is system-defined on reservations
- Add mem: page sizes, mappings, protection, reservations
- Untrack the agent worktrees committed by mistake, and ignore them
- run only the macOS, Windows and wasm jobs on wip branches
- Add shared test helpers, a core test, and the handle privacy rule
- Add the core: errors, handles, paths, and the five backends
