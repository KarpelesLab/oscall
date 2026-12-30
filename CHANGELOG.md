# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.16](https://github.com/KarpelesLab/oscall/compare/v0.1.15...v0.1.16) - 2026-12-30

### Other

- *(dns)* reserve distinct TCP and UDP ports when a loopback bind conflicts

## [0.1.15](https://github.com/KarpelesLab/oscall/compare/v0.1.14...v0.1.15) - 2026-12-30

### Added

- *(thread)* add portable disk I/O policies and Windows process I/O priority
- *(process)* expose getpriority and setpriority by PID across platforms
- *(sync)* add named Windows semaphores with timed waits and poller support

### Fixed

- *(windows)* size stack conversions by UTF-16 units for long Unicode names

### Other

- use is_multiple_of in the Linux memory statistics check for nightly Clippy
- check alloc without std and fix Linux and macOS path arguments

## [0.1.14](https://github.com/KarpelesLab/oscall/compare/v0.1.13...v0.1.14) - 2026-12-28

### Other

- the virtual size of the process moves with the threads of the other tests
- :windows: the I/O priority hint is set from memory aligned as the system's structure
- the I/O priority of a Windows thread starts at what its process was given
- no 32-bit ARM tests natively on the arm64 runner, which only sometimes runs them
- the priority class is not kept across the background mode of Windows
- the important I/O policy of macOS reads as the default one
- the virtual size in statm is the emulator's under qemu-user
- the background state of a thread, /proc/meminfo, and what the README says of priorities and memory statistics
- the memory of the system as /proc/meminfo counts it, with what is available, on Linux
- the background state of the calling thread on macOS
- the memory statistics of mem and of its extension modules
- the physical memory of the system, and what each system says of its memory and of the process's
- the priorities of a process are in its extensions
- the user and group of the process are what id says
- the nice value of a process on Linux and macOS, the priority class on Windows
- why there is no portable I/O priority, and where each system's is
- the I/O priority of a thread, as each system has it

## [0.1.13](https://github.com/KarpelesLab/oscall/compare/v0.1.12...v0.1.13) - 2026-12-25

### Other

- drain fanotify until it stays empty after the filesystem mark goes
- the file closed under a send on Windows is the last one sent again
- a handle of a path alone opens on 32-bit Linux with openat2 too
- the length of a huge page fits a 32-bit usize
- a WASI host may refuse a link not followed with create_new as a loop
- :windows: an Impersonation whose RevertToSelf fails when dropped aborts the process
- :windows: say that an accept's listener and a connect's socket stay the same until finished
- :windows: a RIO group keeps the OVERLAPPED of its notifications once it asked for one
- :windows: files are sent from duplicates of their handles, kept until the send is over
- correct the comment on when a child applies its Landlock ruleset
- say that write_memory is not for the calling process
- say who adopts the process that relays a child's listener
- kill and collect a discarded child by its pidfd
- close the handles of a child where close_range is refused
- read the mask of statx in mount_id whatever the order of bytes
- read absolute link targets on Windows as std does, a share's and a volume's too
- the walk of open_beneath creates nothing new through a link
- read fanotify records only from a fanotify group
- take a page size from the auxiliary vector only within the architectures'
- say what huge_tlb does to a length that is not of whole huge pages
- offer the atomic views only of mappings that cannot fault
- block every signal before a detached raw thread unmaps its stack
- count the alignment of WASI's pointers in the size of args' buffer
- read the macOS environment under the lock of std
- :macos: a wait longer than the kernel can count is no timeout
- a time to live with the top bit set is zero in the cache
- keep the deadline while noise or a slow stream keeps coming
- the handle relay of spawn closes descriptors it does not take
- recv_with_handles closes the pidfd of SO_PASSPIDFD

## [0.1.12](https://github.com/KarpelesLab/oscall/compare/v0.1.11...v0.1.12) - 2026-12-25

### Other

- NamedWatcher, a watch that names every change by keeping a listing
- describe the directory watcher, what each system tells and what is left out
- changes of a watched directory, by name or by a rescan
- watch the entries of a directory on every system
- resolve the links of the macOS extension's documentation
- list event::macos among the extensions
- files and directories watched by a poller on macOS
- watch files and directories on macOS with kqueue's vnode filter

## [0.1.11](https://github.com/KarpelesLab/oscall/compare/v0.1.10...v0.1.11) - 2026-12-22

### Other

- the whole-file lock and range locks are apart on fullrust as on Linux
- describe range locks, what the systems share of them and what is left out
- range locks between opens, over duplicates and past the end of a file
- lock, try to lock and unlock a range of bytes of an open file

## [0.1.10](https://github.com/KarpelesLab/oscall/compare/v0.1.9...v0.1.10) - 2026-12-13

### Other

- retry musl downloads and verify a fallback mirror for RISC-V
- acknowledge PTY output before the child closes the slave

## [0.1.9](https://github.com/KarpelesLab/oscall/compare/v0.1.8...v0.1.9) - 2026-12-13

### Other

- handle interrupted macOS signal waits and fixed dispositions
- compare account identity across macOS name and UID lookups
- verify maximum ring availability independently on memory-limited hosts
- describe Unix accounts, signals, descriptor inheritance and PTY setup
- retry transient ENOMEM for the maximum io_uring queue
- verify SIGWINCH delivery from termios and masked handler restoration
- add thread signal masks, waits, delivery and Unix handlers
- add Unix user and group lookups, membership and local database readers
- provide Unix PTY pairs, packet mode, controlling terminals and forkpty
- add Unix dup, dup2, dup3 and private descriptor replacement
- manage the calling process session and process group on Unix
- test noncanonical read modes and macOS terminal job control
- exercise terminal settings, flow control and job control on pseudo-terminals
- support Unix termios, baud rates, job control and window sizes
- cache each search candidate and preserve resolver address ordering
- give due timers a turn after I/O fills the event buffer
- recheck length after reserving space on macOS and Windows
- check documentation with and without default features on each backend
- resolve links across platforms and feature configurations
- make pinned Windows I/O contracts usable without alloc
- normalize the lookup path once before scanning preopens
- refuse to overwrite a copy source when file numbers are missing
- keep reservations and sparse attributes intact past EOF
- avoid DNS links to unavailable feature and platform APIs
- retry TCP without EDNS and retire sockets on terminal errors
- match leading ./ consistently when selecting a preopen
- explain feature defaults and Linux child environment inheritance
- document WASI copy constraints and limit links to available APIs
- implement AsHandle for std files
- keep semicolons in quoted Windows search directories
- allow 40 symlinks and 4095-byte results in Linux canonicalize
- accept the full duration between representable timestamps
- expect Unsupported for nonempty hole punching on WASI

## [0.1.8](https://github.com/KarpelesLab/oscall/compare/v0.1.7...v0.1.8) - 2026-12-12

### Other

- a newer push cancels the runs of older ones on master too
- what macOS answers to mknod and to O_DIRECTORY|O_NOFOLLOW on a link
- holes punched in a file, on every system

## [0.1.7](https://github.com/KarpelesLab/oscall/compare/v0.1.6...v0.1.7) - 2026-12-09

### Other

- mem, io, error: atomic views of a mapping, ioctls that make a descriptor, errno names
- fs, io, net, time: open flags of the system, holes, mknod, times now and on a link, file counts, raw socket options, timers that signal a thread

## [0.1.6](https://github.com/KarpelesLab/oscall/compare/v0.1.5...v0.1.6) - 2026-12-09

### Other

- on WebAssembly without WASI, the host's random_fill with the wasm-random-fill feature

## [0.1.5](https://github.com/KarpelesLab/oscall/compare/v0.1.4...v0.1.5) - 2026-12-06

### Other

- :windows: packet information is refused while its extended form is on
- :windows: the control messages of a RIO receive start after the RIO_CMSG_BUFFER
- a pseudo-terminal sized once its slave is open, and no disk in the virtual machines
- :windows: a closed socket's RIO requests do complete; the test sent to the wrong socket
- :windows: a RIO request on a closed socket need not complete; files sent by offset want an overlapped handle

## [0.1.4](https://github.com/KarpelesLab/oscall/compare/v0.1.3...v0.1.4) - 2026-12-06

### Other

- the size of a terminal, and ioctl on Linux and macOS; fs: a block device opened exclusively

## [0.1.3](https://github.com/KarpelesLab/oscall/compare/v0.1.2...v0.1.3) - 2026-12-06

### Other

- :windows: packets of files want a handle open for overlapped operation
- what a refused send leaves, and packets of files open for overlapped operation
- :windows: the address of a slot of a group, and a completion queue with room for both ways
- the plan is done; what it says of the design stays, as design.md
- the receive options of Windows and access lists with owners, as they are now
- the receive options of Windows and access lists with an owner and inheritance
- :windows: access lists with an owner, a group and inheritance
- :windows: the hop limit, extended packet information and ICMP errors of a receive
- the container bullet, joined again
- extended attributes under a directory, and audited answers of fanotify
- :linux: permission events answered with a record of the audit subsystem
- :linux: extended attributes under a directory handle
- scatter and gather on pinned memory, registered I/O on the program's
- scatter and gather on pinned memory, registered I/O on the program's
- :windows: registered I/O on memory the program brings
- :windows: scattered reads and gathered writes on a PinnedOperation
- the tiles of AMX and the array of SME, no longer left out
- :linux: the tiles of AMX and the array of SME, named
- what the CI systems do not have
- overlapped I/O, what came of what was left out, and what still is
- :windows: no reference to the room of a PinnedOperation while the system may write it
- :windows: PinnedOperation waits for the client of a named pipe
- :windows: registered I/O in groups: sockets sharing a queue, pools of slots, addresses, deferred requests, ports and resizing
- :windows: PinnedOperation with room of its own: accepts, connects, files, packets, messages and watches
- :windows: access lists built from typed entries, not from text
- :windows: the full records of a watched directory, where the system has them
- :windows: the flags of TransmitFile and TransmitPackets, sockets handed back for reuse, and kept memory
- :windows: control messages built for sends, and the options that ask for the type of service and ECN
- the register sets whose length the processor decides, xsave's, SVE's and RISC-V's vectors, named where they are
- :linux: inotify, fanotify beyond mounts with its permission events, and file handles
- :macos: BlockBatch, several pinned blocks started with one lio_listio, without allocating
- what io_uring has now, and the rest of it
- :linux: sending from a group of buffers (SendBufRing, Sqe::send_bundle)
- :linux: static NAPI tracking, and net::linux::napi_id
- :linux: completions of mixed sizes (Setup::cqe_mixed, Linux 6.18)
- :linux: several futexes, vectors of registered buffers, recvmsg as a multishot, cancelling synchronously, and the wait region
- name resolution, what this round added
- service_port and service_name, from the system's services file
- IDNA as UTS #46 has it, and where its tables come from
- :dns: IDNA as UTS #46 has it: the mapping, NFC, joiners and bidi
- the tables of Unicode that IDNA needs, generated
- :resolve on Linux: _gateway, _outbound, _localdnsstub and _localdnsproxy
- :dns::sort: rules 3, 4 and 7 of RFC 6724, and /etc/gai.conf, on Linux
- :dns: sortlist, no-tld-query, and LOCALDOMAIN and RES_OPTIONS on Linux
- name resolution, what is there and what is not, and why
- :resolve on Linux: /etc/nsswitch.conf, myhostname, and systemd-resolved over varlink
- :dns: IDNA (to_ascii, to_unicode) and a cache a program keeps
- :dns: records of any type, EDNS, the options of resolv.conf, and a query that does not block
- :dns: RFC 6724 order of addresses, and net::resolve on Linux uses it
- what io_uring has now, and why the rest is left out
- :linux: bundles, buffers used in pieces, rings without the array of indexes, resizing
- :linux: the remaining operations of io_uring, direct descriptors, and five registrations
- :windows tests: report what the documentation does not say, rather than assert it
- more of overlapped I/O, and what is left of it
- :windows: registered I/O (RIO), a socket, its queues and its slots owned together
- :windows: PinnedOperation, an operation on pinned memory that does not allocate
- :windows: named pipes with an access list, and acting as their client
- :windows: watches of a directory with extended records (ReadDirectoryChangesExW)
- :windows: datagrams with control data (WSARecvMsg, WSASendMsg), and packet information in net::windows
- :windows: TransmitFile with a head and a tail, and TransmitPackets
- :windows: receives and sends with several buffers the caller keeps
- other mount namespaces, mount events, ptrace beyond the general registers, TSYNC, stacks
- :linux: where the stack of a thread is
- floating-point registers, hardware breakpoints, changing a call, reading filters
- every thread of the process at once (LANDLOCK_RESTRICT_SELF_TSYNC)
- :linux: the mounts of another mount namespace, and being told when mounts change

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
