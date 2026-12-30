# oscall internals: how the crate is put together

Read this before adding to the crate. [design.md](design.md) has the goals; this
is the mechanics.

## Layout

```
src/lib.rs            module declarations and re-exports
src/error.rs          Error, ErrorKind, Result
src/handle.rs         OwnedHandle, BorrowedHandle, AsHandle, RawHandle
src/path.rs           AsPath; with_cstr / with_wide path conversion
src/macros.rs         flags!
src/raw.rs            the public raw layer: thin wrappers over `sys`
src/<module>.rs       the portable, public API of a module (mem, fs, io, ...)
src/sys/mod.rs        selects the backend and re-exports it as `crate::sys`
src/sys/<backend>/mod.rs        the backend's core
src/sys/<backend>/<module>.rs   the module's implementation on that backend
tests/<module>.rs     integration tests of the module, run on every platform
tests/common/mod.rs   test helpers (tmp_dir, skip)
tests/freestanding/   a package of its own: oscall with no libc and no std
tests/vm_init.rs      not a test: process 1 of the machines of scripts/vm.sh
```

Backends: `linux` (Linux and fullrust), `apple` (macOS), `windows`, `wasi`
(WASI preview 1) and `unsupported` (`wasm32-unknown-unknown`).

A portable module is a thin, documented layer: types, argument checking that
is the same everywhere, and calls into `crate::sys::<module>`. Each backend
file exposes the same `pub(crate)` items, so `src/<module>.rs` contains no
`cfg` on the operating system, apart from platform extension modules.

## Rules

- **No dependencies**, and no `build.rs`.
- **`no_std`.** Keep the crate usable with `core` alone when default
  features are disabled. Use `alloc` only behind
  `#[cfg(feature = "alloc")]`, and offer an allocation-free form of the same
  operation (caller-provided buffer) whenever one makes sense. The default
  `std` feature enables `alloc`, standard library interoperability and
  access to the current environment when spawning children on Linux.
- **Safe wherever possible.** A function is `unsafe` only when memory safety
  depends on the caller (mapping memory, raw pointers). Every `unsafe` block
  has a `// SAFETY:` comment; every `unsafe fn` a `# Safety` section.
- **One call, one operation.** No retry loops hidden from the caller: an
  interrupted call returns `ErrorKind::Interrupted` (closing a handle is the
  exception). No global state, apart from lazily initialised facts that
  cannot change (page size, `WSAStartup`).
- **Never panic on an operating system result.** Unexpected values become
  errors.
- **Portable by default.** A function in a portable module does the same
  thing everywhere. What one system alone offers goes in an extension module
  named after it (`oscall::mem::linux`), gated on that system. WebAssembly
  returns `ErrorKind::Unsupported` for operations it lacks. Document any
  limits on individual arguments, such as process scope for disk I/O
  policy, which Linux cannot set across all threads.
- **Portable values.** Flags and enumerations exposed in the API have oscall's
  own values (`flags!`), translated by each backend. Never expose a system
  constant's value in a portable type.
- **Paths** are taken as `&P where P: AsPath + ?Sized` and converted with
  `path::with_cstr` (Linux, macOS), `path::with_wide` (Windows), or passed
  as pointer and length (WASI).
- **Errors.** Return the system's own code: `Error::from_raw_os_error`. For a
  condition oscall detects itself, `ErrorKind::X.into()`. If a new
  `ErrorKind` is really needed, add it to `error.rs` and to every backend's
  `ERRORS` table.
- **What a release published stays.** `cargo semver-checks --baseline-rev
  v0.1.0 --all-features`, for a Linux target, `--target
  x86_64-pc-windows-gnu` and `--target aarch64-apple-darwin`, must ask for
  no more than a minor version. New variants go at the end of an enum;
  new public enums and structures that may grow are `#[non_exhaustive]`;
  and **an extension trait is sealed from its first release** (a private
  supertrait, as in `process::linux`), because a method added to a trait
  anyone may implement breaks whoever did. `process::linux::CommandExt`
  was published open in 0.1.0 and has the methods it had then: what came
  later is in `process::linux::ConfineExt`.
- **Documentation.** Every public item is documented (`missing_docs` is
  denied in CI): what it does, which system call it maps to on each platform
  when that is not obvious, and any difference in behaviour that could not be
  hidden.
- **Tests.** Every public function has an integration test in
  `tests/<module>.rs` that runs on all platforms, comparing with `std` where
  `std` offers the same operation. Files go under `common::tmp_dir(name)`.
  A test that cannot hold on a platform is `cfg`'d out for that platform
  alone, with a comment saying why.

## Linux and fullrust

`syscall!(NAME, args...)` makes a raw system call and returns
`Result<usize>`; it must be used in an `unsafe` block. `crate::sys::nr` has
the numbers of the target architecture, `crate::sys::errno` the error
numbers.

- The code must be identical for Linux and fullrust: never use libc, never
  gate on `cfg(unix)` or on `target_os = "linux"` alone.
- **Use the modern system call of each family, everywhere**: aarch64 and
  riscv do not have the legacy ones. `openat` not `open`, `statx` not
  `stat`, `pipe2`, `dup3`, `ppoll`, `epoll_pwait`, `renameat2`, `mkdirat`,
  `unlinkat`, `clone` not `fork`...
- **32-bit targets** (x86, arm, riscv32): use the 64-bit time and offset
  variants (`clock_gettime64`, `futex_time64`, `ppoll_time64`, `mmap2`,
  `_llseek` or `llseek`, `statx`, `fcntl64`...) with the 64-bit
  `__kernel_timespec`. riscv32 has no 32-bit time calls at all. Check which
  name exists in `nr` for each architecture and `cfg` on
  `target_pointer_width` or `target_arch` accordingly.
- **64-bit arguments on 32-bit targets** are passed in two registers, and arm
  wants the pair aligned to an even register (a padding argument), while x86
  does not. Prefer calls that take the halves as separate arguments
  (`preadv`/`pwritev` take `pos_l, pos_h`) to those that need per-architecture
  argument lists (`pread64`, `ftruncate64`, `fallocate`, `fadvise64_64`).
- **Constants differ between architectures**, notably the `O_*` open flags
  (arm and aarch64 swap `O_DIRECTORY`/`O_NOFOLLOW`/`O_DIRECT`/`O_LARGEFILE`
  compared to x86 and riscv) and some `struct` layouts (`epoll_event` is
  packed on x86_64 only; `sigaction`, `stat`, `flock`). Take every constant
  and layout from the kernel sources (`/usr/src/linux/arch/*/include/uapi`,
  `/usr/src/linux/include/uapi`), not from memory.
- The oldest kernel supported is 5.10.
- **Locks on a range** (`fs::lock_range`) are open file description locks
  (`F_OFD_SETLK`, `F_OFD_SETLKW`, Linux 3.15), made through `sys::io::fcntl`:
  on a 32-bit architecture `fcntl` refuses those commands (`EINVAL`) and
  `fcntl64` takes them with `struct flock64`, which is `struct flock` of
  the 64-bit ones but for the alignment of its offsets (four bytes on
  x86: 24 bytes in all, 32 elsewhere). One `repr(C)` structure is both,
  and a constant assertion holds it to that. `l_pid` must be zero. The
  kernel keeps these locks apart from those of `flock`, and looks for no
  deadlock among them.
- **`fs::open_beneath`** is `openat2` with `RESOLVE_BENEATH` (Linux 5.6),
  which every supported kernel has; a filter may still refuse it
  (Docker's answers `ENOSYS` to calls it does not know, others `EPERM`,
  and qemu-user older than 5.0 does not know it). `ENOSYS` is remembered
  and `openat2` not asked again; on it, on `EPERM`, and on an `EAGAIN`
  that four tries did not get past (a rename raced the lookup), the path
  is walked by the portable code (`fs::beneath`), which is what macOS,
  Windows and WASI always do, and which `tests/fs_beneath.rs` runs on
  Linux in a thread whose `seccomp` filter refuses `openat2`. `openat2`
  refuses a mode without `O_CREAT`, and unknown flags, where `openat`
  ignores them. One case goes to the walk too: `ENOTDIR` for a directory
  opened without following, which may be a link, and which `open_at`
  tells apart with a `statx` that `open_beneath` would have to make
  outside the directory.
- **The auxiliary vector** is read from `/proc/self/auxv` (`sys::auxv`):
  nothing in a process without libc has a pointer to it. `/proc` may be
  missing, so every user has a fallback.
- **The vDSO** (`sys::vdso`) is used for `clock_gettime` only. The image is
  checked to be readable before it is read (the kernel is asked to read it
  into a pipe), then parsed as a byte slice by safe code; any failure means
  the system call is made instead. Symbol names and versions differ per
  architecture: take them from the kernel's `vdso.lds.S`.
- **Creating a child** (`sys/linux/process.rs`): `clone(CLONE_VM |
  CLONE_VFORK)` on a stack of its own, then system calls only until
  `execve`. Four things change that, three of them in `process::linux`:
  - A child that changes its user or group (`process::unix`) is created
    *without* `CLONE_VM`. `commit_creds` sets the dumpable flag of the *mm*
    to `fs.suid_dumpable` when the effective or filesystem ids change, and
    with `CLONE_VM` the mm is the parent's (measured: after such a spawn
    the parent's `PR_GET_DUMPABLE` was 0: no core dump, no ptrace,
    `/proc/self` owned by root). Restoring the flag afterwards would race
    with other threads that spawn. The child runs the same code, on a copy.
    Anything added to the child that changes its identity, or that could
    add to its permitted capabilities, needs the same. Giving capabilities
    up does not: the kernel also sets the flag when the new permitted set
    is not within the old one, and `capset`, `PR_CAPBSET_DROP` and the
    ambient set never make it so (measured: the parent of a child that
    drops its bounding set while sharing memory stays dumpable; a test
    checks it).
  - A child whose user namespace maps the parent writes is created *without*
    `CLONE_VFORK`: the parent must run while the child waits (on a pipe).
    The two then share memory and run at once; the stack and what the child
    reads are kept until the error pipe says the child has called `execve`
    or reported, and a child that could not be released is killed and
    waited for before they are freed.
  - `clone3` is used when `clone` cannot say it: a cgroup
    (`CLONE_INTO_CGROUP`) or a time namespace (whose flag is one of the
    bits `clone` keeps for the exit signal). The default system call
    filter of Docker answers `ENOSYS` to `clone3`, and qemu-user has none:
    for a cgroup the child is then created with `clone` and writes itself
    to `cgroup.procs`.
  - qemu-user turns `clone(CLONE_VM | CLONE_VFORK)` into a `fork`, and
    refuses the `CLONE_NEW*` flags with `EINVAL`: nothing creates a child
    in a namespace there. It also interrupts waits the kernel would not:
    a `Poller::wait` of a test whose process has no signal handler came
    back `Interrupted` in 10 runs of 240 (qemu 10.0.13, two processors,
    the tests of `process_linux` in parallel; why was not established).
- **A failed `clone` leaves a pidfd number behind.** With `CLONE_PIDFD` the
  kernel writes the descriptor's number to the caller's memory as soon as it
  has reserved it, and frees the descriptor if the call fails later (a
  cgroup that refuses the process, a dead process namespace) without
  touching the number. Never take the value for a descriptor unless the
  call succeeded: closing it closes what another thread opened since.
- **Namespaces belong to threads.** `unshare` and `setns` move the calling
  thread, and threads created by it afterwards; a user namespace is refused
  (`EINVAL`) to a process with more than one thread, which every test run
  by the harness is. Such a test goes in `tests/process_linux_single.rs`
  (`harness = false`), or is done by a child created in the namespace.
  After `unshare(CLONE_NEWUSER)` a process has its capabilities in the new
  namespace only: it writes its own maps by the rules of a process without
  privilege, root included.
- **What the test environments allow of namespaces**, as measured. A
  developer machine: everything but a writable cgroup. GitHub's Ubuntu
  runners (AppArmor's `unprivileged_userns` profile, enforced): a child is
  created in new namespaces, user, PID and time included, and its maps of
  one identifier are written, as are the offsets of its time namespace
  (the parent's doing, which the profile does not confine), but it may
  not *use* a capability there (`sethostname`, a later `unshare`,
  `/proc/self/setgroups`, writing `security.capability` all fail with
  `EPERM`). Docker's default filter (the fullrust jobs): `EPERM` for
  `unshare`, `setns`, `mount` and `clone` with a namespace flag, `ENOSYS`
  for `clone3`, and a read-only cgroup hierarchy; `seccomp` itself is
  allowed, and the process already has a filter (strict mode is then
  refused, `EINVAL`). qemu-user: see above; it has no `seccomp` either
  (`ENOSYS`, and `EINVAL` for `PR_GET_SECCOMP`), and the emulator is
  itself a process with several threads. On GitHub's runners AppArmor
  also denies mounting to the root of a user namespace. A cgroup can only
  be written by root in a privileged container
  (`docker run --privileged --cgroupns private`): `scripts/privileged.sh`
  runs the tests there, and `scripts/vm.sh` in virtual machines, with
  `OSCALL_REQUIRE_PRIVILEGED=1`.
- **Skipping.** A test that the environment keeps from testing says so
  with `common::skip` (`skip!`), which fails when
  `OSCALL_REQUIRE_PRIVILEGED` is set: in the runs that exist to cover such
  things, a skip is a failure. What is not a matter of privilege (root may
  write any map, the kernel of this architecture has no time namespaces)
  is said with `note!` and passes everywhere. A program run as process 1
  of a container has no parent and takes no signal it does not handle:
  `scripts/privileged.sh` runs the tests under `docker run --init`.
- **`capget` is filtered by security modules, `/proc` is not.** Under
  AppArmor's `unprivileged_userns` profile (GitHub's runners), the root
  of a user namespace has every capability in `/proc/<pid>/status` and
  none according to `capget` (measured), and the kernel's own checks
  disagree: `PR_CAPBSET_DROP` asks the module and is refused, while
  `PR_SET_SECUREBITS` looks at the credentials and succeeds. A test that
  expects a refusal from the sets `capget` returned must first check that
  they are what `/proc` says.
- **Credentials and filters belong to threads too.** `capset`, `prctl`
  (the bounding and ambient sets, the secure bits, `PR_SET_NO_NEW_PRIVS`),
  `setresuid`, `setresgid`, `setgroups` and `seccomp` change the calling
  thread, and the threads it creates afterwards. libc's `setuid` family
  interrupts every thread to make it a process-wide change; oscall does
  not, says so in each function, and tests it (a thread that existed
  before keeps what it had). A test that changes any of it does so in a
  helper process, never in the harness: a filter or a dropped capability
  cannot be taken back.
- **A filter built for one architecture ends programs of another.** The
  programs `seccomp::build` writes start by checking the architecture of
  the call and end the process when it is not the one they were built
  for, as the numbers would mean other calls. A 32-bit process that
  installs one and then runs a 64-bit program (measured: the i686 tests
  running the x86_64 `/bin/sh` of a container) gets that program killed
  at its first system call. A filter that must hold across architectures
  is written by hand, as the test of the cgroup fallback does for
  `clone3`, whose number is the same everywhere.
- **`pivot_root` cannot leave the initial file system of the kernel**
  (rootfs, what an initramfs is unpacked into): `EINVAL`. `tests/vm_init.rs`
  first moves to a tmpfs mounted over `/` (`MS_MOVE`, `chroot`), as
  `switch_root` does. Mounting `proc` from a user namespace needs a process
  namespace owned by it and a `/proc` of which nothing is hidden: in a
  container that masks parts of `/proc` it is `EPERM`.
- **32-bit kernels of arm and riscv have no time namespaces** (Linux
  6.18: `CONFIG_TIME_NS` needs a vDSO with clocks, which they lack); a
  32-bit program on a 64-bit kernel has them. And musl on arm makes the
  32-bit time system calls first for values that fit: a kernel built
  without `CONFIG_COMPAT_32BIT_TIME` answers `ENOSYS` to `nanosleep`.
- **The offsets of a time namespace are written while it is empty**
  (`EACCES` afterwards), and when a child enters the one it was created
  for depends on its memory: a child that shares the memory of its parent
  (`CLONE_VM`) enters when it runs its program, and one that has a copy
  enters at once, in `clone` itself (as `kernel/nsproxy.c` of Linux 6.18
  reads; the first is measured, the second is not). So the parent writes `/proc/<pid>/timens_offsets` of a
  waiting child of the first kind, and a child of the second kind (one
  that changes its identity, or has a filter) is created *outside* the
  namespace, calls `unshare(CLONE_NEWTIME)` itself, tells the parent on a
  pipe, waits for the offsets and enters with its program too. The file
  of a process is about the time namespace of its *children*, and
  `unshare` moves one thread: `set_time_offsets` writes
  `/proc/<tid>/timens_offsets`, which exists for a thread that is not the
  first although no listing shows it. An offset that would make a clock
  negative is `ERANGE`, which reads as `BufferTooSmall`.
- **`/proc/<pid>` means the process `<pid>` of the process namespace
  `/proc` was mounted in**, not of the caller's. A process that is the
  first of a new process namespace and still has the old `/proc` cannot
  write the maps of a child it spawns: the identifier `spawn` got names
  someone else there. The helper of `tests/fs_linux.rs` that spawns a
  child in a user namespace is therefore not given a process namespace.
- **`faccessat` has no flags** (`fs::unix::access`): the kernel's call
  takes three arguments, and `AT_EACCESS` and `AT_SYMLINK_NOFOLLOW` need
  `faccessat2` (Linux 5.8). The C libraries make up the flags with `stat`
  and a check of the bits of their own on older kernels; oscall does not
  (that check knows neither access control lists nor capabilities), and
  calls `faccessat2` only for what needs it: not without flags, and not
  for `AT_EACCESS` when the real and effective identifiers are the same,
  where it changes nothing. Some container runtimes of 2020 filtered
  `faccessat2` with `EPERM` rather than `ENOSYS`, which is what broke
  glibc 2.33 there.
- **The mount calls on handles** (`fs::linux`), as measured on Linux 6.18:
  - `fspick` wants the root of a mount: a directory under one is
    `EINVAL`.
  - A mount `fsmount` made and a tree `open_tree` opened are handles of a
    path alone (`O_PATH`): `fsconfig` on one is `EBADF`, where a file is
    `EINVAL`. While one is open its mount is in use, and `umount` says
    `EBUSY`.
  - After `FSCONFIG_CMD_CREATE` another option, or a second creation, is
    `EBUSY`; `fsmount` before it is `EINVAL`, and a second `fsmount`
    `EBUSY`. What a filesystem says of an option it refused is read from
    the handle (`e tmpfs: Unknown parameter '...'`), and reading when it
    said nothing is `ENODATA`.
  - `mount_setattr` wants the three bits of the access time setting
    cleared whenever one of its values is set (`EINVAL` otherwise), and
    "relative" is the value 0: the backend clears them for any mention of
    the setting, in what is set or in what is cleared.
  - Through a mount that maps identifiers, a file whose owner the map
    does not have belongs to nobody, *and so does not answer to
    `CAP_DAC_OVERRIDE`*: root of the namespace that mounted the
    filesystem is refused (`EACCES`) by a directory of mode 750 it
    created itself. Creating a file as a user the map does not have is
    `EOVERFLOW`. The user namespace a map is taken from may not be the
    one of the filesystem (`EINVAL`), and need not outlive the call.
- **Handles of a path** (`fs::linux::OpenOptionsExt`: `O_PATH`,
  `O_TMPFILE`), as measured on Linux 6.18:
  - `O_PATH` keeps `O_NOFOLLOW`, `O_DIRECTORY` and `O_CLOEXEC` and
    ignores the rest, the access mode included: the options that would
    have meant something else are refused before the call
    (`InvalidInput`). With `O_NOFOLLOW` a link is opened itself; with
    `O_DIRECTORY` as well it is `ENOTDIR`, which `open_in` turns into
    `ELOOP` as for any open.
  - On such a handle `statx`, `fstatfs` and `fchownat` with
    `AT_EMPTY_PATH` work, and so does every `*at` call that takes it as
    its directory. `read`, `write`, `ftruncate`, `fchmod`, `utimensat`
    without a path, `fsync`, `flock`, `fgetxattr` and `getdents64` are
    `EBADF`. `readlinkat` with an empty path reads a link's handle, and
    is `ENOENT` (not `EINVAL`, as for a path) for any other handle.
    `fchdir` takes the handle of a directory, and is `ENOTDIR` for any
    other.
  - `fchmodat2` (6.6) and `utimensat` (5.8) with `AT_EMPTY_PATH` and an
    empty path work on such a handle, so `set_handle_permissions` and
    `set_handle_times` make them when `fchmod` or `utimensat` without a
    path is `EBADF`: the portable functions then do the same whatever
    the handle, and a handle that is not one at all is `EBADF` again.
    Before those versions the calls are `ENOSYS` and `EINVAL`, and the
    same call is made on `/proc/self/fd/<n>`, which follows the magic
    link to what the handle names and no further (a file without a name
    left included); `ENOENT` there means no `/proc`, reported as the
    first `EBADF`. On a link's handle, `fchmodat2` is `EOPNOTSUPP`, with
    or without `AT_SYMLINK_NOFOLLOW`, and so is `fchmodat` through
    `/proc` on 6.18; an older kernel may change the mode of the link
    itself there, so the fallback asks `statx` first and says
    `EOPNOTSUPP` for a link. `utimensat` changes a link's own times both
    ways. The fallbacks are tested by a `seccomp` filter on a thread
    that makes `fchmodat2` `ENOSYS` and `utimensat` with `AT_EMPTY_PATH`
    `EINVAL`, as an older kernel does.
  - `linkat` with `AT_EMPTY_PATH` works without `CAP_DAC_READ_SEARCH`
    when the handle was opened with the very credentials of the calling
    thread (Linux 6.10): a `capset` that changes nothing is enough for it
    to be `ENOENT` again. `link_handle` then goes through
    `/proc/self/fd/<n>` with `AT_SYMLINK_FOLLOW`, which follows the magic
    link to what the handle names, and no further: a link's handle links
    the link. A file whose last name was removed is `ENOENT` both ways;
    one created by `O_TMPFILE` is not (`I_LINKABLE`). A directory is
    `EPERM`.
  - `O_TMPFILE` is `__O_TMPFILE | O_DIRECTORY`, so the second differs by
    architecture as `O_DIRECTORY` does; with `O_CREAT` it is `EINVAL`,
    and without write access too, which the options refuse first.
    With `O_EXCL` (`tmpfile_no_link`) the file is not `I_LINKABLE`:
    `linkat` is `ENOENT` with `AT_EMPTY_PATH` and through `/proc` alike,
    whatever the capabilities.
- **Extended attributes under a directory** (`fs::linux::get_xattr_at`
  and its kin, `sys/linux/fs/xattr.rs`): `getxattrat`, `setxattrat`,
  `listxattrat` and `removexattrat` (Linux 6.13), 463 to 466 on every
  architecture, the table of x86 and of 32-bit ARM included. The first
  two take the value in `struct xattr_args` (an `__aligned_u64` pointer,
  a `__u32` size and `__u32` flags: 16 bytes everywhere) and its size;
  `getxattrat` refuses flags (`EINVAL`), `setxattrat` takes
  `XATTR_CREATE`/`XATTR_REPLACE` there. The `AT_` flags are
  `AT_SYMLINK_NOFOLLOW` and `AT_EMPTY_PATH` alone (`EINVAL` for others).
  An empty path with `AT_EMPTY_PATH` is the `f` call on the handle, so a
  handle of a path alone is `EBADF` there, as for `fgetxattr`, while it
  is a directory to look a path up from like any. Measured on 6.18,
  x86_64 and i686, on btrfs and on a `tmpfs` (as root): a link's own
  attributes read none and refuse `user.` ones (`EPERM`). An older
  kernel is `ENOSYS`, `Unsupported`, with no fallback: none keeps the
  lookup under the directory for what cannot be opened.
- **What is mounted** (`fs::linux`: `statmount`, `listmount`), as
  measured on Linux 6.18:
  - The unique identifiers start above 2³¹, to be no short identifier of
    `/proc/self/mountinfo`: one of those, given as a mount, a parent or a
    place to go on from, is `EINVAL`, and a unique identifier that names
    nothing `ENOENT`. `LSMT_ROOT` lists every mount of the namespace, the
    one at its root included, in ascending order.
  - A mount that is attached nowhere has an identifier (`statx` gives
    it, on the handle) and is in no namespace: `statmount` says `ENOENT`.
  - The file joins a type and its kind (`fuse.sshfs`), which `statmount`
    gives apart. A buffer too small for the answer is `EOVERFLOW`, which
    reads as `BufferTooSmall`.
  - Docker's default filter (29) lets both calls through, and qemu-user
    has neither (`ENOSYS`). The list of a machine that runs containers
    changes while it is read: a test compares what stayed.
  - The options of `fsconfig` that are paths (`FSCONFIG_SET_PATH`,
    `FSCONFIG_SET_PATH_EMPTY`) are commands the kernel takes, for options
    no filesystem at hand has: `tmpfs`, `proc`, `cgroup2` and `ext4`
    answer `EINVAL` for theirs, `source` included ("Non-string source").
    `FSCONFIG_CMD_CREATE_EXCL` creates a `tmpfs`, and is `EBUSY` for
    `cgroup2`, of which there is one; after that refusal the
    configuration takes nothing more (`EBUSY` for a plain creation too).
  - `open_tree_attr` without `OPEN_TREE_CLONE` changes the mount that is
    at the path, as `mount_setattr` would, and returns a handle of the
    place.
  - *Another mount namespace* (`statmount_in`, `listmount_in`): the
    request grows to `MNT_ID_REQ_SIZE_VER1` (32 bytes) only when a
    namespace is named, so that the caller's is asked in the form every
    kernel takes. A kernel before 6.11 says `E2BIG` of the larger form,
    read as `Unsupported`; 6.11 to 6.17 say `EINVAL` of a handle, which
    sits where `spare` was. The member `mnt_ns_fd` is 0 for none, so the
    handle 0 cannot be passed: it is refused before the call. The kernel
    checks `CAP_SYS_ADMIN` over a namespace named by its identifier and
    not one named by a handle, which was opened with a check of its own.
    The paths of another namespace are from the first mount on its root
    (`grab_requested_root`), not from the caller's root. The identifier
    of `NS_GET_MNTNS_ID` (6.11) and of `NS_GET_ID` (6.18) is the same
    number (`ns_common.ns_id`), and the one `statmount` gives as
    `mnt_ns_id`. The test makes a child in a copy of its namespace, as
    root of a user namespace where it is not root: the creator of a user
    namespace has the capability over what is made there, and the copy
    has the same mount points under other identifiers.
  - *Mount events* (`watch_mounts`, Linux 6.15): `fanotify_init` with
    `FAN_REPORT_MNT` takes no privilege of the caller's user namespace
    (it is among the notification groups a user may make), and
    `fanotify_mark` with `FAN_MARK_MNTNS` wants `CAP_SYS_ADMIN` in the
    user namespace of the group and in the one owning the mount
    namespace: root of a user namespace watches the mount namespaces
    made there, measured on 6.18. The record of a mount
    (`fanotify_event_info_mnt`) is a header of 4 bytes and a `__u64`:
    16 bytes where that number is aligned to 8, 12 for a kernel of
    32-bit x86, so the identifier is read as the last 8 bytes of the
    record; `fanotify_event_metadata` has an `__aligned_u64` and one
    layout. The mask of `fanotify_mark` is two registers on a 32-bit
    architecture, the low half first, in the third and fourth, which no
    architecture aligns. A read too short for the first event is
    `EINVAL`. A move within the namespace is one event with both bits.
  - *`fs::linux::inotify` and `fs::linux::fanotify`* (`src/fs/linux/`,
    the calls in `src/sys/linux/fs/notify.rs`): the records the kernel
    writes are read with `from_ne_bytes` and checked whole when the buffer
    is read, so the iterators need no `unsafe`, and a record that is not
    what the kernel writes fails the read (`Other`). Every `fanotify`
    record is padded to 4 bytes (`FANOTIFY_EVENT_ALIGN`) and holds nothing
    wider than 4 bytes but the mask of the event, an `__aligned_u64`, the
    `__u64`s of a range, after an explicit pad, and the identifier of a
    mount (see above): one layout on the six architectures. A
    `fanotify` read opens a descriptor for every event (and a pidfd with
    `FAN_REPORT_PIDFD`), so `Records` gives each `Event` its handles once,
    and closes those of the events it was not asked for when dropped;
    `Event` is no `Clone` for that reason. `inotify` pads a name to 16
    bytes, with at least one NUL. Measured on 6.18 (x86_64 and i686):
    an unprivileged group (`FANOTIFY_UNPRIV`, Linux 5.13) must report
    file handles and mark inodes alone, and is told the pid of its own
    process and 0 for others; `FAN_REPORT_FID` with
    `FAN_REPORT_DFID_NAME` reports the directory and the name of an entry
    created, and not the entry: that is `FAN_REPORT_TARGET_FID`. Events
    of a file that wait to be read are merged into one (the creation of
    a file and its closing were one event, `CREATE | CLOSE_WRITE`). A
    flush of the marks leaves in the queue what they told. Root of a user
    namespace marks a `tmpfs` it mounted, as a filesystem and as a mount
    (`ns_capable` of the group's namespace and of the filesystem's since
    Linux 6.8), and `FAN_REPORT_PIDFD` is refused there (`capable`). A
    mark of a mount refuses the events of directories (`EINVAL`).
    Permission events, as root in the privileged container: the opener
    waits, the event's handle reads the file without an event of its
    own, `FAN_DENY` makes the open fail with `EPERM`, a second answer is
    `ENOENT`, `FAN_DENY_ERRNO` is `EINVAL` in a group of the content
    class, and closing the group lets what waits go on. An answer with
    `FAN_AUDIT` needs a group of `FAN_ENABLE_AUDIT` (`EINVAL`), which
    takes `CAP_AUDIT_WRITE` (`EPERM`) and a kernel with
    `CONFIG_AUDITSYSCALL` (`EINVAL` of the flag otherwise). `FAN_INFO`
    (6.3) adds `struct fanotify_response_info_audit_rule` after the
    response: 16 bytes, a header of type 1, pad 0 and length 16, then
    the rule and the two trusts, `__u32`s; the write must be exactly
    that long, and answers 24. The kernel checks the record before it
    looks for the event: a handle of none is `ENOENT` for a record it
    takes and `EINVAL` before 6.3, which is how the test tells them
    apart. With no context of the audit subsystem for the call (no
    `auditd` rule, audit off) nothing is recorded and nothing fails;
    the test checks the answers, not the records. File handles:
    `open_by_handle_at` of a directory (`O_DIRECTORY`) succeeds for root
    of the user namespace that mounted the filesystem (`may_decode_fh`,
    Linux 6.10), and of a file needs `CAP_DAC_READ_SEARCH` of the initial
    namespace. The test of the user namespace is `notify_marks` of
    `tests/fs_linux.rs`; the rest is `tests/fs_linux_notify.rs`, whose
    permission events run as root alone. The kernels of `scripts/vm.sh`
    are built with `CONFIG_INOTIFY_USER`, `CONFIG_FANOTIFY` and
    `CONFIG_FANOTIFY_ACCESS_PERMISSIONS` (the mount events of 6.15 need
    the second as well).
  - *`fs::Watcher`* (`src/fs/watch.rs`, the backends in
    `src/sys/*/fs/watch.rs`): every backend writes the changes into the
    caller's buffer in one form of `fs::watch` (a byte for the kind, two
    for the length of the name, the name), which the portable iterator
    reads. On Linux the inotify records are rewritten in place: a change
    is at least 13 bytes shorter than its record (16 bytes of header, a
    name padded with at least one NUL). The instance is non-blocking, and
    a read waits with `ppoll` first, but with a zero timeout. `IN_IGNORED`,
    which follows the end of the watch, is no change: a read can then be
    empty before its timeout.
  - *`fs::NamedWatcher`* (`src/fs/watch.rs`, every system): a `Watcher`,
    a handle of the directory it lists through (`Dir::open_at(dir, ".")`,
    so a renamed directory is still the one listed), the listing as a
    `BTreeMap` of names to identifiers, and a queue of what is still to be
    told. A read applies the named changes to the listing (an identifier
    of zero, unknown, for a name told created) and queues them; a `Rescan`
    among them lists the directory and queues the difference, an entry
    whose identifier changed as removed then created. The queue goes out
    into the caller's buffer in the same records as a `Watcher`'s.
  - *`/proc/self/mountinfo` and `POLLPRI`*: the file records the event
    count of its namespace when opened, and a `poll` that finds it
    changed answers `POLLPRI | POLLERR` and records the new count: the
    wait needs no read in between, and says once per change.
- **Landlock** (`process::linux::landlock`), as measured (version 7):
  - `LANDLOCK_RESTRICT_SELF_TSYNC` (version 8, Linux 7.0, read in the
    sources of 7.2) gives the other threads the caller's domain and the
    new layer, replacing theirs, and "no new privileges" if the caller
    has it; on version 7 it is an unknown flag, `EINVAL`, which the test
    checks where it cannot check the rest.
  - A restriction is the calling thread's, and of what it creates: a
    thread that existed before goes on writing where the thread that
    restricted itself no longer may. A seventeenth layer is `E2BIG`.
  - A thread that may open nothing for writing cannot give a child the
    null device: `spawn` with `Stdio::Null` opens `/dev/null` for
    reading and writing, and fails with `EACCES`.
  - A handle that is no ruleset is `EBADFD` (77), which is not `EBADF`;
    a ruleset or a rule about nothing is `ENOMSG`.
  - The child of `spawn` restricts itself first among the last things it
    does: before `capset`, which may take away the capability that
    stands in for "no new privileges", and before the filter. The
    ruleset must survive the closing of every other descriptor, like the
    error pipe: `ChildSecurity::kept`.
  - Docker's default filter lets the calls through; qemu-user has none
    (`ENOSYS`). The kernels of `scripts/vm.sh` are built with it.
- **Tracing** (`process::linux::ptrace`), as measured:
  - *A tracer is a thread, and so is a tracee.* A request by another
    thread of the tracer's process is `ESRCH`. The child of `spawn` that
    traces itself is traced by its first thread alone; the threads it
    creates are not, unless asked for (`PTRACE_O_TRACECLONE`). The test
    harness runs a test on a thread of its own, with `--test-threads=1`
    too (measured: Rust 1.100): a helper started by it would have its
    code on a thread no one traces, and a signal sent to the process
    goes to the first thread, which sits in a wait that a single step
    only restarts. `tests/process_linux_trace.rs` has no harness for
    that reason.
  - *The status of a stop is whole in `waitid`*: `si_status` is the
    signal, or `event << 8 | signal`, or `SIGTRAP | 0x80`, as `wait4`
    has it above the low byte. riscv32 has no `wait4`.
  - A wait for a child to stop, when the child has ended, is `ECHILD`,
    with `WNOHANG` or without: it does not wait for nothing.
  - `PTRACE_SINGLESTEP` is `EIO` on riscv64, riscv32 and 32-bit ARM
    kernels (the three virtual machines), and steps on x86_64 and
    aarch64 kernels, for their 32-bit programs too (i686, and armv7 on
    the arm64 runners): the kernel counts, not the program. The test
    says which it met.
  - `PTRACE_GETSIGINFO` in a group-stop: a tracee that was seized
    answers, with the status of the stop as `si_code`; one that was
    attached says `EINVAL`, and its group-stop reports as the stop
    signal coming a second time. Such a tracee is told nothing of a
    `SIGCONT` until it is restarted.
  - *A filter's `SECCOMP_RET_TRACE` is about the thread that makes the
    call*: without a tracer of that thread that asked
    (`PTRACE_O_TRACESECCOMP`), `ENOSYS`.
  - *The registers beyond the general ones.* `NT_PRFPREG` is the
    `fxsave` image on x86_64 (512 bytes), the `fsave` one on x86 (108;
    `NT_PRXFPREG` has the `fxsave` one), `user_fpsimd_state` on aarch64
    (528) and the D extension on RISC-V (33 slots of 8 bytes, `fcsr` in
    the last). On 32-bit ARM it is the FPA, which no processor has had
    for decades: the VFP registers are `NT_ARM_VFP`, of
    `ARM_VFPREGS_SIZE` (260) bytes, which the structure pads to 264.
    `xsave`'s set (`NT_X86_XSTATE`) has its first 512 bytes in the
    layout of `fxsave` (measured: the same `mxcsr`), and the header at
    512.
  - *The sets whose length the processor decides*
    (`src/process/linux/ptrace/vector.rs`): views over a buffer the
    caller provides, which check the lengths the set itself says and
    name the parts with plain arithmetic on bytes; the parsers are
    compiled for the unit tests on every architecture, and public on
    their own. `NT_X86_XSTATE` is the standard form of `xsave`, not the
    compacted one (`__copy_xstate_to_uabi_buf`), with a part the thread
    does not use written as zeroes; **at 464 the kernel writes `XCR0`**
    (`USER_XSTATE_XCR0_WORD`), and not the `struct _fpx_sw_bytes` of a
    signal frame, which this first read and measured wrong. Where each
    part is comes from leaf 0xD of `cpuid` on the tracer's processor,
    which is the tracee's: on a Ryzen 9970X (Zen 5, no MPX) the set is
    2440 bytes, with `XCR0` 0x2e7, where Intel's layout of the same parts
    would end at 2696. Writing a register sets its bit in `XSTATE_BV`,
    without which the kernel resets the part. Measured (x86_64 and i686
    tracers): the `xmm` registers of the set are those of `NT_PRFPREG`;
    a helper loads `ymm7`, `zmm20` and `k3` and stops in one `asm!`
    block, the tracer reads the values, writes others, and the helper
    finds them once it goes on. (`syscall` overwrites `rcx` and `r11`
    before the stores after it: `clobber_abi("C")` declares them late,
    and an input pointer shared one, which hung the helper.) The parts
    of AMX are 17 (the configuration of the tiles, 64 bytes: palette,
    start row, then from 16 the bytes of a row of 16 tiles, from 48
    their rows) and 18 (eight tiles of 16 rows of 64 bytes), at 2752 and
    2816 on Intel's (the set is then 11008 bytes). `XCR0` at 464 is the
    kernel's `max_features`, with the tiles even for a thread that has
    not asked for them (`ARCH_REQ_XCOMP_PERM`): those it writes as
    zeroes, and refuses to take back (`validate_user_xstate_header`).
    Since `whole` covers every part named, a buffer of 4096 bytes is
    refused on such a processor; the kernel takes back only a whole set
    anyway (`count != fpu_user_cfg.max_size` is `EFAULT`). Unmeasured:
    no processor here has AMX, and the test says so.
    `NT_ARM_SVE` (`struct user_sve_header`, then FP/SIMD alone or the
    whole of SVE, `SVE_PT_SVE_*_OFFSET`), `NT_ARM_ZA` (`struct
    user_za_header`, then, with `PSTATE.ZA`, as many rows as the
    streaming vector length has bytes, from `ZA_PT_ZA_OFFSET` = 16:
    `ZA_PT_SIZE(vq)` is 16 + (16 vq)², 65552 at the longest; the header
    alone otherwise, and written alone it disables the array, in
    `za_get` and `za_set` of `arch/arm64/kernel/ptrace.c`), `NT_ARM_ZT`
    (64 bytes, zeroes while the array is disabled, enabling it when
    written) and `NT_RISCV_VECTOR` (five
    words, then 32 registers of `vlenb` bytes; `EINVAL` for a thread that
    has not used the vectors, read in the sources of 6.18) are compiled
    and checked against the kernel's macros by unit tests only: no
    machine here runs them, and the test of `tests/process_linux_trace.rs`
    says what it found where they do.
  - *The debug registers of x86* are reached through `struct user`:
    `u_debugreg` is at 848 on x86_64 and at 252 on x86 (measured with the
    C library's `sys/user.h`), and a 32-bit tracer on a 64-bit kernel
    gets the 32-bit offsets. The kernel validates `DR7` when it is
    written (alignment of the address to the length, a breakpoint of
    length 1) and puts the old value back when it refuses; it reads `DR7`
    back with the *global* enable bits where the tracer wrote local
    ones. A write watchpoint stops after the write (`TRAP_HWBKPT` in
    `si_code`, the bit of the register in `DR6`); on aarch64 a
    watchpoint stops before the access, read in the sources.
  - *aarch64's break and watch sets* (`user_hwdebug_state`): the read
    gives as many registers as the buffer holds, zeroes past what the
    processor has; the write takes registers in order, and one past what
    the processor has would be a breakpoint to reserve: oscall writes as
    many as `dbg_info` says. The control is `DBGBCR`/`DBGWCR`: byte
    select at 5, kind at 3, privilege at 1 (EL0 = 2), enable at 0; 32-bit
    ARM's `PTRACE_SETHBPREGS` takes the same.
  - *`PTRACE_SET_SYSCALL_INFO`* (6.16) wants the kind of stop the tracee
    is at (`EINVAL` otherwise), zero `flags` and `reserved`, and a size of
    at least the structure; the instruction and stack pointers it is
    given are not written. Measured on 6.18: the number of the call
    changed at its entry is the call made, and the value at its exit is
    what the tracee gets. `EIO` before.
  - *`PTRACE_SECCOMP_GET_FILTER` is told no length*: it writes the whole
    filter where it is pointed. A filter has at most `BPF_MAXINSNS`
    (4096) instructions, and oscall takes a buffer of exactly that, so
    that no filter, however the list changed between two calls, can
    overrun it. Filter 0 is the first installed (`get_nth_filter` counts
    from the oldest). It wants `CAP_SYS_ADMIN` of the initial namespace,
    a tracer with no filter of its own (`EACCES` otherwise), and
    `CONFIG_CHECKPOINT_RESTORE` (`EINVAL` without).
  - Docker's default filter lets `ptrace`, `process_vm_readv` and
    `process_vm_writev` through and refuses `pidfd_getfd` (`EPERM`);
    qemu-user has no `ptrace` (`ENOSYS`: a child that is to trace itself
    is not spawned). `process_vm_readv` needs a kernel built with
    `CONFIG_CROSS_MEMORY_ATTACH`, which those of `scripts/vm.sh` are.
- **What is mapped** (`mem::linux`): `/proc/self/maps` is read through
  a buffer of the structure, and answers `PROCMAP_QUERY` since Linux
  6.11. Under qemu-user the file is the emulator's own account of the
  program's memory and has no `ioctl`: `query` reads the text there,
  which is also what a unit test does everywhere, to compare the two.
  The name the `ioctl` gives has no escapes, and its size counts the
  byte that ends it; the text writes a line feed as `\012`.
- **Mapping over what is there, and hints** (`mem::unix`,
  `MapOptions::hint`). `replace_at` is `MAP_FIXED`, and a failure is left
  as the kernel left it: unlike a placeholder, the range may hold memory
  the caller still has, which a reservation put there "in case" would
  destroy when the kernel refused before touching anything, as it nearly
  always does. By the sources of `mm/vma.c` the range is unmapped before
  the steps that can still fail (the accounting of memory, the `mmap` of
  the file), and Linux 6.12 puts back what was there unless the pages
  were cleared, which for a file they are before its `mmap` is called. A
  hint is the address without `MAP_FIXED` (the kernel follows it when the
  range is free and above `vm.mmap_min_addr`); macOS starts looking for
  free space there, which is also what `at` stands on; Windows has none,
  and `sys/windows/mem.rs` asks for the address, then for none
  (`make_placed`). The tests do not map over free address space: another
  thread of the harness may have mapped there meanwhile.
- **File capabilities** (`process::linux`), as measured: removing them
  without `CAP_SETFCAP` is `EPERM` also when there are none, the kernel
  asking before it looks; root of a user namespace writes revision 2 and
  a reader above it finds revision 3 with the writer's root (the kernel
  converts, both ways); a directory takes the attribute (xfs); `/proc`
  has no extended attributes (`EOPNOTSUPP`). They do nothing on a
  filesystem mounted `nosuid`, which is how docker mounts a `--tmpfs`:
  `scripts/privileged.sh` asks for `suid`.
- **The listener of a child's filter** (`CommandExt::seccomp_listener`).
  The descriptor exists once the filter is installed, is close-on-exec,
  and from that moment the child may make no system call the filter could
  refuse or hand to a supervisor that does not hold the listener yet:
  it cannot send it, clear the flag, or wait. So the child, before the
  filter, creates a process that shares its memory and its descriptor
  table (`CLONE_VM | CLONE_FILES`), which has no filter. That process
  waits on a futex for the kernel to clear the address the child gave
  `set_tid_address`, which the kernel does, with a wake-up, when a
  process whose memory is shared runs a program or ends; it then reads
  the number the child stored (a write to memory, not a call) and sends
  the descriptor to the parent over a socket (`SCM_RIGHTS`). It still has
  the descriptor: `execve` gave the child a table of its own before it
  closed anything. To leave the program no child it does not know, that
  process is created by another that exits at once and is waited for
  (`__WALL`: it has no exit signal): it is an orphan. It also holds the
  write end of the pipe `spawn` learns of failures by, so `spawn` returns
  when it has sent and gone. A listener's `SECCOMP_IOCTL_NOTIF_SET_FLAGS`
  takes its flags as the argument itself, whatever its number says of a
  pointer; and the `pid` of a notification is a *thread*. of a small process can read 0** (`ru_maxrss`:
  the pages are counted per processor and added up in batches that grow
  with the number of processors). Measured for a libc-free test program
  started by a small parent on a machine with 192 processors; when the
  parent is large it does not show, because the value survives `execve`.
- **io_uring** (`io::linux`; the system calls and the layouts are in
  `sys/linux/uring.rs`).
  - The structures shared with the kernel (`io_uring_sqe`, `io_uring_cqe`,
    `io_uring_params`) have one layout on the six architectures: each
    64-bit member is at a multiple of eight, so that the alignment of
    `u64` (four on 32-bit x86) changes nothing. Their sizes are asserted.
    Pointers go in 64-bit members, zero-extended. On 32-bit targets the
    queues are mapped with `mmap2`, whose offset is in units of 4096
    bytes: the kernel's three offsets are multiples of it.
  - The queues: the program writes an entry and then the tail of the
    submission queue (`Release`), the kernel the head; the kernel writes a
    completion and then the tail of the completion queue, which the
    program loads (`Acquire`) before it reads the entry, and the program
    the head (`Release`). Without `SQPOLL` the kernel reads the submission
    queue during `io_uring_enter` only, which is why `push` publishes the
    tail at once and `submit` keeps no state: what there is to submit is
    the tail less the head. The array of indexes the kernel reads entries
    through is written once, as the identity.
  - `Setup` has no option that changes who owns the memory of the
    queues (`NO_MMAP`); without the array of indexes (`NO_SQARRAY`) the
    submission ring is its counters, mapped with the completions, and
    nothing is written to an array. The sizes of
    the entries can be doubled (`SQE128`, `CQE32`): the ring keeps a shift
    for each queue, maps and bounds the arrays by it, and every index goes
    through it; an ordinary `push` zeroes the second half of a wide entry.
    Completions of mixed sizes (`CQE_MIXED`, Linux 6.18) are read place by
    place: one flagged `IORING_CQE_F_32` takes the next place too, and
    moves the head by two; one flagged `IORING_CQE_F_SKIP` is the place
    the kernel leaves empty at the end of the queue when a wide one would
    not fit there (`io_cqe_cache_refill`), and is skipped. The kernel
    publishes both places of a wide one with one store of the tail;
    `pop_wide` still takes one whose second place is not published yet
    for not there yet, and never reads a second half past the end of the
    array. Measured with `IORING_NOP_CQE32` on a queue of eight places,
    over rounds that wrap where a wide one does not fit. Entries of mixed
    sizes (`SQE_MIXED`) are not in 6.18.
  - **A thread of the kernel that submits** (`SQPOLL`) reads the tail at
    any time, which `push` already allowed for (the entry, then the tail
    with `Release`). What it adds is the wake-up: the thread sets
    `IORING_SQ_NEED_WAKEUP` and then looks at the tail once more, the
    program stores the tail and then looks at the flag, and one of the two
    must see the other: a full barrier (`fence(SeqCst)`) between the
    program's store and its load, as liburing has. Measured on Linux 6.18:
    `io_uring_enter` returns the count it was given, not what the thread
    took; and the thread of a new ring is asleep at once on the 64-bit
    kernels (x86_64, riscv64) and awake on the 32-bit ones (arm, riscv32)
    for as long as the test waited, a minute. (The thread compares the
    clock with a deadline that starts at 0, and the kernel's clock starts
    five minutes before its 32 bits wrap: `sqpoll.c`, `INITIAL_JIFFIES`.
    The cause is read from the sources, not measured.) Nothing may count
    on either.
  - **What is in flight is counted from the queue**: entries pushed, less
    those the kernel has not taken (tail less head), less final
    completions. Not from what `io_uring_enter` returns, which a thread
    that submits never says, and which by the sources of Linux 5.10 leaves
    out an entry that failed to start (not measured: no such kernel at
    hand).
  - **The ring asks what the kernel has when it is made**
    (`IORING_REGISTER_PROBE`, one more system call in `Ring::new`), and
    `push` refuses the entry of an operation that is not there. For a
    registration the kernel says `EINVAL` whether it does not know it or
    finds it wrong; `or_unsupported` makes that `Unsupported` when an
    operation that came with the same release is missing (`MSG_RING` for
    registered ring descriptors, 5.18; `SOCKET` for rings of buffers and
    sparse tables, 5.19; `MKDIRAT` for the limit on workers, 5.15;
    `SEND_ZC` for the range of direct descriptors and cancelling
    synchronously, 6.0; `FTRUNCATE` for busy polling, 6.9). The affinity of workers came with 5.14, which
    brought no operation: the witness is the feature `RSRC_TAGS` (5.13),
    one release early. Linux 6.12 (the clock of waits, cloned buffers,
    incremental rings of buffers) brought none either, and its witness is
    the feature `MIN_TIMEOUT` of the same release; 6.13 (resizing, regions
    of memory, static tracking of NAPI) is told from 6.12 by nothing, and
    says `EINVAL` there. A region for the arguments of waits is refused
    with `EINVAL` too by a 6.13 ring that is not disabled, which the ring
    tells itself (it remembers whether it was made disabled and enabled
    since), so that `EINVAL` from a disabled ring is a kernel without
    regions; a static mode of NAPI is refused by 6.9 to 6.12 for setting
    what they take as reserved, and nothing else in that registration
    can be refused with `EINVAL` when the mode is right. None of
    this could be run on an old kernel: every machine at hand, and CI,
    has 6.x.
  - **`Sqe::flags` drops `FIXED_FILE` and `BUFFER_SELECT`.** With the
    second, the kernel writes to the memory of a group, which only an
    `unsafe` constructor may ask for (`Sqe::buffer_select`): were the
    flag settable in safe code, dropping a `BufRing` could free memory
    under an operation that no `unsafe` block ever vouched for.
  - **A ring of buffers** (`BufRing`): the tail the program writes is the
    last two bytes of the *first entry* of the ring (`struct
    io_uring_buf_ring` is a union), so an entry is written member by
    member, never whole. One mapping holds the ring, a byte of state for
    each buffer, and the buffers. `Drop` asks the kernel to forget the
    group, through a duplicate of the ring's descriptor (the `Ring` may be
    gone, and its number reused), and unmaps only if the kernel did, or
    says there is no such group (`ENOENT`): a ring of one thread refuses
    another thread's registrations (`EEXIST`), a restricted ring refuses
    them all (`EACCES`), and the kernel would go on writing to the
    buffers. The memory is then leaked.
  - **Several completions.** As measured on Linux 6.18 (x86_64, and the
    virtual machines): a multishot receive that finds no buffer ends with
    `ENOBUFS` and no `IORING_CQE_F_MORE`; a multishot timeout of a count
    ends with the flag cleared on its last expiry, with no completion
    after it; cancelling by handle with nothing in flight completes with
    0, not `ENOENT`, because all are asked for
    (`IORING_ASYNC_CANCEL_ALL`). A zero-copy send to a socket that is not
    connected fails with `EPIPE` *and* `IORING_CQE_F_MORE`, and its
    notification follows: the kernel had started on it. Over the loopback
    interface the kernel copies what a zero-copy send was given
    (`IORING_NOTIF_USAGE_ZC_COPIED`), and still posts both completions.
  - **Updates and direct descriptors**, as read in the sources of Linux
    6.18 and measured there: updating a *link* timeout takes
    `IORING_TIMEOUT_UPDATE` as well as `IORING_LINK_TIMEOUT_UPDATE` (the
    kernel takes an entry without the first for a removal, and answers
    `ENOENT`); updating a poll changes what it waits for, never whether
    it is a multishot one (only the low 16 bits of the events are
    replaced), so `poll_update` takes no such flag. The kernel refuses
    `O_CLOEXEC`/`SOCK_CLOEXEC` with a direct descriptor, so the direct
    forms leave it out (`OpenHow::direct` for `openat2`, whose structure
    is the caller's); a multishot accept into the table only takes "any
    place". "Any place" is looked for from after the last place filled,
    not from the first free one. `FIXED_FD_INSTALL` refuses an entry with
    a personality (`EPERM`). `openat2`, `bind`, `epoll_ctl`, `setxattr`
    and the timespec of an update are copied when the entry is
    submitted; `getxattr` and `epoll_wait` write at completion, which is
    what their contracts say.
  - **Rings of buffers keep a map of where each buffer was put.** A
    bundle is taken from the head of the ring, in order, from the buffer
    the completion names: `take_bundle` looks that buffer's position up,
    reads which buffer it put at each following place, and checks that
    each is still the one put there and still the kernel's before taking
    any. The count is the bytes over the size of a buffer, rounded up:
    the kernel fills each before the next, and since 6.18 does not go on
    after a buffer it mapped short (`IORING_RECV_PARTIAL_MAP`). Measured:
    a bundle of 40 bytes on a Unix stream came as 32 and 8, two
    completions, not one. An incremental group (`IOU_PBUF_RING_INC`)
    moves the address and the length of the entry in the ring as it
    uses a buffer, and posts `IORING_CQE_F_BUF_MORE` while it keeps it;
    the offset of a piece is counted by the program. In the locked path
    the kernel commits the length it read, in a worker the length it was
    asked for: with a length of 0 that is the rest of the buffer, which
    ends it, and the count stays right; hence the contract of
    `IncBufRing::take`. The bookkeeping of both kinds lives in the
    mapping, after the ring, where the kernel never looks.
  - **Sending from a group** (`SendBufRing`): the kernel picks buffers
    from the head of the ring, and for a send (`io_buffers_select`, from
    6.10 to 6.18 as read) moves the head past all it picked *at once*,
    before it sends; a short send of a bundle is retried from where it
    stopped without picking again, and the completion has the bytes
    sent in all and the first buffer of the pick. So the count tells how
    many buffers were sent (the last perhaps in part), not how many were
    picked: a send that fails or ends short leaves picked buffers the
    completion does not cover. Those are freed by the next completion,
    which names a buffer after them (everything before the head of the
    pick was picked by an entry that completed, as long as one entry at a
    time sends from the group, which is the contract of `complete`), or
    by `reclaim`, which reads the kernel's head
    (`IORING_REGISTER_PBUF_STATUS`). A bundle that finds more queued when
    it is done goes on (`IORING_CQE_F_MORE`), each completion a whole
    pick. Measured on 6.18: one buffer a send without a bundle, many
    with; a send to a closed peer completes with `EPIPE` and the first
    buffer named, the buffers gone from the ring. A group with nothing
    queued is `ENOBUFS`, with no buffer named.
  - **`recvmsg` as a multishot**: each buffer holds `struct
    io_uring_recvmsg_out`, then exactly the room the `msghdr` of the entry
    gave the address and the control messages, whatever was received,
    then the data. The header has the length of the address before it
    was cut, that of the control messages written, and that of the data
    before it was cut (`io_recvmsg_multishot`); `RecvMsgOut::parse`
    takes the lengths of the room from the caller's `MsgHdr` and bounds
    every slice by the buffer and by its room. The kernel copies the
    `msghdr` when the entry is submitted and uses only its lengths.
  - **The region of waits** is memory of the program's
    (`IORING_MEM_REGION_TYPE_USER`): a page the ring maps and keeps, which
    the kernel pins and maps for itself, so the offset to map one the
    kernel allocates, which its interface does not give, is not needed.
    `wait` writes `struct io_uring_reg_wait` at offset 0 and passes the
    offset, with `IORING_ENTER_EXT_ARG_REG`, in place of a pointer; the
    kernel reads it during the call only, which takes `&mut`. Registering
    one needs a ring that is disabled (`io_register_mem_region`), there is
    no unregistering, and the page outlives the descriptor in `Drop`.
  - **Cancelling synchronously** returns, for one operation, once it is
    cancelled or done (it waits on the completion queue's wait queue
    while the operation runs, `-EALREADY`), and for "all" or "any" the
    count it found, at once (`__io_async_cancel` counts the running ones
    without waiting). While it waits it looks again only when a
    completion is posted, or at the timeout. Measured: a timeout's
    completion is in the queue when the call returns; a read of a pipe
    handed to a worker (`IOSQE_ASYNC`) is interrupted and waited for,
    except now and then (one run in tens to a hundred), when the first
    look finds it running in the worker (`EALREADY`) and the worker then
    turns it into a wait for readiness, which no completion comes to
    find: the call waited for its whole timeout, a minute, and the next
    call found the read at once. (That the worker turns it into a wait
    is read from the sources, not seen.) Hence a timeout is worth giving.
  - **Resizing** (`IORING_REGISTER_RESIZE_RINGS`, Linux 6.13, rings that
    defer their work): the kernel writes back the offsets of the new
    queues but not that of the array of indexes, which it neither fills
    nor copies; writing the identity at offset 0, as a first version did,
    overwrote the heads and tails (measured: a completion read back as
    zeros). So only a ring without the array (`NO_SQARRAY`) is resized.
    The kernel copies what is queued and not taken, and sets
    `IORING_SQ_NEED_WAKEUP`, which only matters to a thread that submits,
    which such a ring cannot have. The ring maps the queues again at the
    same offsets and drops the old mappings.
  - **The limit on unbounded workers reads as 0 when there is none**:
    it starts as `RLIMIT_NPROC`, which the kernel keeps in an `int`
    (measured: 0 for root in the privileged container, where the limit
    is infinite, and a number everywhere else; the cause is read from
    `io-wq.c`).
  - **Completions deferred to the thread** (`DEFER_TASKRUN`): measured,
    the completion of a read of a pipe was not in the queue 50 ms after
    the pipe was written to, and was after `io_uring_enter` with
    `GETEVENTS` and a count of 0. `Ring::ready` is no way to wait on such
    a ring.
  - **A registered ring descriptor is the thread's.** Entered from
    another thread, the index names nothing there (measured: `EINVAL`
    from a thread that never used io_uring; `EBADF`, by the sources, from
    one that did), or the ring *that* thread registered. Nothing in oscall
    can tell threads apart without a system call, so `register_ring_fd`
    documents it and `Drop` does not unregister (it may run elsewhere, and
    would end another ring's registration).
  - **32-bit programs on a 64-bit kernel** (the i686 tests on x86_64):
    the kernel reads `struct msghdr`, `siginfo_t` and the mask of
    processors in their 32-bit layouts for a ring such a program made
    (`ctx->compat`), which the tests of `sendmsg`, `recvmsg`, `waitid` and
    the affinity of workers pass by.
  - `io_uring_enter` returns the count of entries it submitted rather
    than the error of the wait, when it submitted any: a timeout
    (`ETIME`) or a signal only shows when nothing was submitted.
  - Closing the ring does not end its operations before `close` returns:
    the kernel cancels them from a work queue (as its sources read; not
    measured). Hence the contract of the constructors that take a
    pointer: valid until the completion is taken, not until the ring is
    dropped.
  - **Where there is none**, as measured: Docker's default system call
    filter answers `EPERM` to `io_uring_setup` (the fullrust jobs of CI
    and of `scripts/check.sh`), and the qemu-user of the fullrust image
    `ENOSYS`. The tests then skip, and say so; `OSCALL_REQUIRE_IO_URING=1`
    makes a skip a failure, which CI sets for the Linux runners
    themselves (x86_64 and aarch64, and the static musl builds that run
    natively, 32-bit x86 included). To run them under fullrust, by hand:
    `docker run --security-opt seccomp=unconfined ...` with the command of
    `scripts/check.sh` (x86_64 and x86 then pass; aarch64 and armv7 are
    emulated, and skip). `scripts/privileged.sh` runs them, required, in
    its container, which has no filter: that is where they execute for
    the fullrust targets of x86_64 and x86. `scripts/vm.sh` runs them,
    required, on kernels of riscv64, riscv32 and arm (Linux 6.18 built
    with `CONFIG_IO_URING`), where qemu-user has nothing; `tests/vm_init.rs`
    brings the loopback interface up for them.
  - **The kernel's older asynchronous I/O is no substitute** (`io_setup`,
    `io_submit`, `io_getevents`; nothing in oscall uses it). Docker's
    filter allows it and qemu-user answers `ENOSYS` to `io_setup`. And
    `io_submit` does a buffered operation before it returns: that of a
    read of an empty pipe returned when the pipe was written to, 300 ms
    later, and that of a read of 1 MB of a file with its completion
    already there to collect (measured on x86_64, natively and under
    Docker's filter).
- **The arguments and the environment** (`sys/linux/env.rs`) are read
  from `/proc/self/cmdline` and `/proc/self/environ`, for the reason the
  auxiliary vector is read from `/proc`: they sit above the initial stack,
  and nothing in a process without libc has a pointer to them. (The `std`
  of fullrust keeps them in private statics and exports no symbol; a C
  library has `environ`, which oscall does not link.) What that means, as
  measured:
  - They are the values the process was *started* with. `setenv` and
    `std::env::set_var` change a copy the runtime keeps, and fullrust's a
    private map: neither shows.
  - A process that made itself not dumpable (`PR_SET_DUMPABLE` 0) and is
    not root still reads `cmdline`, and is refused `environ` and `auxv`
    (`EACCES`: the files then belong to root, and those two are mode 400).
  - qemu-user answers `/proc/self/cmdline` with the arguments of the
    program it runs, not its own, and `environ` is the emulator's, which
    is the program's (the tests compare both with `std` there).
  - Both are read whole into the caller's buffer, with one read more to
    tell a buffer that is exactly full from one that is too small.
- **A thread made with `clone`** (`thread::linux::spawn_raw`,
  `sys/linux/thread/spawn.rs`).
  - *What it is not.* It has the thread pointer of its creator (no
    `CLONE_SETTLS`): what reads thread-local storage reads the creator's,
    while the creator does. Under fullrust that includes the allocator,
    which finds the heap of the thread through that block on every call
    (read in fullrust's `std`: `tls::heap()`, in the patch of
    `sys/pal/fullrust`); fullrust builds the block in its own wrapper of
    `clone`, a hidden symbol, and exports nothing to build one with. So
    the code of such a thread runs `core` and oscall, and the tests of it
    do not even assert: they store what they saw in statics.
  - *The flags* are exactly `CLONE_VM | CLONE_FS | CLONE_FILES |
    CLONE_SIGHAND | CLONE_THREAD | CLONE_SYSVSEM | CLONE_CHILD_CLEARTID`.
    They are the flags a C library gives, and qemu-user, which answers
    `clone` itself, makes a thread of them (measured on aarch64, arm,
    riscv64 and riscv32 under qemu 10; what it does with another set was
    not tried).
  - *Joining* waits on the word the kernel clears and wakes when the
    thread is gone. That wake-up is not a private one (`FUTEX_WAKE`
    without `FUTEX_PRIVATE_FLAG`, as `kernel/fork.c` reads), and a
    private wait is on another queue: `sync::wait` cannot be used for
    it. The wait in `spawn.rs` is the plain `FUTEX_WAIT`.
  - *A detached thread unmaps its own stack*, which it is standing on:
    `munmap` and `exit` are made from registers by one block of assembly
    with nothing between them. Before that the thread calls
    `set_tid_address(0)`: the word the kernel clears when a thread ends
    is in that mapping, and between the `munmap` and the end of the
    thread another thread can map something at the same address, into
    which the kernel (or qemu-user, which does the clearing itself)
    writes a zero. Measured, as armv7 fullrust binaries under the
    qemu-user of the fullrust image, the tests of `thread` run in a
    loop: without the call 16 runs of 12 000 ended with `SIGSEGV` (13 of
    6000 as a user, 3 of 6000 as root; so did one on master's CI), none
    of 6000 when the test that detaches threads was left out, and with
    the call none of 12 000. It was not seen on another target (300
    runs of the armv7 musl binary under qemu 10 without the call), which
    says how narrow the window is there, not that there is none: the
    kernel writes that zero too (`mm_release` in `kernel/fork.c`). musl
    does the same before it unmaps the stack of a detached thread. A
    joined thread has no such window: its stack is unmapped by whoever
    joins, after the zero is written. Who unmaps is
    settled by one atomic, swapped by the thread when its function
    returns and by the handle when it is dropped.
  - *Signals* are all blocked in the thread (the mask is set around
    `clone` and inherited): a handler of the program's would otherwise
    run on a thread its runtime does not know.
  - *The assembly* is one naked function per architecture, after
    `clone_vfork` of `process.rs`, with the address of the word as the
    fifth argument of `clone` everywhere but on x86_64, where it is the
    fourth (`CONFIG_CLONE_BACKWARDS`, which 32-bit x86, arm, aarch64 and
    riscv select). The stack is aligned
    to 16 bytes at the call of the thread's function on every
    architecture (8 on arm, which wants no more).
  - *Where its stack is* (`thread::linux::stack_bounds`): the control
    blocks of the threads that run are a list, which the thread asking
    reads for the one whose stack holds the address of a local variable.
    Readers count themselves and take no lock, so that a signal handler
    may ask (the question a handler of `SIGSEGV` has, for an overflow);
    changes take a spin lock, and a block taken out waits for the count
    to be 0 before its mapping may go: a reader that started before it
    left the list may be on it, one that started after cannot reach it
    (sequentially consistent operations on both sides). The thread
    takes itself out when its function returns, before anything may
    unmap, and the joiner does it again, for a thread that ended another
    way. The first thread's stack is the mapping the kernel names
    `[stack]` (`PROCMAP_QUERY` or the text of `/proc/self/maps`), down to
    the soft `RLIMIT_STACK`.
- **Name resolution** (`net::resolve`, `sys/linux/resolve.rs`): the kernel
  has none, and the C library's is out of reach, so the Linux backend
  reads the `hosts` line of `/etc/nsswitch.conf` (`net/dns/conf.rs`
  parses it, actions included) and asks its sources in order: `files`
  (`/etc/hosts`), `dns` (`net::dns` with the servers of
  `/etc/resolv.conf`, and `LOCALDOMAIN` and `RES_OPTIONS` read from
  `/proc/self/environ` unless `AT_SECURE`), `myhostname` (`uname`, the
  interface addresses, and the default routes of `sys/linux/route.rs`
  for `_gateway` and `_outbound`), `resolve` (`net/dns/varlink.rs`: `systemd-resolved` on its
  Unix socket, JSON ended by a NUL). Each source gives a status
  (`SUCCESS`, `NOTFOUND`, `UNAVAIL`, `TRYAGAIN`) as glibc's modules do,
  and a source oscall does not know is `UNAVAIL`. The files are read a
  line at a time through a buffer on the stack. The addresses are then
  ordered by RFC 6724 (`net/dns/sort.rs`, public as `dns::sort`): a
  datagram socket connected to each address sends nothing, and its local
  address is the source the rules compare, or it fails when the machine
  has no route (how a machine without IPv6 gets `127.0.0.1` before
  `::1`). On Linux two netlink dumps (`sys/linux/route.rs`, on the
  `NETLINK_ROUTE` socket of `sys/linux/net.rs`) say which sources are
  deprecated or home addresses and which interfaces are tunnels (rules
  3, 4 and 7), and `/etc/gai.conf` gives the policy table (`Policy` in
  `sort.rs`: fixed tables of 32 entries, longest prefix wins). The
  comparison is an insertion sort of its own, which needs nothing of the
  rules to be a total order.
- A libc may be present in the process (plain Linux targets) and knows nothing
  of what oscall does. Do not touch what libc keeps state about: the program
  break, thread creation, `fork` without an immediate `exec`, signal
  dispositions libc reserves. (`thread::linux::spawn_raw` creates a thread
  libc does not know of, and its contract is that the thread stays out of
  libc's way: see above.)

- **What a child sets about itself** (`process::unix`) is prepared by the
  parent as plain data (`process/setup.rs`) and applied by the child with
  system calls, in this order, which matters: the limits
  before the identity (raising a hard limit needs the privilege about to be
  given up), groups before group before user, and `PR_SET_PDEATHSIG` after
  them all, because the kernel clears it whenever the effective user or
  group changes. Capabilities and the system call filter
  (`process/cred.rs`) go around that: `PR_SET_KEEPCAPS` and the bounding
  set *before* the identity (dropping from the bounding set takes
  `CAP_SETPCAP`, which a change of user gives up, and the permitted set
  must survive that change for what follows), then, last before `execve`,
  `capset`, the ambient set and the filter: under a filter nothing but
  `execve`, and `write` and `exit_group` if it fails, may be assumed
  allowed. The identity calls are the kernel's, which act on one
  thread (libc's versions tell every thread; the child has one), and on x86
  and arm they are the `32` variants: the plain ones take 16-bit ids.
- **The parent death signal is about a thread**: it is sent when the thread
  that created the child ends, not the process (measured: a child spawned
  from a thread that returns dies at once, the process going on).
- **A forked child holds every descriptor of the process**, those other
  threads opened included, for as long as it lives: a pipe another test
  has closed its end of stays open, and its writer gets no `SIGPIPE`, its
  reader no end of stream. Tests of `fork` run in a helper process for
  that reason, never in the harness process. The child of a `spawn` is
  such a process too, until it runs its program: a test that writes a
  program and runs it finds it "busy" (`ETXTBSY`, measured once on a CI
  runner) when another test created a child while the file was open for
  writing, and has to try again.

## macOS

Declare `libSystem` functions in `unsafe extern "C"` blocks. `sys::cvt`,
`sys::cvt_long` and `sys::last_error` turn the `-1`/`errno` convention into
a `Result`.

- **Variadic functions must be declared variadic** (`fn open(path: *const
  c_char, flags: c_int, ...) -> c_int;`, likewise `fcntl`, `ioctl`,
  `openat`): on aarch64 macOS variadic arguments are passed on the stack, and
  a non-variadic declaration silently passes garbage.
- On x86_64, functions that use `struct stat`, `dirent` or `statfs` need the
  `$INODE64` symbol suffix (see `sys/apple/mod.rs`); `$NOCANCEL` and
  `$DARWIN_EXTSN` variants exist for some others. Check what the `libc` crate
  or Apple's headers do for each function.
- **Extended attributes** (`fs::unix`, `sys/apple/fs/xattr.rs`), as
  measured on the CI runners of both architectures: the functions take a
  position, which is 0 for anything but the resource fork, and options,
  where `XATTR_NOFOLLOW` replaces Linux's `l` functions. A length is
  asked for with a *null* buffer: a buffer of size 0 that is not null is
  one that is too short (`ERANGE`), which is what an empty Rust slice
  would be. A missing attribute is `ENOATTR` (93), where Linux says
  `ENODATA` (61, a number macOS has for something else). A symbolic link
  has attributes of its own, and a name needs no prefix: on Linux a link
  has no `user.` attribute (`EPERM` to set or remove one) and a name
  without a class is `EOPNOTSUPP`.
- The oldest macOS supported is 11. Do not use functions newer than that
  without a fallback: look them up with `dlsym(RTLD_DEFAULT, ..)` when
  first needed, as `sys/apple/sync.rs` does, never by declaring them.
  `mkfifoat` and `mknodat` (macOS 13, for `fs::unix::mkfifo_at` and
  `mknod_at`) are two: without them the call fails with `ENOSYS`, as no
  other way keeps the lookup under the directory.
- **Locks on a range** (`fs::lock_range`) are open file description locks
  here too: `fcntl` with `F_OFD_SETLK` (90) and `F_OFD_SETLKW` (91). The
  kernel has had them since macOS 10.12 and `fcntl` of libSystem has
  passed their argument as a pointer since 10.15 at least (it reads an
  `int` for a command it does not know), but `<sys/fcntl.h>` kept them
  under `PRIVATE` until the SDK of macOS 14 (XNU's `bsd/sys/fcntl.h`,
  `bsd/kern/kern_descrip.c` and `libsyscall/wrappers/cancelable/fcntl-base.c`,
  read at xnu-6153, xnu-7195 and later). The numbers are declared here, so
  nothing is looked up. The kernel keeps one list of locks for a file:
  those of `flock` are in it under the same owner, the open file, so that
  `fs::lock` and `fs::lock_range` conflict between two opens and replace
  each other on one (read in `bsd/kern/kern_lockf.c`; that they conflict
  is tested).
- **`fs::Watcher`** (`sys/apple/fs/watch.rs`) is a kqueue of its own with
  one `EVFILT_VNODE` filter, `EV_CLEAR`, on the directory opened with
  `O_EVTONLY` (0x8000, which does not keep the volume from being
  unmounted), for `NOTE_WRITE`, `NOTE_EXTEND`, `NOTE_LINK`, `NOTE_DELETE`,
  `NOTE_RENAME` and `NOTE_REVOKE`. Its `struct kevent` and constants are
  declared again there, apart from `sys/apple/event.rs`. Whatever the
  filter says is one `Rescan`: a vnode event has no name, and says nothing
  of what is written inside the entries. The kqueue is what the handle of
  the watcher is, readable for `poll` when the filter has fired.
- Structure layouts are the same on x86_64 and aarch64, but verify each one
  against Apple's headers (the `libc` crate's `src/unix/bsd/apple` is a good
  transcription).
- **`posix_spawn` cannot set limits, a user, groups or a file creation
  mask.** A command that asks for one is spawned by `fork`; the child calls
  async-signal-safe functions only (`setsid`, `setpgid`, `dup2`, `open`,
  `umask`, `setrlimit`, `setgroups`, `setgid`, `setuid`, `chdir`) and then
  replaces itself with the program by `posix_spawn` with
  `POSIX_SPAWN_SETEXEC`, which still does what only it can: close every
  other descriptor (`POSIX_SPAWN_CLOEXEC_DEFAULT`) and reset the signals.
  The standard descriptors are installed by the child itself, with the
  file actions only marking them as inherited: with `POSIX_SPAWN_SETEXEC`
  a `dup2` action whose source is close-on-exec, as every descriptor of
  oscall is, fails with `EBADF` (measured on the CI runners of both
  architectures), where the same action works when a process is spawned.
  Everything else keeps the plain `posix_spawn`.
- **The first place of a process's list of groups is its own group's.**
  `setgid` writes the group there, over what `setgroups` put (measured: a
  child given the group 4242 and the groups 7 and 8 had 4242 and 8). The
  list given to `setgroups` is therefore the group the child is to have,
  then the others: 16 places in all. And `id` does not show the list of a
  process whose user it knows, root included: it asks the directory, which
  has more groups (23 for root on the CI runners). A test reads the list
  from a child whose user no one knows, or with `getgroups`. None of this
  runs in CI, where the tests are not root: `sudo` the test binary on a
  `wip/` branch to check a change.
- **POSIX asynchronous I/O** (`io::macos`, `sys/apple/aio.rs`), as measured
  on the CI runners: macOS 15.7 on x86_64 and macOS 26.7 on aarch64. They
  differ in several places, by the version of the system rather than by
  the processor as far as can be told.
  - *The layouts.* `struct aiocb` is 80 bytes and `struct sigevent` 32 on
    both (a C program compiled on each runner printed the sizes, the
    offsets and the constants); they are asserted in the file.
  - *What it takes.* Files, and what is a file to the kernel: a FIFO, a
    character device (`/dev/null`, `/dev/zero`), a directory, whose read
    completes with `EISDIR`. A pipe or a socket is refused when the
    operation is submitted (`ESPIPE`). The offset is ignored on a FIFO,
    and a write to a file open for appending appends whatever the offset.
    More than `INT_MAX` bytes is `EINVAL`, as is a negative offset.
  - *Every refusal is `EAGAIN` on macOS 15*: a closed descriptor, one open
    the wrong way, a pipe, a negative offset, a notice the kernel does not
    know, and too many operations. macOS 26 answers `EBADF`, `ESPIPE`,
    `EINVAL` and keeps `EAGAIN` for the last. A test of a refusal accepts
    `WouldBlock` in the place of any other kind.
  - *The limits* are `kern.aioprocmax` (16) for a process and
    `kern.aiomax` (90) for the system. An operation holds its place from
    `aio_read` until `aio_return`, not until it is over: 16 reads that
    were complete and not returned made the seventeenth fail. Hence
    `sys::aio::take`, which returns as soon as `aio_error` says the
    operation is over, and `Drop`, which does too.
  - *`aio_error`, `aio_return` and `aio_suspend` know a block by its
    address* and only while it holds its place: all three answer `EINVAL`
    for a block that was returned, or never submitted, and `aio_suspend`
    also for a list of nothing but null pointers. (It does not wait on
    what it does not know.) `aio_return` on an operation that runs is
    `EINPROGRESS`. The result of a cancelled operation is -1, with an
    `errno` that `aio_return` does not set on macOS 15: the error is
    `aio_error`'s (`ECANCELED`), which is why `take` asks it first.
  - *`aio_suspend`* waits for the operations listed and no other: one that
    completes and is not in the list does not end it. Its timeout is kept
    (20 ms took 20.4 to 21.4 ms, zero 40 to 90 µs) and reported as
    `EAGAIN`.
  - *The threads.* macOS 15 runs the operations of every process on four
    threads of the kernel (`kern.aiothreads`): of 16 reads of a FIFO
    nobody writes to, 4 ran and 12 stayed queued, and a read of a file
    submitted then was not started in 2 s, by that process or by another
    one: four reads that wait stop the asynchronous I/O of the machine.
    macOS 26 has the same value
    and does not keep to it: the 16 all ran, and a read of a file by
    another process meanwhile took 5 ms. So the number that can be
    cancelled depends on the system: `aio_cancel` gives up what is queued
    (`AIO_CANCELED`, and the operation is over at once with `ECANCELED`)
    and nothing that runs (`AIO_NOTCANCELED`); a block the kernel does
    not know is `AIO_ALLDONE`.
  - *An operation that runs holds its descriptor, and on macOS 15 its
    process.* `close` on a descriptor with a read of a FIFO in flight
    did not return in 3 s, and returned when the FIFO was written to (both
    systems); with a read still queued it returned at once and the read
    was cancelled. A process that called `exit` with such a read in flight
    was still there 4 s later on macOS 15, and ended at once on macOS 26.
    The tests that hold operations in flight give each of them its byte
    before they end.
  - *The notices.* `SIGEV_SIGNAL` delivers its signal; `SIGEV_THREAD` and
    anything else is refused (`EINVAL`). `kevent` refuses `EVFILT_AIO`:
    `ENOTSUP` on macOS 15, `EPERM` on macOS 26.
  - *Flushing.* `aio_fsync` takes `O_SYNC`, `O_DSYNC` and 0, and wants a
    descriptor open for writing (`EBADF` on one open for reading; on a
    FIFO it completes with 0). It is `fsync` and not `F_FULLFSYNC`, by
    the kernel's sources; nothing here can measure the difference.
  - *What a test can hold in flight* is a read of a FIFO opened for
    reading and writing, which waits until a byte is written: a file is
    read at once (64 MB of a sparse file in 40 to 180 ms). And the tests
    of `tests/io_macos.rs` take a lock each: the 16 places are the
    process's, and the harness runs the tests of a file in one process.
  - *A null buffer is refused whatever the length* (`EINVAL`, or the
    `EAGAIN` of macOS 15): a read of nothing wants an address all the
    same, which a `Vec` that holds nothing has.
  - *`lio_listio`* takes 16 blocks (`AIO_LISTIO_MAX`), reads and writes
    only. **It looks at every block before it queues any**: with one
    block the kernel refuses (a write on a descriptor open for reading)
    between two it would take, none was queued, whether the call was to
    wait or not, and the call returned that refusal (`EBADF`; `EAGAIN` on
    macOS 15). **Short of places it queues what fits**: of four blocks
    with two places left in the process, the first two were queued and
    the call returned `EAGAIN`. Which of the two happened is told by
    `aio_error` on each block, which knows a block the kernel has and
    answers `EINVAL` for one it has not: `Batch` asks it. An operation
    that fails by itself (a read of a directory) is no failure of the
    call, which with `LIO_WAIT` returned 0 once both were over.
  - *The notice by signal.* The signal comes when the outcome is there:
    `aio_error` was never `EINPROGRESS` once the signal was told. Signals
    merge: 8 writes of a file that ask for one each were told by 1 to 3
    deliveries. The notice of `lio_listio` is sent once, when the last
    operation of the list is over: with 2 of 3 over nothing came in
    150 ms, and one signal came with the third. (`Batch` clears the
    notice of each block before it submits: whether the kernel would
    send those as well was not measured.) A number that is no signal (0,
    -1, 1000) and `SIGKILL` are refused when the operation is submitted;
    `SIGSTOP` was not tried. An operation whose notice is `SIGIO`, ended
    with no handler for it, left the process alone: the system discards
    that signal by default, which is why it is the one `io::macos`
    names.
  - *A control block the caller provides* (`Block`). The kernel knows an
    operation by the address of its block, and `Block` is sound for the
    promise of `Pin`: what is pinned is dropped before its memory is used
    for anything else, and the drop of a block in flight cancels and then
    waits, with no limit (`Core::finish(None)`), where an `Operation`
    waits 5 s and leaks its allocation. The buffer has no such promise (a
    `Box::pin` that is forgotten is never dropped, and a borrow it held
    ends), hence `unsafe` reads and writes and a safe flush. `Operation`
    and `Block` share `Core` (the block, its state, its outcome) and
    `wait_on`; without `alloc`, `wait_blocks` lists 32 blocks in flight
    at most. `BlockBatch` is `Batch` for blocks: it borrows each block
    as a `Pin<&'a mut Block>`, in an array of `AIO_LISTIO_MAX` places, and
    the list of `lio_listio` is another such array on the stack, so it
    needs no `alloc` either. What it adds is the same `prepare` with the
    notice cleared, and the same look at each block with `aio_error`
    after the call; a block is borrowed until the batch is submitted or
    dropped, and from then on the promise of `Pin` covers it as it covers
    one started alone. Its tests are `mod block` of `tests/io_macos.rs`,
    which needs no `alloc`; the refusal of a list in part and the limit of
    the process are measured once, on `Batch`.
  - *The rest of what the system has.* `preadv` and `pwritev` are in
    `libSystem`; `F_NOCACHE` is accepted and asks no alignment of a
    read.
  - *libdispatch* (`dispatch_io_create`, `dispatch_io_read`,
    `dispatch_read`...) is the other asynchronous I/O of the system, and
    oscall makes nothing of it. What its headers declare takes blocks.
    `libSystem` also exports a variant of each that takes a function and
    a context (`dispatch_read_f`, `dispatch_write_f`,
    `dispatch_io_create_f`, `dispatch_io_read_f`, `dispatch_io_write_f`,
    `dispatch_io_barrier_f`, `dispatch_data_create_f`: `dlsym` finds
    them all on macOS 15 and 26), which the sources of libdispatch
    declare in a private header (`io_private.h`; the SDK of the runners
    was not searched for them): no interface to build on. A
    block can be had without a compiler that knows them, as a structure
    whose layout the block ABI fixes: one made by hand in a test, with
    nothing captured (`_NSConcreteGlobalBlock`), was called by
    `dispatch_read` with the 4096 bytes asked for, on a thread of
    libdispatch's pool (not the caller's; the one `dispatch_async_f` had
    just run its work on, or another).
    That thread is the point: the outcome is handed to code that runs
    there, as an object of the library's that has to be copied out of
    and released. For oscall to hand it on in its own shape it would
    need a queue of its own and something for a poller to wait on, kept
    by the process for good: a runtime, where every other module is a
    call. And what libdispatch does on those threads is `read` and
    `pread`: a program that wants that has threads of its own, and `io`.

- **The arguments, the environment, threads and names.** `_NSGetArgv` and
  `_NSGetEnviron` give what the C runtime has, the second being the
  environment as it is *now*; reading it is what `getenv` does, with no
  lock (see `process::vars`). A function declared in two files must have
  the same signature in both, to the mutability of the pointers
  (`clashing_extern_declarations`). `pthread_create` wants a stack of
  whole pages and of 16 KiB at least, or answers `EINVAL`: the backend
  rounds. `getaddrinfo` and `getnameinfo` return numbers of their own
  (`EAI_*`), which mean other things as `errno` values: the backend turns
  each into the system error that says the same, so that an `Error` stays
  a system error. `struct addrinfo` has its members in another order than
  on Linux (`ai_canonname` before `ai_addr`).

## The DNS client

`net::dns` is portable code on the sockets of the crate, not a backend:
the same on every system, and the whole resolver of Linux.

- **The reader of messages** (`net/dns/message.rs`) takes bytes from the
  network. It never indexes with a number the message gave (`get`
  everywhere), every loop is bounded by something the message cannot
  change (the length of a name, a count of jumps, a count of aliases, the
  message's own length), and a message that lies is `None`, which its
  callers treat as a server that failed. A response is read whole
  (`check`: every section, the data of every type `Data` knows, the
  `OPT` record) before anything of it is believed, so that `Response`
  can give its records without failing. Add a unit test with the
  malformed case for anything it learns to read; `noise` there runs
  20 000 generated messages through it. The JSON reader of
  `varlink.rs` follows the same rules.
- **One question is a state machine** (`net/dns/exchange.rs`): the
  servers in turn, UDP, TCP after a cut, again without EDNS after
  `FORMERR`, all with non-blocking sockets. It never waits: `run` in
  `dns.rs` waits for one or two with `poll`, and `Query` lets the
  program wait. A socket put aside is kept open until the next call
  (`Retired`), so that a program can deregister it from a poller first.
- **What makes an answer the answer**: the datagram socket is connected,
  so the kernel drops what comes from elsewhere; the identifier is random
  and the port the system's choice; and the question in the response
  must be the one asked. Anything else on the socket is skipped, not an
  error.
- **Nothing is allocated**, and a `Config` is plain data of a fixed size.
  A response is held in 4 KiB on the stack; the one place memory can be
  wanted is a response over TCP longer than that, and `Cache`, which is
  behind `alloc`. No state is kept between calls: `rotate` draws.
- **Services by name** (`net::service_port`, `net::service_name`) are
  one reader of a `services` file for every system (`net.rs`, with the
  parser in `net/dns/conf.rs`); each backend only says where the file
  is (`sys::resolve::services_path`), and on Linux whether
  `nsswitch.conf` lets it be read.
- **IDNA** (`net/dns/idna.rs`) works on one label at a time in 252
  characters on the stack (63 times the longest canonical
  decomposition), so nothing is allocated. Its tables
  (`idna/tables.rs`) are ranges searched by halves, generated by
  `scripts/gen-idna.py` from the Unicode Character Database of one
  version; characters IDNA always refuses take their neighbours' values
  in the tables of properties, which keeps the ranges long. A new
  version of Unicode is the script run again on its files.
  `tests/data/idna-test.txt` is a part of Unicode's `IdnaTestV2.txt`
  that the unit tests go through.
- **Tests run a name server of their own** (`tests/dns.rs`: UDP and TCP
  on one loopback port, answering by the name asked, with EDNS, the `AD`
  bit, typed records and late answers) and never ask for a name outside
  the machine: a test that needs the Internet fails where there is none,
  and is slow where a resolver times out.

## Windows

`dll!("kernel32.dll" { fn Name(args) -> ret; })` imports functions.
`sys::cvt` and `sys::last_error` turn `BOOL` results into a `Result`.

- Use the wide (`W`) functions only. The oldest Windows supported is 10.
- Mind the 32-bit layouts: `usize`/pointer-sized fields, `OVERLAPPED`,
  `WSADATA` (its field order differs between 32 and 64 bits).
- Winsock functions report errors through `WSAGetLastError`, and need
  `WSAStartup` once per process.
- `NTSTATUS` results are converted with `RtlNtStatusToDosError`
  (`sys::nt_error`).
- **File locks** are `LockFileEx` for a range as for the whole file, which
  is the range of `u64::MAX` bytes at offset zero (`lock_bytes` in
  `sys/windows/fs.rs`), and `UnlockFile` on the very range that was
  locked: any other is `ERROR_NOT_LOCKED`, which is taken for nothing to
  unlock. A lock belongs to the file object and the process, hence to the
  duplicates of a handle, and goes when the process closes its last
  handle to that object (tested, as is unlocking through a duplicate).
- **A handle may be open for overlapped operation** when oscall did not open
  it (a `std` file opened with `FILE_FLAG_OVERLAPPED`, the pipe of a child
  process, an inherited handle). On such a handle `ReadFile`, `WriteFile`,
  `LockFileEx`, `DeviceIoControl` and the `Nt` calls that start an operation
  (`NtReadFile`, `NtQueryDirectoryFile`, `NtFsControlFile`...) return while
  the operation is pending, and the system writes the buffers and the status
  block when it completes: a function that returned by then is unsound.
  Give the operation a status block that says `STATUS_PENDING` and do not
  return before it says otherwise: `sys::io::completed` and
  `sys::io::wait_completion`. Calls that query or set information
  (`NtQueryInformationFile`, `NtSetInformationFile`, `FlushFileBuffers`) are
  waited for by the system itself. A handle oscall opened is synchronous.
- **Overlapped operations and completion ports** (`io::windows`,
  `sys/windows/overlapped.rs`), as measured on the three architectures:
  - *When the status block is written depends on the event.* An operation
    given an event (`OVERLAPPED.hEvent`, the `Event` of `NtReadFile`) has
    its status written when it completes, while its packet is still in
    the port, and the structure is not touched when the packet is taken.
    One given no event, on a handle that
    has a port, has its status written when its packet is *taken from the
    port*, by the thread that takes it: two seconds after the operation
    completed, the status still said pending. So the memory of an
    operation without an event must outlive its packet, and nothing can
    tell that such an operation is over without taking the packet. An
    `Operation` gives every operation an event for that reason; it is
    what lets `Drop` cancel and wait.
  - *The price of the event is the thread.* An operation with an event is
    cancelled when the thread that started it ends, on a handle with a
    port too (`ERROR_OPERATION_ABORTED`); one without an event survives
    its thread if the handle has a port, and is cancelled if it has none.
  - *What starts nothing.* A call that returns an error status (the two
    top bits set) started nothing: no status is written, no event set, no
    packet queued. Success, a warning and "pending" all mean a completion
    will come, also when the operation was over before the call returned.
  - *A file is read and written in the call that starts the operation.*
    On a file opened by `io::windows::open`, which goes through the
    system's cache as every file of oscall does, `NtWriteFile` of 256 MB
    took 0.7 to 1 s and returned with the operation complete, extending
    the file or not, and a read of as much 70 ms. No operation on a file
    was ever seen pending (x86_64 and aarch64): what an `Operation` on a
    file saves its caller is nothing, unless the file is opened without
    the cache, which oscall does not do.
  - A read at the end of an overlapped file is started and *completes*
    with `ERROR_HANDLE_EOF`; a read of a pipe whose write end is closed
    fails at once with `ERROR_BROKEN_PIPE`. Closing the read end under a
    read in flight completes it with `ERROR_BROKEN_PIPE`.
  - A port refuses (`ERROR_INVALID_PARAMETER`) a handle that is not
    overlapped, and one that has a port already.
  - The synchronous functions (`sys::io`, which give an operation neither
    an event nor a context for the port) work on a handle that has a port,
    also when the operation has to wait: the status is written, and no
    packet is queued.
  - The read end of `io::windows::pipe` cannot be made non-blocking:
    `SetNamedPipeHandleState` answers `ERROR_ACCESS_DENIED`. (Presumably
    for want of `FILE_WRITE_ATTRIBUTES`, which `CreateNamedPipeW` does not
    ask for the inbound end of a pipe and `CreatePipe` does; the cause was
    not measured.) The write end can.
  - *A cached read of what the cache does not hold is pending.* The
    measurements above were of data the test had just written. Of 32 MiB
    written without the cache and read through it, the start took 2 to
    4 ms and the read was complete after 15 to 340 ms; read again, the
    start took 3.6 to 5.6 ms and the read was complete when it returned,
    *and the call had said pending all the same*: what `NtReadFile`
    returns for a file does not tell whether the work is done.
  - *Without the cache* (`FILE_FLAG_NO_BUFFERING`,
    `io::windows::open_unbuffered`) operations go to the storage and the
    call that starts one returns first. 32 MiB on the runners, whose
    disks are virtual and differ from one run to the next (two runs of
    each of the three targets): a write over what the file has started
    in 0.3 to 0.8 ms and was complete after 5 to 120 ms, a read in 2.6 to
    5.9 ms and 8 to 528 ms. **A write that extends the file is done
    before the call returns** (7.6 to 119 ms to start, and no more in
    all, six times of six), and is reported as pending all the same,
    with its completion queued. An address, a length or an offset that is no multiple of a
    sector (512 bytes there) is `ERROR_INVALID_PARAMETER` at the start,
    each of the three; so is `NtReadFileScatter` on a file that goes
    through the cache. A file that ends within a sector is read short.
  - *What completes at once with a warning is reported as pending.*
    `NtReadFile` of a message of a pipe longer than the buffer, and
    `WSARecvFrom` of a datagram longer than the buffer, both with the
    data there before the call: the call says pending, the status of the
    operation is `STATUS_BUFFER_OVERFLOW` (`0x80000005`) with the count
    of what fitted, and a packet is queued, also on a handle that has
    `FILE_SKIP_COMPLETION_PORT_ON_SUCCESS`. Winsock was never seen to
    return `WSAEMSGSIZE` from an overlapped call; should it, the status
    block tells whether an operation stands behind it
    (`started_receive`). A watch of a directory with changes waiting is
    reported as pending as well.
  - *`NtReadFile` on a file open for overlapped operation answers
    "pending"*, for 4096 bytes through the cache as for 32 MiB without
    it, and so does `NtWriteFile` without the cache. A write of 4096
    bytes through the cache answered success on x86_64 (and in the
    32-bit build there) and "pending" on aarch64. So
    `FILE_SKIP_COMPLETION_PORT_ON_SUCCESS` saves next to nothing on a
    file, nearly every operation of which queues its packet.
  - *`FILE_SKIP_COMPLETION_PORT_ON_SUCCESS`* does what it says for a call
    that returns success: no packet (waited for 150 ms), the status and
    the count written before the call returns, the event of the
    operation set. Hence `Operation::completed_at_start`, which is what
    the call returned and not what the operation is later: a pending
    operation that is over an instant after has its packet. The modes
    cannot be cleared (setting none succeeds and changes nothing), and a
    handle that is not overlapped is `ERROR_INVALID_PARAMETER`.
  - *`FILE_SKIP_SET_EVENT_ON_HANDLE`* takes away the signal
    `sys::io::completed` waits on for the synchronous calls, which then
    find their operation complete by looking (`wait_completion` polls
    when the signal does not help): a read that waited 100 ms for its
    data returned 0.2 to 27 ms after it.
  - *A named pipe instance*: new, it takes a client before
    `ConnectNamedPipe` is called, which then answers
    `ERROR_PIPE_CONNECTED` (as it does for an instance that has its
    client); once its client has gone, `ERROR_NO_DATA` until
    `DisconnectNamedPipe`; disconnected, it takes no client
    (`ERROR_PIPE_BUSY` to `CreateFileW`) until `ConnectNamedPipe` is
    called again. A write to a pipe the server disconnected is
    `ERROR_PIPE_NOT_CONNECTED`. One more instance than the pipe was
    created to have is `ERROR_PIPE_BUSY`, a second "first" instance
    `ERROR_ACCESS_DENIED`, a client that asks to read a pipe the server
    reads `ERROR_ACCESS_DENIED`, and message mode on a pipe of bytes
    `ERROR_INVALID_PARAMETER` (from `SetNamedPipeHandleState`, once the
    client is connected: the instance has then had its client).
  - *`WaitNamedPipeW` gives up before its timeout*: asked for 60 ms with
    no instance to wait for, it once returned `ERROR_SEM_TIMEOUT` before
    50 ms had passed (aarch64; by how much was not recorded), where the
    other runs took the 60. `wait_pipe` keeps a deadline on the unbiased
    interrupt time and calls again for what is left, as the wait of a
    completion port does; 60 runs of the tests on each of the three
    targets then never saw less than the 60 ms.
  - *`TransmitFile`* reads from the offset of the `OVERLAPPED`, and moves
    the position of a file handle that has one to the end of what it
    sent, on most machines: read right after the packet was taken, the
    position was the new one in every run on every runner but one, where
    it was still 0 in 60 runs of 60 (the 32-bit build on an x86_64
    runner; the same build had the new one in 60 of 60 on another runner
    an hour before. What differs between the two was not found). **It
    reads through the handle for as long as it runs**: with
    the file handle closed as soon as the call had returned, the
    operation completed with `ERROR_INVALID_HANDLE` (and a test that
    waited for the bytes waited for ever), and on x86_64, 64 and 32 bits,
    the next `TransmitFile` on that connection was started and completed
    with the code 22 (`ERROR_BAD_COMMAND`), where on aarch64 it stayed
    in flight like one on a connection nothing had failed on. Since the
    number of a closed handle is given to the next one opened, the
    system could as well have read another file, which the program had
    not given it: the operations give it a duplicate of each file's
    handle instead (`DuplicateHandle`), kept in the allocation of an
    `Operation`, in a `PinnedOperation` and, for packets, in its
    `TransmitRoom`, and closed when the operation is known to be over
    (its outcome read, the next one started, or the operation dropped).
    Elements of packets that follow each other on one handle share a
    duplicate. A file
    handle open for
    overlapped operation is taken as well as one that is not. On a
    socket that is not connected it fails at the start (`WSAENOTCONN`),
    as it does for a file handle that is none (`ERROR_INVALID_HANDLE`);
    from the end of the file it sends nothing and completes with 0.
  - *`TransmitPackets` and a file not open for overlapped operation*:
    with such a handle, whose position the `TransmitFile`s before had
    moved, two elements that named it at offsets of their own sent other
    bytes than those, on the three targets; and a test whose one element
    named such a handle, its position at the end of the file, waited 20
    s for bytes that did not come (which of its receives waited was not
    recorded). .NET refuses a synchronous `FileStream` for its packets.
    The tests give `TransmitPackets` handles of `io::windows::open`, and
    `send_file_with_buffers_and_packets` tells what a synchronous handle
    at another position sends; the cause above is the likeliest reading
    of those two failures, not a measurement, until it says.
  - *`WSARecvFrom` writes the address and its length when the operation
    completes*, not when the call returns: both are in the `Operation`'s
    allocation (`RawAddr`, whose length is at `LEN_OFFSET`), as is the
    array of pages of a scattered read. The array of `WSABUF`s and the
    flags are read by the call.
  - *`ReadDirectoryChangesW`* is `NtNotifyChangeDirectoryFile`, which is
    called directly: the Win32 function returns success for a pending
    operation and for a complete one alike. The buffer must be aligned as
    a `DWORD` (the `Operation` allocates `u32`s). More changes than the
    buffer holds complete the watch with success and a count of 0
    (`STATUS_NOTIFY_ENUM_DIR`). A file, and an empty filter, are
    `ERROR_INVALID_PARAMETER`.
  - *`fs::Watcher`* (`sys/windows/fs/watch.rs`) starts one watch for
    each read, into the caller's buffer, waits for its event with the
    timeout, cancels it (`CancelIoEx`) when the timeout passes first, and
    waits again until the system is done: nothing is pending between
    reads, and nothing allocates. The system notes changes from the first
    watch of the handle on, in a buffer of that watch's size: the watcher
    starts one of 4 KiB and cancels it when it is made, so that what
    changes before the first read is kept for it. The names are UTF-16
    and become WTF-8 in the same buffer: the system is given the last two
    thirds (aligned as a `u32`), and the changes are written from the
    start; a record is 12 bytes and two for each unit of its name, its
    change 3 and at most three for each unit, so that what is written
    never reaches the record after the one being read (unit-tested with
    names that grow by half). That a cancelled first watch keeps the
    changes noted, and what a removed directory does to a watch, are for
    CI to show.
  - A completion port is not a target for a wait completion packet
    (`ERROR_INVALID_PARAMETER`): it cannot be an event source of the
    poller.
  - `ConnectEx` is not exported: it is asked of the socket's provider
    (`SIO_GET_EXTENSION_FUNCTION_POINTER`), wants a bound socket, and like
    `AcceptEx` leaves a socket that is only like the others after
    `SO_UPDATE_CONNECT_CONTEXT` or `SO_UPDATE_ACCEPT_CONTEXT`. Those are
    set when the program takes the outcome, on the number of the socket
    (connect) or with the number of the listener (accept) as the
    operation was started on them, and the operation does not own
    either: closed in between, the number may be another socket's. It is
    documented and not prevented. Owning a duplicate was looked at:
    `DuplicateHandle` of a socket is advised against by Microsoft's
    documentation (Winsock may not recognize it, and its reference
    counting is disturbed), and `SO_UPDATE_CONNECT_CONTEXT` set on a
    duplicate is set on the descriptor Winsock knows as the duplicate,
    which nothing documents to reach the one the program keeps (not
    measured); `WSADuplicateSocketW` and `WSASocketW`
    make a supported one, at two calls and a socket more for every
    accept, which a server makes by the thousand, for what a program
    that keeps its listener open never needs.
    `TransmitPackets` and `WSARecvMsg` are asked for the same way
    (`sys::net::extension`), at each call; `WSASendMsg` is exported.
  - *What the system is given besides the buffers stays in the
    allocation* for as long as the operation runs: the `WSAMSG` of
    `WSARecvMsg` and `WSASendMsg` (the system writes the lengths of the
    address and of the control data, and the flags, into it when a
    receive completes), the array of `WSABUF`s it names, the
    `TRANSMIT_FILE_BUFFERS` of `TransmitFile` and the array of
    `TRANSMIT_PACKETS_ELEMENT`s. Microsoft documents only that the
    `WSABUF`s of `WSARecv` and `WSASend` are read by the call; of the
    others it says nothing, so they are kept. A `TRANSMIT_PACKETS_ELEMENT`
    is 24 bytes in 32-bit code too: `LARGE_INTEGER` aligns its union on
    eight bytes, and the file handle follows the offset.
  - *Control messages* (`WSACMSGHDR`) are aligned as a pointer, header
    and data alike (`MAX_NATURAL_ALIGNMENT` is 8 in 64-bit code and 4 in
    32-bit code, the size of `cmsg_len`), which is the layout of Unix
    with `cmsg_len` the size of a pointer. A dual-stack socket tells the
    packet information of IPv4 datagrams only if `IP_PKTINFO` is set as
    well as `IPV6_PKTINFO` (by the documentation of `WSARecvMsg`):
    `net::windows::set_packet_info` sets both, unless the socket is IPv6
    only.
  - *`NtNotifyChangeDirectoryFileEx`* came with Windows 10 version 1709,
    and is looked up in `ntdll` when first needed, so that a program
    still starts on the versions before. Its extended records
    (`FILE_NOTIFY_EXTENDED_INFORMATION`, the same 88 bytes in 32- and
    64-bit code) hold 64-bit numbers: the buffer of every watch is
    `u64`s. By the documentation of `ReadDirectoryChangesExW` only NTFS
    has them (`ERROR_INVALID_FUNCTION` elsewhere).
  - *A `PinnedOperation` waits for ever when it is dropped in flight*: its
    memory is the caller's, pinned, and Rust promises that pinned memory
    is not reused before its value is dropped, which is what makes it
    sound without leaking. An `Operation`, whose memory is its own, gives
    up after a few seconds and leaks it.
  - *Registered I/O* (`RIO`) is a table of functions of the provider
    (`SIO_GET_MULTIPLE_EXTENSION_FUNCTION_POINTER`) on a socket made with
    `WSA_FLAG_REGISTERED_IO`, none of which checks anything:
    `rio::RegisteredSocket` owns all of what they use (see `design.md`).
    Dropped with requests in flight, it closes the socket first, which
    ends them with `WSA_OPERATION_ABORTED` by the documentation of
    `RIOReceive`, takes their completions, and only then deregisters the
    buffer and closes the completion queue. `RIO_INVALID_BUFFERID` is
    `0xFFFFFFFF` as a pointer, zero-extended in 64-bit code (not -1).
    Memory the program brings (`with_memory`, `Group::register_memory`)
    is registered the same way, but never freed: once its requests are
    over it is deregistered and is the program's again. For it the drop
    waits without a limit, as a `PinnedOperation`'s does, and a group
    that gives up on the rest still deregisters the pools of the
    program's, which no request names by then. (Closing a socket does
    end its requests: a receive in flight on a socket of a group that
    `close_socket` closed completed with `WSA_OPERATION_ABORTED` on the
    three targets.) A pool of the program's
    starts at a multiple of eight, as one of the group's does (`u64`s),
    so that the alignment of the slots of addresses and control data,
    checked as offsets into the buffer, holds of their addresses too.
    *The completion queue has room for the receives and the sends of a
    request queue apart*: one of four entries for a request queue of
    four receives and four sends was `WSAENOBUFS` from
    `RIOCreateRequestQueue` on the three targets, though no more than
    four requests can be in flight; a `RegisteredSocket` has a queue of
    twice its slots.
  - *Acting as the client of a pipe* (`ImpersonateNamedPipeClient`)
    takes the identity of the last message read: before anything was
    read it is `ERROR_CANNOT_IMPERSONATE` by the system's own message. A
    client of `pipe_client` asks for `SECURITY_IDENTIFICATION` unless its
    options allow impersonation, and a server acting as such a client
    can open nothing (`ERROR_BAD_IMPERSONATION_LEVEL`). An
    `Impersonation` dropped whose `RevertToSelf` fails aborts the
    process (`process::abort`, a fail-fast): the thread would go on as
    the client, which Microsoft's documentation has the process end
    rather than do, and a drop has no one to tell. `revert` returns the
    error instead. The failure was never seen.
  - *Control messages built for a send* (`ControlBuilder`) are laid out
    as those received: the length is a `usize`, header and data aligned
    as a pointer. The type of service, the traffic class and the
    codepoint of ECN are `INT`s (as msquic writes them); a received one
    is read as an `INT`, or as a byte if the system wrote one byte. The
    options that ask for them are `IP_RECVTOS` and `IPV6_RECVTCLASS`
    (40), `IP_RECVECN` and `IPV6_RECVECN` (56), set on both families of
    a dual-stack socket as `IP_PKTINFO` is; the messages are `IP_TOS`
    (3), `IPV6_TCLASS` (39), `IP_ECN` and `IPV6_ECN` (50). The same goes
    for the time to live and hop limit (`IP_RECVTTL`, which is
    `IP_HOPLIMIT`, and `IPV6_HOPLIMIT`, all 21; Windows has no
    `IPV6_RECVHOPLIMIT`), whose message of IPv4 is read as `IP_TTL` (4,
    as msquic reads it) or `IP_HOPLIMIT`, and of IPv6 as
    `IPV6_HOPLIMIT`; for `IP_PKTINFO_EX` and `IPV6_PKTINFO_EX` (51:
    `IN_PKTINFO_EX` and `IN6_PKTINFO_EX`, the packet information and a
    `SCOPE_ID`, its zone in the low 28 bits and its level in the high
    4, as MSVC lays out bit-fields); and for `IP_RECVERR` and
    `IPV6_RECVERR` (75: `ICMP_ERROR_INFO`, a `SOCKADDR_INET` of 28
    bytes, an `INT` for the protocol, the type and the code). The values
    are those of `ws2ipdef.h` (checked against mingw-w64's copy); the
    options of 51 and 75 are in no page of Microsoft's, and the types of
    their messages are taken to be the names of the options: by
    documentation and headers only, until CI says otherwise.
  - *`TF_REUSE_SOCKET`* goes with `TF_DISCONNECT` (Microsoft's
    documentation has it valid only so), and `TF_WRITE_BEHIND` with
    neither: those are refused before the call. The operation owns the
    socket while it runs (`Kind::Reuse`) and hands it back as a
    `ReusableSocket`, closing it if the operation failed. The flags of
    `TransmitPackets` are those of `TransmitFile` but `TF_WRITE_BEHIND`.
  - *Full records of a watch* (`DirectoryNotifyFullInformation`, 3) are
    the extended ones with a `WORD` for the length of the name, then
    `FileNameFlags` and a reserved byte (the offsets are checked against
    a `#[repr(C)]` copy of `FILE_NOTIFY_FULL_INFORMATION`). A system
    that does not know the class is expected to refuse it at the start,
    which starts nothing: `STATUS_INVALID_INFO_CLASS` (remembered, and
    the class not asked for again), `STATUS_INVALID_PARAMETER` or
    `STATUS_NOT_SUPPORTED` have the extended records asked for instead.
    Which statuses an older system gives was not measured.
  - *An access list built from entries* is written by oscall as a
    self-relative descriptor (`SECURITY_DESCRIPTOR_RELATIVE`, 20 bytes
    on every target, the `ACL` after it, each `ACE` eight bytes and its
    SID) into memory of `LocalAlloc`, so that `LocalFree` frees it as it
    frees one from SDDL; `IsValidSecurityDescriptor` checks it. The
    owner and the group, when there are, come after the header and
    before the list (a SID is a multiple of four bytes, which keeps the
    list aligned), their offsets in the header; the flags of inheritance
    are the `AceFlags` byte of each entry. The user of the process is
    the `TokenUser` of its token.
  - *The room of a `PinnedOperation`* is a field of the pinned value, so
    the system's pointers into it (the addresses of `AcceptEx`, the
    `WSAMSG` and its `WSABUF`s, `TRANSMIT_FILE_BUFFERS` and the elements
    of `TransmitPackets`, the records of a watch, the addresses of the
    pages of `NtReadFileScatter` and `NtWriteFileGather`) stay valid for
    as long as the operation runs, and drop waits for that. The array of
    pages (`ScatterRoom<N>`) is `N` `u64`s and one more, in a
    `#[repr(C)]` structure, so that the zero that ends it fits after `N`
    pages; it is named by a pointer to the whole structure. The length of the
    address of a received message is read through a pointer into the
    room, which the generic part of the value keeps. The records are
    aligned on eight bytes by a `#[repr(align(8))]` array.
  - *A `rio::Group`* gets the table of functions from a socket of its
    own made for the purpose, and every one of the thirteen, those of
    the addresses and of resizing being optional. The context of a
    request is the index of its record, which holds the slots it was
    lent; the context of a request queue is the index of its socket. An
    address slot is a `SOCKADDR_INET` (28 bytes) at a multiple of four,
    control data at a multiple of eight. Notified to a port, the queue
    names an `OVERLAPPED` of the group's, and a handle of the port the
    group duplicated, so that neither the number of the port nor the
    structure can be another's while a packet may still come; a group
    that ever asked for a notification leaks the structure (32 bytes),
    since nothing tells a packet of the system's from one the program
    posted with the same number: `Group::notified` says which packets
    are the group's and frees nothing. The
    event of a queue leaked with requests in flight is leaked too, for
    the same reason, in `RegisteredSocket` as well. A request that does
    not notify is looked for every millisecond while one is in flight.
  - What came with these (vectored and pinned operations on kept
    memory, head and tail buffers, `TransmitPackets` and its flags,
    sockets reused, messages and the control data of sends, extended
    and full records, access lists from text and from entries,
    impersonation, `RIO` and its groups, and the room of a pinned
    operation) has tests in `tests/io_windows.rs` (and, for pages
    scattered and gathered by a pinned operation and `RIO` on memory of
    the program's, `tests/io_windows_pinned_more.rs`; the options of
    receives and the owners and inheritance of access lists in
    `tests/io_windows_options.rs`) that were written
    without a Windows machine at hand: what they assert is Microsoft's
    documentation, and what it does not say they report (`note!`)
    rather than assert. Measure, then move what was measured here.
- **The command line is split by oscall** (`process/env.rs`), by the
  rules of Microsoft's C runtime since 2008, which `std` applies too: the
  inverse of what `Command` quotes. The splitter is portable code with
  unit tests that run everywhere; it writes WTF-8 as it goes, a leading
  surrogate waiting for the unit after it.
- **`GetAddrInfoW` and `GetNameInfoW` return their error**, a Winsock code
  (`WSAHOST_NOT_FOUND`...), and need `WSAStartup` like any Winsock call
  (`sys::net::startup`). The codes are in `ERRORS`, after every entry that
  is the first of its kind.
- **Privileges and large pages** (`process::windows`, `mem::windows`), as
  measured on the runners of GitHub (x86_64 and aarch64), whose account
  is the built-in administrator, elevated:
  - The token of the tests holds `SeDebugPrivilege` enabled, and
    `SeBackupPrivilege`, `SeRestorePrivilege`, `SeShutdownPrivilege`,
    `SeCreateSymbolicLinkPrivilege` and `SeIncreaseWorkingSetPrivilege`
    disabled; `SeChangeNotifyPrivilege` enabled, as every token has it;
    and no `SeLockMemoryPrivilege`. What oscall reads is what
    `whoami /priv` prints, before and after each switch.
  - `AdjustTokenPrivileges` succeeds for a privilege the token does not
    hold, enabling or disabling, and leaves `ERROR_NOT_ALL_ASSIGNED` in
    the last error: `set_privilege` returns that. Names are looked up in
    any case of letters.
  - `VirtualAlloc` with `MEM_LARGE_PAGES` and no privilege is
    `ERROR_PRIVILEGE_NOT_HELD`; with a length that is no multiple of
    `GetLargePageMinimum` (2 MiB on both architectures) it is
    `ERROR_INVALID_PARAMETER`, which comes first.
  - *The privilege is a matter of logons.* `LsaAddAccountRights` gave the
    account the right (it succeeds for an administrator), and the token
    of the process that asked still had none of it, nor had a process it
    then created. A scheduled task of the same account, logged on anew
    by the system without a password (`schtasks /RU <account> /NP`), had
    the privilege, disabled; enabled, it mapped two large pages, wrote
    to them and released them. A task of the system's own account
    (`/RU SYSTEM`) has the privilege enabled from the start, and mapped
    them too. `tests/mem_windows.rs` does both where it is allowed to
    change the machine (`GITHUB_ACTIONS`, or
    `OSCALL_TEST_GRANT_PRIVILEGES`), by running a part of itself as such
    a task; it reports what it found and fails only if a process that
    has the privilege enabled is refused large pages for another reason
    than the want of memory in one piece (`ERROR_NO_SYSTEM_RESOURCES`,
    which was not met).
- **A file is mapped as code only if it was opened with `FILE_EXECUTE`**
  (`fs::windows::OpenOptionsExt::execute`): `CreateFileMappingW` with an
  executable protection is `ERROR_ACCESS_DENIED` on a handle opened for
  reading alone. The right is asked for by `CreateFileW` and by
  `NtCreateFile` (the calls relative to a directory) alike.
- **`..` relative to a directory handle is oscall's work**: `NtCreateFile`
  with a root directory takes `..` for a name, and no call opens the
  parent of a handle. `climb` (`sys/windows/fs.rs`), which every `_at`
  function goes through, opens the part of the path up to its last `..`
  one directory at a time (following links, as elsewhere), and `..` as
  the path `GetFinalPathNameByHandleW` gives for the current directory
  less its last component (`VOLUME_NAME_DOS`, then `VOLUME_NAME_GUID` for
  a volume without a letter); at the root of a volume, the root. The rest
  of the path is then looked up from there as before. That path is looked
  up again: a directory moved in between makes `..` what is now where its
  parent was.
- **A child is put in a job at creation** with
  `PROC_THREAD_ATTRIBUTE_JOB_LIST` (Windows 10), in the same attribute list
  as the handles to inherit; a list is initialised for the number of
  attributes it will really hold. Jobs nest since Windows 8, so this works
  from a process that is itself in a job, as CI runners are.

## WebAssembly

- `wasi`: declare `wasi_snapshot_preview1` imports (see `sys/wasi/mod.rs`);
  `sys::cvt` turns the returned `errno` into a `Result`. Paths are relative
  to preopened directories. The host confines every directory handle, not
  only the preopened ones: a `..` or a link that climbs above the
  directory of the handle is `ENOTCAPABLE` (Node's `uvwasi`, which the
  tests run under; wasmtime's `cap-std` does the same). `sys/wasi/mod.rs` has the table of every call
  of preview 1 and what uses it: keep it when a call gains a user.
  `args_get` and `environ_get` write an array of pointers besides the
  strings, which oscall has no use for: it goes in the caller's buffer
  after the strings, which is why that buffer needs four bytes more per
  string there.
- `unsupported`: same items as the other backends, failing with
  `ErrorKind::Unsupported`, except what needs no system.

## The public raw layer

`oscall::raw` (`src/raw.rs`) is what `sys` offers to everyone: a documented
wrapper or re-export per item, in a sub-module per system. `sys` itself stays
private and is free to change; what `raw` exposes is API. The system call
numbers and the error numbers are the backends' own tables, whose constants
are `pub` and documented for that reason (`scripts/gen-syscalls.py` writes
the former). The two public macros (`raw::linux::syscall!`,
`raw::windows::dll!`) are `#[macro_export]`ed under hidden names and
re-exported in their module; they name `$crate::raw` paths only, since a
macro expanded in another crate cannot reach `sys`.

## Checking

`scripts/check.sh` checks formatting and lints with all features and
with no default features. It also lints the tests with `alloc` alone
on Linux, macOS, Windows and WASI. It runs the tests natively, as
32-bit x86, on WASI (under Node), and under
fullrust for its four targets (docker). `scripts/check.sh lint` and
`scripts/check.sh test [cargo test args]` run one half.

riscv32 Linux has no prebuilt `std`. With a nightly toolchain that has
`rust-src`, `scripts/check.sh` also lints it and builds
`tests/freestanding` for it (and runs it if there is a `qemu-riscv32`);
`scripts/riscv32.sh` runs the whole test-suite for it, building musl first
(docker). CI does both in a job that does not block, on every branch.
`tests/freestanding` is not a test target of the crate but a separate
package (`#![no_std]`, `#![no_main]`, its own `_start`): add to it when a
module gains something whose system calls differ on 32-bit targets.

`scripts/privileged.sh` runs the tests of what a container is made of
(`process`, `process_linux*`, `fs_linux*`) and those of io_uring
(`io_linux`) as root in a privileged container, for the targets the
machine runs natively; `scripts/check.sh`
calls it when there is docker. `scripts/vm.sh` runs the ones that need no
other program (all but `process`), and `mem_linux`, on riscv64, riscv32 and arm kernels in
virtual machines (qemu-system, in a docker image it builds, with a kernel it
builds from kernel.org's sources): it is not part of `scripts/check.sh`.
Both set `OSCALL_REQUIRE_PRIVILEGED=1`. A test of `process::linux` or
`fs::linux` must not run a shell or any program but the test binary itself
(a helper mode): the virtual machines have nothing else.

macOS and Windows only run in CI. CI runs on `master`, on pull requests and
on branches named `wip/**`: push work in progress to `wip/<topic>` to have
it tested on macOS, Windows and wasmtime (the jobs `scripts/check.sh` covers
locally are skipped on those branches; the privileged container, which also
runs on arm64, and the virtual machines are not) (`gh run list --branch
wip/<topic>`, `gh run view <id> --log-failed`).

## Handles are private by default

By default a new handle or socket is close-on-exec (`O_CLOEXEC`,
`SOCK_CLOEXEC`) or non-inheritable (Windows), atomically at creation where
the system allows it. `io::duplicate` and `io::unix::duplicate_min` use
`F_DUPFD_CLOEXEC`. The Unix `dup` and `dup2` APIs explicitly request
inheritable copies. Duplicating a descriptor onto itself with `dup2`
preserves its flags. Linux and fullrust use `dup3` for atomic replacement
with a choice of close-on-exec. On macOS `duplicate_into` sets the flag
with a separate `fcntl` after `dup2`.

`login_tty` makes the slave the controlling terminal of a new session and
leaves descriptors 0, 1 and 2 inheritable. If the slave already occupies
one of those slots it must have close-on-exec cleared explicitly.
`forkpty` uses a pipe to report setup errors to the parent, keeping the
child's write end above the standard descriptors during redirection.

Writing to a closed pipe or socket can return `BrokenPipe`. For sockets
oscall suppresses `SIGPIPE` with `MSG_NOSIGNAL` or `SO_NOSIGPIPE`.

## Landing a change

1. `scripts/check.sh` passes (set nothing: it uses `./target`). When
   running `cargo` by hand in one of several checkouts, give it the same
   `CARGO_TARGET_DIR=$PWD/target`: a target directory shared between
   checkouts (a `target-dir` in `~/.cargo/config.toml`) can link a test
   with the library of another checkout.
2. Commit, then `git push -f origin HEAD:refs/heads/wip/<topic>`: CI runs the
   jobs that cannot run locally (macOS, Windows, wasmtime). Read results per
   job, without waiting for the whole run:
   `gh run list -R KarpelesLab/oscall --branch wip/<topic> --limit 1`,
   `gh run view <id> -R KarpelesLab/oscall --json jobs -q '.jobs[] | "\(.databaseId) \(.name) \(.status) \(.conclusion)"'`,
   `gh run view -R KarpelesLab/oscall --job <jobId> --log-failed`.
   Every job must be green; a `Test & lint (macos-latest)` job that is still
   queued for want of a runner does not block (a failed one does), but must
   be checked once it has run.
3. `git fetch origin && git rebase origin/master`, check again if master
   changed code the change uses, then `git push origin HEAD:master`. Never
   force-push master; if the push is rejected, fetch, rebase, push again.
4. Look at master's full CI run (it adds riscv64 and armv7 musl under qemu,
   armv7 natively on arm64, fullrust and the MSRV) and fix what it finds
   before starting anything else. The `Virtual machine` and `riscv32` jobs
   do not block, and must be read all the same.

Never `git add` anything under `.claude/`. A Windows function imported with
`dll!` in two files must have the same signature and the same structure types
in both. Do not weaken a test on a guess: establish the cause, keep the
strongest assertion that holds, and document the difference.
