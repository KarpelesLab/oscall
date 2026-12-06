//! Tests of what `oscall::process::linux` has for tracing and for
//! reaching into another process: `ptrace`, the wait that reports stops,
//! `process_vm_readv` and `process_vm_writev`, `pidfd_getfd`, and the
//! `SECCOMP_RET_TRACE` of a filter.
//!
//! This test has no harness (`harness = false` in `Cargo.toml`): tracing
//! is about a thread. The tracer of a child is the thread that created
//! it, and what it traces from the start of a program is the first
//! thread of it, where the harness runs each test, and so the helper of
//! one, on a thread of its own. `main` runs the tests one after the
//! other on the first thread, and the helpers are this binary run again
//! with `OSCALL_TEST_HELPER` set, which then does nothing else.
//!
//! qemu-user has no `ptrace` and lacks some of the other calls: the tests
//! then say what they skipped. What the environment refuses for want of
//! privilege is said too (`skipped: ...`), and is a failure in a run that
//! must skip nothing (`OSCALL_REQUIRE_PRIVILEGED`).

#[cfg(any(target_os = "linux", target_os = "fullrust"))]
mod common;

#[cfg(any(target_os = "linux", target_os = "fullrust"))]
mod linux {
    use oscall::process::linux::ptrace::{Options, Registers, Stop};
    use oscall::process::linux::seccomp::Action;
    use oscall::process::linux::{WaitEvent, WaitFlags};

    #[cfg(feature = "alloc")]
    use super::common;

    const SIGTRAP: i32 = 5;
    const SIGSTOP: i32 = 19;

    fn values() {
        assert_eq!(Stop::from_status(SIGTRAP), Stop::Signal(SIGTRAP));
        assert_eq!(Stop::from_status(11), Stop::Signal(11));
        assert_eq!(Stop::from_status(SIGTRAP | 0x80), Stop::Syscall);
        let event = |number: i32| Stop::from_status(number << 8 | SIGTRAP);
        assert_eq!(event(1), Stop::Fork);
        assert_eq!(event(2), Stop::Vfork);
        assert_eq!(event(3), Stop::Clone);
        assert_eq!(event(4), Stop::Exec);
        assert_eq!(event(5), Stop::VforkDone);
        assert_eq!(event(6), Stop::Exit);
        assert_eq!(event(7), Stop::Seccomp);
        assert_eq!(event(128), Stop::Interrupted);
        assert_eq!(
            Stop::from_status(128 << 8 | SIGSTOP),
            Stop::GroupStop(SIGSTOP)
        );
        assert_eq!(event(9), Stop::Unknown(9 << 8 | SIGTRAP));
        assert_eq!(Stop::from_status(4 << 8 | 11), Stop::Unknown(4 << 8 | 11));

        let options = [
            Options::TRACE_SYSGOOD,
            Options::TRACE_FORK,
            Options::TRACE_VFORK,
            Options::TRACE_CLONE,
            Options::TRACE_EXEC,
            Options::TRACE_VFORK_DONE,
            Options::TRACE_EXIT,
            Options::TRACE_SECCOMP,
            Options::EXIT_KILL,
            Options::SUSPEND_SECCOMP,
        ];
        let mut all = Options::empty();
        for option in options {
            assert!(!option.is_empty() && !all.intersects(option));
            all |= option;
        }
        assert_eq!(
            format!("{:?}", Options::TRACE_EXEC | Options::EXIT_KILL),
            "Options(TRACE_EXEC | EXIT_KILL)"
        );
        let flags = [
            WaitFlags::EXITED,
            WaitFlags::STOPPED,
            WaitFlags::CONTINUED,
            WaitFlags::NO_HANG,
            WaitFlags::NO_WAIT,
            WaitFlags::ALL_CHILDREN,
            WaitFlags::NO_THREAD,
        ];
        let mut all = WaitFlags::empty();
        for flag in flags {
            assert!(!flag.is_empty() && !all.intersects(flag));
            all |= flag;
        }

        // The value a filter returns to stop a call for a tracer.
        assert_eq!(Action::Trace(0).value(), 0x7ff0_0000);
        assert_eq!(Action::Trace(0xabcd).value(), 0x7ff0_abcd);

        // The registers are the kernel's structure, word for word.
        let words = size_of::<Registers>() / size_of::<usize>();
        let expected = match std::env::consts::ARCH {
            "x86_64" => 27,
            "x86" => 17,
            "aarch64" => 34,
            "arm" => 18,
            _ => 32,
        };
        assert_eq!(words, expected);
        let mut registers = Registers::default();
        assert_eq!(registers.instruction_pointer(), 0);
        registers.set_instruction_pointer(0x1234);
        assert_eq!(registers.instruction_pointer(), 0x1234);
        assert_eq!(registers.stack_pointer(), 0);

        #[cfg(feature = "alloc")]
        {
            let exited = WaitEvent::Exited(3).exit_status().unwrap();
            assert_eq!(exited.code(), Some(3));
            let killed = WaitEvent::Killed {
                signal: 9,
                core_dumped: false,
            };
            assert!(!killed.exit_status().unwrap().success());
            assert!(WaitEvent::Stopped(SIGSTOP).exit_status().is_none());
            assert!(WaitEvent::Continued.exit_status().is_none());
        }
        assert_ne!(WaitEvent::Trapped(Stop::Syscall), WaitEvent::Continued);
    }

    /// The child half of the tests that run this binary again: does what the
    /// `OSCALL_TEST_HELPER` variable says, and nothing in an ordinary run.
    fn helper(mode: &str) {
        #[cfg(feature = "alloc")]
        children::helper_main(mode);
        panic!("unknown helper mode {mode}");
    }

    /// The tests, by name.
    const TESTS: &[(&str, fn())] = &[
        ("values", values),
        #[cfg(feature = "alloc")]
        ("stopped_and_continued", children::stopped_and_continued),
        #[cfg(feature = "alloc")]
        ("trace_child", children::trace_child),
        #[cfg(feature = "alloc")]
        ("registers_and_hardware", children::registers_and_hardware),
        #[cfg(feature = "alloc")]
        ("vector_registers", children::vector_registers),
        #[cfg(feature = "alloc")]
        ("seize_and_attach", children::seize_and_attach),
        #[cfg(feature = "alloc")]
        ("trace_family", children::trace_family),
        #[cfg(feature = "alloc")]
        ("memory_and_handles", children::memory_and_handles),
        #[cfg(feature = "alloc")]
        ("filter_and_tracer", children::filter_and_tracer),
    ];

    /// Runs the helper the environment asks for, or the tests the arguments
    /// select: what `cargo test` passes on is options, which are ignored, and
    /// parts of the names of the tests to run, if not all.
    pub fn main() {
        if let Some(mode) = std::env::var_os("OSCALL_TEST_HELPER") {
            helper(&mode.into_string().unwrap());
            return;
        }
        if std::env::args().any(|arg| arg == "--list") {
            return;
        }
        let filters: Vec<String> = std::env::args()
            .skip(1)
            .filter(|arg| !arg.starts_with('-'))
            .collect();
        let mut failed = 0;
        for (name, test) in TESTS {
            if !filters.is_empty() && !filters.iter().any(|filter| name.contains(filter.as_str())) {
                continue;
            }
            let result = std::panic::catch_unwind(test);
            println!(
                "test {name} ... {}",
                if result.is_ok() { "ok" } else { "FAILED" }
            );
            failed += usize::from(result.is_err());
        }
        if failed != 0 {
            println!("{failed} failed");
            std::process::exit(1);
        }
    }

    #[cfg(feature = "alloc")]
    mod children {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::{Duration, Instant};

        use oscall::io::{self, IoSlice, IoSliceMut};
        use oscall::process::linux::ptrace::{self, Options, Stop, SyscallStop};
        use oscall::process::linux::seccomp::{self, Action, FilterFlags};
        use oscall::process::linux::{
            self, CommandExt as _, ConfineExt as _, RemoteSlice, WaitEvent, WaitFlags, WaitFor,
            Waited,
        };
        use oscall::process::unix::{ChildExt as _, CommandExt as _, SIGCONT, SIGUSR1};
        use oscall::process::{Child, Command, Stdio};
        use oscall::raw::linux::{nr, syscall};
        use oscall::{AsHandle as _, Error, ErrorKind, OwnedHandle};

        use super::{SIGSTOP, SIGTRAP, common};

        const EPERM: i32 = 1;
        const EIO: i32 = 5;
        const ENOEXEC: i32 = 8;
        const ECHILD: i32 = 10;
        const EFAULT: i32 = 14;
        const EINVAL: i32 = 22;
        const ENOSYS: i32 = 38;

        /// What the helper writes before a line that is for its parent, on an
        /// output the test harness writes to as well.
        const MARK: &str = "oscall-helper:";

        /// The words a tracer reads and writes in the helper `traced`.
        static WORDS: [AtomicUsize; 4] = [
            AtomicUsize::new(0x1111),
            AtomicUsize::new(0x2222),
            AtomicUsize::new(0x3333),
            AtomicUsize::new(0x4444),
        ];

        /// This test binary, run as the helper `mode`, with pipes to its
        /// standard input and from its standard output.
        struct Helper {
            child: Child,
            /// Closed to let a helper that waits go on.
            input: Option<OwnedHandle>,
            output: OwnedHandle,
            /// What was read of the output and not yet used.
            pending: Vec<u8>,
        }

        /// How a helper is started.
        #[derive(Clone, Copy, Default)]
        struct Setup<'p> {
            trace: bool,
            own_group: bool,
            filter: Option<&'p [seccomp::Instruction]>,
        }

        impl<'p> Setup<'p> {
            fn new() -> Self {
                Self::default()
            }

            /// As a tracee of the caller.
            fn trace(mut self) -> Self {
                self.trace = true;
                self
            }

            /// In a process group of its own.
            fn own_group(mut self) -> Self {
                self.own_group = true;
                self
            }

            /// Under this system call filter.
            fn filter(mut self, program: &'p [seccomp::Instruction]) -> Self {
                self.filter = Some(program);
                self
            }
        }

        impl Helper {
            /// `Err` with the error of `spawn`; `None`, having said why,
            /// where the system cannot run the helper at all.
            fn spawn(mode: &str, setup: Setup<'_>) -> Option<Result<Self, Error>> {
                let exe = std::env::current_exe().unwrap();
                let mut env: Vec<Vec<u8>> = std::env::vars_os()
                    .filter(|(name, _)| name != "OSCALL_TEST_HELPER")
                    .map(|(name, value)| {
                        [name.as_encoded_bytes(), b"=", value.as_encoded_bytes()].concat()
                    })
                    .collect();
                env.push(format!("OSCALL_TEST_HELPER={mode}").into_bytes());
                let (input_read, input_write) = io::pipe().unwrap();
                let (output_read, output_write) = io::pipe().unwrap();
                // Three arguments that mean nothing: a tracer counts them.
                let mut command = Command::new(exe.as_os_str().as_encoded_bytes())
                    .args(&["one", "two", "three"])
                    .env(&env)
                    .stdin(Stdio::Handle(input_read.as_handle()))
                    .stdout(Stdio::Handle(output_write.as_handle()));
                if setup.trace {
                    command = command.trace_me();
                }
                if setup.own_group {
                    command = command.process_group(0);
                }
                if let Some(program) = setup.filter {
                    command = command
                        .no_new_privileges()
                        .seccomp(program, FilterFlags::empty());
                }
                match command.spawn() {
                    Ok(child) => Some(Ok(Self {
                        child,
                        input: Some(input_write),
                        output: output_read,
                        pending: Vec::new(),
                    })),
                    // The binary is for another architecture, and runs here
                    // under an emulator the kernel knows nothing about.
                    Err(error) if error.raw_os_error() == ENOEXEC => {
                        common::skip(&format!("the system cannot execute {}", exe.display()));
                        None
                    }
                    Err(error) => Some(Err(error)),
                }
            }

            fn pid(&self) -> u32 {
                self.child.id()
            }

            /// The next line the helper wrote for its parent, without the
            /// mark.
            fn line(&mut self) -> String {
                loop {
                    while let Some(end) = self.pending.iter().position(|&byte| byte == b'\n') {
                        let line: Vec<u8> = self.pending.drain(..=end).collect();
                        let line = String::from_utf8_lossy(&line[..end]).into_owned();
                        if let Some(rest) = line.strip_prefix(MARK) {
                            return rest.to_owned();
                        }
                    }
                    let mut buf = [0u8; 256];
                    let read = io::read(&self.output, &mut buf).unwrap();
                    assert!(read > 0, "the helper said nothing more");
                    self.pending.extend_from_slice(&buf[..read]);
                }
            }

            /// The numbers of the next line.
            fn numbers(&mut self) -> Vec<usize> {
                let line = self.line();
                line.split_whitespace()
                    .map(|word| word.parse().unwrap())
                    .collect()
            }

            /// The next change of state of the helper, for a limited time.
            fn event(&self, flags: WaitFlags) -> Waited {
                let start = Instant::now();
                loop {
                    let who = WaitFor::Process(self.pid());
                    if let Some(waited) = linux::wait(who, flags | WaitFlags::NO_HANG).unwrap() {
                        assert_eq!(waited.pid, self.pid());
                        return waited;
                    }
                    if start.elapsed() > Duration::from_secs(60) {
                        let _ = self.child.kill();
                        panic!("the helper did not change state");
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
            }

            /// The next stop of the traced helper.
            fn stop(&self) -> Stop {
                let flags = WaitFlags::EXITED | WaitFlags::STOPPED | WaitFlags::ALL_CHILDREN;
                match self.event(flags).event {
                    WaitEvent::Trapped(stop) => stop,
                    other => panic!("the helper did not stop: {other:?}"),
                }
            }

            /// Lets the helper end, and wants it to have succeeded.
            fn finish(mut self) {
                self.input = None;
                let flags = WaitFlags::EXITED | WaitFlags::ALL_CHILDREN;
                assert_eq!(self.event(flags).event, WaitEvent::Exited(0));
            }
        }

        impl Drop for Helper {
            fn drop(&mut self) {
                // Whatever state the test left it in.
                let _ = self.child.kill();
            }
        }

        /// Writes a line for the parent.
        fn say(line: &str) {
            let line = format!("{MARK}{line}\n");
            let out = io::stdout().unwrap();
            assert_eq!(io::write(out, line.as_bytes()), Ok(line.len()));
        }

        /// Waits until the parent closes its end of the standard input.
        fn wait_for_parent() {
            let mut byte = [0u8; 1];
            let input = io::stdin().unwrap();
            while io::read(input, &mut byte).unwrap() != 0 {}
        }

        pub(super) fn helper_main(mode: &str) {
            // Tracing is about a thread, and these helpers are traced by
            // their first one.
            assert_eq!(
                oscall::thread::id(),
                u64::from(oscall::process::id()),
                "the helper does not run on the first thread of its process"
            );
            match mode {
                "wait" => wait_for_parent(),
                "traced" => helper_traced(),
                "memory" => helper_memory(),
                "parent" => helper_parent(false),
                "parent-refused" => helper_parent(true),
                "family" => helper_family(),
                "hardware" => helper_hardware(),
                "vectors" => helper_vectors(),
                _ => panic!("unknown helper mode {mode}"),
            }
            oscall::process::exit(0);
        }

        /// Whether the error is that of a system without the call: an
        /// emulator of programs, which the test then says.
        fn missing(what: &str, error: &Error) -> bool {
            if common::emulated() && matches!(error.raw_os_error(), ENOSYS | EINVAL | EIO) {
                common::note(&format!("skipped: no {what} under an emulator: {error}"));
                return true;
            }
            false
        }

        /// Changes of state that are no end: a stop, what follows it, and
        /// what a wait says of a child that has ended.
        pub(super) fn stopped_and_continued() {
            let Some(helper) = Helper::spawn("wait", Setup::new().own_group()) else {
                return;
            };
            let helper = helper.unwrap();
            let pid = helper.pid();
            // Nothing yet, and a wait says what it is for.
            let any = WaitFlags::EXITED | WaitFlags::STOPPED | WaitFlags::CONTINUED;
            let who = WaitFor::Process(pid);
            assert_eq!(linux::wait(who, any | WaitFlags::NO_HANG), Ok(None));
            let error = linux::wait(who, WaitFlags::NO_HANG).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidInput, "{error:?}");
            let error = linux::wait(WaitFor::Process(0), any).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidInput, "{error:?}");

            helper.child.send_signal(SIGSTOP).unwrap();
            let waited = helper.event(WaitFlags::STOPPED | WaitFlags::NO_WAIT);
            assert_eq!(waited.event, WaitEvent::Stopped(SIGSTOP));
            assert_eq!(waited.uid, linux::user_id());
            // Not taken: it is there for a wait by the group, which the
            // helper is the whole of.
            let by_group = linux::wait(WaitFor::Group(pid), WaitFlags::STOPPED).unwrap();
            assert_eq!(by_group, Some(waited));
            assert_eq!(linux::wait(who, any | WaitFlags::NO_HANG), Ok(None));
            helper.child.send_signal(SIGCONT).unwrap();
            let by_handle = WaitFor::PidFd(helper.child.as_handle());
            let start = Instant::now();
            let waited = loop {
                let flags = WaitFlags::CONTINUED | WaitFlags::NO_HANG;
                match linux::wait(by_handle, flags) {
                    Ok(Some(waited)) => break waited,
                    Ok(None) => assert!(start.elapsed() < Duration::from_secs(60)),
                    // An emulator that does not know the pidfd of a wait.
                    Err(error) if missing("waitid(P_PIDFD)", &error) => {
                        break helper.event(WaitFlags::CONTINUED);
                    }
                    Err(error) => panic!("wait: {error:?}"),
                }
                std::thread::sleep(Duration::from_millis(1));
            };
            assert_eq!((waited.pid, waited.event), (pid, WaitEvent::Continued));

            // Its end, looked at and left there; then taken, once.
            let mut helper = helper;
            helper.input = None;
            let waited = helper.event(WaitFlags::EXITED | WaitFlags::NO_WAIT);
            assert_eq!(waited.event, WaitEvent::Exited(0));
            assert!(waited.event.exit_status().unwrap().success());
            // It will not stop any more: a wait for that alone has no
            // child to wait for.
            let error = linux::wait(who, WaitFlags::STOPPED | WaitFlags::NO_HANG).unwrap_err();
            assert_eq!(error.raw_os_error(), ECHILD, "{error:?}");
            let error = linux::wait(who, WaitFlags::STOPPED).unwrap_err();
            assert_eq!(error.raw_os_error(), ECHILD, "{error:?}");
            let waited = helper.event(WaitFlags::EXITED);
            assert_eq!(waited.event, WaitEvent::Exited(0));
            let error = linux::wait(who, WaitFlags::EXITED).unwrap_err();
            assert_eq!(error.raw_os_error(), ECHILD, "{error:?}");
        }

        /// The helper of `trace_child`: says where its words are, stops
        /// itself with a signal the tracer swallows, makes a system call the
        /// tracer watches, and checks what the tracer wrote.
        fn helper_traced() {
            let pid = oscall::process::id();
            let at: Vec<String> = WORDS
                .iter()
                .map(|word| word.as_ptr().addr().to_string())
                .collect();
            say(&at.join(" "));
            // SAFETY: no memory is involved. The signal would end the
            // process: the tracer does not let it through.
            unsafe { syscall!(KILL, pid, SIGUSR1) }.unwrap();
            // SAFETY: no argument.
            let parent = unsafe { syscall!(GETPPID) }.unwrap();
            assert_eq!(parent as u32, oscall::process::parent_id());
            assert_eq!(WORDS[0].load(Ordering::SeqCst), 0x1111);
            assert_eq!(WORDS[1].load(Ordering::SeqCst), 0xaaaa);
            assert_eq!(WORDS[2].load(Ordering::SeqCst), 0xbbbb);
            assert_eq!(WORDS[3].load(Ordering::SeqCst), 0xcccc);
        }

        /// The number of the system call the registers are those of a thread
        /// stopped at the entry of.
        fn syscall_register(registers: &ptrace::Registers) -> u64 {
            #[cfg(target_arch = "x86_64")]
            return registers.orig_rax;
            #[cfg(target_arch = "x86")]
            return u64::from(registers.orig_eax);
            #[cfg(target_arch = "aarch64")]
            return registers.regs[8];
            #[cfg(target_arch = "arm")]
            return u64::from(registers.r[7]);
            #[cfg(any(target_arch = "riscv64", target_arch = "riscv32"))]
            return registers.a7 as u64;
        }

        /// A child traced from its first instruction: its stops, its
        /// registers, its memory, its system calls, its end.
        pub(super) fn trace_child() {
            let Some(helper) = Helper::spawn("traced", Setup::new().trace()) else {
                return;
            };
            let mut helper = match helper {
                Ok(helper) => helper,
                Err(error) if missing("ptrace", &error) => return,
                Err(error) if error.raw_os_error() == EPERM => {
                    common::skip(&format!("ptrace is refused here: {error}"));
                    return;
                }
                Err(error) => panic!("spawn: {error:?}"),
            };
            let pid = helper.pid();
            // The program is stopped before its first instruction.
            assert_eq!(helper.stop(), Stop::Signal(SIGTRAP));
            let info = ptrace::signal_info(pid).unwrap();
            assert_eq!((info.signal, info.errno), (SIGTRAP, 0), "{info:?}");
            // The kernel sent it, as the process itself would have.
            assert_eq!(info.code, 0, "{info:?}");
            assert_eq!(info.sender_pid(), pid, "{info:?}");
            assert_eq!(info.sender_uid(), linux::user_id(), "{info:?}");
            let registers = ptrace::registers(pid).unwrap();
            let (ip, sp) = (registers.instruction_pointer(), registers.stack_pointer());
            assert!(ip != 0 && sp != 0, "{registers:?}");
            // The same registers, as bytes.
            let mut bytes = [0u8; 512];
            let len = ptrace::get_regset(pid, ptrace::REGSET_GENERAL, &mut bytes).unwrap();
            assert_eq!(len, size_of::<ptrace::Registers>());
            // SAFETY: a `Registers` is that many bytes, all of them data.
            let raw =
                unsafe { std::slice::from_raw_parts((&raw const registers).cast::<u8>(), len) };
            assert_eq!(&bytes[..len], raw);
            ptrace::set_regset(pid, ptrace::REGSET_GENERAL, &bytes[..len]).unwrap();
            ptrace::set_registers(pid, &registers).unwrap();
            assert_eq!(ptrace::registers(pid).unwrap(), registers);
            // A set that is cut, and one there is none of.
            assert_eq!(
                ptrace::get_regset(pid, ptrace::REGSET_GENERAL, &mut bytes[..8]),
                Ok(8)
            );
            let error = ptrace::get_regset(pid, 0x7fff_fff0, &mut bytes).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidInput, "{error:?}");
            // The first word of the stack of a program is the number of its
            // arguments: its name and three more.
            assert_eq!(ptrace::peek(pid, sp), Ok(4));
            let mut word = [0u8; size_of::<usize>()];
            match linux::read_memory(pid, sp, &mut word) {
                Ok(read) => assert_eq!((read, usize::from_ne_bytes(word)), (word.len(), 4)),
                Err(error) => assert!(missing("process_vm_readv", &error), "{error:?}"),
            }
            // Only the thread that traces may ask, and only of a tracee that
            // is stopped.
            let error = std::thread::spawn(move || ptrace::registers(pid))
                .join()
                .unwrap()
                .unwrap_err();
            assert_eq!(error.kind(), ErrorKind::NoSuchProcess, "{error:?}");
            let error = ptrace::cont(pid, 9999).unwrap_err();
            assert_eq!(error.raw_os_error(), EIO, "{error:?}");
            // There is no event to have a number.
            assert_eq!(ptrace::event_message(pid), Ok(0));

            let options = Options::TRACE_SYSGOOD | Options::TRACE_EXIT | Options::EXIT_KILL;
            ptrace::set_options(pid, options).unwrap();
            ptrace::cont(pid, 0).unwrap();
            let error = ptrace::registers(u32::MAX >> 1).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::NoSuchProcess, "{error:?}");

            // It runs until the signal it sends itself.
            let words = helper.numbers();
            assert_eq!(helper.stop(), Stop::Signal(SIGUSR1));
            let info = ptrace::signal_info(pid).unwrap();
            assert_eq!(
                (info.signal, info.code, info.sender_pid()),
                (SIGUSR1, 0, pid)
            );
            assert_eq!(ptrace::peek(pid, words[0]), Ok(0x1111));
            assert_eq!(ptrace::peek(pid, words[1]), Ok(0x2222));
            ptrace::poke(pid, words[1], 0xaaaa).unwrap();
            assert_eq!(ptrace::peek(pid, words[1]), Ok(0xaaaa));
            let error = ptrace::peek(pid, 0).unwrap_err();
            assert!(matches!(error.raw_os_error(), EIO | EFAULT), "{error:?}");
            let error = ptrace::poke(pid, 0, 1).unwrap_err();
            assert!(matches!(error.raw_os_error(), EIO | EFAULT), "{error:?}");
            // Its memory, without `ptrace`.
            let size = size_of::<usize>();
            match linux::write_memory(pid, words[2], &0xbbbb_usize.to_ne_bytes()) {
                Ok(written) => {
                    assert_eq!(written, size);
                    // Two words that are not next to each other, into one
                    // buffer; and one buffer, cut in two, back to one place.
                    let far = [
                        RemoteSlice {
                            address: words[0],
                            len: size,
                        },
                        RemoteSlice {
                            address: words[2],
                            len: size,
                        },
                    ];
                    let mut both = [0u8; 2 * size_of::<usize>()];
                    let read =
                        linux::read_memory_vectored(pid, &mut [IoSliceMut::new(&mut both)], &far);
                    assert_eq!(read, Ok(2 * size));
                    assert_eq!(both[..size], 0x1111_usize.to_ne_bytes());
                    assert_eq!(both[size..], 0xbbbb_usize.to_ne_bytes());
                    let value = 0xcccc_usize.to_ne_bytes();
                    let (low, high) = value.split_at(1);
                    let near = [RemoteSlice {
                        address: words[3],
                        len: size,
                    }];
                    let parts = [IoSlice::new(low), IoSlice::new(high)];
                    assert_eq!(linux::write_memory_vectored(pid, &parts, &near), Ok(size));
                    assert_eq!(ptrace::peek(pid, words[3]), Ok(0xcccc));
                    // Nothing there, and nobody there.
                    let error = linux::read_memory(pid, 0, &mut word).unwrap_err();
                    assert_eq!(error.raw_os_error(), EFAULT, "{error:?}");
                    let error = linux::read_memory(0, words[0], &mut word).unwrap_err();
                    assert_eq!(error.kind(), ErrorKind::InvalidInput, "{error:?}");
                }
                Err(error) => {
                    assert!(missing("process_vm_writev", &error), "{error:?}");
                    ptrace::poke(pid, words[2], 0xbbbb).unwrap();
                    ptrace::poke(pid, words[3], 0xcccc).unwrap();
                }
            }

            // One instruction, where the kernel can.
            let before = ptrace::registers(pid).unwrap();
            match ptrace::single_step(pid, 0) {
                Ok(()) => {
                    assert_eq!(helper.stop(), Stop::Signal(SIGTRAP));
                    let after = ptrace::registers(pid).unwrap();
                    assert_ne!(after.instruction_pointer(), before.instruction_pointer());
                    common::note("ptrace: single-stepped one instruction");
                }
                Err(error) => {
                    // 32-bit ARM and RISC-V kernels have no such request.
                    assert_eq!(error.raw_os_error(), EIO, "{error:?}");
                    let arch = std::env::consts::ARCH;
                    assert!(!matches!(arch, "x86_64" | "x86" | "aarch64"), "{error:?}");
                    common::note(&format!("ptrace: no single step for {arch}: {error}"));
                }
            }

            // The system call it makes next: its entry, then its exit. The
            // signal was not delivered.
            ptrace::syscall(pid, 0).unwrap();
            assert_eq!(helper.stop(), Stop::Syscall);
            assert_eq!(ptrace::event_message(pid), Ok(1));
            let info = ptrace::syscall_info(pid).unwrap();
            assert_eq!(info.arch, seccomp::AUDIT_ARCH, "{info:?}");
            let SyscallStop::Entry { number, .. } = info.stop else {
                panic!("{info:?}");
            };
            assert_eq!(number, nr::GETPPID as u64);
            // The registers say the same.
            let registers = ptrace::registers(pid).unwrap();
            assert_eq!(syscall_register(&registers), number, "{registers:?}");
            assert_eq!(
                registers.instruction_pointer() as u64,
                info.instruction_pointer
            );
            assert_eq!(registers.stack_pointer() as u64, info.stack_pointer);
            ptrace::syscall(pid, 0).unwrap();
            assert_eq!(helper.stop(), Stop::Syscall);
            assert_eq!(ptrace::event_message(pid), Ok(2));
            let info = ptrace::syscall_info(pid).unwrap();
            let expected = SyscallStop::Exit {
                value: i64::from(oscall::process::id()),
                is_error: false,
            };
            assert_eq!(info.stop, expected, "{info:?}");

            // Its end, seen before it is over, and then over.
            ptrace::cont(pid, 0).unwrap();
            loop {
                match helper.stop() {
                    Stop::Exit => break,
                    // A signal of the runtime's own, which it gets.
                    Stop::Signal(signal) => ptrace::cont(pid, signal).unwrap(),
                    other => panic!("{other:?}"),
                }
            }
            // The status, as the older calls encode it: the code, eight bits
            // up.
            assert_eq!(ptrace::event_message(pid), Ok(0));
            let info = ptrace::syscall_info(pid).unwrap();
            assert_eq!(info.stop, SyscallStop::None, "{info:?}");
            ptrace::cont(pid, 0).unwrap();
            helper.finish();
        }

        /// The words the helper `hardware` is watched writing, and checks
        /// the result of a system call its tracer changed against.
        static WATCHED: AtomicUsize = AtomicUsize::new(0);
        static EXPECTED: AtomicUsize = AtomicUsize::new(0);

        /// The helper of `registers_and_hardware`: says where its words
        /// are, stops itself with a signal, writes a word its tracer may
        /// watch, and makes a system call its tracer may change.
        fn helper_hardware() {
            let pid = oscall::process::id();
            say(&format!(
                "{} {}",
                WATCHED.as_ptr().addr(),
                EXPECTED.as_ptr().addr()
            ));
            // SAFETY: no memory is involved; the tracer swallows the
            // signal.
            unsafe { syscall!(KILL, pid, SIGUSR1) }.unwrap();
            WATCHED.store(1, Ordering::SeqCst);
            // SAFETY: no argument.
            let answer = unsafe { syscall!(GETPPID) }.unwrap();
            assert_eq!(answer, EXPECTED.load(Ordering::SeqCst));
        }

        /// Whether the kernel is older than the release `major.minor`.
        fn kernel_before(major: u32, minor: u32) -> bool {
            let name = linux::system_name().unwrap();
            let release = String::from_utf8_lossy(name.release()).into_owned();
            let mut parts = release
                .split(|c: char| !c.is_ascii_digit())
                .map(|part| part.parse::<u32>().unwrap_or(0));
            let found = (parts.next().unwrap_or(0), parts.next().unwrap_or(0));
            found < (major, minor)
        }

        /// Sets a watchpoint on the 8 bytes at `address` of the stopped
        /// tracee, where the processor has them; whether it did.
        #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
        fn watch(pid: u32, address: usize) -> bool {
            let len = size_of::<usize>();
            let control = ptrace::debug_control(0, ptrace::Trigger::Write, len).unwrap();
            let length = if len == 8 { 0b10 } else { 0b11 };
            assert_eq!(control, 1 | 0b01 << 16 | length << 18);
            assert_eq!(ptrace::debug_control(4, ptrace::Trigger::Write, 4), None);
            assert_eq!(ptrace::debug_control(0, ptrace::Trigger::Read, 4), None);
            assert_eq!(ptrace::debug_control(0, ptrace::Trigger::Execute, 4), None);
            assert_eq!(ptrace::debug_register(pid, ptrace::DEBUG_CONTROL), Ok(0));
            let error = ptrace::debug_register(pid, 8).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidInput, "{error:?}");
            ptrace::set_debug_register(pid, 0, address).unwrap();
            assert_eq!(ptrace::debug_register(pid, 0), Ok(address));
            ptrace::set_debug_register(pid, ptrace::DEBUG_CONTROL, control).unwrap();
            // The kernel writes the enable bit it likes, local or global.
            let read = ptrace::debug_register(pid, ptrace::DEBUG_CONTROL).unwrap();
            assert_eq!(read & 0xffff_0000, control & 0xffff_0000, "{read:#x}");
            assert_ne!(read & 0b11, 0, "{read:#x}");
            // An address that is not one of the length watched.
            let error = ptrace::set_debug_register(pid, 1, address + 1)
                .and_then(|()| {
                    let both =
                        control | ptrace::debug_control(1, ptrace::Trigger::Write, len).unwrap();
                    ptrace::set_debug_register(pid, ptrace::DEBUG_CONTROL, both)
                })
                .unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidInput, "{error:?}");
            ptrace::set_debug_register(pid, 1, 0).unwrap();
            true
        }

        #[cfg(target_arch = "aarch64")]
        fn watch(pid: u32, address: usize) -> bool {
            let breakpoints = ptrace::hw_breakpoints(pid).unwrap();
            let mut state = ptrace::hw_watchpoints(pid).unwrap();
            if state.slots() == 0 || breakpoints.slots() == 0 {
                common::note("skipped: no hardware breakpoints on this processor");
                return false;
            }
            let register = ptrace::HwDebugRegister::new(address as u64, ptrace::Trigger::Write, 8);
            state.registers[0] = register.unwrap();
            ptrace::set_hw_watchpoints(pid, &state).unwrap();
            assert_eq!(
                ptrace::hw_watchpoints(pid).unwrap().registers[0],
                state.registers[0]
            );
            assert!(ptrace::HwDebugRegister::new(0, ptrace::Trigger::Execute, 8).is_none());
            true
        }

        #[cfg(not(any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")))]
        fn watch(_pid: u32, _address: usize) -> bool {
            common::note("skipped: no hardware watchpoints by register sets on this architecture");
            false
        }

        /// Turns the watchpoint of [`watch`] off, and checks what the
        /// processor said of it.
        #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
        fn unwatch(pid: u32) {
            let status = ptrace::debug_register(pid, ptrace::DEBUG_STATUS).unwrap();
            assert_eq!(status & 0xf, 1, "{status:#x}");
            ptrace::set_debug_register(pid, ptrace::DEBUG_CONTROL, 0).unwrap();
            ptrace::set_debug_register(pid, ptrace::DEBUG_STATUS, 0).unwrap();
        }

        #[cfg(target_arch = "aarch64")]
        fn unwatch(pid: u32) {
            let mut state = ptrace::hw_watchpoints(pid).unwrap();
            state.registers[0].control = 0;
            ptrace::set_hw_watchpoints(pid, &state).unwrap();
        }

        #[cfg(not(any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")))]
        fn unwatch(_pid: u32) {}

        /// The registers beyond the general ones, a hardware watchpoint, a
        /// system call changed by the tracer, and the filter of the
        /// tracee.
        pub(super) fn registers_and_hardware() {
            let allow = [seccomp::Instruction::ret(Action::Allow)];
            let setup = Setup::new().trace().filter(&allow);
            let Some(helper) = Helper::spawn("hardware", setup) else {
                return;
            };
            let mut helper = match helper {
                Ok(helper) => helper,
                Err(error) if missing("ptrace", &error) => return,
                Err(error) if error.raw_os_error() == EPERM => {
                    common::skip(&format!("ptrace is refused here: {error}"));
                    return;
                }
                Err(error) => panic!("spawn: {error:?}"),
            };
            let pid = helper.pid();
            assert_eq!(helper.stop(), Stop::Signal(SIGTRAP));
            let options = Options::TRACE_SYSGOOD | Options::EXIT_KILL;
            ptrace::set_options(pid, options).unwrap();
            ptrace::cont(pid, 0).unwrap();
            let words = helper.numbers();
            assert_eq!(helper.stop(), Stop::Signal(SIGUSR1));

            // The floating-point registers, as structures and as bytes.
            let fp = ptrace::fp_registers(pid).unwrap();
            #[cfg(target_arch = "x86_64")]
            assert_eq!(fp.mxcsr & 0xffc0, 0x1f80, "{fp:?}");
            ptrace::set_fp_registers(pid, &fp).unwrap();
            assert_eq!(ptrace::fp_registers(pid).unwrap(), fp);
            #[cfg(not(target_arch = "arm"))]
            {
                let mut bytes = [0u8; 1024];
                let len = ptrace::get_regset(pid, ptrace::REGSET_FLOATING_POINT, &mut bytes);
                assert_eq!(len, Ok(size_of::<ptrace::FpRegisters>()));
            }
            #[cfg(target_arch = "x86")]
            {
                let fx = ptrace::fx_registers(pid).unwrap();
                ptrace::set_fx_registers(pid, &fx).unwrap();
                assert_eq!(ptrace::fx_registers(pid).unwrap(), fx);
            }
            #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
            {
                let mut xstate = [0u8; 4096];
                let len = ptrace::get_regset(pid, ptrace::REGSET_X86_XSTATE, &mut xstate);
                // As much as the processor has, of which the first part is
                // what `fxsave` stores.
                let len = len.unwrap();
                assert!(len >= 576, "{len}");
                #[cfg(target_arch = "x86_64")]
                assert_eq!(xstate[24..28], fp.mxcsr.to_ne_bytes());
            }

            // The filter it runs under, which only a tracer with the
            // capability, and no filter of its own, may read.
            match ptrace::seccomp_filter_len(pid, 0) {
                Ok(len) => {
                    assert_eq!(len, allow.len());
                    let mut buf =
                        Box::new([seccomp::Instruction::default(); ptrace::MAX_FILTER_LEN]);
                    assert_eq!(ptrace::seccomp_filter(pid, 0, &mut buf), Ok(&allow[..]));
                    assert_eq!(ptrace::seccomp_filter_logs(pid, 0), Ok(false));
                    let error = ptrace::seccomp_filter_len(pid, 1).unwrap_err();
                    assert_eq!(error.kind(), ErrorKind::NotFound, "{error:?}");
                    let error = ptrace::seccomp_filter_logs(pid, 1).unwrap_err();
                    assert_eq!(error.kind(), ErrorKind::NotFound, "{error:?}");
                }
                Err(error) if error.kind() == ErrorKind::PermissionDenied => {
                    common::skip(&format!(
                        "the filters of a tracee are not shown here ({}): {error}",
                        common::confinement()
                    ));
                }
                // A kernel built without `CONFIG_CHECKPOINT_RESTORE`,
                // where the request is not there.
                Err(error) if error.kind() == ErrorKind::InvalidInput => {
                    common::note(&format!(
                        "skipped: the filters of a tracee are not shown by this kernel: {error}"
                    ));
                }
                Err(error) => panic!("seccomp_filter_len: {error:?}"),
            }

            // A watchpoint on the word it writes next.
            let watching = watch(pid, words[0]);
            if watching {
                ptrace::cont(pid, 0).unwrap();
                assert_eq!(helper.stop(), Stop::Signal(SIGTRAP));
                let info = ptrace::signal_info(pid).unwrap();
                // TRAP_HWBKPT.
                assert_eq!(info.code, 4, "{info:?}");
                // After the write on x86, before it on ARM.
                #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
                assert_eq!(ptrace::peek(pid, words[0]), Ok(1));
                unwatch(pid);
                ptrace::syscall(pid, 0).unwrap();
            } else {
                ptrace::syscall(pid, 0).unwrap();
            }

            // The system call it makes next, another one, and what it
            // returns, another value.
            assert_eq!(helper.stop(), Stop::Syscall);
            let mut info = ptrace::syscall_info(pid).unwrap();
            let SyscallStop::Entry { number, args } = info.stop else {
                panic!("{info:?}");
            };
            assert_eq!(number, nr::GETPPID as u64);
            info.stop = SyscallStop::Entry {
                number: nr::GETPID as u64,
                args,
            };
            match ptrace::set_syscall_info(pid, &info) {
                Ok(()) => {
                    // Not a stop of another kind.
                    let mut exit = info;
                    exit.stop = SyscallStop::Exit {
                        value: 0,
                        is_error: false,
                    };
                    let error = ptrace::set_syscall_info(pid, &exit).unwrap_err();
                    assert_eq!(error.kind(), ErrorKind::InvalidInput, "{error:?}");
                    exit.stop = SyscallStop::None;
                    let error = ptrace::set_syscall_info(pid, &exit).unwrap_err();
                    assert_eq!(error.kind(), ErrorKind::InvalidInput, "{error:?}");
                    ptrace::syscall(pid, 0).unwrap();
                    assert_eq!(helper.stop(), Stop::Syscall);
                    let mut info = ptrace::syscall_info(pid).unwrap();
                    let made = SyscallStop::Exit {
                        value: i64::from(pid),
                        is_error: false,
                    };
                    assert_eq!(info.stop, made, "{info:?}");
                    info.stop = SyscallStop::Exit {
                        value: 4242,
                        is_error: false,
                    };
                    ptrace::set_syscall_info(pid, &info).unwrap();
                    ptrace::poke(pid, words[1], 4242).unwrap();
                }
                Err(error) if error.raw_os_error() == EIO && kernel_before(6, 16) => {
                    common::note("skipped: no PTRACE_SET_SYSCALL_INFO before Linux 6.16");
                    ptrace::poke(pid, words[1], oscall::process::id() as usize).unwrap();
                }
                Err(error) => panic!("set_syscall_info: {error:?}"),
            }
            ptrace::cont(pid, 0).unwrap();
            let flags = WaitFlags::EXITED | WaitFlags::STOPPED | WaitFlags::ALL_CHILDREN;
            loop {
                match helper.event(flags).event {
                    WaitEvent::Exited(status) => {
                        assert_eq!(status, 0);
                        break;
                    }
                    // A signal of the runtime's own, which it gets.
                    WaitEvent::Trapped(Stop::Signal(signal)) => ptrace::cont(pid, signal).unwrap(),
                    other => panic!("{other:?}"),
                }
            }
        }

        /// What the helper `vectors` puts in `ymm7`, `zmm20` and `k3`, and
        /// its tracer puts there instead, by `seed`.
        #[cfg(target_arch = "x86_64")]
        fn pattern<const N: usize>(seed: u8) -> [u8; N] {
            core::array::from_fn(|i| seed.wrapping_add(i as u8 * 3))
        }

        /// The helper of `vector_registers`: fills registers whose length
        /// the processor decides, stops itself with a signal, and says what
        /// they hold once it goes on. x86_64 alone sets them; elsewhere it
        /// stops with what the runtime left there.
        fn helper_vectors() {
            #[cfg(target_arch = "x86_64")]
            {
                use core::arch::asm;
                let pid = oscall::process::id() as usize;
                let ymm: [u8; 32] = pattern(1);
                let zmm: [u8; 64] = pattern(2);
                let mask: u16 = 0xa5c3;
                let mut ymm_out = [0u8; 32];
                let mut zmm_out = [0u8; 64];
                let mut mask_out = 0u16;
                if std::arch::is_x86_feature_detected!("avx512f") {
                    // SAFETY: the processor and the kernel have AVX-512;
                    // the registers are the caller's to clobber, and
                    // `kill` changes none of them. The pointers are to
                    // buffers of the sizes moved.
                    unsafe {
                        asm!(
                            "vmovdqu ymm7, [{ymm}]",
                            "vmovdqu64 zmm20, [{zmm}]",
                            "kmovw k3, [{mask}]",
                            "syscall",
                            "vmovdqu [{ymm_out}], ymm7",
                            "vmovdqu64 [{zmm_out}], zmm20",
                            "kmovw [{mask_out}], k3",
                            ymm = in(reg) ymm.as_ptr(),
                            zmm = in(reg) zmm.as_ptr(),
                            mask = in(reg) &mask,
                            ymm_out = in(reg) ymm_out.as_mut_ptr(),
                            zmm_out = in(reg) zmm_out.as_mut_ptr(),
                            mask_out = in(reg) &mut mask_out,
                            inlateout("rax") nr::KILL => _,
                            in("rdi") pid,
                            in("rsi") SIGUSR1 as usize,
                            // `syscall` writes these before the pointers
                            // after it are used: no input shares them.
                            out("rcx") _,
                            out("r11") _,
                            clobber_abi("C"),
                        );
                    }
                } else if std::arch::is_x86_feature_detected!("avx") {
                    // SAFETY: as above, with AVX.
                    unsafe {
                        asm!(
                            "vmovdqu ymm7, [{ymm}]",
                            "syscall",
                            "vmovdqu [{ymm_out}], ymm7",
                            ymm = in(reg) ymm.as_ptr(),
                            ymm_out = in(reg) ymm_out.as_mut_ptr(),
                            inlateout("rax") nr::KILL => _,
                            in("rdi") pid,
                            in("rsi") SIGUSR1 as usize,
                            // `syscall` writes these before the pointers
                            // after it are used: no input shares them.
                            out("rcx") _,
                            out("r11") _,
                            clobber_abi("C"),
                        );
                    }
                } else {
                    // SAFETY: no memory is involved.
                    unsafe { syscall!(KILL, pid, SIGUSR1) }.unwrap();
                }
                let hex =
                    |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
                say(&format!("{} {} {mask_out}", hex(&ymm_out), hex(&zmm_out)));
            }
            #[cfg(not(target_arch = "x86_64"))]
            {
                let pid = oscall::process::id();
                // SAFETY: no memory is involved.
                unsafe { syscall!(KILL, pid, SIGUSR1) }.unwrap();
                say("");
            }
        }

        /// The register sets whose length the processor decides, read,
        /// changed and written back: `xsave`'s on x86, SVE's on aarch64,
        /// the vectors on RISC-V.
        pub(super) fn vector_registers() {
            let Some(helper) = Helper::spawn("vectors", Setup::new().trace()) else {
                return;
            };
            let mut helper = match helper {
                Ok(helper) => helper,
                Err(error) if missing("ptrace", &error) => return,
                Err(error) if error.raw_os_error() == EPERM => {
                    common::skip(&format!("ptrace is refused here: {error}"));
                    return;
                }
                Err(error) => panic!("spawn: {error:?}"),
            };
            let pid = helper.pid();
            assert_eq!(helper.stop(), Stop::Signal(SIGTRAP));
            let options = Options::TRACE_SYSGOOD | Options::EXIT_KILL;
            ptrace::set_options(pid, options).unwrap();
            ptrace::cont(pid, 0).unwrap();
            assert_eq!(helper.stop(), Stop::Signal(SIGUSR1));

            let said = vector_sets(pid);
            ptrace::cont(pid, 0).unwrap();
            let line = helper.line();
            if let Some(check) = said {
                check(&line);
            }
            let flags = WaitFlags::EXITED | WaitFlags::STOPPED | WaitFlags::ALL_CHILDREN;
            loop {
                match helper.event(flags).event {
                    WaitEvent::Exited(status) => {
                        assert_eq!(status, 0);
                        break;
                    }
                    WaitEvent::Trapped(Stop::Signal(signal)) => ptrace::cont(pid, signal).unwrap(),
                    other => panic!("{other:?}"),
                }
            }
        }

        /// What the helper says it holds once it goes on, checked.
        type Said = Option<Box<dyn FnOnce(&str)>>;

        #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
        fn vector_sets(pid: u32) -> Said {
            let mut buf = vec![0u8; 16384];
            #[cfg_attr(target_arch = "x86", allow(unused_mut))]
            let mut state = ptrace::xstate(pid, &mut buf).unwrap();
            let enabled = state.enabled();
            assert_eq!(enabled & 0b11, 0b11, "{state:?}");
            // What is in use is enabled, and the area of `fxsave` is that
            // of the floating-point registers.
            assert_eq!(state.in_use() & !enabled, 0, "{state:?}");
            #[cfg(target_arch = "x86_64")]
            {
                let fp = ptrace::fp_registers(pid).unwrap();
                for (n, xmm) in fp.xmm.iter().enumerate() {
                    assert_eq!(state.xmm(n), Some(xmm.to_ne_bytes()));
                }
            }
            let avx = enabled & 1 << ptrace::xfeature::AVX != 0;
            let avx512 =
                enabled & (0b111 << ptrace::xfeature::OPMASK) == 0b111 << ptrace::xfeature::OPMASK;
            assert_eq!(state.ymm(0).is_some(), avx);
            assert_eq!(state.zmm(31).is_some(), avx512);
            assert_eq!(state.opmask(7).is_some(), avx512);
            assert_eq!(state.ymm(16), None);
            common::note(&format!(
                "ptrace: xstate of {} bytes, enabled {enabled:#x}, in use {:#x}",
                state.as_bytes().len(),
                state.in_use()
            ));
            // Written back as it was, it reads the same.
            ptrace::set_xstate(pid, &state).unwrap();
            let before = state.as_bytes().to_vec();
            let mut again = vec![0u8; 16384];
            let reread = ptrace::xstate(pid, &mut again).unwrap();
            assert!(reread.as_bytes() == before);
            // The tiles of AMX, which the helper has not asked for: their
            // configuration and their data are there where the kernel
            // enabled them, in their initial state.
            let amx = enabled & 0b11 << ptrace::xfeature::XTILE_CFG
                == 0b11 << ptrace::xfeature::XTILE_CFG;
            assert_eq!(state.tile_config().is_some(), amx);
            assert_eq!(state.tile(7).is_some(), amx);
            assert_eq!(state.tile(8), None);
            if amx {
                assert_eq!(state.in_use() & 1 << ptrace::xfeature::XTILE_DATA, 0);
                assert_eq!(state.tile(0), Some(&[0; ptrace::TILE_SIZE]));
                common::note(&format!("ptrace: AMX {:?}", state.tile_config()));
            } else {
                common::note("skipped: no AMX on this processor");
            }

            #[cfg(target_arch = "x86_64")]
            {
                if !avx {
                    common::note("skipped: no AVX on this processor");
                    return None;
                }
                // What the helper put there.
                assert_eq!(state.ymm(7), Some(pattern(1)));
                if avx512 {
                    assert_eq!(state.zmm(20), Some(pattern(2)));
                    assert_eq!(state.opmask(3), Some(0xa5c3));
                } else {
                    common::note("skipped: no AVX-512 on this processor");
                }
                // And something else instead.
                state.set_ymm(7, &pattern(0x40)).unwrap();
                if avx512 {
                    state.set_zmm(20, &pattern(0x50)).unwrap();
                    state.set_opmask(3, 0x1234).unwrap();
                }
                ptrace::set_xstate(pid, &state).unwrap();
                let reread = ptrace::xstate(pid, &mut again).unwrap();
                assert_eq!(reread.ymm(7), Some(pattern(0x40)));
                let hex =
                    |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
                Some(Box::new(move |line: &str| {
                    let words: Vec<&str> = line.split_whitespace().collect();
                    assert_eq!(words[0], hex(&pattern::<32>(0x40)), "{line}");
                    if avx512 {
                        assert_eq!(words[1], hex(&pattern::<64>(0x50)), "{line}");
                        assert_eq!(words[2], "4660", "{line}");
                    }
                }))
            }
            #[cfg(target_arch = "x86")]
            None
        }

        #[cfg(target_arch = "aarch64")]
        fn vector_sets(pid: u32) -> Said {
            let mut fp = [0u8; 528];
            let len = ptrace::get_regset(pid, ptrace::REGSET_FLOATING_POINT, &mut fp).unwrap();
            assert_eq!(len, fp.len());
            let mut buf = vec![0u8; 16384];
            let sve = match ptrace::sve_registers(pid, false, &mut buf) {
                Ok(sve) => sve,
                Err(error) if error.kind() == ErrorKind::InvalidInput => {
                    common::note(&format!("skipped: no SVE on this processor: {error}"));
                    return None;
                }
                Err(error) => panic!("sve_registers: {error:?}"),
            };
            let vl = sve.vector_length();
            assert!(
                vl >= 16 && vl % 16 == 0 && vl <= sve.max_vector_length(),
                "{sve:?}"
            );
            common::note(&format!("ptrace: SVE {sve:?}"));
            // Either form has the registers of FP/SIMD: whole, or as the
            // low 128 bits of the `z` registers.
            if sve.is_sve() {
                for n in 0..32 {
                    assert_eq!(sve.z(n).unwrap()[..16], fp[16 * n..16 * n + 16]);
                }
                assert_eq!(sve.p(0).unwrap().len(), vl / 8);
                assert!(sve.fpsr().is_some() && sve.fpcr().is_some());
            } else {
                assert_eq!(sve.fpsimd().unwrap()[..512], fp[..512]);
                assert_eq!(sve.z(0), None);
            }
            ptrace::set_sve_registers(pid, false, &sve).unwrap();
            let before = sve.as_bytes().to_vec();
            let mut again = vec![0u8; 16384];
            let reread = ptrace::sve_registers(pid, false, &mut again).unwrap();
            assert_eq!(reread.vector_length(), vl);
            if reread.is_sve() == (before[12] & 1 != 0) {
                assert!(reread.as_bytes() == before);
            }
            let streaming = match ptrace::sve_registers(pid, true, &mut again) {
                Ok(ssve) => {
                    common::note(&format!("ptrace: streaming SVE {ssve:?}"));
                    ssve.vector_length()
                }
                Err(error) => {
                    assert_eq!(error.kind(), ErrorKind::InvalidInput, "{error:?}");
                    common::note("skipped: no SME on this processor");
                    // Nor its array.
                    let error = ptrace::za_registers(pid, &mut again).unwrap_err();
                    assert_eq!(error.kind(), ErrorKind::InvalidInput, "{error:?}");
                    let error = ptrace::zt0(pid).unwrap_err();
                    assert_eq!(error.kind(), ErrorKind::InvalidInput, "{error:?}");
                    return None;
                }
            };
            sme_array(pid, streaming);
            None
        }

        /// The array of SME and `ZT0` of SME2, read, enabled with values,
        /// read again and disabled as they were.
        #[cfg(target_arch = "aarch64")]
        fn sme_array(pid: u32, streaming: usize) {
            let mut buf = vec![0u8; 65536 + 64];
            let mut za = ptrace::za_registers(pid, &mut buf).unwrap();
            common::note(&format!("ptrace: ZA {za:?}"));
            assert_eq!(za.vector_length(), streaming, "{za:?}");
            let vl = streaming;
            // The helper does not use the array.
            assert!(!za.is_active(), "{za:?}");
            assert_eq!((za.za(), za.row(0)), (None, None));
            za.set_active(true).unwrap();
            assert_eq!(za.as_bytes().len(), 16 + vl * vl);
            za.row_mut(0).unwrap().fill(0x5a);
            za.row_mut(vl - 1).unwrap()[vl - 1] = 0xa5;
            ptrace::set_za_registers(pid, &za).unwrap();
            let mut again = vec![0u8; 65536 + 64];
            let reread = ptrace::za_registers(pid, &mut again).unwrap();
            assert!(reread.is_active(), "{reread:?}");
            assert!(reread.row(0).unwrap().iter().all(|&b| b == 0x5a));
            assert_eq!(reread.row(vl - 1).unwrap()[vl - 1], 0xa5);
            match ptrace::zt0(pid) {
                Ok(zt0) => {
                    assert_eq!(zt0, [0; ptrace::ZT0_SIZE]);
                    let value: [u8; ptrace::ZT0_SIZE] = core::array::from_fn(|i| i as u8);
                    ptrace::set_zt0(pid, &value).unwrap();
                    assert_eq!(ptrace::zt0(pid).unwrap(), value);
                }
                Err(error) => {
                    assert_eq!(error.kind(), ErrorKind::InvalidInput, "{error:?}");
                    common::note("skipped: no SME2 on this processor");
                }
            }
            // The header alone disables the array again.
            za.set_active(false).unwrap();
            ptrace::set_za_registers(pid, &za).unwrap();
            let reread = ptrace::za_registers(pid, &mut again).unwrap();
            assert!(!reread.is_active(), "{reread:?}");
        }

        #[cfg(any(target_arch = "riscv64", target_arch = "riscv32"))]
        fn vector_sets(pid: u32) -> Said {
            let mut buf = vec![0u8; 65536 + 64];
            match ptrace::vector_registers(pid, &mut buf) {
                Ok(vectors) => {
                    assert!(vectors.vlenb() >= 16, "{vectors:?}");
                    assert_eq!(vectors.v(31).unwrap().len(), vectors.vlenb());
                    ptrace::set_vector_registers(pid, &vectors).unwrap();
                }
                // No vectors, or none used by the thread yet.
                Err(error) => {
                    assert_eq!(error.kind(), ErrorKind::InvalidInput, "{error:?}");
                    common::note(&format!("skipped: no vector state in the tracee: {error}"));
                }
            }
            None
        }

        #[cfg(target_arch = "arm")]
        fn vector_sets(_pid: u32) -> Said {
            common::note(
                "skipped: 32-bit ARM has no register set of a length the processor decides",
            );
            None
        }

        /// A process that runs, taken and let go: by `seize`, which stops
        /// nothing, and by `attach`.
        pub(super) fn seize_and_attach() {
            let Some(helper) = Helper::spawn("wait", Setup::new()) else {
                return;
            };
            let helper = helper.unwrap();
            let pid = helper.pid();
            match ptrace::seize(pid, Options::TRACE_SYSGOOD) {
                Ok(()) => {}
                Err(error) if missing("ptrace", &error) => return,
                Err(error) if error.raw_os_error() == EPERM => {
                    common::skip(&format!("ptrace is refused here: {error}"));
                    return;
                }
                Err(error) => panic!("seize: {error:?}"),
            }
            // Once.
            let error = ptrace::seize(pid, Options::empty()).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::PermissionDenied, "{error:?}");
            let error = ptrace::attach(pid).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::PermissionDenied, "{error:?}");
            // It runs: nothing to report, and nothing to ask.
            let stops = WaitFlags::STOPPED | WaitFlags::ALL_CHILDREN | WaitFlags::NO_HANG;
            assert_eq!(linux::wait(WaitFor::Process(pid), stops), Ok(None));
            let error = ptrace::registers(pid).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::NoSuchProcess, "{error:?}");
            ptrace::interrupt(pid).unwrap();
            assert_eq!(helper.stop(), Stop::Interrupted);
            assert!(ptrace::registers(pid).unwrap().stack_pointer() != 0);
            ptrace::cont(pid, 0).unwrap();

            // A signal that stops: seen as it comes, and then, let through,
            // as the stop of the whole process.
            helper.child.send_signal(SIGSTOP).unwrap();
            assert_eq!(helper.stop(), Stop::Signal(SIGSTOP));
            assert_eq!(ptrace::signal_info(pid).unwrap().signal, SIGSTOP);
            ptrace::cont(pid, SIGSTOP).unwrap();
            assert_eq!(helper.stop(), Stop::GroupStop(SIGSTOP));
            // No signal is behind this one: what is said of it is the
            // stop itself.
            let info = ptrace::signal_info(pid).unwrap();
            assert_eq!((info.signal, info.code), (SIGSTOP, 128 << 8 | SIGSTOP));
            // Left stopped, it says when that ends.
            ptrace::listen(pid).unwrap();
            assert_eq!(linux::wait(WaitFor::Process(pid), stops), Ok(None));
            helper.child.send_signal(SIGCONT).unwrap();
            assert_eq!(helper.stop(), Stop::Interrupted);
            ptrace::cont(pid, 0).unwrap();
            assert_eq!(helper.stop(), Stop::Signal(SIGCONT));
            // Let go, with the signal it was about to get.
            ptrace::detach(pid, SIGCONT).unwrap();
            let error = ptrace::interrupt(pid).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::NoSuchProcess, "{error:?}");

            // The older way: a `SIGSTOP`, which is how the tracee is found.
            ptrace::attach(pid).unwrap();
            assert_eq!(helper.stop(), Stop::Signal(SIGSTOP));
            // What only a seized tracee takes.
            let error = ptrace::interrupt(pid).unwrap_err();
            assert_eq!(error.raw_os_error(), EIO, "{error:?}");
            let error = ptrace::listen(pid).unwrap_err();
            assert_eq!(error.raw_os_error(), EIO, "{error:?}");
            // Let through, the signal stops the process, and that stop
            // looks like the signal coming again: that no signal is
            // behind it is the one way to tell them apart.
            ptrace::cont(pid, SIGSTOP).unwrap();
            assert_eq!(helper.stop(), Stop::Signal(SIGSTOP));
            let error = ptrace::signal_info(pid).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidInput, "{error:?}");
            // Nothing says that the process may go on, until the tracee
            // is restarted and gets the signal that says so.
            helper.child.send_signal(SIGCONT).unwrap();
            ptrace::cont(pid, 0).unwrap();
            assert_eq!(helper.stop(), Stop::Signal(SIGCONT));
            ptrace::detach(pid, 0).unwrap();
            helper.finish();
        }

        /// The helper of `trace_family`: runs this program once more, as a
        /// helper that does nothing, and waits for it.
        fn helper_family() {
            let exe = std::env::current_exe().unwrap();
            let mut child = Command::new(exe.as_os_str().as_encoded_bytes())
                .env(&["OSCALL_TEST_HELPER=wait"])
                .stdin(Stdio::Null)
                .spawn()
                .unwrap();
            assert!(child.wait().unwrap().success());
        }

        /// What a tracee creates is traced with it, when asked: the
        /// events of a child that is created, runs a program and ends,
        /// and of its parent that is let go and ends.
        pub(super) fn trace_family() {
            let Some(helper) = Helper::spawn("family", Setup::new().trace()) else {
                return;
            };
            let helper = match helper {
                Ok(helper) => helper,
                Err(error) if missing("ptrace", &error) => return,
                Err(error) if error.raw_os_error() == EPERM => {
                    common::skip(&format!("ptrace is refused here: {error}"));
                    return;
                }
                Err(error) => panic!("spawn: {error:?}"),
            };
            let parent = helper.pid();
            assert_eq!(helper.stop(), Stop::Signal(SIGTRAP));
            // `spawn` creates its child as `vfork` does.
            let options = Options::TRACE_VFORK
                | Options::TRACE_VFORK_DONE
                | Options::TRACE_EXEC
                | Options::TRACE_EXIT
                | Options::EXIT_KILL;
            ptrace::set_options(parent, options).unwrap();
            ptrace::cont(parent, 0).unwrap();

            // Two tracees from here on, each waited for by its name.
            let flags = WaitFlags::EXITED
                | WaitFlags::STOPPED
                | WaitFlags::ALL_CHILDREN
                | WaitFlags::NO_HANG;
            let mut child = None;
            let mut seen: [Vec<Stop>; 2] = [Vec::new(), Vec::new()];
            let mut ended = [None, None];
            let start = Instant::now();
            while ended[0].is_none() {
                assert!(start.elapsed() < Duration::from_secs(60), "{seen:?}");
                let mut idle = true;
                for (index, pid) in [Some(parent), child].into_iter().enumerate() {
                    let Some(pid) = pid else { continue };
                    if ended[index].is_some() {
                        continue;
                    }
                    let Some(waited) = linux::wait(WaitFor::Process(pid), flags).unwrap() else {
                        continue;
                    };
                    idle = false;
                    match waited.event {
                        WaitEvent::Trapped(stop) => {
                            if stop == Stop::Vfork {
                                // The number of the event is the child.
                                let created = ptrace::event_message(pid).unwrap();
                                child = Some(u32::try_from(created).unwrap());
                            }
                            seen[index].push(stop);
                            // A signal goes through, except the one a
                            // new tracee starts stopped by.
                            let signal = match stop {
                                Stop::Signal(SIGSTOP) => 0,
                                Stop::Signal(signal) => signal,
                                _ => 0,
                            };
                            ptrace::cont(pid, signal).unwrap();
                        }
                        event => ended[index] = Some(event),
                    }
                }
                if idle {
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
            assert_eq!(
                ended,
                [Some(WaitEvent::Exited(0)), Some(WaitEvent::Exited(0))]
            );
            let [of_parent, of_child] = seen;
            // The parent: its child made, then running its own program,
            // then its own end. (Signals of its own may come between:
            // that of the child that ended, for one.)
            let events = |stops: &[Stop]| -> Vec<Stop> {
                stops
                    .iter()
                    .copied()
                    .filter(|stop| !matches!(stop, Stop::Signal(_)))
                    .collect()
            };
            assert_eq!(
                events(&of_parent),
                [Stop::Vfork, Stop::VforkDone, Stop::Exit],
                "{of_parent:?}"
            );
            // The child: stopped as it starts, for its tracer to find;
            // then the program it runs, and its end. It had the options
            // of its parent from the start.
            assert_eq!(
                of_child.first(),
                Some(&Stop::Signal(SIGSTOP)),
                "{of_child:?}"
            );
            assert_eq!(events(&of_child), [Stop::Exec, Stop::Exit], "{of_child:?}");
        }

        /// The helper of `memory_and_handles`: says where its words are, and
        /// checks what was written to them once its parent lets it.
        fn helper_memory() {
            say(&format!(
                "{} {}",
                WORDS[0].as_ptr().addr(),
                WORDS[1].as_ptr().addr()
            ));
            wait_for_parent();
            assert_eq!(WORDS[0].load(Ordering::SeqCst), 0x1111);
            assert_eq!(WORDS[1].load(Ordering::SeqCst), 0x5555);
        }

        /// The memory and the handles of a process that is neither stopped
        /// nor traced.
        pub(super) fn memory_and_handles() {
            let Some(helper) = Helper::spawn("memory", Setup::new()) else {
                return;
            };
            let mut helper = helper.unwrap();
            let pid = helper.pid();
            let words = helper.numbers();
            let mut word = [0u8; size_of::<usize>()];
            match linux::read_memory(pid, words[0], &mut word) {
                Ok(read) => {
                    assert_eq!((read, usize::from_ne_bytes(word)), (word.len(), 0x1111));
                    let written = linux::write_memory(pid, words[1], &0x5555_usize.to_ne_bytes());
                    assert_eq!(written, Ok(word.len()));
                    assert_eq!(linux::read_memory(pid, words[1], &mut word), Ok(word.len()));
                    assert_eq!(usize::from_ne_bytes(word), 0x5555);
                    // Nothing to read is nothing read.
                    assert_eq!(linux::read_memory(pid, words[0], &mut []), Ok(0));
                }
                Err(error) if missing("process_vm_readv", &error) => return,
                Err(error) if error.raw_os_error() == EPERM => {
                    common::skip(&format!("no access to another process here: {error}"));
                    return;
                }
                Err(error) => panic!("read_memory: {error:?}"),
            }

            // Its standard output is a pipe this process has the other end
            // of: what is written to the handle taken from it comes back.
            match linux::pidfd_getfd(&helper.child, 1) {
                Ok(output) => {
                    assert_eq!(io::is_inheritable(&output), Ok(false));
                    let line = format!("{MARK}through its own handle\n");
                    assert_eq!(io::write(&output, line.as_bytes()), Ok(line.len()));
                    assert_eq!(helper.line(), "through its own handle");
                    let error = linux::pidfd_getfd(&helper.child, 999_999).unwrap_err();
                    assert_eq!(error.kind(), ErrorKind::BadHandle, "{error:?}");
                    // A handle that names no process.
                    let error = linux::pidfd_getfd(&output, 1).unwrap_err();
                    assert_eq!(error.kind(), ErrorKind::BadHandle, "{error:?}");
                }
                Err(error) if missing("pidfd_getfd", &error) => {}
                // The system call filter of a container that is older than
                // the call.
                Err(error) if error.raw_os_error() == EPERM => {
                    common::skip(&format!("pidfd_getfd is refused here: {error}"));
                }
                Err(error) => panic!("pidfd_getfd: {error:?}"),
            }
            helper.finish();
        }

        /// The helper of `filter_and_tracer`: asks who its parent is, by the
        /// call its filter hands to a tracer.
        fn helper_parent(refused: bool) {
            // SAFETY: no argument.
            let parent = unsafe { syscall!(GETPPID) };
            if refused {
                // No tracer asked to be told.
                assert_eq!(parent.unwrap_err().raw_os_error(), ENOSYS);
            } else {
                // Asking again would be another call for the tracer.
                say(&parent.unwrap().to_string());
            }
        }

        /// A filter that stops a call for the tracer, and what becomes of
        /// the call without one.
        pub(super) fn filter_and_tracer() {
            let mut buf = [seccomp::Instruction::default(); seccomp::len_for(1)];
            let rules = [(nr::GETPPID, Action::Trace(0x1234))];
            let program = seccomp::build(&mut buf, &rules, Action::Allow).unwrap();
            let unsupported = |error: &Error| {
                missing("seccomp", error) || {
                    let refused = error.raw_os_error() == EPERM;
                    if refused {
                        common::skip(&format!("ptrace is refused here: {error}"));
                    }
                    refused
                }
            };

            // Without a tracer, the call is not made.
            let helper = Helper::spawn("parent-refused", Setup::new().filter(program));
            let Some(helper) = helper else {
                return;
            };
            match helper {
                Ok(helper) => helper.finish(),
                Err(error) if unsupported(&error) => return,
                Err(error) => panic!("spawn: {error:?}"),
            }

            let helper = Helper::spawn("parent", Setup::new().trace().filter(program));
            let helper = match helper.unwrap() {
                Ok(helper) => helper,
                Err(error) if unsupported(&error) => return,
                Err(error) => panic!("spawn: {error:?}"),
            };
            let pid = helper.pid();
            assert_eq!(helper.stop(), Stop::Signal(SIGTRAP));
            ptrace::set_options(pid, Options::TRACE_SECCOMP | Options::EXIT_KILL).unwrap();
            ptrace::cont(pid, 0).unwrap();
            loop {
                match helper.stop() {
                    Stop::Seccomp => break,
                    Stop::Signal(signal) => ptrace::cont(pid, signal).unwrap(),
                    other => panic!("{other:?}"),
                }
            }
            // What the filter gave, and the call it stopped.
            assert_eq!(ptrace::event_message(pid), Ok(0x1234));
            let info = ptrace::syscall_info(pid).unwrap();
            let SyscallStop::Seccomp { number, data, .. } = info.stop else {
                panic!("{info:?}");
            };
            assert_eq!((number, data), (nr::GETPPID as u64, 0x1234));
            // Let be, it is made.
            ptrace::cont(pid, 0).unwrap();
            let mut helper = helper;
            assert_eq!(helper.numbers(), [oscall::process::id() as usize]);
            helper.finish();
        }
    }
}

fn main() {
    #[cfg(any(target_os = "linux", target_os = "fullrust"))]
    linux::main();
}
