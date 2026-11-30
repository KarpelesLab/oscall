//! `process` on macOS.

use core::ffi::c_int;

#[cfg(feature = "alloc")]
pub(crate) const SIGSTOP: i32 = 17;
#[cfg(feature = "alloc")]
pub(crate) const SIGCONT: i32 = 19;
#[cfg(feature = "alloc")]
pub(crate) const SIGUSR1: i32 = 30;
#[cfg(feature = "alloc")]
pub(crate) const SIGUSR2: i32 = 31;

unsafe extern "C" {
    fn getpid() -> c_int;
    fn getppid() -> c_int;
    fn _exit(code: c_int) -> !;
    #[link_name = "abort"]
    fn c_abort() -> !;
}

pub(crate) fn id() -> u32 {
    // SAFETY: no argument, and the call cannot fail.
    unsafe { getpid() as u32 }
}

pub(crate) fn parent_id() -> u32 {
    // SAFETY: no argument, and the call cannot fail.
    unsafe { getppid() as u32 }
}

pub(crate) fn exit(code: i32) -> ! {
    // SAFETY: terminates the process without running anything of it.
    unsafe { _exit(code) }
}

pub(crate) fn abort() -> ! {
    // SAFETY: raises SIGABRT until the process dies of it.
    unsafe { c_abort() }
}

#[cfg(feature = "alloc")]
pub(crate) use spawn::{Child, spawn};

#[cfg(feature = "alloc")]
mod spawn {
    use core::ffi::{c_char, c_int, c_short, c_void};
    use core::ptr;

    use super::SIGSTOP;
    use crate::process::{CStrings, Command, ExitStatus, Stdio};
    use crate::sys::cvt;
    use crate::sys::io::fcntl;
    use crate::{Error, ErrorKind, OwnedHandle, Result};

    /// `posix_spawnattr_t` and `posix_spawn_file_actions_t` are both a
    /// pointer to something `libSystem` allocates.
    type Opaque = *mut c_void;
    /// `sigset_t`: one bit per signal, 1 to 32.
    type SigSet = u32;

    unsafe extern "C" {
        fn posix_spawn(
            pid: *mut c_int,
            path: *const c_char,
            file_actions: *const Opaque,
            attributes: *const Opaque,
            argv: *const *const c_char,
            envp: *const *const c_char,
        ) -> c_int;
        fn posix_spawnattr_init(attributes: *mut Opaque) -> c_int;
        fn posix_spawnattr_destroy(attributes: *mut Opaque) -> c_int;
        fn posix_spawnattr_setflags(attributes: *mut Opaque, flags: c_short) -> c_int;
        fn posix_spawnattr_setsigdefault(attributes: *mut Opaque, set: *const SigSet) -> c_int;
        fn posix_spawnattr_setsigmask(attributes: *mut Opaque, set: *const SigSet) -> c_int;
        fn posix_spawn_file_actions_init(actions: *mut Opaque) -> c_int;
        fn posix_spawn_file_actions_destroy(actions: *mut Opaque) -> c_int;
        fn posix_spawn_file_actions_addopen(
            actions: *mut Opaque,
            fd: c_int,
            path: *const c_char,
            flags: c_int,
            mode: u16,
        ) -> c_int;
        fn posix_spawn_file_actions_adddup2(actions: *mut Opaque, fd: c_int, new: c_int) -> c_int;
        fn posix_spawn_file_actions_addinherit_np(actions: *mut Opaque, fd: c_int) -> c_int;
        // macOS 10.15.
        fn posix_spawn_file_actions_addchdir_np(actions: *mut Opaque, path: *const c_char)
        -> c_int;
        /// The address of `environ`, which a dynamic library cannot name.
        fn _NSGetEnviron() -> *mut *const *const c_char;
        fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
        #[link_name = "kill"]
        fn c_kill(pid: c_int, signal: c_int) -> c_int;
    }

    const POSIX_SPAWN_SETSIGDEF: c_short = 0x0004;
    const POSIX_SPAWN_SETSIGMASK: c_short = 0x0008;
    /// Every descriptor is closed in the child, except those the file
    /// actions create or mark as inherited.
    const POSIX_SPAWN_CLOEXEC_DEFAULT: c_short = 0x4000;

    const O_RDWR: c_int = 2;
    const F_GETFD: c_int = 1;
    const F_DUPFD_CLOEXEC: c_int = 67;
    const WNOHANG: c_int = 1;
    const SIGKILL: c_int = 9;

    /// The functions of the `posix_spawn` family return the error number
    /// instead of setting `errno`.
    fn check(ret: c_int) -> Result<()> {
        if ret == 0 {
            Ok(())
        } else {
            Err(Error::from_raw_os_error(ret))
        }
    }

    struct Attributes(Opaque);

    impl Drop for Attributes {
        fn drop(&mut self) {
            // SAFETY: initialised, and not used afterwards.
            unsafe { posix_spawnattr_destroy(&raw mut self.0) };
        }
    }

    struct FileActions(Opaque);

    impl Drop for FileActions {
        fn drop(&mut self) {
            // SAFETY: initialised, and not used afterwards.
            unsafe { posix_spawn_file_actions_destroy(&raw mut self.0) };
        }
    }

    #[derive(Debug)]
    pub(crate) struct Child {
        pid: c_int,
    }

    pub(crate) fn spawn(command: &Command<'_>) -> Result<Child> {
        let mut paths = CStrings::new();
        paths.push(&[command.program])?;
        if let Some(dir) = command.current_dir {
            paths.push(&[dir])?;
        }
        let mut argv = CStrings::new();
        argv.push(&[command.arg0.unwrap_or(command.program)])?;
        for arg in command.args.iter() {
            argv.push(&[arg])?;
        }
        let mut envp = CStrings::new();
        if let Some(vars) = command.env {
            for var in vars.iter() {
                envp.push(&[var])?;
            }
        }
        let paths = paths.pointers()?;
        let argv = argv.pointers()?;
        let envp = match command.env {
            Some(_) => envp.pointers()?.as_ptr(),
            // SAFETY: the function returns the address of `environ`.
            // Reading it races with a concurrent `setenv`, as it does for
            // everything that reads the environment.
            None => unsafe { *_NSGetEnviron() },
        };

        let mut attributes = Attributes(ptr::null_mut());
        // SAFETY: the object is written by the call.
        check(unsafe { posix_spawnattr_init(&raw mut attributes.0) })?;
        // Default dispositions for every signal that can have another, and
        // nothing blocked.
        let default: SigSet = !(1 << (SIGKILL - 1) | 1 << (SIGSTOP - 1));
        let mask: SigSet = 0;
        // SAFETY: the attributes are initialised; the sets are read.
        unsafe {
            check(posix_spawnattr_setsigdefault(
                &raw mut attributes.0,
                &raw const default,
            ))?;
            check(posix_spawnattr_setsigmask(
                &raw mut attributes.0,
                &raw const mask,
            ))?;
            check(posix_spawnattr_setflags(
                &raw mut attributes.0,
                POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_CLOEXEC_DEFAULT,
            ))?;
        }

        let mut actions = FileActions(ptr::null_mut());
        // SAFETY: the object is written by the call.
        check(unsafe { posix_spawn_file_actions_init(&raw mut actions.0) })?;
        // The actions run in order in the child: a source that sits on
        // another standard descriptor than its own would be overwritten
        // before it is used, and is moved out of the way here.
        let mut held: [Option<OwnedHandle>; 3] = [None, None, None];
        for (target, source) in command.stdio.iter().enumerate() {
            let target = target as c_int;
            // SAFETY: the actions are initialised; the path is copied.
            check(unsafe {
                match source {
                    // Inheriting a descriptor that is not open is an error
                    // for `posix_spawn`: the child simply has none either.
                    Stdio::Inherit if fcntl(target, F_GETFD) == -1 => 0,
                    Stdio::Inherit => {
                        posix_spawn_file_actions_addinherit_np(&raw mut actions.0, target)
                    }
                    Stdio::Null => posix_spawn_file_actions_addopen(
                        &raw mut actions.0,
                        target,
                        c"/dev/null".as_ptr(),
                        O_RDWR,
                        0,
                    ),
                    Stdio::Handle(handle) => {
                        let mut fd = handle.as_raw();
                        if fd == target {
                            posix_spawn_file_actions_addinherit_np(&raw mut actions.0, target)
                        } else {
                            if (0..3).contains(&fd) {
                                let min: c_int = 3;
                                fd = cvt(fcntl(fd, F_DUPFD_CLOEXEC, min))?;
                                held[target as usize] = Some(OwnedHandle::from_raw(fd));
                            }
                            posix_spawn_file_actions_adddup2(&raw mut actions.0, fd, target)
                        }
                    }
                }
            })?;
        }
        if command.current_dir.is_some() {
            // SAFETY: the actions are initialised; the path is copied.
            check(unsafe { posix_spawn_file_actions_addchdir_np(&raw mut actions.0, paths[1]) })?;
        }

        let mut pid: c_int = 0;
        // SAFETY: every pointer is valid for the call: C strings,
        // NULL-terminated arrays of them, initialised objects.
        check(unsafe {
            posix_spawn(
                &raw mut pid,
                paths[0],
                &raw const actions.0,
                &raw const attributes.0,
                argv.as_ptr(),
                envp,
            )
        })?;
        drop(held);
        Ok(Child { pid })
    }

    impl Child {
        pub(crate) fn id(&self) -> u32 {
            self.pid as u32
        }

        pub(crate) fn wait(&self, block: bool) -> Result<Option<ExitStatus>> {
            let mut status: c_int = 0;
            let options = if block { 0 } else { WNOHANG };
            // SAFETY: `status` is written by the call. The process is a
            // child that has not been waited for: the identifier is its own.
            let pid = cvt(unsafe { waitpid(self.pid, &raw mut status, options) })?;
            if pid == 0 {
                return Ok(None);
            }
            // The low seven bits are the terminating signal, 0 for an exit
            // (and 0x7f for a stop, which is not asked for).
            let signal = status & 0x7f;
            Ok(Some(if signal == 0 {
                ExitStatus::exited(status >> 8 & 0xff)
            } else {
                ExitStatus::signaled(signal, status & 0x80 != 0)
            }))
        }

        pub(crate) fn kill(&self) -> Result<()> {
            self.send_signal(SIGKILL)
        }

        pub(crate) fn send_signal(&self, signal: i32) -> Result<()> {
            // The caller only gets here while the child has not been waited
            // for: the identifier is still its own.
            if self.pid <= 0 {
                return Err(ErrorKind::NoSuchProcess.into());
            }
            // SAFETY: no memory is involved.
            cvt(unsafe { c_kill(self.pid, signal) }).map(drop)
        }
    }
}
