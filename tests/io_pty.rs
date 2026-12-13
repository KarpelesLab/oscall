//! Unix PTY allocation, data packets and child setup.
#![cfg(any(target_os = "linux", target_os = "fullrust", target_os = "macos"))]

mod common;

use oscall::ErrorKind;
use oscall::fs::{self, unix::MetadataExt};
use oscall::io::{self, unix::pty::*, unix::termios::*};

const SIZE: Winsize = Winsize {
    ws_row: 31,
    ws_col: 107,
    ws_xpixel: 856,
    ws_ypixel: 558,
};

#[test]
fn slave_name_and_handles() {
    let Some((master, slave)) = common::pty() else {
        return;
    };
    for handle in [&master, &slave] {
        assert!(io::is_terminal(handle));
        assert!(!io::is_inheritable(handle).unwrap());
    }

    let mut name = [0xff; 128];
    let len = ptsname(&master, &mut name).unwrap();
    assert!(name.starts_with(b"/dev/"));
    assert_eq!(name[len], 0xff);
    let path = &name[..len];
    assert_eq!(
        fs::metadata(path).unwrap().rdev(),
        fs::handle_metadata(&slave).unwrap().rdev()
    );
    let mut buf = vec![0xff; len];
    assert_eq!(
        ptsname(&master, &mut buf[..len - 1]).unwrap_err(),
        ErrorKind::BufferTooSmall
    );
    assert!(buf.iter().all(|&byte| byte == 0xff));
    assert_eq!(ptsname(&master, &mut buf).unwrap(), len);
    assert_eq!(buf, path);
    #[cfg(feature = "alloc")]
    assert_eq!(ptsname_vec(&master).unwrap(), path);
}

#[test]
fn settings_and_io() {
    let Some((_master, source)) = common::pty() else {
        return;
    };
    let mut raw = tcgetattr(&source).unwrap();
    cfmakeraw(&mut raw);
    let (master, slave) = openpty(Some(&raw), Some(&SIZE)).unwrap();
    assert_eq!(tcgetwinsize(&slave).unwrap(), SIZE);
    assert_eq!(tcgetattr(&slave).unwrap().c_lflag & (ICANON | ECHO), 0);
    assert_eq!(io::write(&master, b"\x03").unwrap(), 1);
    common::expect_pty_bytes(&slave, b"\x03");
    assert_eq!(io::write(&slave, b"\n").unwrap(), 1);
    common::expect_pty_bytes(&master, b"\n");
}

#[test]
fn packets() {
    let Some((master, slave)) = common::pty() else {
        return;
    };
    let enabled = set_packet_mode(&master, true);
    #[cfg(not(target_os = "macos"))]
    if matches!(enabled, Err(e) if matches!(e.errno_name(), Some("ENOSYS" | "ENOTTY")))
        && common::emulated()
    {
        common::note("qemu-user has no TIOCPKT");
        return;
    }
    enabled.unwrap();
    assert_eq!(io::write(&slave, b"x").unwrap(), 1);
    common::expect_pty_bytes(&master, &[TIOCPKT_DATA, b'x']);
    set_packet_mode(&master, false).unwrap();
    assert_eq!(io::write(&slave, b"y").unwrap(), 1);
    common::expect_pty_bytes(&master, b"y");
}

#[test]
fn rejects_pipe() {
    let (pipe, _writer) = io::pipe().unwrap();
    assert!(grantpt(&pipe).is_err());
    assert!(unlockpt(&pipe).is_err());
    assert!(ptsname(&pipe, &mut [0; 128]).is_err());
    assert!(open_peer(&pipe).is_err());
    assert!(set_packet_mode(&pipe, true).is_err());
    assert!(set_controlling_terminal(&pipe).is_err());
}

#[cfg(feature = "alloc")]
mod child {
    use super::*;
    use oscall::process::{self, unix};

    // Keep the slave open until the parent has read both writes. On
    // macOS the last close can discard output still queued for the master.
    fn check_output(master: oscall::OwnedHandle, mut child: process::Child) {
        common::expect_pty_bytes(&master, b"OK");
        assert_eq!(io::write(&master, b"+").unwrap(), 1);
        let status = child.wait().unwrap();
        assert!(status.success(), "{status}");
    }

    // Called after fork, with only the calling thread alive.
    fn check_stdio() -> oscall::Result<bool> {
        let input = io::stdin().ok_or(ErrorKind::BadHandle)?;
        let output = io::stdout().ok_or(ErrorKind::BadHandle)?;
        let error = io::stderr().ok_or(ErrorKind::BadHandle)?;
        for fd in [input, output, error] {
            if !io::is_inheritable(fd)? || tcgetwinsize(fd)? != SIZE {
                return Ok(false);
            }
        }
        // Read one byte back through stdin without echoing it. Bound
        // the wait in case the parent fails to send the acknowledgment.
        let mut term = tcgetattr(input)?;
        cfmakeraw(&mut term);
        term.c_cc[VMIN] = 0;
        term.c_cc[VTIME] = 50;
        tcsetattr(input, TCSANOW, &term)?;
        let mut ack = [0];
        Ok(unix::current_session()? == process::id()
            && unix::current_process_group()? == process::id()
            && tcgetpgrp(input)? == process::id()
            && io::write(output, b"O")? == 1
            && io::write(error, b"K")? == 1
            && io::read(input, &mut ack)? == 1
            && ack == *b"+")
    }

    #[test]
    fn fork_and_login() {
        if common::pty().is_none() {
            return;
        }
        let session = unix::current_session().unwrap();
        // SAFETY: in the child nothing needs the previous standard
        // descriptors. It makes only system calls and exits.
        match unsafe { forkpty(None, Some(&SIZE)) }.unwrap() {
            PtyFork::Parent { master, child } => {
                assert_eq!(unix::current_session().unwrap(), session);
                check_output(master, child);
            }
            PtyFork::Child => process::exit(if check_stdio() == Ok(true) { 0 } else { 1 }),
        }
    }

    #[test]
    fn slave_already_on_stdin() {
        let Some((master, slave)) = common::pty() else {
            return;
        };
        tcsetwinsize(&slave, &SIZE).unwrap();
        // SAFETY: the child makes only system calls and exits.
        match unsafe { unix::fork() }.unwrap() {
            unix::Fork::Parent(child) => {
                drop(slave);
                check_output(master, child);
            }
            unix::Fork::Child => {
                drop(master);
                // SAFETY: no code in this child uses the original standard
                // descriptors. Own the replacement until login_tty takes it.
                let setup = || unsafe {
                    let input = if slave.as_raw() == 0 {
                        slave
                    } else {
                        io::unix::dup2(&slave, 0)?;
                        drop(slave);
                        oscall::OwnedHandle::from_raw(0)
                    };
                    io::set_inheritable(&input, false)?;
                    login_tty(input)?;
                    check_stdio()
                };
                process::exit(if setup() == Ok(true) { 0 } else { 1 });
            }
        }
    }
}
