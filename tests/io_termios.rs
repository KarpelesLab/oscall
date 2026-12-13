//! Unix terminal attributes, line discipline and job control on private PTYs.
#![cfg(any(target_os = "linux", target_os = "fullrust", target_os = "macos"))]

mod common;

use common::expect_pty_bytes as expect_bytes;

use oscall::ErrorKind;
use oscall::io::{self, unix::termios::*};

#[test]
fn sane_and_raw() {
    assert!(cceq(3, 3));
    assert!(!cceq(3, 4));
    assert!(!cceq(VDISABLE, VDISABLE));

    let mut term = Termios::default();
    cfmakesane(&mut term);
    let input = BRKINT | ICRNL | IXON;
    let local = ISIG | ICANON | ECHO | ECHOE | ECHOK | IEXTEN;
    assert_eq!(term.c_iflag & input, input);
    assert_eq!(term.c_oflag & (OPOST | ONLCR), OPOST | ONLCR);
    assert_eq!(term.c_cflag & (CSIZE | CREAD), CS8 | CREAD);
    assert_eq!(term.c_lflag & local, local);
    assert_eq!(term.c_cc[VINTR], 3);
    assert_eq!(term.c_cc[VEOF], 4);
    assert_eq!(term.c_cc[VERASE], 127);
    assert_eq!(term.c_cc[VSTART], 17);
    assert_eq!(term.c_cc[VSTOP], 19);
    assert_eq!((cfgetispeed(&term), cfgetospeed(&term)), (B9600, B9600));

    let sane = term;
    term.c_iflag |= INLCR | IGNCR | ISTRIP | PARMRK;
    term.c_cflag = (term.c_cflag & !CSIZE) | CS7 | PARENB;
    term.c_cc[VMIN] = 5;
    term.c_cc[VTIME] = 8;
    cfmakeraw(&mut term);
    assert_eq!(term.c_iflag & (input | INLCR | IGNCR | ISTRIP | PARMRK), 0);
    assert_eq!(term.c_oflag & OPOST, 0);
    assert_eq!(term.c_cflag & (CSIZE | PARENB), CS8);
    assert_eq!(term.c_lflag & (ISIG | ICANON | ECHO | ECHONL | IEXTEN), 0);
    assert_eq!((term.c_cc[VMIN], term.c_cc[VTIME]), (1, 0));
    assert_eq!((cfgetispeed(&term), cfgetospeed(&term)), (B9600, B9600));
    let raw = term;
    cfmakeraw(&mut term);
    assert_eq!(term, raw);
    cfmakesane(&mut term);
    assert_eq!(term, sane);
}

#[test]
fn line_editing_and_raw_bytes() {
    let Some((master, slave)) = common::pty() else {
        return;
    };
    let saved = tcgetattr(&slave).unwrap();
    let mut term = saved;
    cfmakesane(&mut term);
    term.c_lflag &= !(ECHO | ECHONL | ECHOE | ECHOK | ECHOKE | ECHOCTL);
    term.c_cc[VERASE] = b'!';
    term.c_cc[VKILL] = b'^';
    tcsetattr(&slave, TCSANOW, &term).unwrap();
    let actual = tcgetattr(&slave).unwrap();
    assert_eq!(actual.c_lflag & (ECHO | ICANON), ICANON);
    assert_eq!(actual.c_cc[VERASE], b'!');
    assert_eq!(actual.c_cc[VKILL], b'^');

    // Kill the first word, erase a character and map CR to LF on input.
    let typed = b"old^abc!d\r";
    assert_eq!(io::write(&master, typed).unwrap(), typed.len());
    expect_bytes(&slave, b"abd\n");
    // Echo is off. Only the slave's reply arrives at the master.
    assert_eq!(io::write(&slave, b"ok\n").unwrap(), 3);
    expect_bytes(&master, b"ok\r\n");

    cfmakeraw(&mut term);
    tcsetattr(&slave, TCSADRAIN, &term).unwrap();
    let bytes = b"\0\x03\x11\x13\r\n\x7f\xff";
    for (from, to) in [(&master, &slave), (&slave, &master)] {
        assert_eq!(io::write(from, bytes).unwrap(), bytes.len());
        expect_bytes(to, bytes);
    }
    tcsetattr(&slave, TCSAFLUSH, &saved).unwrap();
    assert_eq!(tcgetattr(&slave).unwrap(), saved);
}

#[test]
fn noncanonical_reads() {
    let Some((master, slave)) = common::pty() else {
        return;
    };
    let mut term = tcgetattr(&slave).unwrap();
    cfmakeraw(&mut term);
    term.c_cc[VQUIT] = VDISABLE;
    // Check the zero-length result on an empty queue, then a complete
    // read and a short one that ends on the inter-byte timeout. Avoid
    // assertions on wall-clock time, which vary with scheduling.
    for (minimum, timeout, input) in [(0, 0, &b""[..]), (0, 1, b""), (2, 0, b"ab"), (2, 1, b"c")] {
        term.c_cc[VMIN] = minimum;
        term.c_cc[VTIME] = timeout;
        tcsetattr(&slave, TCSAFLUSH, &term).unwrap();
        let actual = tcgetattr(&slave).unwrap();
        assert_eq!(actual.c_lflag & ICANON, 0);
        assert_eq!(actual.c_cc[VQUIT], VDISABLE);
        assert_eq!(actual.c_cc[VMIN], minimum);
        assert_eq!(actual.c_cc[VTIME], timeout);
        if !input.is_empty() {
            assert_eq!(io::write(&master, input).unwrap(), input.len());
        }
        let mut buf = [0; 8];
        let n = io::read(&slave, &mut buf).unwrap();
        assert_eq!(&buf[..n], input);
    }
}

fn check_speeds(term: &Termios, input: Speed, output: Speed) {
    assert_eq!(cfgetospeed(term), output);
    // Older qemu-user translates CBAUD but drops CIBAUD, leaving the
    // input selector at "follow the output".
    #[cfg(not(target_os = "macos"))]
    if cfgetispeed(term) == B0 && common::emulated() {
        common::note("qemu-user does not preserve the input baud rate");
        return;
    }
    assert_eq!(cfgetispeed(term), input);
}

#[test]
fn speeds() {
    let mut term = Termios::default();
    cfsetspeed(&mut term, B38400);
    assert_eq!((cfgetispeed(&term), cfgetospeed(&term)), (38400, 38400));
    cfsetispeed(&mut term, B4800);
    cfsetospeed(&mut term, B19200);
    assert_eq!((cfgetispeed(&term), cfgetospeed(&term)), (4800, 19200));
    cfsetispeed(&mut term, B0);
    assert_eq!((cfgetispeed(&term), cfgetospeed(&term)), (B0, B19200));

    let Some((_master, slave)) = common::pty() else {
        return;
    };
    let mut term = tcgetattr(&slave).unwrap();
    for speed in [B1200, B9600, B38400, B57600, B115200] {
        cfsetspeed(&mut term, speed);
        tcsetattr(&slave, TCSANOW, &term).unwrap();
        check_speeds(&tcgetattr(&slave).unwrap(), speed, speed);
    }
    cfsetispeed(&mut term, B4800);
    cfsetospeed(&mut term, B19200);
    tcsetattr(&slave, TCSANOW, &term).unwrap();
    check_speeds(&tcgetattr(&slave).unwrap(), B4800, B19200);
    cfsetispeed(&mut term, B0);
    tcsetattr(&slave, TCSANOW, &term).unwrap();
    let actual = tcgetattr(&slave).unwrap();
    assert_eq!(cfgetospeed(&actual), B19200);
    // A driver can report either the selector or the speed it chose.
    assert!(matches!(cfgetispeed(&actual), B0 | B19200));

    #[cfg(not(target_os = "macos"))]
    {
        cfsetspeed(&mut term, 12345);
        match tcsetattr(&slave, TCSANOW, &term) {
            Ok(()) => {
                check_speeds(&tcgetattr(&slave).unwrap(), 12345, 12345);
            }
            Err(error) if error.kind() == ErrorKind::Unsupported => {
                common::note("the terminal only accepts standard speeds");
            }
            Err(error) => panic!("{error}"),
        }
    }

    #[cfg(target_os = "macos")]
    {
        // TCSASOFT applies line discipline changes but preserves speeds.
        term.c_lflag ^= ECHO;
        cfsetspeed(&mut term, B9600);
        tcsetattr(&slave, TCSANOW | TCSASOFT, &term).unwrap();
        let actual = tcgetattr(&slave).unwrap();
        assert_eq!(actual.c_lflag & ECHO, term.c_lflag & ECHO);
        assert_eq!(cfgetospeed(&actual), B19200);
    }
}

#[test]
fn flow_and_queues() {
    let Some((master, slave)) = common::pty() else {
        return;
    };
    let mut term = tcgetattr(&slave).unwrap();
    cfmakeraw(&mut term);
    term.c_iflag |= IXOFF;
    term.c_cc[VSTOP] = b'-';
    term.c_cc[VSTART] = b'+';
    tcsetattr(&slave, TCSANOW, &term).unwrap();
    tcflow(&slave, TCOOFF).unwrap();
    tcflow(&slave, TCOON).unwrap();
    tcflow(&slave, TCIOFF).unwrap();
    tcflow(&slave, TCION).unwrap();
    expect_bytes(&master, b"-+");
    tcdrain(&slave).unwrap();

    for flush in [TCIFLUSH, TCIOFLUSH] {
        // Reading the first byte lets the line discipline take the input
        // before it is flushed.
        assert_eq!(io::write(&master, b"ab").unwrap(), 2);
        expect_bytes(&slave, b"a");
        tcflush(&slave, flush).unwrap();
        assert_eq!(io::write(&master, b"c").unwrap(), 1);
        expect_bytes(&slave, b"c");
    }
    tcflush(&slave, TCOFLUSH).unwrap();
    tcsendbreak(&slave, 0).unwrap();
}

#[test]
fn window_size() {
    let Some((master, slave)) = common::pty() else {
        return;
    };
    let size = Winsize {
        ws_row: 42,
        ws_col: 138,
        ws_xpixel: 1234,
        ws_ypixel: 567,
    };
    tcsetwinsize(&master, &size).unwrap();
    assert_eq!(tcgetwinsize(&slave).unwrap(), size);
    let chars = io::terminal_size(&slave).unwrap();
    assert_eq!((chars.rows(), chars.columns()), (42, 138));
    tcsetwinsize(&slave, &Winsize::default()).unwrap();
    assert_eq!(tcgetwinsize(&master).unwrap(), Winsize::default());
}

#[test]
fn errors() {
    let (pipe, _end) = io::pipe().unwrap();
    let term = Termios::default();
    let mut custom = term;
    cfsetspeed(&mut custom, 12345);
    // Invalid arguments are rejected before consulting the device.
    for error in [
        tcsetattr(&pipe, -1, &term).unwrap_err(),
        tcflow(&pipe, -1).unwrap_err(),
        tcflush(&pipe, -1).unwrap_err(),
        tcsendbreak(&pipe, -1).unwrap_err(),
        tcsetpgrp(&pipe, 0).unwrap_err(),
        tcsetpgrp(&pipe, u32::MAX).unwrap_err(),
    ] {
        assert_eq!(error, ErrorKind::InvalidInput);
    }
    for error in [
        tcgetattr(&pipe).unwrap_err(),
        tcsetattr(&pipe, TCSANOW, &term).unwrap_err(),
        tcsetattr(&pipe, TCSANOW, &custom).unwrap_err(),
        tcdrain(&pipe).unwrap_err(),
        tcflow(&pipe, TCOON).unwrap_err(),
        tcflush(&pipe, TCIFLUSH).unwrap_err(),
        tcsendbreak(&pipe, 0).unwrap_err(),
        tcgetpgrp(&pipe).unwrap_err(),
        tcsetpgrp(&pipe, oscall::process::id()).unwrap_err(),
        tcgetsid(&pipe).unwrap_err(),
        tcgetwinsize(&pipe).unwrap_err(),
        tcsetwinsize(&pipe, &Winsize::default()).unwrap_err(),
    ] {
        assert_eq!(error.raw_os_error(), 25, "{error:?}"); // ENOTTY
    }
}

/// Give a fresh session a controlling terminal without changing the
/// session of the test runner.
#[cfg(feature = "alloc")]
#[test]
fn controlling_terminal() {
    use oscall::AsHandle;
    use oscall::process::{self, Command, Stdio, unix::CommandExt};

    if std::env::var_os("OSCALL_TEST_DETACH_TERMINAL").is_some() {
        let terminal = io::stdin().unwrap();
        assert!(tcgetpgrp(terminal).is_ok());
        io::unix::pty::detach_controlling_terminal().unwrap();
        assert!(tcgetpgrp(terminal).is_err());
        return;
    }
    if std::env::var_os("OSCALL_TEST_CONTROLLING_TERMINAL").is_some() {
        let terminal = io::stdin().unwrap();
        io::unix::pty::set_controlling_terminal(terminal).unwrap();
        let id = process::id();
        let sid = tcgetsid(terminal).unwrap();
        #[cfg(not(target_os = "macos"))]
        let missing = sid == 0 && common::emulated();
        #[cfg(target_os = "macos")]
        let missing = false;
        if missing {
            // Some qemu-user versions treat TIOCGSID as a write-only
            // ioctl and leave the result untouched.
            common::note("qemu-user did not copy the session ID back");
        } else {
            assert_eq!(sid, id);
        }
        assert_eq!(tcgetpgrp(terminal).unwrap(), id);
        tcsetpgrp(terminal, id).unwrap();

        // A real resize should reach this terminal's foreground group.
        // Keep the listener in the isolated session so a resize of the
        // test runner's own terminal cannot satisfy the assertion.
        {
            use process::unix::{SIGWINCH, SignalExt};
            let resize = process::Signal::from_raw(SIGWINCH);
            let signals = process::Signals::new(&[resize]).unwrap();
            let mut size = tcgetwinsize(terminal).unwrap();
            size.ws_col = if size.ws_col == 80 { 81 } else { 80 };
            tcsetwinsize(terminal, &size).unwrap();
            assert_eq!(
                signals
                    .wait(Some(std::time::Duration::from_secs(3)))
                    .unwrap(),
                Some(resize)
            );
            assert_eq!(tcgetwinsize(terminal).unwrap(), size);
        }

        // Detach a member of this session. A leader would hang up the
        // session on Linux and be refused on macOS.
        let exe = std::env::current_exe().unwrap();
        let mut child = Command::new(exe.as_os_str().as_encoded_bytes())
            .args(&["--exact", "controlling_terminal", "--nocapture"])
            .env(&["OSCALL_TEST_DETACH_TERMINAL=1"])
            .stdin(Stdio::Handle(terminal))
            .spawn()
            .unwrap();
        assert!(child.wait().unwrap().success());
        assert_eq!(tcgetpgrp(terminal).unwrap(), id);
        return;
    }
    let Some((_master, slave)) = common::pty() else {
        return;
    };
    assert_eq!(tcgetpgrp(&slave).unwrap_err().raw_os_error(), 25);
    assert_eq!(tcgetsid(&slave).unwrap_err().raw_os_error(), 25);
    let exe = std::env::current_exe().unwrap();
    let child = Command::new(exe.as_os_str().as_encoded_bytes())
        .args(&["--exact", "controlling_terminal", "--nocapture"])
        .env(&["OSCALL_TEST_CONTROLLING_TERMINAL=1"])
        .stdin(Stdio::Handle(slave.as_handle()))
        .new_session()
        .spawn();
    match child {
        Ok(mut child) => assert!(child.wait().unwrap().success()),
        #[cfg(not(target_os = "macos"))]
        Err(error) if error.raw_os_error() == 8 && common::emulated() => {
            common::note("qemu-user cannot execute the test binary as a child");
        }
        Err(error) => panic!("{error}"),
    }
}
