//! Native values from Linux asm-generic/termbits and Darwin sys/termios.
//! Some historical flags are accepted but ignored by current drivers.

use super::{Cc, Speed, TcFlag};

// The first value is Linux (including fullrust), the second Darwin.
const fn native<T: Copy>(linux: T, darwin: T) -> T {
    if cfg!(target_os = "macos") {
        darwin
    } else {
        linux
    }
}

/// Number of slots in the terminal's control character array.
pub const NCCS: usize = native(19, 20);
/// Interrupt character.
pub const VINTR: usize = native(0, 8);
/// Quit character.
pub const VQUIT: usize = native(1, 9);
/// Erase the preceding character.
pub const VERASE: usize = native(2, 3);
/// Erase the current line.
pub const VKILL: usize = native(3, 5);
/// End of file in canonical mode.
pub const VEOF: usize = native(4, 0);
/// Read timeout in tenths of a second in noncanonical mode.
pub const VTIME: usize = native(5, 17);
/// Minimum byte count for a noncanonical read.
pub const VMIN: usize = native(6, 16);
/// Legacy switch character.
#[cfg(not(target_os = "macos"))]
pub const VSWTC: usize = 7;
/// Restart output.
pub const VSTART: usize = native(8, 12);
/// Stop output.
pub const VSTOP: usize = native(9, 13);
/// Suspend the foreground process group.
pub const VSUSP: usize = 10;
/// Delayed suspend.
#[cfg(target_os = "macos")]
pub const VDSUSP: usize = 11;
/// Additional line delimiter.
pub const VEOL: usize = native(11, 1);
/// Reprint the pending input line.
pub const VREPRINT: usize = native(12, 6);
/// Toggle output discard on supporting terminals.
pub const VDISCARD: usize = native(13, 15);
/// Erase the preceding word.
pub const VWERASE: usize = native(14, 4);
/// Treat the next character literally.
pub const VLNEXT: usize = native(15, 14);
/// Second additional line delimiter.
pub const VEOL2: usize = native(16, 2);
/// Request foreground job status.
#[cfg(target_os = "macos")]
pub const VSTATUS: usize = 18;

/// Value that disables a special character (`_POSIX_VDISABLE`).
pub const VDISABLE: Cc = native(0, 0xff);

/// Ignore break conditions.
pub const IGNBRK: TcFlag = 0x0001;
/// Generate an interrupt on break.
pub const BRKINT: TcFlag = 0x0002;
/// Ignore parity and framing errors.
pub const IGNPAR: TcFlag = 0x0004;
/// Mark parity and framing errors in the input stream.
pub const PARMRK: TcFlag = 0x0008;
/// Enable input parity checking.
pub const INPCK: TcFlag = 0x0010;
/// Strip the high bit of each input byte.
pub const ISTRIP: TcFlag = 0x0020;
/// Map input NL to CR.
pub const INLCR: TcFlag = 0x0040;
/// Ignore input CR.
pub const IGNCR: TcFlag = 0x0080;
/// Map input CR to NL unless ignored.
pub const ICRNL: TcFlag = 0x0100;
/// Map uppercase input to lowercase.
#[cfg(not(target_os = "macos"))]
pub const IUCLC: TcFlag = 0x0200;
/// Enable start and stop characters for output.
pub const IXON: TcFlag = native(0x0400, 0x0200);
/// Let any input character restart stopped output.
pub const IXANY: TcFlag = 0x0800;
/// Send stop and start characters to regulate input.
pub const IXOFF: TcFlag = native(0x1000, 0x0400);
/// Request a bell when the input queue fills.
pub const IMAXBEL: TcFlag = 0x2000;
/// Treat input as UTF-8 for line editing.
pub const IUTF8: TcFlag = 0x4000;

/// Enable output processing.
pub const OPOST: TcFlag = 0x0001;
/// Map lowercase output to uppercase.
#[cfg(not(target_os = "macos"))]
pub const OLCUC: TcFlag = 0x0002;
/// Map output NL to CR followed by NL.
pub const ONLCR: TcFlag = native(0x0004, 0x0002);
/// Expand output tabs to spaces.
pub const OXTABS: TcFlag = native(0x1800, 0x0004);
/// Discard the end-of-transmission character on output.
#[cfg(target_os = "macos")]
pub const ONOEOT: TcFlag = 0x0008;
/// Map output CR to NL.
pub const OCRNL: TcFlag = native(0x0008, 0x0010);
/// Suppress CR at column zero.
pub const ONOCR: TcFlag = native(0x0010, 0x0020);
/// Let NL perform the carriage return function.
pub const ONLRET: TcFlag = native(0x0020, 0x0040);
/// Use fill characters for output delays.
pub const OFILL: TcFlag = native(0x0040, 0x0080);
/// Use DEL as the fill character.
pub const OFDEL: TcFlag = native(0x0080, 0x0002_0000);
/// Newline delay mask.
pub const NLDLY: TcFlag = native(0x0100, 0x0300);
/// No newline delay.
pub const NL0: TcFlag = 0;
/// Newline delay mode 1.
pub const NL1: TcFlag = 0x0100;
/// Newline delay mode 2.
#[cfg(target_os = "macos")]
pub const NL2: TcFlag = 0x0200;
/// Newline delay mode 3.
#[cfg(target_os = "macos")]
pub const NL3: TcFlag = 0x0300;
/// Carriage return delay mask.
pub const CRDLY: TcFlag = native(0x0600, 0x3000);
/// No carriage return delay.
pub const CR0: TcFlag = 0;
/// Carriage return delay mode 1.
pub const CR1: TcFlag = native(0x0200, 0x1000);
/// Carriage return delay mode 2.
pub const CR2: TcFlag = native(0x0400, 0x2000);
/// Carriage return delay mode 3.
pub const CR3: TcFlag = native(0x0600, 0x3000);
/// Horizontal tab delay mask.
pub const TABDLY: TcFlag = native(0x1800, 0x0c04);
/// No tab delay.
pub const TAB0: TcFlag = 0;
/// Tab delay mode 1.
pub const TAB1: TcFlag = native(0x0800, 0x0400);
/// Tab delay mode 2.
pub const TAB2: TcFlag = native(0x1000, 0x0800);
/// Expand tabs to spaces.
pub const TAB3: TcFlag = native(0x1800, 0x0004);
/// Alias for [`TAB3`].
#[cfg(not(target_os = "macos"))]
pub const XTABS: TcFlag = TAB3;
/// Backspace delay mask.
pub const BSDLY: TcFlag = native(0x2000, 0x8000);
/// No backspace delay.
pub const BS0: TcFlag = 0;
/// Backspace delay mode 1.
pub const BS1: TcFlag = native(0x2000, 0x8000);
/// Vertical tab delay mask.
pub const VTDLY: TcFlag = native(0x4000, 0x0001_0000);
/// No vertical tab delay.
pub const VT0: TcFlag = 0;
/// Vertical tab delay mode 1.
pub const VT1: TcFlag = native(0x4000, 0x0001_0000);
/// Form feed delay mask.
pub const FFDLY: TcFlag = native(0x8000, 0x4000);
/// No form feed delay.
pub const FF0: TcFlag = 0;
/// Form feed delay mode 1.
pub const FF1: TcFlag = native(0x8000, 0x4000);

/// Leave hardware settings unchanged.
#[cfg(target_os = "macos")]
pub const CIGNORE: TcFlag = 0x0001;
/// Character size mask.
pub const CSIZE: TcFlag = native(0x0030, 0x0300);
/// Five bits per character.
pub const CS5: TcFlag = 0;
/// Six bits per character.
pub const CS6: TcFlag = native(0x0010, 0x0100);
/// Seven bits per character.
pub const CS7: TcFlag = native(0x0020, 0x0200);
/// Eight bits per character.
pub const CS8: TcFlag = native(0x0030, 0x0300);
/// Use two stop bits.
pub const CSTOPB: TcFlag = native(0x0040, 0x0400);
/// Enable the receiver.
pub const CREAD: TcFlag = native(0x0080, 0x0800);
/// Enable parity.
pub const PARENB: TcFlag = native(0x0100, 0x1000);
/// Select odd parity.
pub const PARODD: TcFlag = native(0x0200, 0x2000);
/// Hang up on the last close.
pub const HUPCL: TcFlag = native(0x0400, 0x4000);
/// Ignore modem control lines.
pub const CLOCAL: TcFlag = native(0x0800, 0x8000);
/// Address bit mode for supporting serial drivers.
#[cfg(not(target_os = "macos"))]
pub const ADDRB: TcFlag = 0x2000_0000;
/// Mark or space parity.
#[cfg(not(target_os = "macos"))]
pub const CMSPAR: TcFlag = 0x4000_0000;
/// Request RTS/CTS hardware flow control.
pub const CRTSCTS: TcFlag = native(0x8000_0000, 0x0003_0000);
/// Use CTS to regulate output.
#[cfg(target_os = "macos")]
pub const CCTS_OFLOW: TcFlag = 0x0001_0000;
/// Use RTS to regulate input.
#[cfg(target_os = "macos")]
pub const CRTS_IFLOW: TcFlag = 0x0002_0000;
/// Use DTR to regulate input.
#[cfg(target_os = "macos")]
pub const CDTR_IFLOW: TcFlag = 0x0004_0000;
/// Use DSR to regulate output.
#[cfg(target_os = "macos")]
pub const CDSR_OFLOW: TcFlag = 0x0008_0000;
/// Use carrier detect to regulate output.
#[cfg(target_os = "macos")]
pub const CCAR_OFLOW: TcFlag = 0x0010_0000;
/// Alias for [`CCAR_OFLOW`].
#[cfg(target_os = "macos")]
pub const MDMBUF: TcFlag = CCAR_OFLOW;

/// Generate signals for special characters.
pub const ISIG: TcFlag = native(0x0001, 0x0080);
/// Canonical input with line editing.
pub const ICANON: TcFlag = native(0x0002, 0x0100);
/// Legacy uppercase-only terminal mode.
#[cfg(not(target_os = "macos"))]
pub const XCASE: TcFlag = 0x0004;
/// Echo input characters.
pub const ECHO: TcFlag = 0x0008;
/// Visually erase the previous character.
pub const ECHOE: TcFlag = native(0x0010, 0x0002);
/// Echo a newline after killing a line.
pub const ECHOK: TcFlag = native(0x0020, 0x0004);
/// Echo newline even when echo is off.
pub const ECHONL: TcFlag = native(0x0040, 0x0010);
/// Keep queues when a signal character is received.
pub const NOFLSH: TcFlag = native(0x0080, 0x8000_0000);
/// Stop background writers with SIGTTOU.
pub const TOSTOP: TcFlag = native(0x0100, 0x0040_0000);
/// Echo control characters with caret notation.
pub const ECHOCTL: TcFlag = native(0x0200, 0x0040);
/// Print erased characters as they are removed.
pub const ECHOPRT: TcFlag = native(0x0400, 0x0020);
/// Erase the killed line visually.
pub const ECHOKE: TcFlag = native(0x0800, 0x0001);
/// Discard output on supporting terminals.
pub const FLUSHO: TcFlag = native(0x1000, 0x0080_0000);
/// Reprocess pending input on supporting terminals.
pub const PENDIN: TcFlag = native(0x4000, 0x2000_0000);
/// Enable extended input processing.
pub const IEXTEN: TcFlag = native(0x8000, 0x0400);
/// External processing of terminal input.
pub const EXTPROC: TcFlag = native(0x0001_0000, 0x0800);
/// Use alternate word erase rules.
#[cfg(target_os = "macos")]
pub const ALTWERASE: TcFlag = 0x0200;
/// Suppress the kernel status line on the status character.
#[cfg(target_os = "macos")]
pub const NOKERNINFO: TcFlag = 0x0200_0000;

/// Apply settings immediately.
pub const TCSANOW: i32 = 0;
/// Apply settings after transmitting pending output.
pub const TCSADRAIN: i32 = 1;
/// Drain output and discard unread input before applying settings.
pub const TCSAFLUSH: i32 = 2;
/// Combine with an action to preserve hardware settings.
#[cfg(target_os = "macos")]
pub const TCSASOFT: i32 = 0x10;
/// Discard unread input.
pub const TCIFLUSH: i32 = native(0, 1);
/// Discard unsent output.
pub const TCOFLUSH: i32 = native(1, 2);
/// Discard unread input and unsent output.
pub const TCIOFLUSH: i32 = native(2, 3);
/// Suspend output.
pub const TCOOFF: i32 = native(0, 1);
/// Resume suspended output.
pub const TCOON: i32 = native(1, 2);
/// Send the stop character.
pub const TCIOFF: i32 = native(2, 3);
/// Send the start character.
pub const TCION: i32 = native(3, 4);

// The baud constants denote actual rates, including on Linux.
macro_rules! speeds {
    ($($name:ident = $baud:literal),* $(,)?) => {
        $(
            #[doc = concat!(stringify!($baud), " baud.")]
            pub const $name: Speed = $baud;
        )*
    };
}

/// An output speed of zero requests that the terminal hang up.
pub const B0: Speed = 0;
speeds! {
    B50 = 50, B75 = 75, B110 = 110, B134 = 134, B150 = 150,
    B200 = 200, B300 = 300, B600 = 600, B1200 = 1200, B1800 = 1800,
    B2400 = 2400, B4800 = 4800, B7200 = 7200, B9600 = 9600,
    B14400 = 14400, B19200 = 19200, B28800 = 28800, B38400 = 38400,
    B57600 = 57600, B76800 = 76800, B115200 = 115200, B230400 = 230400,
    B460800 = 460800, B500000 = 500000, B576000 = 576000,
    B921600 = 921600, B1000000 = 1000000, B1152000 = 1152000,
    B1500000 = 1500000, B2000000 = 2000000, B2500000 = 2500000,
    B3000000 = 3000000, B3500000 = 3500000, B4000000 = 4000000,
}
/// Historical name for [`B19200`].
pub const EXTA: Speed = B19200;
/// Historical name for [`B38400`].
pub const EXTB: Speed = B38400;
