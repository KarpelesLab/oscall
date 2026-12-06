//! Tests of what a datagram socket of Windows can be asked to tell of what
//! it receives (`net::windows`) and of the control messages that tell it
//! (`io::windows::ControlMessage`), and of access lists built with an
//! owner, a group and inheritance (`io::windows::SecurityDescriptor`).
//!
//! They were written without a Windows machine at hand: what Microsoft's
//! documentation says is asserted, and what it does not say is reported
//! (`note!`).
#![cfg(windows)]

mod common;

/// Says what a test found: on the standard error output itself, which the
/// test harness does not capture.
macro_rules! note {
    ($($arg:tt)*) => {
        crate::common::note(&format!($($arg)*))
    };
}

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use oscall::io::windows::{ControlBuilder, ControlMessage, ControlMessages};

/// The messages of `room` as a builder wrote them.
fn messages(room: &[u8]) -> Vec<ControlMessage<'_>> {
    ControlMessages::new(room).collect()
}

#[test]
fn messages_of_the_receive_options() {
    let mut room = [0u8; 512];
    let mut control = ControlBuilder::new(&mut room);
    // The time to live of IPv4, as `IP_TTL` (an `INT`) and as
    // `IP_HOPLIMIT` (a byte); the hop limit of IPv6, `IPV6_HOPLIMIT`.
    control.push(0, 4, &64i32.to_ne_bytes()).unwrap();
    control.push(0, 21, &[1]).unwrap();
    control.push(41, 21, &255i32.to_ne_bytes()).unwrap();
    // Extended packet information: `IN_PKTINFO_EX` (the address, the
    // interface, the `SCOPE_ID`) and `IN6_PKTINFO_EX`.
    let mut v4 = Vec::new();
    v4.extend_from_slice(&[127, 0, 0, 1]);
    v4.extend_from_slice(&5u32.to_ne_bytes());
    v4.extend_from_slice(&((2u32 << 28) | 5).to_ne_bytes());
    control.push(0, 51, &v4).unwrap();
    let mut v6 = Vec::new();
    v6.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
    v6.extend_from_slice(&1u32.to_ne_bytes());
    v6.extend_from_slice(&((14u32 << 28) | 0x0abc_def0).to_ne_bytes());
    control.push(41, 51, &v6).unwrap();
    // ICMP errors: `ICMP_ERROR_INFO`, a `SOCKADDR_INET` of 28 bytes, the
    // protocol, the type and the code.
    let icmp = |family: u16, addr: &[u8], at: usize, protocol: i32, kind: u8, code: u8| {
        let mut data = vec![0u8; 36];
        data[..2].copy_from_slice(&family.to_ne_bytes());
        data[at..at + addr.len()].copy_from_slice(addr);
        data[28..32].copy_from_slice(&protocol.to_ne_bytes());
        data[32] = kind;
        data[33] = code;
        data
    };
    control
        .push(0, 75, &icmp(2, &[127, 0, 0, 1], 4, 1, 3, 3))
        .unwrap();
    control
        .push(
            41,
            75,
            &icmp(23, &Ipv6Addr::LOCALHOST.octets(), 8, 58, 1, 4),
        )
        .unwrap();
    control.push(0, 75, &icmp(0, &[], 4, 1, 11, 0)).unwrap();
    // Messages too short to be what they say.
    control.push(0, 51, &v4[..8]).unwrap();
    control.push(0, 75, &[0; 20]).unwrap();
    control.push(0, 21, &[1, 2]).unwrap();
    // The type of service, which is none of them.
    control.tos(0x10).unwrap();

    let read = messages(control.as_bytes());
    assert_eq!(read.len(), 12, "{read:?}");
    assert_eq!(read[0].hop_limit(), Some(64));
    assert_eq!(read[1].hop_limit(), Some(1));
    assert_eq!(read[2].hop_limit(), Some(255));
    assert_eq!(read[0].tos(), None);
    assert_eq!(read[0].packet_info_ex(), None);
    assert_eq!(read[0].icmp_error(), None);

    let ex = read[3].packet_info_ex().unwrap();
    assert_eq!(ex.info.addr, IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_eq!(ex.info.interface, 5);
    assert_eq!((ex.zone, ex.level), (5, 2));
    // Not plain packet information, which has another type.
    assert_eq!(read[3].packet_info(), None);
    assert_eq!(read[3].hop_limit(), None);
    let ex = read[4].packet_info_ex().unwrap();
    assert_eq!(ex.info.addr, IpAddr::V6(Ipv6Addr::LOCALHOST));
    assert_eq!(ex.info.interface, 1);
    assert_eq!((ex.zone, ex.level), (0x0abc_def0, 14));

    let error = read[5].icmp_error().unwrap();
    assert_eq!(error.source, Some(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    assert_eq!((error.protocol, error.kind, error.code), (1, 3, 3));
    let error = read[6].icmp_error().unwrap();
    assert_eq!(error.source, Some(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    assert_eq!((error.protocol, error.kind, error.code), (58, 1, 4));
    let error = read[7].icmp_error().unwrap();
    assert_eq!(error.source, None);
    assert_eq!((error.kind, error.code), (11, 0));
    assert_eq!(read[7].packet_info_ex(), None);

    assert_eq!(read[8].packet_info_ex(), None);
    assert_eq!(read[9].icmp_error(), None);
    assert_eq!(read[10].hop_limit(), None);
    assert_eq!(read[11].hop_limit(), None);
    assert_eq!(read[11].tos(), Some(0x10));
}

#[cfg(feature = "alloc")]
mod sockets {
    use std::net::SocketAddr;
    use std::time::Duration;

    use oscall::io::windows::Operation;
    use oscall::net::{self, Address, Family, OwnedSocket, Protocol, RecvFlags, SendFlags, Type};
    use oscall::{ErrorKind, Result};

    use super::*;

    /// A wait that is never meant to end by itself.
    const LONG: Duration = Duration::from_secs(60);

    type Set = fn(&OwnedSocket, bool) -> Result<()>;
    type Get = fn(&OwnedSocket) -> Result<bool>;

    /// The options of this file, by name, with what sets and reads them.
    const OPTIONS: [(&str, Set, Get); 3] = [
        (
            "hop limit",
            net::windows::set_recv_hop_limit::<OwnedSocket>,
            net::windows::recv_hop_limit::<OwnedSocket>,
        ),
        (
            "extended packet information",
            net::windows::set_packet_info_ex::<OwnedSocket>,
            net::windows::packet_info_ex::<OwnedSocket>,
        ),
        (
            "ICMP errors",
            net::windows::set_recv_errors::<OwnedSocket>,
            net::windows::recv_errors::<OwnedSocket>,
        ),
    ];

    /// A datagram socket of `family` bound to `addr`, or `None` (and a
    /// note) where the machine has no such address.
    fn bound(family: Family, addr: SocketAddr) -> Option<OwnedSocket> {
        let socket = match net::socket(family, Type::Datagram, Protocol::Default) {
            Ok(socket) => socket,
            Err(err) => {
                note!("no socket of {family:?}: {err:?}");
                return None;
            }
        };
        match net::bind(&socket, &addr.into()) {
            Ok(()) => Some(socket),
            Err(err) => {
                note!("{addr} cannot be bound: {err:?}");
                None
            }
        }
    }

    /// Sets each option on, reads it back, and sets it off: what the
    /// system takes of them on `socket`. Returns which it took.
    fn options(what: &str, socket: &OwnedSocket) -> [bool; 3] {
        let mut taken = [false; 3];
        for (i, (name, set, get)) in OPTIONS.iter().enumerate() {
            let before = get(socket);
            let on = set(socket, true);
            note!("{what}: {name}: was {before:?}, set {on:?}");
            if on.is_err() {
                continue;
            }
            taken[i] = true;
            assert!(get(socket).unwrap(), "{what}: {name}");
            set(socket, false).unwrap();
            assert!(!get(socket).unwrap(), "{what}: {name}");
            set(socket, true).unwrap();
        }
        taken
    }

    #[test]
    fn receive_options() {
        // IPv4.
        let any = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        let receiver = bound(Family::Ipv4, any).unwrap();
        let [hops, extended, _] = options("IPv4", &receiver);
        let plain = packet_info("IPv4", &receiver, extended);
        let to = net::local_addr(&receiver).unwrap();
        let sender = bound(Family::Ipv4, any).unwrap();
        net::set_ttl(&sender, 42).unwrap();
        exchange("IPv4", &receiver, &sender, &to, hops, extended, plain, 42);

        // IPv6, IPv6 only and dual-stack.
        let loopback = SocketAddr::from((Ipv6Addr::LOCALHOST, 0));
        let Some(receiver) = bound(Family::Ipv6, loopback) else {
            return;
        };
        let [hops, extended, _] = options("IPv6", &receiver);
        let plain = packet_info("IPv6", &receiver, extended);
        let to = net::local_addr(&receiver).unwrap();
        let sender = bound(Family::Ipv6, loopback).unwrap();
        net::set_hop_limit(&sender, 17).unwrap();
        exchange("IPv6", &receiver, &sender, &to, hops, extended, plain, 17);

        let dual = net::socket(Family::Ipv6, Type::Datagram, Protocol::Default).unwrap();
        net::set_only_v6(&dual, false).unwrap();
        net::bind(&dual, &SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)).into()).unwrap();
        options("dual-stack IPv6", &dual);
    }

    /// Asks `socket` for packet information besides: refused, on the CI
    /// runners, while the extended form is on (`WSAEINVAL`), which tells
    /// as much and more. Returns whether it took it.
    fn packet_info(what: &str, socket: &OwnedSocket, extended: bool) -> bool {
        let set = net::windows::set_packet_info(socket, true);
        note!("{what}: packet information, the extended form on: {extended}: {set:?}");
        match set {
            Ok(()) => true,
            Err(error) if extended && error.kind() == ErrorKind::InvalidInput => false,
            Err(error) => panic!("{what}: {error:?}"),
        }
    }

    /// Sends a datagram from `sender` to `receiver`, and checks what the
    /// receiver tells of it: the time to live or hop limit `hops` if it
    /// took the option, the extended packet information if it took that.
    #[allow(clippy::too_many_arguments)]
    fn exchange(
        what: &str,
        receiver: &OwnedSocket,
        sender: &OwnedSocket,
        to: &Address,
        hops_taken: bool,
        extended_taken: bool,
        plain_taken: bool,
        hops: u8,
    ) {
        let mut recv = Operation::new().unwrap();
        recv.recv_msg(
            receiver,
            vec![Vec::with_capacity(64)],
            512,
            RecvFlags::empty(),
        )
        .unwrap();
        assert_eq!(
            net::send_to(sender, b"options", to, SendFlags::empty()).unwrap(),
            7
        );
        assert_eq!(
            recv.wait(Some(LONG))
                .expect("the receive completes")
                .unwrap(),
            7
        );
        let messages: Vec<_> = recv.control_messages().unwrap().collect();
        note!("{what}: the control data: {messages:?}");
        let told = messages.iter().find_map(|message| message.hop_limit());
        note!("{what}: hop limit {told:?}, sent with {hops}");
        if hops_taken {
            // Microsoft's documentation has the option return the hop
            // limit.
            assert_eq!(told, Some(hops), "{what}: {messages:?}");
        } else {
            assert_eq!(told, None, "{what}");
        }
        let ex = messages.iter().find_map(|message| message.packet_info_ex());
        note!("{what}: extended packet information {ex:?}");
        if let Some(ex) = ex {
            assert!(extended_taken);
            assert!(ex.info.addr.is_loopback(), "{what}: {ex:?}");
        }
        if plain_taken {
            let plain = recv.packet_info().expect("the socket tells where");
            assert!(plain.addr.is_loopback(), "{what}: {plain:?}");
        } else {
            // Then the extended form is all there is to tell where.
            assert!(ex.is_some(), "{what}: {messages:?}");
        }
    }

    #[test]
    fn icmp_errors() {
        let loopback = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        // An address nobody listens on any more.
        let gone = bound(Family::Ipv4, loopback).unwrap();
        let nobody = net::local_addr(&gone).unwrap();
        drop(gone);

        let socket = bound(Family::Ipv4, loopback).unwrap();
        assert!(!net::windows::recv_errors(&socket).unwrap_or(false));
        let set = net::windows::set_recv_errors(&socket, true);
        note!("IP_RECVERR: {set:?}");
        if set.is_err() {
            return;
        }
        assert!(net::windows::recv_errors(&socket).unwrap());
        let mut recv = Operation::new().unwrap();
        recv.recv_msg(
            &socket,
            vec![Vec::with_capacity(64)],
            512,
            RecvFlags::empty(),
        )
        .unwrap();
        let sent = net::send_to(&socket, b"anyone?", &nobody, SendFlags::empty());
        note!("a datagram to a port nobody listens on: {sent:?}");
        let outcome = recv.wait(Some(Duration::from_secs(2)));
        note!("the receive after it: {outcome:?}");
        if outcome.is_none() {
            assert!(recv.cancel().is_ok());
            let outcome = recv.wait(Some(LONG)).expect("the receive completes");
            assert_eq!(outcome.unwrap_err().kind(), ErrorKind::Canceled);
            return;
        }
        let Some(messages) = recv.control_messages() else {
            return;
        };
        let messages: Vec<_> = messages.collect();
        note!("its control data: {messages:?}");
        for error in messages.iter().filter_map(|message| message.icmp_error()) {
            note!("an ICMP error: {error:?}");
            // ICMP's own numbers: a port that cannot be reached.
            assert_eq!((error.protocol, error.kind, error.code), (1, 3, 3));
            assert_eq!(error.source, Some(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        }
    }
}

mod access_lists {
    use core::ffi::c_void;
    use core::ptr;

    use oscall::io::windows::{
        AccessEntry, AccessRights, Inheritance, PipeOptions, SecurityDescriptor, Sid, pipe_client,
        pipe_server_with_security,
    };
    use oscall::raw::windows::dll;

    dll!(unsafe "advapi32.dll" {
        fn ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor: *mut c_void,
            revision: u32,
            information: u32,
            text: *mut *mut u16,
            len: *mut u32,
        ) -> i32;
        fn GetNamedSecurityInfoW(
            name: *const u16,
            kind: u32,
            information: u32,
            owner: *mut *mut c_void,
            group: *mut *mut c_void,
            dacl: *mut *mut c_void,
            sacl: *mut *mut c_void,
            descriptor: *mut *mut c_void,
        ) -> u32;
    });

    dll!(unsafe "kernel32.dll" {
        fn CreateDirectoryW(name: *const u16, security: *mut SecurityAttributes) -> i32;
        fn LocalFree(memory: *mut c_void) -> *mut c_void;
    });

    /// `SECURITY_ATTRIBUTES`.
    #[repr(C)]
    struct SecurityAttributes {
        len: u32,
        descriptor: *mut c_void,
        inherit: i32,
    }

    const SDDL_REVISION_1: u32 = 1;
    const OWNER_SECURITY_INFORMATION: u32 = 1;
    const GROUP_SECURITY_INFORMATION: u32 = 2;
    const DACL_SECURITY_INFORMATION: u32 = 4;
    const SE_FILE_OBJECT: u32 = 1;

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain([0]).collect()
    }

    /// The SDDL the system writes of the descriptor at `descriptor`: its
    /// owner, its group and its access list.
    fn sddl_of(descriptor: *mut c_void) -> String {
        let mut text = ptr::null_mut();
        let information =
            OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
        // SAFETY: the descriptor is a valid one; the text is the system's,
        // read up to its NUL and freed.
        unsafe {
            let done = ConvertSecurityDescriptorToStringSecurityDescriptorW(
                descriptor,
                SDDL_REVISION_1,
                information,
                &mut text,
                ptr::null_mut(),
            );
            assert_ne!(done, 0, "{:?}", std::io::Error::last_os_error());
            let mut len = 0;
            while *text.add(len) != 0 {
                len += 1;
            }
            let sddl = String::from_utf16(std::slice::from_raw_parts(text, len)).unwrap();
            LocalFree(text.cast());
            sddl
        }
    }

    /// The SDDL of the access list of the file or directory `path`.
    fn sddl_of_path(path: &std::path::Path) -> String {
        let name = wide(path.to_str().unwrap());
        let mut descriptor = ptr::null_mut();
        // SAFETY: the name ends with a NUL; the descriptor is the
        // system's, freed once read.
        unsafe {
            let error = GetNamedSecurityInfoW(
                name.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut descriptor,
            );
            assert_eq!(error, 0, "{}", path.display());
            let sddl = sddl_of(descriptor);
            LocalFree(descriptor);
            sddl
        }
    }

    /// The entries of the access list of `sddl`: their type, their flags
    /// (two letters each) and their SID, as the system writes them.
    fn entries(sddl: &str) -> Vec<(String, Vec<String>, String)> {
        let list = &sddl[sddl.find("D:").expect("an access list")..];
        list.split('(')
            .skip(1)
            .map(|entry| {
                let entry = entry.split(')').next().unwrap();
                let fields: Vec<_> = entry.split(';').collect();
                let flags = fields[1]
                    .as_bytes()
                    .chunks(2)
                    .map(|flag| String::from_utf8(flag.to_vec()).unwrap())
                    .collect();
                (fields[0].to_owned(), flags, fields[5].to_owned())
            })
            .collect()
    }

    /// How the system writes `sid` in SDDL: an abbreviation for one it
    /// knows (`SY`...), its text otherwise.
    fn sddl_sid(sid: &Sid) -> String {
        let descriptor = SecurityDescriptor::from_parts(Some(sid), None, &[]).unwrap();
        let sddl = sddl_of(descriptor.as_raw());
        let owner = sddl.strip_prefix("O:").expect("an owner");
        owner[..owner.find("D:").unwrap()].to_owned()
    }

    fn pipe_name(what: &str) -> String {
        format!(r"\\.\pipe\oscall-options-{}-{what}", std::process::id())
    }

    #[test]
    fn owner_group_and_inheritance() {
        let inherited = Inheritance::OBJECT | Inheritance::CONTAINER;
        assert!(inherited.contains(Inheritance::OBJECT));
        assert_eq!(
            format!("{:?}", inherited | Inheritance::INHERIT_ONLY),
            "Inheritance(OBJECT | CONTAINER | INHERIT_ONLY)"
        );
        let me = Sid::current_user().unwrap();
        let stranger = Sid::parse("S-1-5-21-1-2-3-4242").unwrap();
        let rights = AccessRights::GENERIC_ALL;
        let entries = [
            AccessEntry::allow(Sid::local_system(), rights).inheritance(inherited),
            AccessEntry::allow(Sid::everyone(), AccessRights::GENERIC_READ).inheritance(
                Inheritance::CONTAINER | Inheritance::INHERIT_ONLY | Inheritance::NO_PROPAGATE,
            ),
            AccessEntry::deny(stranger, rights),
        ];
        assert_ne!(entries[0], AccessEntry::allow(Sid::local_system(), rights));

        // What is built is what the system reads of the same text.
        let built =
            SecurityDescriptor::from_parts(Some(&me), Some(&Sid::administrators()), &entries)
                .unwrap();
        let text = format!("O:{me}G:BAD:P(D;;GA;;;{stranger})(A;OICI;GA;;;SY)(A;CINPIO;GR;;;WD)");
        let parsed = SecurityDescriptor::from_sddl(&text).unwrap();
        let sddl = sddl_of(built.as_raw());
        note!("built: {sddl}");
        assert_eq!(sddl, sddl_of(parsed.as_raw()));
        assert!(sddl.contains("G:BA"), "{sddl}");
        // A group alone, and neither.
        let group = SecurityDescriptor::from_parts(None, Some(&Sid::users()), &[]).unwrap();
        assert_eq!(sddl_of(group.as_raw()), "G:BUD:P");
        let neither = SecurityDescriptor::from_entries(&entries).unwrap();
        let sddl = sddl_of(neither.as_raw());
        assert!(sddl.starts_with("D:P("), "{sddl}");

        // A pipe owned by its creator, which may own it.
        let both = PipeOptions::new().read(true).write(true);
        let first = both.first_instance(true);
        let owned = SecurityDescriptor::from_parts(
            Some(&me),
            None,
            &[AccessEntry::allow(
                me,
                AccessRights::GENERIC_READ | AccessRights::GENERIC_WRITE,
            )],
        )
        .unwrap();
        let name = pipe_name("owned");
        let server = pipe_server_with_security(name.as_str(), &first, &owned).unwrap();
        let client = pipe_client(name.as_str(), &both).unwrap();
        assert_eq!(oscall::io::write(&client, b"mine").unwrap(), 4);
        drop((client, server));
        // And one owned by a SID that is not the creator's, which the
        // system decides on.
        let theirs = SecurityDescriptor::from_parts(
            Some(&stranger),
            None,
            &[AccessEntry::allow(
                Sid::everyone(),
                AccessRights::GENERIC_ALL,
            )],
        )
        .unwrap();
        let name = pipe_name("theirs");
        let server = pipe_server_with_security(name.as_str(), &first, &theirs);
        note!("a pipe owned by another SID: {server:?}");
    }

    #[test]
    fn inherited_by_what_a_directory_holds() {
        let me = Sid::current_user().unwrap();
        let (my_name, everyone) = (sddl_sid(&me), sddl_sid(&Sid::everyone()));
        assert_eq!(everyone, "WD");
        let root = crate::common::tmp_dir("io_windows_options_inherit");
        let root = std::fs::canonicalize(root).unwrap();
        let dir = root.join("made");

        // This user everything, inherited by all; everyone reading, but
        // only what is created inside, and files alone.
        let security = SecurityDescriptor::from_entries(&[
            AccessEntry::allow(me, AccessRights::GENERIC_ALL)
                .inheritance(Inheritance::OBJECT | Inheritance::CONTAINER),
            AccessEntry::allow(Sid::everyone(), AccessRights::GENERIC_READ)
                .inheritance(Inheritance::OBJECT | Inheritance::INHERIT_ONLY),
        ])
        .unwrap();
        let mut attributes = SecurityAttributes {
            len: size_of::<SecurityAttributes>() as u32,
            descriptor: security.as_raw(),
            inherit: 0,
        };
        let name = wide(dir.to_str().unwrap());
        // SAFETY: the name ends with a NUL; the attributes and the
        // descriptor live through the call.
        let made = unsafe { CreateDirectoryW(name.as_ptr(), &mut attributes) };
        assert_ne!(made, 0, "{:?}", std::io::Error::last_os_error());
        let file = dir.join("file");
        std::fs::write(&file, b"inherited").unwrap();
        let sub = dir.join("sub");
        std::fs::create_dir(&sub).unwrap();

        let has = |sddl: &str, sid: &str, with: &[&str], without: &[&str]| {
            entries(sddl).iter().any(|(kind, flags, who)| {
                kind == "A"
                    && who == sid
                    && with.iter().all(|flag| flags.iter().any(|f| f == flag))
                    && without.iter().all(|flag| flags.iter().all(|f| f != flag))
            })
        };

        // The directory: the entry of everyone does not protect it.
        let own = sddl_of_path(&dir);
        note!("the directory: {own}");
        assert!(own.starts_with("D:P"), "{own}");
        assert!(has(&own, &my_name, &["OI", "CI"], &["IO", "ID"]), "{own}");
        assert!(has(&own, "WD", &["OI", "IO"], &["ID"]), "{own}");

        // A file inside inherits both, and they protect it.
        let of_file = sddl_of_path(&file);
        note!("a file inside: {of_file}");
        assert!(has(&of_file, &my_name, &["ID"], &["IO"]), "{of_file}");
        assert!(has(&of_file, "WD", &["ID"], &["IO"]), "{of_file}");

        // A directory inside: the user's protects it, everyone's only
        // passes through it to files.
        let of_sub = sddl_of_path(&sub);
        note!("a directory inside: {of_sub}");
        assert!(has(&of_sub, &my_name, &["ID"], &["IO"]), "{of_sub}");
        assert!(has(&of_sub, "WD", &["ID", "IO", "OI"], &[]), "{of_sub}");
        assert!(!has(&of_sub, "WD", &[], &["IO"]), "{of_sub}");

        std::fs::remove_dir_all(&root).unwrap();
    }
}
