//! User and group records, local file cursors, and membership queries.
#![cfg(any(target_os = "linux", target_os = "fullrust", target_os = "macos"))]

mod common;

use oscall::fs::{self, OpenOptions};
use oscall::process::unix::accounts::{self, Groups, Users};
use oscall::{ErrorKind, OwnedHandle};

fn fixture(name: &str, contents: &[u8]) -> OwnedHandle {
    let path = common::tmp_dir(name).join("entries");
    std::fs::write(&path, contents).unwrap();
    fs::open(path.to_str().unwrap(), &OpenOptions::new().read(true)).unwrap()
}

#[test]
fn passwd_cursor_uses_bytes_and_skips_malformed_entries() {
    let mut contents = b"\n#comment:x:1:2:::\n+nis:x:1:2:::\n:x:1:1:::\n\
        no-gid:x:3::::\nbad:x:2a:12:::\nextra:x:4:5::::\n\
        overflow:x:4294967296:3:::\nnul:x:2:4:x\0x::\n"
        .to_vec();
    contents.extend_from_slice(b"visitor:");
    // The password column must consume no space in the output.
    contents.extend_from_slice(&[b'!'; 2050]);
    contents.extend_from_slice(b":0027:55:N\xffme:/home/guest:/bin/sh\r\nlast::0:1:::");
    let mut users = Users::from_handle(fixture("accounts-passwd", &contents));
    let mut buf = [0; 64];
    let first = users.next(&mut buf).unwrap().unwrap();
    assert_eq!(first.name, b"visitor");
    assert_eq!((first.uid, first.gid), (27, 55));
    assert_eq!(first.gecos, b"N\xffme");
    assert_eq!(first.home, b"/home/guest");
    assert_eq!(first.shell, b"/bin/sh");
    assert!(!buf.contains(&b'!'));
    let last = users.next(&mut buf[..4]).unwrap().unwrap();
    assert_eq!(last.name, b"last");
    assert_eq!((last.uid, last.gid), (0, 1));
    assert!(last.gecos.is_empty() && last.home.is_empty() && last.shell.is_empty());
    assert_eq!(users.next(&mut buf).unwrap(), None);
}

#[test]
#[cfg(target_os = "macos")]
fn darwin_signed_ids() {
    let mut users = Users::from_handle(fixture(
        "accounts-signed",
        b"bad:x:-2147483649:3:::\nnobody:x:-2:-2:::",
    ));
    let mut buf = [0; 8];
    let nobody = users.next(&mut buf).unwrap().unwrap();
    assert_eq!(nobody.name, b"nobody");
    assert_eq!((nobody.uid, nobody.gid), (u32::MAX - 1, u32::MAX - 1));
}

#[test]
fn cursors_advance_past_oversize_records() {
    let mut buf = [0; 8];
    let mut passwd = b"visitor:x:1:2:".to_vec();
    passwd.extend_from_slice(&[b'x'; 4096]);
    passwd.extend_from_slice(b"::\nok:x:2:3:::\n");
    let mut users = Users::from_handle(fixture("accounts-long", &passwd));
    assert_eq!(
        users.next(&mut buf).unwrap_err().kind(),
        ErrorKind::BufferTooSmall
    );
    assert_eq!(users.next(&mut buf).unwrap().unwrap().name, b"ok");
    let mut groups = Groups::from_handle(fixture(
        "accounts-group",
        b"#group::6:\nbad:x::\nother:x:4294967296:\nwrong:x:6:foo:bar\n\
          long:x:3:foo,bar,baz\nA:!:5:a,,b,\xff,\r\nempty:x:7:",
    ));
    assert_eq!(
        groups.next(&mut buf).unwrap_err().kind(),
        ErrorKind::BufferTooSmall
    );
    let group = groups.next(&mut buf).unwrap().unwrap();
    assert_eq!(group.name, b"A");
    assert_eq!(group.gid, 5);
    assert!(group.members().eq([b"a", b"b", b"\xff"]));
    assert!(!buf.contains(&b'!'));
    let empty = groups.next(&mut buf).unwrap().unwrap();
    assert_eq!(empty.name, b"empty");
    assert_eq!(empty.members().count(), 0);
    assert_eq!(groups.next(&mut buf).unwrap(), None);
}

#[test]
fn invalid_names_and_empty_lists() {
    let mut buf = [0; 32];
    for name in ["", "two:fields", "nul\0", "line\nbreak", "\r"] {
        assert_eq!(
            accounts::user_by_name(name, &mut buf).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
        assert_eq!(
            accounts::group_by_name(name, &mut buf).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
        assert_eq!(
            accounts::groups_for(name, 1, &mut [0]).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
    }
    assert_eq!(
        accounts::groups_for("root", 0, &mut []).unwrap_err().kind(),
        ErrorKind::BufferTooSmall
    );
}

#[test]
fn calling_process() {
    // What `id` says of a process created now, which has the identity of
    // this one.
    let ids = [
        ("-ru", accounts::user_id()),
        ("-u", accounts::effective_user_id()),
        ("-rg", accounts::group_id()),
        ("-g", accounts::effective_group_id()),
    ];
    for (option, id) in ids {
        match std::process::Command::new("id").arg(option).output() {
            Ok(output) if output.status.success() => {
                let said = String::from_utf8_lossy(&output.stdout);
                assert_eq!(said.trim(), id.to_string(), "id {option}");
            }
            other => common::note(&format!(
                "skipped: no `id {option}` to compare with: {other:?}"
            )),
        }
    }
    let count = accounts::groups(&mut []).unwrap();
    let mut ids = vec![0; count];
    assert_eq!(accounts::groups(&mut ids).unwrap(), count);
    if count > 1 {
        assert_eq!(
            accounts::groups(&mut ids[..count - 1]).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
    }
    #[cfg(feature = "alloc")]
    assert_eq!(accounts::groups_vec().unwrap(), ids);
}

#[test]
fn system_lookup_round_trip() {
    // Some VM tests run with an empty /etc.
    #[cfg(not(target_os = "macos"))]
    if !std::path::Path::new("/etc/passwd").exists() || !std::path::Path::new("/etc/group").exists()
    {
        common::note("skipped: no local account files");
        return;
    }
    let mut a = [0; 16384];
    let mut b = [0; 16384];
    let user = accounts::user_by_id(0, &mut a).unwrap();
    assert_eq!(user.uid, 0);
    let named = accounts::user_by_name(user.name, &mut b).unwrap();
    // Darwin can look up a system UID in the local file and the name in
    // directory services. The same root account can have different shells.
    #[cfg(target_os = "macos")]
    assert_eq!(
        (named.name, named.uid, named.gid),
        (user.name, user.uid, user.gid)
    );
    #[cfg(not(target_os = "macos"))]
    assert_eq!(named, user);
    assert_eq!(
        accounts::user_by_name(user.name, &mut [])
            .unwrap_err()
            .kind(),
        ErrorKind::BufferTooSmall
    );
    let mut ids = [0; 1024];
    let count = accounts::groups_for(user.name, user.gid, &mut ids).unwrap();
    assert_eq!(ids[..count].first(), Some(&user.gid));
    for (i, gid) in ids[..count].iter().enumerate() {
        assert!(!ids[..i].contains(gid));
    }
    #[cfg(feature = "alloc")]
    assert_eq!(
        accounts::groups_for_vec(user.name, user.gid).unwrap(),
        ids[..count]
    );

    let group = accounts::group_by_id(0, &mut a).unwrap();
    assert_eq!(group.gid, 0);
    assert_eq!(accounts::group_by_name(group.name, &mut b).unwrap(), group);
    assert_eq!(
        accounts::group_by_name(group.name, &mut [])
            .unwrap_err()
            .kind(),
        ErrorKind::BufferTooSmall
    );
    let missing = "oscall-missing-f9a3d28";
    assert_eq!(
        accounts::user_by_name(missing, &mut a).unwrap_err().kind(),
        ErrorKind::NotFound
    );
    assert_eq!(
        accounts::group_by_name(missing, &mut a).unwrap_err().kind(),
        ErrorKind::NotFound
    );
}
