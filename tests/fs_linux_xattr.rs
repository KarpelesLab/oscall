//! Tests of the extended attributes under a directory:
//! `oscall::fs::linux::{get,set,list,remove}_xattr_at` (Linux 6.13).
#![cfg(any(target_os = "linux", target_os = "fullrust"))]

mod common;

use std::path::Path;

use oscall::ErrorKind;
use oscall::fs::linux::{self, OpenOptionsExt, XattrAtFlags};
use oscall::fs::unix::XattrMode;
use oscall::fs::{self, OpenOptions};

/// `ENODATA`: no such attribute, where that is an error.
const ENODATA: i32 = 61;

fn s(path: &Path) -> &str {
    path.to_str().unwrap()
}

/// The `user.` names of a list, sorted: what a security module adds to
/// every file is not the test's.
fn names(list: &[u8]) -> Vec<String> {
    assert!(list.is_empty() || list.ends_with(&[0]));
    let mut names: Vec<String> = list
        .split(|&byte| byte == 0)
        .filter(|name| name.starts_with(b"user."))
        .map(|name| String::from_utf8(name.to_vec()).unwrap())
        .collect();
    names.sort();
    names
}

#[test]
fn under_a_directory() {
    let root = common::tmp_dir("fs_linux_xattr");
    std::fs::create_dir(root.join("dir")).unwrap();
    std::fs::create_dir(root.join("other")).unwrap();
    std::fs::write(root.join("dir/file"), b"data").unwrap();
    std::fs::write(root.join("other/file"), b"data").unwrap();
    let dir = fs::open(
        s(&root.join("dir")),
        &OpenOptions::new().read(true).directory(true),
    )
    .unwrap();
    let none = XattrAtFlags::empty();
    let mut buf = [0u8; 64];

    // A file has none to begin with.
    match linux::get_xattr_at(&dir, "file", "user.oscall.one", &mut buf, none) {
        Ok(None) => {}
        Err(error) if error.kind() == ErrorKind::Unsupported => {
            common::note(&format!(
                "skipped: no getxattrat before Linux 6.13: {error}"
            ));
            return;
        }
        other => panic!("get_xattr_at: {other:?}"),
    }
    if let Err(error) = linux::set_xattr_at(
        &dir,
        "file",
        "user.oscall.one",
        b"first",
        XattrMode::Any,
        none,
    ) {
        // A filesystem that keeps none (a tmpfs before Linux 6.6).
        assert_eq!(error.kind(), ErrorKind::Unsupported, "{error:?}");
        common::note(&format!(
            "skipped: no extended attributes on the filesystem of the tests: {error}"
        ));
        return;
    }
    let file = root.join("dir/file");
    assert_eq!(
        fs::unix::get_xattr(s(&file), "user.oscall.one", &mut buf),
        Ok(Some(5))
    );
    assert_eq!(&buf[..5], b"first");
    assert_eq!(
        linux::get_xattr_at(&dir, "file", "user.oscall.one", &mut buf, none),
        Ok(Some(5))
    );
    assert_eq!(&buf[..5], b"first");
    // An empty buffer asks for the length, and a short one is refused.
    assert_eq!(
        linux::get_xattr_at(&dir, "file", "user.oscall.one", &mut [], none),
        Ok(Some(5))
    );
    let error =
        linux::get_xattr_at(&dir, "file", "user.oscall.one", &mut buf[..4], none).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::BufferTooSmall, "{error:?}");

    // The modes of setting.
    let error = linux::set_xattr_at(
        &dir,
        "file",
        "user.oscall.one",
        b"x",
        XattrMode::Create,
        none,
    )
    .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::AlreadyExists, "{error:?}");
    let error = linux::set_xattr_at(
        &dir,
        "file",
        "user.oscall.two",
        b"x",
        XattrMode::Replace,
        none,
    )
    .unwrap_err();
    assert_eq!(error.raw_os_error(), ENODATA, "{error:?}");
    linux::set_xattr_at(
        &dir,
        "file",
        "user.oscall.two",
        b"",
        XattrMode::Create,
        none,
    )
    .unwrap();
    assert_eq!(
        linux::get_xattr_at(&dir, "file", "user.oscall.two", &mut buf, none),
        Ok(Some(0))
    );
    let binary: Vec<u8> = (0..=255).collect();
    linux::set_xattr_at(
        &dir,
        "file",
        "user.oscall.three",
        &binary,
        XattrMode::Any,
        none,
    )
    .unwrap();
    let mut large = [0u8; 512];
    assert_eq!(
        linux::get_xattr_at(&dir, "file", "user.oscall.three", &mut large, none),
        Ok(Some(256))
    );
    assert_eq!(&large[..256], &binary[..]);

    // The list, and its length.
    let all = ["user.oscall.one", "user.oscall.three", "user.oscall.two"];
    let len = linux::list_xattr_at(&dir, "file", &mut [], none).unwrap();
    let n = linux::list_xattr_at(&dir, "file", &mut large, none).unwrap();
    assert_eq!(n, len);
    assert_eq!(names(&large[..n]), all);
    let error = linux::list_xattr_at(&dir, "file", &mut large[..len - 1], none).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::BufferTooSmall, "{error:?}");

    // Removing, once.
    linux::remove_xattr_at(&dir, "file", "user.oscall.two", none).unwrap();
    let error = linux::remove_xattr_at(&dir, "file", "user.oscall.two", none).unwrap_err();
    assert_eq!(error.raw_os_error(), ENODATA, "{error:?}");
    let n = linux::list_xattr_at(&dir, "file", &mut large, none).unwrap();
    assert_eq!(names(&large[..n]), ["user.oscall.one", "user.oscall.three"]);

    // `.` is the directory, `..` its parent, as anywhere.
    linux::set_xattr_at(&dir, ".", "user.oscall.dir", b"d", XattrMode::Create, none).unwrap();
    assert_eq!(
        fs::unix::get_xattr(s(&root.join("dir")), "user.oscall.dir", &mut buf),
        Ok(Some(1))
    );
    linux::set_xattr_at(
        &dir,
        "../other/file",
        "user.oscall.up",
        b"u",
        XattrMode::Any,
        none,
    )
    .unwrap();
    assert_eq!(
        fs::unix::get_xattr(s(&root.join("other/file")), "user.oscall.up", &mut buf),
        Ok(Some(1))
    );
    let n = linux::list_xattr_at(&dir, "../other/file", &mut large, none).unwrap();
    assert_eq!(names(&large[..n]), ["user.oscall.up"]);
    linux::remove_xattr_at(&dir, "../other/file", "user.oscall.up", none).unwrap();

    // The handle is the directory whatever is renamed above it.
    std::fs::rename(root.join("dir"), root.join("moved")).unwrap();
    assert_eq!(
        linux::get_xattr_at(&dir, "file", "user.oscall.one", &mut buf, none),
        Ok(Some(5))
    );

    // A link is followed, or is not: a link has no `user.` attributes.
    std::os::unix::fs::symlink("file", root.join("moved/link")).unwrap();
    let no_follow = XattrAtFlags::NO_FOLLOW;
    assert_eq!(
        linux::get_xattr_at(&dir, "link", "user.oscall.one", &mut buf, none),
        Ok(Some(5))
    );
    assert_eq!(
        linux::get_xattr_at(&dir, "link", "user.oscall.one", &mut buf, no_follow),
        Ok(None)
    );
    assert_eq!(
        linux::get_xattr_at(&dir, "file", "user.oscall.one", &mut buf, no_follow),
        Ok(Some(5))
    );
    let n = linux::list_xattr_at(&dir, "link", &mut large, no_follow).unwrap();
    assert!(names(&large[..n]).is_empty());
    let n = linux::list_xattr_at(&dir, "link", &mut large, none).unwrap();
    assert_eq!(names(&large[..n]), ["user.oscall.one", "user.oscall.three"]);
    let error = linux::set_xattr_at(
        &dir,
        "link",
        "user.oscall.link",
        b"l",
        XattrMode::Any,
        no_follow,
    )
    .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::PermissionDenied, "{error:?}");
    let error = linux::remove_xattr_at(&dir, "link", "user.oscall.one", no_follow).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::PermissionDenied, "{error:?}");
    linux::remove_xattr_at(&dir, "link", "user.oscall.three", none).unwrap();

    // An empty path names the handle itself, with `EMPTY_PATH` alone.
    let empty = XattrAtFlags::EMPTY_PATH;
    assert_eq!(
        linux::get_xattr_at(&dir, "", "user.oscall.dir", &mut buf, empty),
        Ok(Some(1))
    );
    let error = linux::get_xattr_at(&dir, "", "user.oscall.dir", &mut buf, none).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::NotFound, "{error:?}");
    let handle = fs::open(s(&root.join("moved/file")), &OpenOptions::new().read(true)).unwrap();
    linux::set_xattr_at(
        &handle,
        "",
        "user.oscall.four",
        b"4",
        XattrMode::Create,
        empty,
    )
    .unwrap();
    let n = linux::list_xattr_at(&handle, "", &mut large, empty).unwrap();
    assert_eq!(names(&large[..n]), ["user.oscall.four", "user.oscall.one"]);
    linux::remove_xattr_at(&handle, "", "user.oscall.four", empty).unwrap();
    // A path is still looked up from the directory with the flag.
    assert_eq!(
        linux::get_xattr_at(&dir, "file", "user.oscall.one", &mut buf, empty),
        Ok(Some(5))
    );
    // A handle of a path alone is no handle for the attributes (as
    // `fget_xattr`), but a directory of one is a directory to look up from.
    let path_only = fs::open(
        s(&root.join("moved")),
        &OpenOptions::new().path_only(true).directory(true),
    )
    .unwrap();
    let error =
        linux::get_xattr_at(&path_only, "", "user.oscall.dir", &mut buf, empty).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::BadHandle, "{error:?}");
    assert_eq!(
        linux::get_xattr_at(&path_only, ".", "user.oscall.dir", &mut buf, none),
        Ok(Some(1))
    );
    assert_eq!(
        linux::get_xattr_at(&path_only, "file", "user.oscall.one", &mut buf, none),
        Ok(Some(5))
    );

    // What may not be given: an absolute path, a NUL.
    let absolute = std::path::absolute(root.join("moved/file")).unwrap();
    let error =
        linux::get_xattr_at(&dir, s(&absolute), "user.oscall.one", &mut buf, none).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidInput, "{error:?}");
    let error = linux::get_xattr_at(&dir, "fi\0le", "user.oscall.one", &mut buf, none).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidInput, "{error:?}");
    let error = linux::get_xattr_at(&dir, "file", "user.\0", &mut buf, none).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidInput, "{error:?}");
    // A name of no class, and nothing there.
    let error = linux::get_xattr_at(&dir, "file", "oscall", &mut buf, none).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Unsupported, "{error:?}");
    let error =
        linux::get_xattr_at(&dir, "missing", "user.oscall.one", &mut buf, none).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::NotFound, "{error:?}");
}
