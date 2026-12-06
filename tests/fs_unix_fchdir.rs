//! `oscall::fs::unix::fchdir`. It changes the current directory of the
//! whole process: this file has a single test, so that nothing runs next to
//! it.
#![cfg(any(target_os = "linux", target_os = "fullrust", target_os = "macos"))]

mod common;

use oscall::ErrorKind;
use oscall::fs::{self, OpenOptions, unix};

const DIRECTORY: OpenOptions = OpenOptions::new().read(true).directory(true);

#[test]
fn fchdir() {
    let original = std::env::current_dir().unwrap();
    let dir = original.join(common::tmp_dir("fs-unix-fchdir"));
    let s = |name: &str| dir.join(name).to_str().unwrap().to_owned();
    std::fs::create_dir(dir.join("sub")).unwrap();
    std::fs::write(dir.join("sub/here"), b"found").unwrap();
    std::fs::write(dir.join("file"), b"").unwrap();

    let sub = fs::open(s("sub").as_str(), &DIRECTORY).unwrap();
    let file = fs::open(s("file").as_str(), &OpenOptions::new().read(true)).unwrap();
    let result = std::panic::catch_unwind(|| {
        // The directory the handle names, whatever its name is now.
        std::fs::rename(dir.join("sub"), dir.join("moved")).unwrap();
        unix::fchdir(&sub).unwrap();
        assert_eq!(std::env::current_dir().unwrap(), dir.join("moved"));
        assert_eq!(std::fs::read("here").unwrap(), b"found");
        unix::fchdir(fs::Dir::open(s("moved").as_str()).unwrap()).unwrap();
        assert_eq!(std::env::current_dir().unwrap(), dir.join("moved"));

        // A handle of a path alone does.
        #[cfg(any(target_os = "linux", target_os = "fullrust"))]
        {
            use oscall::fs::linux::OpenOptionsExt;
            let path = OpenOptions::new().path_only(true);
            unix::fchdir(fs::open(s("").as_str(), &path).unwrap()).unwrap();
            assert_eq!(std::env::current_dir().unwrap(), dir);
            let error = unix::fchdir(fs::open(s("file").as_str(), &path).unwrap()).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::NotADirectory);
        }

        // Failures leave it where it is.
        unix::fchdir(&sub).unwrap();
        let error = unix::fchdir(&file).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::NotADirectory);
        // What may not be searched, unless the superuser asks.
        let permissions = fs::Permissions::from_mode;
        fs::set_handle_permissions(&sub, permissions(0o600)).unwrap();
        let result = unix::fchdir(&sub);
        fs::set_handle_permissions(&sub, permissions(0o755)).unwrap();
        if unix::MetadataExt::uid(&fs::handle_metadata(&file).unwrap()) != 0 {
            assert_eq!(result.unwrap_err().kind(), ErrorKind::PermissionDenied);
        }
        assert_eq!(std::env::current_dir().unwrap(), dir.join("moved"));
    });
    // Whatever happened, back where it was.
    fs::set_current_dir(original.to_str().unwrap()).unwrap();
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
}
