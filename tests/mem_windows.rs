//! Tests of `oscall::mem::windows`: large pages, which take a privilege.
//!
//! The account of the tests does not have it. Where the tests may arrange
//! for a process that does (the runners of GitHub, whose account is an
//! administrator's and which are thrown away afterwards), they run a part
//! of themselves as such a process: see `granted`.
#![cfg(windows)]

mod common;

/// Says what a test found: on the standard error output itself, which the
/// test harness does not capture.
macro_rules! note {
    ($($arg:tt)*) => {
        crate::common::note(&format!($($arg)*))
    };
}

use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use oscall::mem::windows::{MapOptionsExt, RegionState, large_page_size, query};
use oscall::mem::{self, MapOptions, Sharing};
use oscall::process::windows::{Privilege, PrivilegeState, privilege_state, set_privilege};
use oscall::{ErrorKind, fs};

const ERROR_NOT_ALL_ASSIGNED: i32 = 1300;
const ERROR_PRIVILEGE_NOT_HELD: i32 = 1314;
const ERROR_NO_SYSTEM_RESOURCES: i32 = 1450;

/// The name of the variable that makes this program the helper of
/// `granted`: the path of the file its report goes to.
const HELPER: &str = "OSCALL_LARGE_PAGES_REPORT";

fn lock_memory() -> Privilege {
    Privilege::lookup(Privilege::LOCK_MEMORY).unwrap()
}

/// Maps large pages, in a process that has the privilege enabled, and
/// uses them. `Ok` is the size of a large page; an error is the system
/// having no memory in one piece for one, which is its to say.
fn map_large_pages() -> Result<usize, oscall::Error> {
    let large = large_page_size().expect("the system has large pages");
    let options = MapOptions::new().large_pages(true);
    let ptr = match options.map_anonymous(2 * large) {
        Ok(ptr) => ptr,
        Err(error) if error.raw_os_error() == ERROR_NO_SYSTEM_RESOURCES => return Err(error),
        Err(error) => panic!("large pages are refused to a process with the privilege: {error:?}"),
    };
    assert!(ptr.addr().is_multiple_of(large));
    // SAFETY: the mapping is this function's, readable and writable.
    unsafe {
        // Zeroes, and memory like any other.
        assert_eq!(ptr.read(), 0);
        assert_eq!(ptr.add(2 * large - 1).read(), 0);
        ptr.write(1);
        ptr.add(large).write(2);
        ptr.add(2 * large - 1).write(3);
        assert_eq!(
            ptr.read() + ptr.add(large).read() + ptr.add(2 * large - 1).read(),
            6
        );
        let region = query(ptr).unwrap();
        assert_eq!(region.state, RegionState::Committed);
        assert_eq!(region.allocation_base, ptr);
        assert_eq!(region.len, 2 * large);
        mem::unmap(ptr, 2 * large).unwrap();
    }
    assert_eq!(query(ptr).unwrap().state, RegionState::Free);
    // A length that is no multiple of a large page.
    let err = options.map_anonymous(large + mem::page_size()).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput, "{err:?}");
    Ok(large)
}

/// What this process has of the privilege, and what comes of asking for
/// large pages with it, as a line of text.
fn report() -> String {
    let lock = lock_memory();
    let before = privilege_state(lock).unwrap();
    let enabling = set_privilege(lock, true);
    let outcome = match &enabling {
        Ok(()) => match map_large_pages() {
            Ok(large) => format!("mapped and used, {large} bytes each"),
            Err(error) => format!("not mapped: {error:?}"),
        },
        Err(_) => "not asked for".to_owned(),
    };
    let user = std::env::var("USERNAME").unwrap_or_default();
    format!(
        "as the user {user:?}: the privilege was {before:?}, enabling it: {enabling:?}, \
         large pages: {outcome}"
    )
}

#[test]
fn large_pages() {
    let Some(large) = large_page_size() else {
        note!("mem::windows: the system has no large pages");
        return;
    };
    note!("mem::windows: a large page is {large} bytes");
    assert!(large.is_power_of_two() && large > mem::page_size());
    let options = MapOptions::new().large_pages(true);

    // What is not memory of the process's own, mapped at once, is not
    // made of large pages: refused before the system is asked.
    assert_eq!(
        options.reserve(large).unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(
        options.reserve_placeholder(large).unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    let dir = common::tmp_dir("mem_windows_large_pages");
    let path = dir.join("file");
    std::fs::write(&path, vec![0u8; 65536]).unwrap();
    let file = fs::open(path.to_str().unwrap(), &fs::OpenOptions::new().read(true)).unwrap();
    let err = options
        .map_file(&file, 0, 65536, Sharing::Private)
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
    let placeholder = MapOptions::new().reserve_placeholder(2 * large).unwrap();
    // SAFETY: the placeholder is this test's.
    unsafe {
        let err = options
            .in_placeholder(placeholder)
            .map_anonymous(large)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        mem::unmap(placeholder, 2 * large).unwrap();
    }
    // The option taken back is no option.
    let plain = options.large_pages(false);
    assert_eq!(plain, MapOptions::new());
    let ptr = plain.map_anonymous(mem::page_size()).unwrap();
    // SAFETY: the mapping was just made.
    unsafe { mem::unmap(ptr, mem::page_size()) }.unwrap();

    let lock = lock_memory();
    let state = privilege_state(lock).unwrap();
    note!("mem::windows: the privilege to lock memory is {state:?} in the token of the tests");
    if state == PrivilegeState::Absent {
        // Without the privilege the system refuses, and says why; and
        // the privilege is not one a process gives itself.
        let err = options.map_anonymous(large).unwrap_err();
        assert_eq!(err.raw_os_error(), ERROR_PRIVILEGE_NOT_HELD, "{err:?}");
        assert_eq!(err.kind(), ErrorKind::PermissionDenied);
        let err = set_privilege(lock, true).unwrap_err();
        assert_eq!(err.raw_os_error(), ERROR_NOT_ALL_ASSIGNED, "{err:?}");
        // A length that is no multiple of a large page is refused for
        // itself, before the privilege is asked for.
        let err = options.map_anonymous(large + 1).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput, "{err:?}");
        return;
    }
    // Held, and not enabled: refused all the same.
    set_privilege(lock, false).unwrap();
    let err = options.map_anonymous(large).unwrap_err();
    assert_eq!(err.raw_os_error(), ERROR_PRIVILEGE_NOT_HELD, "{err:?}");
    set_privilege(lock, true).unwrap();
    match map_large_pages() {
        Ok(_) => note!("mem::windows: large pages were mapped and used"),
        Err(error) => note!("mem::windows: no memory for a large page: {error:?}"),
    }
}

/// The other half of `granted`: this program as a process that may have
/// the privilege, which writes what it found to a file.
#[test]
fn helper() {
    let Some(path) = std::env::var_os(HELPER) else {
        return;
    };
    std::fs::write(path, report()).unwrap();
}

/// Runs the helper as the task `name` of the system's scheduler, under
/// the account `account` says, and returns its report.
fn run_as(dir: &Path, name: &str, account: &[&str]) -> Result<String, String> {
    let report = dir.join(format!("{name}.report"));
    let log = dir.join(format!("{name}.log"));
    let done = dir.join(format!("{name}.done"));
    let script = dir.join(format!("{name}.cmd"));
    let program = std::env::current_exe().unwrap();
    std::fs::write(
        &script,
        format!(
            "@echo off\r\nset {HELPER}={}\r\n\"{}\" --exact helper --nocapture > \"{}\" 2>&1\r\n\
             echo %ERRORLEVEL% > \"{}\"\r\n",
            report.display(),
            program.display(),
            log.display(),
            done.display(),
        ),
    )
    .unwrap();
    let task = format!("oscall-{name}-{}", std::process::id());
    let schtasks = |args: &[&str]| {
        let output = std::process::Command::new("schtasks")
            .args(args)
            .output()
            .map_err(|error| format!("schtasks does not run: {error}"))?;
        if output.status.success() {
            Ok(())
        } else {
            Err(format!(
                "schtasks {args:?} failed: {} {}",
                String::from_utf8_lossy(&output.stdout).trim(),
                String::from_utf8_lossy(&output.stderr).trim()
            ))
        }
    };
    let script = script.to_str().unwrap();
    let mut create = vec![
        "/Create", "/TN", &task, "/TR", script, "/SC", "ONCE", "/ST", "00:00", "/RL", "HIGHEST",
        "/F",
    ];
    create.extend_from_slice(account);
    schtasks(&create)?;
    let ran = schtasks(&["/Run", "/TN", &task]).and_then(|()| {
        let deadline = Instant::now() + Duration::from_secs(120);
        while !done.exists() {
            if Instant::now() > deadline {
                return Err("the task did not end in 120 s".to_owned());
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        std::fs::read_to_string(&report).map_err(|error| {
            format!(
                "no report ({error}); the task said: {}",
                std::fs::read_to_string(&log).unwrap_or_default().trim()
            )
        })
    });
    let _ = schtasks(&["/Delete", "/TN", &task, "/F"]);
    ran
}

oscall::raw::windows::dll!(unsafe "advapi32.dll" {
    fn LsaOpenPolicy(
        system: *const c_void,
        attributes: *const LsaObjectAttributes,
        access: u32,
        policy: *mut *mut c_void,
    ) -> i32;
    fn LsaAddAccountRights(
        policy: *mut c_void,
        sid: *const c_void,
        rights: *const LsaUnicodeString,
        count: u32,
    ) -> i32;
    fn LsaClose(policy: *mut c_void) -> i32;
    fn ConvertStringSidToSidW(string: *const u16, sid: *mut *mut c_void) -> i32;
});

/// `LSA_OBJECT_ATTRIBUTES`, which is given empty.
#[repr(C)]
struct LsaObjectAttributes {
    length: u32,
    root: *mut c_void,
    name: *mut c_void,
    attributes: u32,
    security_descriptor: *mut c_void,
    security_qos: *mut c_void,
}

/// `LSA_UNICODE_STRING`: the lengths are in bytes.
#[repr(C)]
struct LsaUnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *const u16,
}

/// Gives the account whose identifier is `sid`, as text, the right to
/// lock memory: what an administrator does in the local security policy.
/// The status of each call, if one failed.
fn grant_lock_memory(sid: &str) -> Result<(), String> {
    const POLICY_CREATE_ACCOUNT: u32 = 0x10;
    const POLICY_LOOKUP_NAMES: u32 = 0x800;
    let wide = |text: &str| -> Vec<u16> { text.encode_utf16().chain([0]).collect() };
    let sid_text = wide(sid);
    let name = wide(Privilege::LOCK_MEMORY);
    // SAFETY: the strings are NUL-terminated and live through the calls,
    // which write a pointer each; the attributes are empty, as they must
    // be. The identifier the system allocates is left to the process.
    unsafe {
        let mut sid = std::ptr::null_mut();
        if ConvertStringSidToSidW(sid_text.as_ptr(), &raw mut sid) == 0 {
            return Err(format!(
                "{sid:?} is no identifier: {:?}",
                oscall::raw::windows::last_error()
            ));
        }
        let attributes = LsaObjectAttributes {
            length: size_of::<LsaObjectAttributes>() as u32,
            root: std::ptr::null_mut(),
            name: std::ptr::null_mut(),
            attributes: 0,
            security_descriptor: std::ptr::null_mut(),
            security_qos: std::ptr::null_mut(),
        };
        let mut policy = std::ptr::null_mut();
        let status = LsaOpenPolicy(
            std::ptr::null(),
            &raw const attributes,
            POLICY_CREATE_ACCOUNT | POLICY_LOOKUP_NAMES,
            &raw mut policy,
        );
        if status < 0 {
            return Err(format!("the policy is not opened: status {status:#x}"));
        }
        let right = LsaUnicodeString {
            length: ((name.len() - 1) * 2) as u16,
            maximum_length: (name.len() * 2) as u16,
            buffer: name.as_ptr(),
        };
        let status = LsaAddAccountRights(policy, sid, &raw const right, 1);
        LsaClose(policy);
        if status < 0 {
            return Err(format!("the right is not given: status {status:#x}"));
        }
    }
    Ok(())
}

/// The name and the identifier of the account of this process, as
/// `whoami` tells them.
fn account() -> (String, String) {
    let output = std::process::Command::new("whoami")
        .args(["/user", "/fo", "csv", "/nh"])
        .output()
        .unwrap();
    let line = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    let (name, sid) = line.split_once("\",\"").expect("a name and an identifier");
    (
        name.trim_start_matches('"').to_owned(),
        sid.trim_end_matches('"').to_owned(),
    )
}

/// Large pages in a process that has the privilege, which the account of
/// the tests has not: as the system's own account, which has it, and as
/// the account of the tests once it was given the privilege and has logged
/// on again.
///
/// This changes the machine (a right given to the account, tasks
/// scheduled and removed): it is done on the runners of GitHub and nowhere
/// else, unless `OSCALL_TEST_GRANT_PRIVILEGES` is set.
#[test]
fn granted() {
    let asked = std::env::var_os("OSCALL_TEST_GRANT_PRIVILEGES").is_some()
        || std::env::var_os("GITHUB_ACTIONS").is_some_and(|value| value == "true");
    if !asked {
        note!(
            "mem::windows: large pages with the privilege not tried \
             (OSCALL_TEST_GRANT_PRIVILEGES is not set)"
        );
        return;
    }
    if large_page_size().is_none() {
        return;
    }
    let dir: PathBuf = std::env::current_dir()
        .unwrap()
        .join(common::tmp_dir("mem_windows_granted"));
    let lock = lock_memory();
    note!(
        "mem::windows: before anything, the token of the tests has the privilege {:?}",
        privilege_state(lock).unwrap()
    );

    // The system's own account holds the privilege.
    let system = run_as(&dir, "system", &["/RU", "SYSTEM"]);
    note!("mem::windows: as a task of the system's account: {system:?}");

    // The account of the tests, given the privilege: the token of this
    // process was made at its logon and does not change, nor does that
    // of a process it creates; a new logon has it.
    let (name, sid) = account();
    let given = grant_lock_memory(&sid);
    note!("mem::windows: giving the account {name} ({sid}) the right to lock memory: {given:?}");
    note!(
        "mem::windows: after that, the token of the tests has the privilege {:?}",
        privilege_state(lock).unwrap()
    );
    let child = std::process::Command::new("whoami")
        .args(["/priv", "/fo", "csv", "/nh"])
        .output()
        .unwrap();
    note!(
        "mem::windows: and a process it creates has it: {}",
        String::from_utf8_lossy(&child.stdout).contains(Privilege::LOCK_MEMORY)
    );
    let logon = run_as(&dir, "logon", &["/RU", &name, "/NP"]);
    note!("mem::windows: as a task of the account, logged on anew without a password: {logon:?}");
}
