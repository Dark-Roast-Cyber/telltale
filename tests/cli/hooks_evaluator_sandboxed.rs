//! A real evaluator process of the same user at Low integrity, the level of
//! a sandboxed process: it can take the pipe name, but a hook at a higher
//! level refuses it before sending anything and evaluates in-process. Started
//! with `CreateProcessAsUserW` and this process's own token lowered, which
//! needs no privilege.
#![cfg(windows)]

use std::ffi::{OsStr, OsString};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{LocalFree, WAIT_TIMEOUT};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertStringSidToSidW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    DuplicateTokenEx, GetLengthSid, LABEL_SECURITY_INFORMATION, SecurityImpersonation,
    SetFileSecurityW, SetTokenInformation, TOKEN_ADJUST_DEFAULT, TOKEN_ASSIGN_PRIMARY,
    TOKEN_DUPLICATE, TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TokenIntegrityLevel, TokenPrimary,
};
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW, GetCurrentProcess,
    OpenProcessToken, PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOW, TerminateProcess,
    WaitForSingleObject,
};

use crate::hooks_evaluator::{EXFIL, Env, pre, wait_for};

const BIN: &str = env!("CARGO_BIN_EXE_telltale");
/// `SE_GROUP_INTEGRITY`: the attribute of an integrity level SID.
const SE_GROUP_INTEGRITY: u32 = 0x20;

fn wide(value: &OsStr) -> Vec<u16> {
    value.encode_wide().chain([0]).collect()
}

fn check(ok: i32, what: &str) {
    assert_ne!(ok, 0, "{what}: {}", std::io::Error::last_os_error());
}

/// A primary token of this process's user at Low integrity.
fn low_integrity_token() -> OwnedHandle {
    let mut token = null_mut();
    // SAFETY: the current-process pseudo-handle and a writable output.
    check(
        unsafe {
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_DUPLICATE | TOKEN_QUERY,
                &mut token,
            )
        },
        "OpenProcessToken",
    );
    // SAFETY: a token handle opened above, owned from here.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let mut low = null_mut();
    // SAFETY: a token with TOKEN_DUPLICATE and a writable output.
    check(
        unsafe {
            DuplicateTokenEx(
                token.as_raw_handle(),
                TOKEN_ADJUST_DEFAULT | TOKEN_ASSIGN_PRIMARY | TOKEN_DUPLICATE | TOKEN_QUERY,
                null(),
                SecurityImpersonation,
                TokenPrimary,
                &mut low,
            )
        },
        "DuplicateTokenEx",
    );
    // SAFETY: a new token handle, owned from here.
    let low = unsafe { OwnedHandle::from_raw_handle(low) };
    let level = wide(OsStr::new("S-1-16-4096"));
    let mut sid = null_mut();
    // SAFETY: a NUL-terminated string and a writable output, freed below.
    check(
        unsafe { ConvertStringSidToSidW(level.as_ptr(), &mut sid) },
        "ConvertStringSidToSidW",
    );
    // SAFETY: plain data; every field is set below.
    let mut label: TOKEN_MANDATORY_LABEL = unsafe { std::mem::zeroed() };
    label.Label.Sid = sid;
    label.Label.Attributes = SE_GROUP_INTEGRITY;
    // SAFETY: a valid SID from the conversion.
    let length = size_of::<TOKEN_MANDATORY_LABEL>() as u32 + unsafe { GetLengthSid(sid) };
    // SAFETY: a token with TOKEN_ADJUST_DEFAULT and a label that outlives the call.
    let set = unsafe {
        SetTokenInformation(
            low.as_raw_handle(),
            TokenIntegrityLevel,
            (&raw const label).cast(),
            length,
        )
    };
    // SAFETY: allocated by the conversion, freed once.
    unsafe { LocalFree(sid) };
    check(set, "SetTokenInformation");
    low
}

/// Label `dir` Low, inherited by what is created in it, so a Low process can
/// write its pid file there. Lowering the label of one's own object needs no
/// privilege.
fn label_low(dir: &Path) {
    let sddl = wide(OsStr::new("S:(ML;OICI;NW;;;LW)"));
    let mut descriptor = null_mut();
    // SAFETY: NUL-terminated SDDL and a writable output, freed below.
    check(
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                null_mut(),
            )
        },
        "ConvertStringSecurityDescriptorToSecurityDescriptorW",
    );
    let path = wide(dir.as_os_str());
    // SAFETY: a NUL-terminated path and a descriptor holding a label.
    let set = unsafe { SetFileSecurityW(path.as_ptr(), LABEL_SECURITY_INFORMATION, descriptor) };
    // SAFETY: allocated by the conversion, freed once.
    unsafe { LocalFree(descriptor) };
    check(set, "SetFileSecurityW");
}

/// The environment `Env::command` gives a child, as a Unicode block.
fn environment() -> Vec<u16> {
    let removed = [
        "XDG_CONFIG_HOME",
        "TELLTALE_HOOKS_STATE_DIR",
        "TELLTALE_HOOKS_EVALUATOR",
        "HOME",
    ];
    let mut vars: Vec<(OsString, OsString)> = std::env::vars_os()
        .filter(|(key, _)| {
            !removed
                .iter()
                .any(|name| key.eq_ignore_ascii_case(OsStr::new(name)))
        })
        .chain([("HOME".into(), "/nonexistent-home-for-test".into())])
        .collect();
    vars.sort_by_key(|(key, _)| key.to_ascii_uppercase());
    let mut block = Vec::new();
    for (key, value) in vars {
        block.extend(key.encode_wide());
        block.push(u16::from(b'='));
        block.extend(value.encode_wide());
        block.push(0);
    }
    block.push(0);
    block
}

/// `telltale hooks serve` at Low integrity, terminated on drop.
struct LowEvaluator(OwnedHandle);

impl LowEvaluator {
    fn start(env: &Env) -> Self {
        let token = low_integrity_token();
        let config = env.config();
        let mut line = wide(OsStr::new(&format!(
            "\"{BIN}\" hooks serve --config-dir \"{}\"",
            config.display()
        )));
        let application = wide(OsStr::new(BIN));
        let mut environment = environment();
        // SAFETY: plain data; every field the call reads is set below.
        let mut startup: STARTUPINFOW = unsafe { std::mem::zeroed() };
        startup.cb = size_of::<STARTUPINFOW>() as u32;
        startup.dwFlags = STARTF_USESTDHANDLES;
        // SAFETY: plain data the call writes.
        let mut info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: a primary token with TOKEN_ASSIGN_PRIMARY, NUL-terminated
        // strings and an environment block that outlive the call, and no
        // handle inheritance.
        check(
            unsafe {
                CreateProcessAsUserW(
                    token.as_raw_handle(),
                    application.as_ptr(),
                    line.as_mut_ptr(),
                    null(),
                    null(),
                    0,
                    CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
                    environment.as_mut_ptr().cast(),
                    null(),
                    &startup,
                    &mut info,
                )
            },
            "CreateProcessAsUserW",
        );
        // SAFETY: handles the call returned, each owned once from here.
        let (process, _thread) = unsafe {
            (
                OwnedHandle::from_raw_handle(info.hProcess),
                OwnedHandle::from_raw_handle(info.hThread),
            )
        };
        Self(process)
    }

    fn running(&self) -> bool {
        // SAFETY: a live process handle; a zero wait only polls.
        unsafe { WaitForSingleObject(self.0.as_raw_handle(), 0) == WAIT_TIMEOUT }
    }
}

impl Drop for LowEvaluator {
    fn drop(&mut self) {
        // SAFETY: a process this test started.
        unsafe {
            TerminateProcess(self.0.as_raw_handle(), 1);
            WaitForSingleObject(self.0.as_raw_handle(), 10_000);
        }
    }
}

/// A fail-open policy, which a squatter answering "no opinion" would turn
/// into an allow. The Low evaluator holds the pipe; the hook refuses it as
/// untrusted, evaluates in-process, and keeps the rule's deny.
#[test]
fn a_hook_refuses_a_low_integrity_evaluator_and_evaluates_in_process() {
    let env = Env::new("  on_error: allow\n  on_unevaluable: allow\n");
    // Creates the state dir as the hook does, before it is labelled.
    assert_eq!(env.hook(&pre("toolu_0", "ls")), None);
    label_low(&env.state);
    let evaluator = LowEvaluator::start(&env);
    let pid_file = env.state.join("evaluator.pid");
    // The pid file is written once the pipe is bound.
    wait_for(|| pid_file.exists() || !evaluator.running());
    assert!(evaluator.running(), "the Low-integrity evaluator exited");
    assert!(crate::hooks_evaluator::connect(&env.socket()).is_ok());
    let output = env
        .hook(&pre("toolu_1", EXFIL))
        .expect("the rule's verdict");
    assert_eq!(output["hookSpecificOutput"]["permissionDecision"], "deny");
    let records = env.decisions();
    assert_eq!(records.len(), 2, "{records:#?}");
    let record = &records[1];
    assert_eq!(record["kind"], "decision", "{record:#}");
    assert_eq!(record["decision"]["verdict"], "deny");
    assert_eq!(record["evaluation"]["evaluator"], "in_process");
    assert_eq!(
        record["evaluation"]["evaluator_fallback"],
        "evaluator_socket_untrusted"
    );
    assert!(evaluator.running(), "still holding the name");
}
