//! Sandboxed processes of the same user against the real evaluator binary.
//! They share the user, so they can take the pipe name; a hook refuses them
//! before sending anything and evaluates in-process.
//!
//! - A real `telltale hooks serve` at Low integrity, and one with a
//!   restricted token at this process's level, each started with
//!   `CreateProcessAsUserW` and this process's own token lowered or
//!   restricted, which needs no privilege.
//! - A Low-integrity squatter that keeps its only pipe instance connected to
//!   itself, so every open sees the pipe busy: `serve` fails, and the
//!   autostart backoff stays.
#![cfg(windows)]

use std::ffi::{OsStr, OsString};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::process::Stdio;
use std::ptr::{null, null_mut};

use serde_json::Value;
use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE, LocalFree, WAIT_TIMEOUT};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertStringSidToSidW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    CreateRestrictedToken, DuplicateTokenEx, GetLengthSid, GetTokenInformation,
    LABEL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, RevertToSelf, SECURITY_ATTRIBUTES,
    SID_AND_ATTRIBUTES, SecurityImpersonation, SetFileSecurityW, SetTokenInformation,
    TOKEN_ADJUST_DEFAULT, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_GROUPS, TOKEN_IMPERSONATE,
    TOKEN_INFORMATION_CLASS, TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TOKEN_TYPE, TOKEN_USER,
    TokenGroups, TokenImpersonation, TokenIntegrityLevel, TokenPrimary, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX};
use windows_sys::Win32::System::Pipes::{CreateNamedPipeW, PIPE_REJECT_REMOTE_CLIENTS};
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW, GetCurrentProcess,
    OpenProcessToken, PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOW, SetThreadToken,
    TerminateProcess, WaitForSingleObject,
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

/// This process's token, opened with `access`.
fn process_token(access: u32) -> OwnedHandle {
    let mut token = null_mut();
    // SAFETY: the current-process pseudo-handle and a writable output.
    check(
        unsafe { OpenProcessToken(GetCurrentProcess(), access, &mut token) },
        "OpenProcessToken",
    );
    // SAFETY: a token handle opened above, owned from here.
    unsafe { OwnedHandle::from_raw_handle(token) }
}

/// The `class` information of `token`, in a buffer aligned for its structure.
fn token_information(token: HANDLE, class: TOKEN_INFORMATION_CLASS) -> Vec<u64> {
    let mut length = 0;
    // SAFETY: a size query; the call fails with the needed length.
    unsafe { GetTokenInformation(token, class, null_mut(), 0, &mut length) };
    let mut buffer = vec![0_u64; (length as usize).div_ceil(8)];
    // SAFETY: a writable buffer of at least `length` bytes.
    check(
        unsafe {
            GetTokenInformation(
                token,
                class,
                buffer.as_mut_ptr().cast(),
                length,
                &mut length,
            )
        },
        "GetTokenInformation",
    );
    buffer
}

/// A token of this process's user at Low integrity, primary (to start a
/// process) or for impersonation (to act on a thread).
fn low_integrity_token(kind: TOKEN_TYPE) -> OwnedHandle {
    let token = process_token(TOKEN_DUPLICATE | TOKEN_QUERY);
    let mut low = null_mut();
    // SAFETY: a token with TOKEN_DUPLICATE and a writable output.
    check(
        unsafe {
            DuplicateTokenEx(
                token.as_raw_handle(),
                TOKEN_ADJUST_DEFAULT
                    | TOKEN_ASSIGN_PRIMARY
                    | TOKEN_DUPLICATE
                    | TOKEN_IMPERSONATE
                    | TOKEN_QUERY,
                null(),
                SecurityImpersonation,
                kind,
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

/// A restricted primary token at this process's integrity level. Its
/// restricting SIDs are the user and every group but the integrity level,
/// so the process can still reach what this one can (the logon SID included,
/// which the desktop needs); it is restricted all the same.
fn restricted_token() -> OwnedHandle {
    let token = process_token(TOKEN_ASSIGN_PRIMARY | TOKEN_DUPLICATE | TOKEN_QUERY);
    let groups = token_information(token.as_raw_handle(), TokenGroups);
    let user = token_information(token.as_raw_handle(), TokenUser);
    // SAFETY: the buffers start with the structures their classes name, and
    // TOKEN_GROUPS is followed by its GroupCount entries.
    let sids: Vec<SID_AND_ATTRIBUTES> = unsafe {
        let header = groups.as_ptr().cast::<TOKEN_GROUPS>();
        let first = (&raw const (*header).Groups).cast::<SID_AND_ATTRIBUTES>();
        (0..(*header).GroupCount as usize)
            .map(|index| *first.add(index))
            .filter(|group| group.Attributes & SE_GROUP_INTEGRITY == 0)
            .map(|group| SID_AND_ATTRIBUTES {
                Sid: group.Sid,
                Attributes: 0,
            })
            .chain([SID_AND_ATTRIBUTES {
                Sid: (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid,
                Attributes: 0,
            }])
            .collect()
    };
    let mut restricted = null_mut();
    // SAFETY: a token with TOKEN_DUPLICATE, SIDs inside buffers that outlive
    // the call, and a writable output.
    check(
        unsafe {
            CreateRestrictedToken(
                token.as_raw_handle(),
                0,
                0,
                null(),
                0,
                null(),
                sids.len() as u32,
                sids.as_ptr(),
                &mut restricted,
            )
        },
        "CreateRestrictedToken",
    );
    // SAFETY: a new token handle, owned from here.
    unsafe { OwnedHandle::from_raw_handle(restricted) }
}

/// A security descriptor from `sddl`, freed on drop.
struct Descriptor(PSECURITY_DESCRIPTOR);

impl Descriptor {
    fn new(sddl: &str) -> Self {
        let sddl = wide(OsStr::new(sddl));
        let mut descriptor = null_mut();
        // SAFETY: NUL-terminated SDDL and a writable output, freed on drop.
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
        Self(descriptor)
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: allocated by the conversion, freed once.
        unsafe { LocalFree(self.0) };
    }
}

/// Label `dir` Low, inherited by what is created in it, so a Low process can
/// write its pid file there. Lowering the label of one's own object needs no
/// privilege.
fn label_low(dir: &Path) {
    let descriptor = Descriptor::new("S:(ML;OICI;NW;;;LW)");
    let path = wide(dir.as_os_str());
    // SAFETY: a NUL-terminated path and a descriptor holding a label.
    check(
        unsafe { SetFileSecurityW(path.as_ptr(), LABEL_SECURITY_INFORMATION, descriptor.0) },
        "SetFileSecurityW",
    );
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

/// `telltale hooks serve` with a sandboxed token, terminated on drop.
struct SandboxedEvaluator(OwnedHandle);

impl SandboxedEvaluator {
    fn start(env: &Env, token: &OwnedHandle) -> Self {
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
        let evaluator = Self(process);
        // The pid file is written once the pipe is bound.
        let pid_file = env.state.join("evaluator.pid");
        wait_for(|| pid_file.exists() || !evaluator.running());
        assert!(evaluator.running(), "the sandboxed evaluator exited");
        assert!(crate::hooks_evaluator::connect(&env.socket()).is_ok());
        evaluator
    }

    fn running(&self) -> bool {
        // SAFETY: a live process handle; a zero wait only polls.
        unsafe { WaitForSingleObject(self.0.as_raw_handle(), 0) == WAIT_TIMEOUT }
    }
}

impl Drop for SandboxedEvaluator {
    fn drop(&mut self) {
        // SAFETY: a process this test started.
        unsafe {
            TerminateProcess(self.0.as_raw_handle(), 1);
            WaitForSingleObject(self.0.as_raw_handle(), 10_000);
        }
    }
}

/// A fail-open policy, which an evaluator answering "no opinion" would turn
/// into an allow. With a sandboxed evaluator holding the pipe, an exfil call
/// is refused by the hook's own rule evaluation in-process, for `fallback`.
fn assert_refused_and_evaluated_in_process(env: &Env, fallback: &str) {
    let output = env
        .hook(&pre("toolu_1", EXFIL))
        .expect("the rule's verdict");
    assert_eq!(output["hookSpecificOutput"]["permissionDecision"], "deny");
    let records = env.decisions();
    let record: &Value = records.last().unwrap();
    assert_eq!(record["kind"], "decision", "{record:#}");
    assert_eq!(record["decision"]["verdict"], "deny");
    assert_eq!(record["evaluation"]["evaluator"], "in_process");
    assert_eq!(record["evaluation"]["evaluator_fallback"], fallback);
}

const FAIL_OPEN: &str = "  on_error: allow\n  on_unevaluable: allow\n";

/// Its pipe carries its Low label, below the hook's level.
#[test]
fn a_hook_refuses_a_low_integrity_evaluator_and_evaluates_in_process() {
    let env = Env::new(FAIL_OPEN);
    // Creates the state dir as the hook does, before it is labelled.
    assert_eq!(env.hook(&pre("toolu_0", "ls")), None);
    label_low(&env.state);
    let evaluator = SandboxedEvaluator::start(&env, &low_integrity_token(TokenPrimary));
    assert_refused_and_evaluated_in_process(&env, "evaluator_socket_untrusted");
    assert_eq!(env.decisions().len(), 2, "the evaluator recorded nothing");
    assert!(evaluator.running(), "still holding the name");
}

/// Its pipe is labelled at the hook's own level, so only the server token
/// check, through the pipe's server process id, refuses it.
#[test]
fn a_hook_refuses_a_restricted_evaluator_and_evaluates_in_process() {
    let env = Env::new(FAIL_OPEN);
    assert_eq!(env.hook(&pre("toolu_0", "ls")), None);
    let evaluator = SandboxedEvaluator::start(&env, &restricted_token());
    assert_refused_and_evaluated_in_process(&env, "evaluator_peer_untrusted");
    assert_eq!(env.decisions().len(), 2, "the evaluator recorded nothing");
    assert!(evaluator.running(), "still holding the name");
}

/// On a thread impersonating a Low-integrity token, create `name` as its only
/// instance and connect to it: every other open then sees the pipe busy, so
/// nothing about it can be checked. Returns both ends.
fn busy_low_integrity_squatter(name: std::path::PathBuf) -> (OwnedHandle, std::fs::File) {
    std::thread::spawn(move || {
        let token = low_integrity_token(TokenImpersonation);
        // SAFETY: null means this thread; a token with TOKEN_IMPERSONATE.
        check(
            unsafe { SetThreadToken(null(), token.as_raw_handle()) },
            "SetThreadToken",
        );
        let user = telltale_core::windows_security::Sid::current_user().unwrap();
        let descriptor = Descriptor::new(&format!("O:{user}D:P(A;;GRGW;;;{user})"));
        let attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.0,
            bInheritHandle: 0,
        };
        let wide_name = wide(name.as_os_str());
        // SAFETY: a NUL-terminated name and attributes that outlive the call.
        let server = unsafe {
            CreateNamedPipeW(
                wide_name.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_REJECT_REMOTE_CLIENTS,
                1,
                4096,
                4096,
                0,
                &attributes,
            )
        };
        assert_ne!(
            server,
            INVALID_HANDLE_VALUE,
            "{}",
            std::io::Error::last_os_error()
        );
        // SAFETY: a new handle this test owns.
        let server = unsafe { OwnedHandle::from_raw_handle(server) };
        let client = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&name)
            .unwrap();
        // SAFETY: ends this thread's impersonation.
        check(unsafe { RevertToSelf() }, "RevertToSelf");
        (server, client)
    })
    .join()
    .unwrap()
}

/// A squatter whose pipe is always busy looks, from outside, like an
/// evaluator retiring after its last requests. No evaluator here is
/// retiring, so the evaluator a hook started fails to bind and leaves the
/// autostart backoff in place: the next hooks do not each build a pipeline.
#[test]
fn a_busy_low_integrity_squatter_keeps_the_autostart_backoff() {
    let env = Env::new("");
    assert_eq!(env.hook(&pre("toolu_0", "ls")), None);
    let spawned = env.state.join("evaluator.spawned");
    std::fs::write(&spawned, b"").unwrap();
    let name = telltale_core::hooks::evaluator::pipe_name(&env.socket()).unwrap();
    let _squatter = busy_low_integrity_squatter(name);
    let served = env
        .command(&env.config(), &["serve"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&served.stderr);
    assert!(!served.status.success(), "{stderr}");
    assert!(stderr.contains("stayed busy"), "{stderr}");
    assert!(spawned.exists(), "the backoff stays");
    assert!(!env.state.join("evaluator.retiring").exists());
    let output = env
        .hook(&pre("toolu_1", EXFIL))
        .expect("the rule's verdict");
    assert_eq!(output["hookSpecificOutput"]["permissionDecision"], "deny");
    let records = env.decisions();
    assert_eq!(
        records.last().unwrap()["evaluation"]["evaluator_fallback"],
        "evaluator_unreachable"
    );
}
