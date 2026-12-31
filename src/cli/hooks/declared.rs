//! Whether settings that did not load ask for enforcement. Lenient on purpose:
//! every `settings.d` file is read on its own, in any encoding, and as plain
//! lines when it is not YAML. One that says `hooks.mode: enforce` is enough, so a
//! broken file next to one that enforces cannot turn enforcement off.

use std::io::Read;
use std::path::{Path, PathBuf};
use telltale_schema::yaml_limits::check_yaml_nesting;

use telltale_core::hooks::harness::Harness;
use telltale_core::hooks::state::{create_fresh, create_private_dir, open_operator_input};

/// The most that is read of one file: many times what a settings file may hold.
const MAX_READ_BYTES: u64 = 1024 * 1024;

/// What settings that did not load say about enforcement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Declared {
    Enforce,
    /// Every file was read and none asks for it.
    Nothing,
    /// None that was read asks for it, and a file or folder cannot be read.
    Unreadable,
}

pub(super) fn by_settings(config_dirs: &[PathBuf]) -> Declared {
    crate::host_environment::hooks_environment().panic_if_forced("declare");
    let mut declared = Declared::Nothing;
    for root in crate::config::config_roots(config_dirs) {
        let entries = match crate::config::settings_folder(&root, !config_dirs.is_empty())
            .and_then(|folder| folder.map(std::fs::read_dir).transpose())
        {
            Ok(Some(entries)) => entries,
            Ok(None) => continue,
            Err(_) => {
                declared = Declared::Unreadable;
                continue;
            }
        };
        for entry in entries {
            let Ok(path) = entry.map(|entry| entry.path()) else {
                declared = Declared::Unreadable;
                continue;
            };
            if !path
                .extension()
                .is_some_and(|extension| extension == "yaml" || extension == "yml")
            {
                continue;
            }
            match read(&path) {
                Ok(bytes) if declares_enforce(&decode(&bytes)) => return Declared::Enforce,
                Ok(_) => {}
                Err(_) => declared = Declared::Unreadable,
            }
        }
    }
    declared
}

fn read(path: &Path) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    open_operator_input(path)?
        .take(MAX_READ_BYTES)
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// The text of a file in UTF-16 with a byte order mark or in anything that
/// holds ASCII as it is, such as UTF-8 and Latin-1. Other bytes are replaced.
pub(super) fn decode(bytes: &[u8]) -> String {
    let utf_16 = |bytes: &[u8], unit: fn([u8; 2]) -> u16| {
        let units = bytes.as_chunks::<2>().0.iter().map(|pair| unit(*pair));
        char::decode_utf16(units)
            .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect()
    };
    match bytes {
        [0xff, 0xfe, rest @ ..] => utf_16(rest, u16::from_le_bytes),
        [0xfe, 0xff, rest @ ..] => utf_16(rest, u16::from_be_bytes),
        _ => String::from_utf8_lossy(bytes).into_owned(),
    }
}

/// Whether settings text sets `hooks.mode` to `enforce`.
pub(super) fn declares_enforce(text: &str) -> bool {
    // Without the check a nested file takes longer than a harness waits.
    if check_yaml_nesting(text.as_bytes()).is_ok()
        && let Ok(document) = serde_yaml::from_str::<serde_yaml::Value>(text)
    {
        return document
            .get("hooks")
            .and_then(|hooks| hooks.get("mode"))
            .and_then(serde_yaml::Value::as_str)
            == Some("enforce");
    }
    // Not YAML: any `mode: enforce` pair, in block or flow style, quoted or
    // not, wherever it sits. Only `hooks` has a `mode`, and a stray match in a
    // configuration that does not load only makes the hook deny as
    // misconfigured.
    fn unquote(text: &str) -> &str {
        text.trim().trim_matches(['"', '\''])
    }
    text.lines()
        .map(|line| line.split('#').next().unwrap_or_default())
        .flat_map(|line| line.split(['{', '}', ',']))
        .filter_map(|pair| pair.split_once(':'))
        .any(|(key, value)| unquote(key) == "mode" && unquote(value) == "enforce")
}

/// The mark in the state directory that says that the last settings that loaded
/// for `harness` enforced.
fn mark(state_dir: &Path, harness: Harness) -> PathBuf {
    state_dir.join(format!("enforcing-{}", harness.name()))
}

/// Keep the mark in step with settings that loaded. It is all that is left to go
/// by when they cannot be read later, so a failure to write it is reported.
/// A hook that does not enforce creates nothing.
pub(super) fn remember_enforcing(state_dir: &Path, harness: Harness, enforcing: bool) {
    let mark = mark(state_dir, harness);
    if enforcing == std::fs::symlink_metadata(&mark).is_ok() {
        return;
    }
    let changed = if enforcing {
        create_private_dir(state_dir).and_then(|()| create_fresh(&mark).map(drop))
    } else {
        std::fs::remove_file(&mark)
    };
    // Another call of the harness may have done the same in between.
    if let Err(error) = changed
        && enforcing != std::fs::symlink_metadata(&mark).is_ok()
    {
        super::diagnose(format_args!(
            "telltale hooks: cannot record whether tool calls are enforced: {:?}",
            error.kind()
        ));
    }
}

/// Whether the last settings that loaded for `harness` enforced. Only settings that
/// load change the answer, so it stays the same until they can be read again.
pub(super) fn was_enforcing(state_dir: &Path, harness: Harness) -> bool {
    std::fs::symlink_metadata(mark(state_dir, harness)).is_ok()
}
