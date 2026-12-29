//! Whether settings that did not load ask for enforcement. Lenient on purpose:
//! every `settings.d` file is read on its own, in any encoding, and as plain
//! lines when it is not YAML. One that says `hooks.mode: enforce` is enough, so a
//! broken file next to one that enforces cannot turn enforcement off.

use std::io::Read;
use std::path::{Path, PathBuf};
use telltale_schema::yaml_limits::check_yaml_nesting;

use telltale_core::hooks::config::Config;
use telltale_core::hooks::harness::Harness;
use telltale_core::hooks::state::open_operator_input;
use telltale_core::hooks::telemetry::visit_active_suffix;
use telltale_schema::hooks_record::{HooksMode, HooksRecordKind};
use telltale_sources::journal::JournalFile;

/// The most that is read of one file: many times what a settings file may hold.
const MAX_READ_BYTES: u64 = 1024 * 1024;
/// How far back the last decision is looked for in the records file.
const MAX_RECORD_BYTES: u64 = 1024 * 1024;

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
        let entries = match std::fs::read_dir(root.join(crate::config::SETTINGS_FOLDER)) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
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
        let units = bytes.chunks_exact(2).map(|pair| unit([pair[0], pair[1]]));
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

/// Whether the last decision recorded for `harness` was made while enforcing:
/// the only sign left when the settings cannot be read. A hook that denies
/// because its configuration did not load records no decision, so the answer
/// stays the same until the settings can be read.
pub(super) fn last_decision_enforced(config: &Config, harness: Harness) -> bool {
    let Ok(path) = config.resolved_telemetry_path() else {
        return false;
    };
    let Ok(mut file) = JournalFile::open(&path) else {
        return false;
    };
    let mut enforced = false;
    let read = visit_active_suffix(&mut file, MAX_RECORD_BYTES, |record| {
        if let Ok(record) = record
            && record.kind == HooksRecordKind::Decision
            && record.harness.name == harness.name()
            && let Some(decision) = record.decision
        {
            enforced = decision.mode == HooksMode::Enforce;
        }
    });
    read.is_ok() && enforced
}
