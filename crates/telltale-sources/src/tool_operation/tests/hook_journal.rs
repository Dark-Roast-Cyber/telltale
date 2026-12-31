//! What a hook journal reads otherwise than a session store: the authored text
//! it reads whole, and whose strict keys it honours.

use super::*;

/// A hook journal reads a longer value than another field's only where these
/// rows say so. A call over a bound there is projected and never gets less than
/// `on_unevaluable`, so a new entry here is a hooks verdict made weaker.
#[test]
fn a_hook_journal_declares_only_the_text_hooks_decide_whole() {
    let expected: &[TextRow] = &[
        ("Agent", &["prompt"], false, false),
        ("Bash", &["command"], false, false),
        ("Edit", &["new_string", "old_string"], false, false),
        ("NotebookEdit", &["new_source"], false, false),
        ("PowerShell", &["command"], false, false),
        ("SendMessage", &["message"], false, false),
        ("Shell", &["command"], false, false),
        ("SubagentHandback", &["message"], false, false),
        ("Task", &["prompt"], false, false),
        ("Write", &["content"], false, false),
        ("apply_patch", &["patchText"], true, true),
        ("bash", &["command"], false, false),
        (
            "edit",
            &["newString", "newText", "oldString", "oldText"],
            false,
            false,
        ),
        ("edit_file", &["Replacement", "Target"], false, false),
        ("exec", &[], true, false),
        ("execute", &["code"], false, false),
        ("patch", &["patchText"], false, false),
        ("powershell", &["command"], false, false),
        ("run_command", &["CommandLine"], false, false),
        ("shell", &["command"], true, false),
        ("subagent", &["prompt"], false, false),
        ("task", &["prompt"], false, false),
        ("write", &["content"], false, false),
        ("write_file", &["Content"], false, false),
    ];
    let mut names: Vec<_> = ClientId::ALL
        .iter()
        .filter_map(|client| table(*client))
        .flatten()
        .map(ToolSpec::name)
        .collect();
    names.sort_unstable();
    names.dedup();
    for client in ClientId::ALL {
        let own = table(*client).unwrap_or(&[]);
        let declared: Vec<_> = names
            .iter()
            .filter_map(|name| {
                let text = argument_text(own, Some(name), ValueBounds::Strict);
                let mut keys = text.keys().to_vec();
                keys.sort_unstable();
                (!keys.is_empty() || text.whole())
                    .then(|| (*name, keys, text.whole(), text.strict()))
            })
            .collect();
        let expected: Vec<_> = expected
            .iter()
            // An experimental client's rows are its own.
            .filter(|(name, ..)| match *name {
                "Shell" => *client == ClientId::Cursor,
                "edit_file" | "run_command" | "write_file" => *client == ClientId::Antigravity,
                _ => true,
            })
            .map(|(name, keys, whole, strict)| {
                (
                    *name,
                    keys.iter().map(|key| (*key).to_owned()).collect(),
                    *whole,
                    *strict,
                )
            })
            .collect();
        assert_eq!(declared, expected, "{}", client.as_str());
    }
}

/// What makes a harness's arguments invalid is its own row's to say: another
/// harness's strict key only names authored text. A hook journal honours every
/// row's, as its declaration above does.
#[test]
fn strictness_stays_with_the_row_that_declares_it() {
    for client in ClientId::ALL {
        let own = *client == ClientId::OpenCode;
        let declared = argument_text(
            table(*client).unwrap(),
            Some("apply_patch"),
            ValueBounds::Replace,
        );
        assert!(declared.keys().iter().any(|key| key == "patchText"));
        assert_eq!(declared.strict_keys().is_empty(), !own, "{client:?}");
        let convert = |arguments| JsonValue::try_from_source_tool_arguments(&declared, &arguments);
        assert!(convert(serde_json::json!({"input": ["*** Begin Patch"]})).is_ok());
        assert_eq!(
            convert(serde_json::json!({"patchText": ["*** Begin Patch"]})).is_err(),
            own,
            "{client:?}"
        );
    }
}

/// A strict read, as of a hook journal, fails such a call and keeps no part of its text.
#[test]
fn a_strict_read_keeps_no_ends_of_a_long_result() {
    let long = serde_json::Value::from("word \n".repeat(20_000));
    let read =
        |bounds| with_source_result(ToolObservation::new(), &long, ResultText::Direct, bounds);
    let error = read(ValueBounds::Strict).unwrap_err();
    assert!(error.bound_dimension().is_some());
    assert!(read(ValueBounds::Replace).unwrap().has_result_text());
}
