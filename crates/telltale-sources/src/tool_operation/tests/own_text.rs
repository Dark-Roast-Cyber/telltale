//! What is kept of a call whose arguments do not all fit.

use super::*;

/// The argument text a tool is declared with stays, as its operand does, before
/// text under keys the tool does not read.
#[test]
fn no_other_argument_takes_the_room_of_a_tools_own_text() {
    let mut evicted = Vec::new();
    let mut checked = 0;
    for (client, table) in tables() {
        for spec in table {
            let own = |key: &str| {
                let lists = [spec.commands, spec.text, spec.session_text, spec.authored];
                lists.concat().contains(&key)
            };
            for key in spec.text.iter().chain(spec.session_text) {
                // A replaced text gives way to the one that replaces it.
                let replaced = |key: &str| key.starts_with("old");
                if replaced(key) {
                    continue;
                }
                let text = "own text ".repeat(6_200);
                let mut source = serde_json::json!({*key: text});
                for decoy in ["command", "cmd", "commandLine"] {
                    if !own(decoy) {
                        source[decoy] = serde_json::json!("d".repeat(4_000));
                    }
                }
                for operand in [spec.written, spec.read, spec.urls].concat() {
                    source[operand] = serde_json::json!("/a");
                }
                for old in spec.text.iter().chain(spec.session_text) {
                    if replaced(old) {
                        source[*old] = serde_json::json!("r".repeat(56_000));
                    }
                }
                let declared = argument_text(table, Some(spec.name), ValueBounds::Replace);
                let (kept, entries) =
                    JsonValue::try_from_source_tool_arguments_bounded(&declared, &source).unwrap();
                let body = ToolObservation::new()
                    .with_argument_text(declared)
                    .with_arguments(kept)
                    .with_bounded_values(entries)
                    .with_operands_of(&source);
                checked += 1;
                let holds = match body.arguments_or_operands() {
                    Some(JsonValue::Object(members)) => {
                        members.get(*key) == Some(&JsonValue::string(&text))
                    }
                    _ => false,
                };
                if !holds {
                    evicted.push(format!("{} {} {key}", client.as_str(), spec.name));
                }
            }
        }
    }
    assert!(checked > 40, "{checked}");
    assert!(evicted.is_empty(), "{evicted:#?}");
}

#[test]
fn antigravity_declares_its_authored_text_arguments() {
    let expected: &[TextRow] = &[
        ("run_command", &["CommandLine"], false, false),
        ("write_file", &["Content"], false, false),
        ("edit_file", &["Replacement", "Target"], false, false),
        ("manage_task", &["Input"], false, false),
        ("schedule", &["Prompt"], false, false),
        ("invoke_subagent", &["Prompt"], false, false),
        (
            "define_subagent",
            &["SystemPrompt", "system_prompt"],
            false,
            false,
        ),
        ("swarm", &["brief"], false, false),
        ("run_workflow", &["Script"], false, false),
        ("send_message", &["Message"], false, false),
        ("generate_image", &["Prompt"], false, false),
        ("write_to_file", &["CodeContent"], false, false),
        (
            "replace_file_content",
            &["ReplacementContent", "TargetContent"],
            false,
            false,
        ),
    ];
    assert_eq!(text_rows(antigravity::tools::TOOLS), expected);
}

#[test]
fn claude_declares_its_authored_text_arguments() {
    let expected: &[TextRow] = &[
        ("Bash", &["command"], false, false),
        ("PowerShell", &["command"], false, false),
        ("Monitor", &["command"], false, false),
        ("Write", &["content"], false, false),
        ("Edit", &["old_string", "new_string"], false, false),
        ("NotebookEdit", &["new_source"], false, false),
        ("Task", &["prompt"], false, false),
        ("Agent", &["prompt"], false, false),
        ("SendMessage", &["message"], false, false),
        ("SubagentHandback", &["message"], false, false),
    ];
    assert_eq!(text_rows(claude::tools::TOOLS), expected);
}
