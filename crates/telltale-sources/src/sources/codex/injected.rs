//! Which user-role messages Codex wrote itself: environment context, AGENTS.md
//! instructions, skill bodies and similar model context. A transcript labels
//! them; detection never reads the label.

use serde_json::Value;

use crate::acquisition::transcript::{InjectedText, holds_all_text, wrapped};

/// Start and end of the fragments Codex 0.166 recognizes as its own context
/// when a stored message has no content kinds
/// (`core/src/context/contextual_user_message.rs`), with the older
/// `<user_instructions>` form. `<user_shell_command>` is not one of them: it
/// is command output.
const FRAGMENTS: &[(&str, &str)] = &[
    ("# AGENTS.md instructions", "</INSTRUCTIONS>"),
    ("<user_instructions>", "</user_instructions>"),
    ("<environment_context>", "</environment_context>"),
    ("<skill>", "</skill>"),
    ("<turn_aborted>", "</turn_aborted>"),
    ("<subagent_notification>", "</subagent_notification>"),
    ("<goal_context>", "</goal_context>"),
    ("<recommended_plugins>", "</recommended_plugins>"),
    (
        "<agent_message_board_notification>",
        "</agent_message_board_notification>",
    ),
    (
        "<codex_internal_context source=\"",
        "</codex_internal_context>",
    ),
    ("<hook_prompt hook_run_id=\"", "</hook_prompt>"),
];

/// Whether Codex wrote the `message` response item `payload`. Its own record
/// of what each content part is decides where it covers every part; Codex
/// reads the kinds the same way to tell what the user authorized. Otherwise
/// only the text form is left to go by.
pub(super) fn injected(payload: &Value) -> Option<InjectedText> {
    if payload.get("role").and_then(Value::as_str) != Some("user") {
        return None;
    }
    let content = payload.get("content").and_then(Value::as_array)?;
    let kinds = payload
        .get("internal_chat_message_metadata_passthrough")
        .and_then(|metadata| metadata.get("content_item_kinds"))
        .and_then(Value::as_array)
        .filter(|kinds| !kinds.is_empty() && kinds.len() == content.len());
    if let Some(kinds) = kinds {
        return (!kinds.iter().any(may_be_authored)).then_some(InjectedText::Marked);
    }
    holds_all_text(content, is_fragment).then_some(InjectedText::TextForm)
}

/// Codex counts these kinds as the user's: its `user.` kinds, an unknown one,
/// and a failed conversion of an image or audio part the user sent.
fn may_be_authored(kind: &Value) -> bool {
    kind.as_str().is_none_or(|kind| {
        kind.starts_with("user.")
            || matches!(
                kind,
                "" | "unknown"
                    | "images.preparation_error"
                    | "images.unsupported"
                    | "audio.unsupported"
            )
    })
}

fn is_fragment(text: &str) -> bool {
    FRAGMENTS
        .iter()
        .any(|(start, end)| wrapped(text, start, end))
        || text
            .trim()
            .strip_prefix("<external_")
            .and_then(|rest| rest.split_once('>'))
            .is_some_and(|(key, rest)| rest.ends_with(&format!("</external_{key}>")))
}
