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

/// What Codex 0.179 calls the content it adds itself (`content_item_kinds`).
/// A kind of any other name, such as `user.text`, `unknown`, a failed image
/// or audio conversion, or the output of a command the user ran, is not taken
/// as Codex's: it may be the user's.
const KINDS: &[&str] = &[
    "agent_message_board.notification",
    "agents_md.instructions",
    "apps.instructions",
    "compaction.auto_fallback_prompt",
    "compaction.prompt",
    "current_time.reminder",
    "current_time.unavailable",
    "environments.environment_context",
    "environments.instructions",
    "extension.internal_context",
    "generic.content_filter_guidance",
    "generic.developer_instructions",
    "generic.turn_aborted",
    "goal.internal_context",
    "hooks.additional_context",
    "managed_config.developer_instructions",
    "memories.instructions",
    "model.instructions",
    "model_switch.instructions",
    "multi_agent.inter_agent_completion_message",
    "multi_agent.inter_agent_message",
    "multi_agent.mode_instructions",
    "multi_agent.model_catalog",
    "multi_agent.model_catalog_change",
    "multi_agent.subagent_notification",
    "multi_agent.usage_hint",
    "permissions.approved_command_prefix_saved",
    "permissions.instructions",
    "persistent_mode.instructions",
    "persistent_mode.turn_budget",
    "plugins.instructions",
    "plugins.recommendations",
    "plugins.usage_instructions",
    "rollout_budget.remaining_tokens",
    "skills.catalog",
    "skills.selected_skill_instructions",
    "token_budget.context_window",
    "token_budget.context_window_guidance",
    "token_budget.remaining_tokens",
    "token_budget.reminder",
];

/// Whether Codex wrote the `message` response item `payload`, read in `role`.
/// Its own record of what each content part is decides where there is one;
/// otherwise only the text form is left to go by. Both are about
/// `payload.content`, so an item whose text is read from a nested `message`
/// has no label, and neither has one whose kinds do not fit its content.
pub(super) fn injected(payload: &Value, role: Option<&str>) -> Option<InjectedText> {
    if role != Some("user")
        || payload.get("role").and_then(Value::as_str) != Some("user")
        || payload.get("message").is_some()
    {
        return None;
    }
    let content = payload.get("content").and_then(Value::as_array)?;
    let kinds = payload
        .get("internal_chat_message_metadata_passthrough")
        .and_then(|metadata| metadata.get("content_item_kinds"))
        .filter(|kinds| !kinds.is_null() && kinds.as_array().is_none_or(|all| !all.is_empty()));
    if let Some(kinds) = kinds {
        let kinds = kinds.as_array()?;
        return (kinds.len() == content.len() && kinds.iter().all(is_codex_kind))
            .then_some(InjectedText::Marked);
    }
    holds_all_text(content, is_fragment).then_some(InjectedText::TextForm)
}

fn is_codex_kind(kind: &Value) -> bool {
    kind.as_str().is_some_and(|kind| KINDS.contains(&kind))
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
