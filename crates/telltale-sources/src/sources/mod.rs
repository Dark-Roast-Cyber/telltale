//! Per-agent source modules and the static source registry.
//!
//! Each agent module owns its static source definitions, harness-specific
//! extraction, and install-inventory evidence. Sources with the same JSONL
//! envelope share the reader in `envelope`; those with a code-mode tool share the
//! reader of its scripts in `script`. SQLite adapters share snapshot
//! checks and bounded session lookup in `sqlite_session` but own their queries.
//! `registry` collects the fixed table that `crate::clients::supported_clients()`
//! wraps, and the opt-in table behind `experimental_clients()`.
//! `crate::acquisition` dispatches each registered identity explicitly.
//! `SourceKind` is container/reporting metadata, not a second routing key.
//!
//! Acquisition also knows one hook-journal identity per `ClientId`
//! (`ClientId::hook_journal_source_id`), whether or not the client has a source
//! here, and reads it only with the `hook-journal` feature; without it the
//! identity is an uncompiled capability. They are host-fed: not in the registry,
//! so never discovered, listed or catalogued, and not session sources.

pub(crate) mod antigravity;
pub(crate) mod claude;
pub(crate) mod claude_cowork;
pub(crate) mod codex;
pub(crate) mod copilot;
pub(crate) mod cursor;
pub(crate) mod envelope;
pub(crate) mod openclaw;
pub(crate) mod opencode;
pub(crate) mod pi;
pub(crate) mod qwen;
pub mod registry;
pub(crate) mod script;
#[cfg(feature = "opencode-sqlite")]
mod sqlite_session;

#[cfg(test)]
mod tests;

use telltale_schema::observation::{CorrelationId, CorrelationIds};

use crate::acquisition::CanonicalError;

/// A tool record's correlation from its optional source-reported call ID. A
/// missing ID yields no correlation; a present one must be a valid
/// source-reported ID.
pub(crate) fn tool_correlation(
    call_id: Option<&str>,
) -> Result<Option<CorrelationIds>, CanonicalError> {
    call_id
        .map(|id| Ok(CorrelationIds::new().with_call_id(CorrelationId::source_reported(id)?)))
        .transpose()
}
