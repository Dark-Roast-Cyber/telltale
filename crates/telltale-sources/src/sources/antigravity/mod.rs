//! Google Antigravity source adapter (experimental): its source definitions.
//!
//! The CLI and the desktop app each keep one directory per conversation,
//! `~/.gemini/<app data>/brain/<conversation id>/`, and write the same
//! transcript in it: `.system_generated/logs/transcript_full.jsonl`, one JSON
//! object per step. The `transcript.jsonl` beside it is the same steps with
//! long values cut, and `chunks/` holds copies of both, so neither is read.
//! Evidence: stores and scripted runs of CLI 1.5.26 and 1.5.30, and one
//! conversation of app 2.33.0 that holds shell calls only.
//!
//! **Session ID from the path.** No record names its conversation. The
//! directory is named by the harness with the ID that its hook payloads report
//! as `conversationId`, so the reader of these two sources, and no other, takes
//! the session from that one path component, and only where it has the form of a
//! UUID and everything below it is the path above. Otherwise the session is a
//! marker, a hash of the path, and each record is listed as `unusable_session_id`.
//! See `native::conversation_id`.
//!
//! **Observation IDs.** Every conversation numbers its steps from the start, so a
//! step is known by its conversation and its number together. A step whose number
//! cannot be used, or does not come after the ones before it, is known by its line.
//!
//! **Results have no call ID.** A result is known for its call only by its
//! step number; see `native` for when it is, and what is made of it.
//!
//! No environment variable moves the store (CLI 1.5.26). Two undocumented launch
//! flags do, and a store moved by them is not found.

use crate::clients::{ClientSourceDef, PathRoot, SourcePattern};
use telltale_schema::clients::{NativeSource, SourceKind};

pub(crate) mod canonical;
pub(crate) mod native;
pub(crate) mod tools;

/// The transcript, below a conversation's directory.
pub(crate) const TRANSCRIPT: &str = ".system_generated/logs/transcript_full.jsonl";

#[allow(dead_code)] // Not registered yet.
pub(crate) const SOURCES: &[ClientSourceDef] = &[
    source(
        NativeSource::ANTIGRAVITY_CLI_TRANSCRIPTS,
        ".gemini/antigravity-cli/brain",
        "antigravity/cli/brain",
    ),
    source(
        NativeSource::ANTIGRAVITY_APP_TRANSCRIPTS,
        ".gemini/antigravity/brain",
        "antigravity/app/brain",
    ),
];

const fn source(
    identity: NativeSource,
    relative_path: &'static str,
    fixture_relative_path: &'static str,
) -> ClientSourceDef {
    ClientSourceDef {
        id: identity.source_id(),
        kind: SourceKind::Jsonl,
        root: PathRoot::Home,
        relative_path,
        fixture_relative_path,
        pattern: SourcePattern::NestedPath(TRANSCRIPT),
        recursive: true,
        project_relative_path: None,
        relocations: &[],
    }
}

#[cfg(test)]
mod tests;
