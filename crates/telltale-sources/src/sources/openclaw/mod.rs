//! OpenClaw source adapter: its source definitions and install signals.
//!
//! `openclaw.agents` reads older JSONL transcripts. Their lines are envelope
//! records: `sources::envelope` reads and maps them, and `native` declares
//! what OpenClaw does differently.
//! `openclaw.sqlite` reads the default agent store (v2026.8.1 and later),
//! whose rows are Pi session entries: `sqlite` reads them and Pi's mapping
//! projects them under the OpenClaw identity. All are crate-private and
//! reached only through the acquisition router. Shared reading belongs in
//! `source_read`, not here.

use crate::clients::{ClientSourceDef, PathRoot, Relocation, SourcePattern};
use telltale_schema::clients::{NativeSource, SourceKind};

mod install;
pub(crate) mod native;
#[cfg(feature = "opencode-sqlite")]
pub(crate) mod sqlite;
pub(crate) mod tools;

pub(crate) use install::INSTALL;

pub(crate) const SOURCES: &[ClientSourceDef] = &[
    ClientSourceDef {
        id: NativeSource::OPENCLAW_AGENTS.source_id(),
        kind: SourceKind::Jsonl,
        root: PathRoot::Home,
        relative_path: ".openclaw/agents",
        fixture_relative_path: "openclaw/agents",
        // `<sessionId>.jsonl.<reason>.<timestamp>[.<generation>].zst` archives
        // and `cold/*.jsonl.zst` hold agent-store rows, not this source's
        // records (src/config/sessions/archive-compression.ts#L22-L34 and
        // session-accessor.sqlite-archive-artifact.ts#L31-L72 at b8952d47).
        // A runtime without zstd writes the first kind as plain JSONL. Those
        // always carry the 32-digit transcript generation
        // (session-accessor.sqlite-archive.worker.ts#L334-L349), which the
        // transcripts that file-backed releases renamed to
        // `<sessionId>.jsonl.<reason>.<timestamp>` never had
        // (src/gateway/session-transcript-files.fs.ts#L357-L373 at v2026.7.1).
        pattern: SourcePattern::FileNameContainsExcept {
            contains: ".jsonl",
            excluded_suffix: ".zst",
            excluded_hex32_after: &[".jsonl.deleted.", ".jsonl.reset."],
        },
        recursive: true,
        project_relative_path: None,
        relocations: RELOCATIONS,
    },
    // agents/<agentId>/agent/openclaw-agent.sqlite (docs/concepts/session.md
    // and src/agents/agent-scope-config.ts#L585-L587 at b8952d47).
    ClientSourceDef {
        id: NativeSource::OPENCLAW_SQLITE.source_id(),
        kind: SourceKind::Sqlite,
        root: PathRoot::Home,
        relative_path: ".openclaw/agents",
        fixture_relative_path: "openclaw/agents",
        pattern: SourcePattern::ExactFile("openclaw-agent.sqlite"),
        recursive: true,
        project_relative_path: None,
        relocations: RELOCATIONS,
    },
];

/// openclaw/openclaw v2026.10.2 (b8952d47): the state directory is
/// OPENCLAW_STATE_DIR, else `<home>/.openclaw`, where OPENCLAW_HOME replaces the
/// OS home (src/config/state-dir.ts#L21-L44,
/// packages/normalization-core/src/home-dir.ts#L45-L62). Both expand `~`
/// (src/infra/home-dir.ts#L79-L102). Agent stores lie under `agents/`
/// (src/agents/agent-scope-config.ts#L585-L587). Named profiles
/// (`~/.openclaw-<profile>`) and a per-agent `agentDir` setting are not read.
const RELOCATIONS: &[Relocation] = &[
    Relocation {
        variable: "OPENCLAW_STATE_DIR",
        relative_path: "agents",
        expands_home: true,
    },
    Relocation {
        variable: "OPENCLAW_HOME",
        relative_path: ".openclaw/agents",
        expands_home: true,
    },
];

#[cfg(test)]
mod tests;
