//! `ClientId`, `NativeSource` and `SourceKind`. A source's identity is the
//! exact `(ClientId, source_id)` pair; `NativeSource` lists the native pairs
//! and their adapter types. `SourceKind` is container metadata and never
//! selects how a source is parsed.

/// Declares `ClientId` from one list of variants and names, so `ALL`,
/// `as_str` and `from_name` cannot drift apart. Every other list of client
/// names (output allowlists, schema enums) is built from or tested against
/// `ClientId::ALL`.
macro_rules! client_ids {
    ($($variant:ident => $name:literal),+ $(,)?) => {
        /// An agent client Telltale can name: a supported one, or an experimental
        /// one that is read only on opt-in. Its name is the Event 3.0 `client` value.
        #[derive(Debug, Clone, Copy, Eq, PartialEq, Hash, Ord, PartialOrd)]
        #[non_exhaustive]
        pub enum ClientId {
            $(#[doc = concat!("The `", $name, "` client.")] $variant),+
        }

        impl ClientId {
            /// Every client, in declaration order.
            pub const ALL: &'static [ClientId] = &[$(Self::$variant),+];

            /// The client's name.
            pub fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $name),+
                }
            }

            /// The source ID of this client's hook journal: `<client name>.hooks`.
            /// See [`ClientId::HOOK_JOURNAL_ADAPTER_TYPE`].
            pub const fn hook_journal_source_id(self) -> &'static str {
                match self {
                    $(Self::$variant => concat!($name, ".hooks")),+
                }
            }
        }
    };
}

client_ids! {
    Codex => "codex",
    Claude => "claude",
    OpenClaw => "openclaw",
    Qwen => "qwen",
    OpenCode => "opencode",
    Copilot => "copilot",
    Pi => "pi",
    ClaudeCowork => "claude_cowork",
    Cursor => "cursor",
    Antigravity => "antigravity",
}

impl ClientId {
    /// The adapter type of every hook journal, whichever client's hooks wrote it.
    ///
    /// A hook journal is the file a host's hooks write for Telltale to scan
    /// (the journal encoding of `telltale-core`'s hooks). The pair
    /// `(client, client.hook_journal_source_id())` is that client's hook-journal
    /// identity, for every client: host-fed, never in a source registry, so
    /// never discovered or listed. Acquisition and detection accept it for its own
    /// client only (behind their `hook-journal` features), which makes exact
    /// `(ClientId, source_id)` ownership the check; the type says only what
    /// kind of source it is.
    pub const HOOK_JOURNAL_ADAPTER_TYPE: &'static str = "hook_journal";

    /// Whether `source_id` is this client's hook-journal source ID.
    pub fn owns_hook_journal(self, source_id: &str) -> bool {
        source_id == self.hook_journal_source_id()
    }

    /// The client named exactly `name` (case-sensitive, no aliases).
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|client| client.as_str() == name)
    }
}

/// A native session source: an exact `(ClientId, source_id)` pair and the
/// adapter type stamped on every observation mapped from it. [`Self::ALL`] is
/// the authoritative list; only this module constructs one. A client's hook
/// journal is not a native source (see [`ClientId::HOOK_JOURNAL_ADAPTER_TYPE`]).
#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash)]
pub struct NativeSource {
    client: ClientId,
    source_id: &'static str,
    adapter_type: &'static str,
}

impl NativeSource {
    pub const CODEX_SESSIONS: Self = Self::new(ClientId::Codex, "codex.sessions", "codex");
    pub const CODEX_ARCHIVED_SESSIONS: Self =
        Self::new(ClientId::Codex, "codex.archived_sessions", "codex");
    pub const CODEX_HEADLESS_SESSIONS: Self =
        Self::new(ClientId::Codex, "codex.headless_sessions", "codex");
    pub const CLAUDE_PROJECTS: Self = Self::new(ClientId::Claude, "claude.projects", "claude_code");
    pub const OPENCLAW_AGENTS: Self = Self::new(ClientId::OpenClaw, "openclaw.agents", "openclaw");
    pub const OPENCLAW_SQLITE: Self = Self::new(ClientId::OpenClaw, "openclaw.sqlite", "openclaw");
    pub const QWEN_PROJECTS: Self = Self::new(ClientId::Qwen, "qwen.projects", "qwen");
    pub const OPENCODE_SQLITE: Self = Self::new(ClientId::OpenCode, "opencode.sqlite", "opencode");
    /// The retired Copilot project-local process log. It is not in
    /// [`Self::ALL`]: no source reads it, [`Self::lookup`] does not return it,
    /// and evaluation rejects its identity. Kept for API stability; events
    /// that name it remain readable.
    pub const COPILOT_PROCESS_LOG: Self =
        Self::new(ClientId::Copilot, "copilot.process_log", "copilot");
    pub const COPILOT_SESSION_EVENTS: Self =
        Self::new(ClientId::Copilot, "copilot.session_events", "copilot");
    pub const PI_SESSIONS: Self = Self::new(ClientId::Pi, "pi.sessions", "pi");
    /// Experimental.
    pub const CLAUDE_COWORK_PROJECTS: Self = Self::new(
        ClientId::ClaudeCowork,
        "claude_cowork.projects",
        "claude_cowork",
    );
    /// Experimental.
    pub const CURSOR_AGENT_TRANSCRIPTS: Self =
        Self::new(ClientId::Cursor, "cursor.agent_transcripts", "cursor");
    /// Experimental.
    pub const ANTIGRAVITY_CLI_TRANSCRIPTS: Self = Self::new(
        ClientId::Antigravity,
        "antigravity.cli_transcripts",
        "antigravity",
    );
    /// Experimental.
    pub const ANTIGRAVITY_APP_TRANSCRIPTS: Self = Self::new(
        ClientId::Antigravity,
        "antigravity.app_transcripts",
        "antigravity",
    );

    /// Every native source: those of the supported clients in source-registry
    /// order, then those of the experimental clients in theirs.
    pub const ALL: &'static [Self] = &[
        Self::CODEX_SESSIONS,
        Self::CODEX_ARCHIVED_SESSIONS,
        Self::CODEX_HEADLESS_SESSIONS,
        Self::CLAUDE_PROJECTS,
        Self::OPENCLAW_AGENTS,
        Self::OPENCLAW_SQLITE,
        Self::QWEN_PROJECTS,
        Self::OPENCODE_SQLITE,
        Self::COPILOT_SESSION_EVENTS,
        Self::PI_SESSIONS,
        Self::CLAUDE_COWORK_PROJECTS,
        Self::CURSOR_AGENT_TRANSCRIPTS,
        Self::ANTIGRAVITY_CLI_TRANSCRIPTS,
        Self::ANTIGRAVITY_APP_TRANSCRIPTS,
    ];

    const fn new(client: ClientId, source_id: &'static str, adapter_type: &'static str) -> Self {
        Self {
            client,
            source_id,
            adapter_type,
        }
    }

    /// The native source with exactly this identity (case-sensitive, no
    /// aliases), if there is one.
    pub fn lookup(client: ClientId, source_id: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|source| source.client == client && source.source_id == source_id)
    }

    pub const fn client(self) -> ClientId {
        self.client
    }

    pub const fn source_id(self) -> &'static str {
        self.source_id
    }

    pub const fn adapter_type(self) -> &'static str {
        self.adapter_type
    }
}

/// A source's container format. Metadata only; it never selects a parser.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash, Ord, PartialOrd)]
#[non_exhaustive]
pub enum SourceKind {
    /// A JSON file.
    Json,
    /// A JSONL file.
    Jsonl,
    /// An archived JSONL file.
    ArchivedJsonl,
    /// A JSONL file from a headless run.
    HeadlessJsonl,
    /// A SQLite database.
    Sqlite,
    /// A Copilot process log: the kind of the retired `copilot.process_log`
    /// source, which is no longer read. Kept for API stability and for
    /// events that name it.
    CopilotProcessLog,
}

impl SourceKind {
    /// The kind's snake_case name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Jsonl => "jsonl",
            Self::ArchivedJsonl => "archived_jsonl",
            Self::HeadlessJsonl => "headless_jsonl",
            Self::Sqlite => "sqlite",
            Self::CopilotProcessLog => "copilot_process_log",
        }
    }
}

#[cfg(test)]
mod tests;
