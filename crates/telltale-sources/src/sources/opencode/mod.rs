//! OpenCode source adapter: its source definitions and install signals.
//!
//! Only the OpenCode v2 `session_v2`/`session_message` store is read: `native`
//! opens and admits it, `session_message` interprets its rows, `session_part`
//! reads the assistant content newer releases store in rows of its own, and
//! `session_message_canonical` maps them to Canonical Observation v2. All are
//! crate-private and reached only through the acquisition router. An older
//! `message`/`part` store is recognized from its schema names alone as the
//! retired format [`RETIRED_MESSAGE_PART`] and never read; any other store
//! without the v2 tables fails as an unsupported schema. Shared reading
//! belongs in `source_read`, not here.
//! Discovery of the store files (data directory and channels, and `OPENCODE_DB`
//! for environment-resolved discovery only) follows
//! `telltale_discover::layout::opencode`.

use crate::clients::{ClientSourceDef, PathRoot, SourcePattern};
use crate::retired::RetiredSourceFormat;
use telltale_discover::layout::opencode as layout;
use telltale_schema::clients::{ClientId, NativeSource, SourceKind};

#[cfg(feature = "opencode-sqlite")]
pub(crate) mod bounds;
mod execute;
mod install;
#[cfg(feature = "opencode-sqlite")]
pub(crate) mod native;
pub(crate) mod resume;
#[cfg(feature = "opencode-sqlite")]
pub(crate) mod session_message;
#[cfg(feature = "opencode-sqlite")]
pub(crate) mod session_message_canonical;
#[cfg(feature = "opencode-sqlite")]
mod session_part;
pub(crate) mod tools;

#[cfg(all(test, feature = "opencode-sqlite"))]
mod tests;

pub(crate) use install::INSTALL;
pub(crate) use install::desktop_install_signals;

/// OpenCode's older `message`/`part` SQLite store, which OpenCode v2 replaced
/// with `session_v2`/`session_message`.
pub(crate) const RETIRED_MESSAGE_PART: RetiredSourceFormat = RetiredSourceFormat {
    client: ClientId::OpenCode,
    code: "opencode_message_part",
    summary: "unsupported message/part SQLite format; sessions not scanned",
};

pub(crate) const SOURCES: &[ClientSourceDef] = &[ClientSourceDef {
    id: NativeSource::OPENCODE_SQLITE.source_id(),
    kind: SourceKind::Sqlite,
    root: PathRoot::DataHome,
    relative_path: "opencode/opencode.db",
    fixture_relative_path: "opencode/opencode.db",
    pattern: SourcePattern::ExactFile(layout::STORE_FILES.default_file),
    recursive: false,
    project_relative_path: None,
    relocations: &[],
}];
