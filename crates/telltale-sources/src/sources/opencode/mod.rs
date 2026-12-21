//! OpenCode source adapter: its source definitions and install signals.
//!
//! Only the OpenCode v2 `session_v2`/`session_message` store is read: `native`
//! opens and admits it, `session_message` interprets its rows and
//! `session_message_canonical` maps them to Canonical Observation v2. All are
//! crate-private and reached only through the acquisition router. An older
//! `message`/`part` store fails as an unsupported schema. Shared reading
//! belongs in `source_read`, not here.
//! Environment-resolved discovery of the store files (data directory,
//! channels, `OPENCODE_DB`) follows `telltale_discover::layout::opencode`.

use crate::clients::{ClientSourceDef, PathRoot, SourcePattern};
use telltale_discover::layout::opencode as layout;
use telltale_schema::clients::{NativeSource, SourceKind};

mod install;
#[cfg(feature = "opencode-sqlite")]
pub(crate) mod native;
pub(crate) mod resume;
#[cfg(feature = "opencode-sqlite")]
pub(crate) mod session_message;
#[cfg(feature = "opencode-sqlite")]
pub(crate) mod session_message_canonical;
pub(crate) mod tools;

#[cfg(all(test, feature = "opencode-sqlite"))]
mod tests;

pub(crate) use install::INSTALL;
pub(crate) use install::desktop_install_signals;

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
