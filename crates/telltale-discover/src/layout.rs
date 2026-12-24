//! Built-in adapter layouts: the I/O-free location policy a `ClientSourceDef`
//! cannot carry. Each adapter's data lives in its own module here, and its
//! source definitions in `telltale-sources` refer to the same data. Discovery
//! applies a layout to any registry that lists the descriptor it belongs to,
//! so a caller-supplied registry keeps the behavior of the built-in one.
//!
//! This module is shared with the adapters, not a supported interface, and is
//! hidden from the crate documentation.

use crate::clients::{ClientSourceDef, PathRoot};
use telltale_schema::clients::NativeSource;

/// A root an environment variable replaces. Environment-resolved discovery
/// (root `.`) uses `$<variable>` when it is set and not empty, as given (a
/// relative value stays relative to the working directory), else
/// `<home>/<home_relative>`. An explicit root always uses
/// `<root>/<home_relative>`.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct HomeReplacement {
    pub variable: &'static str,
    pub home_relative: &'static str,
}

/// Store files a harness keeps in one data directory. Environment-resolved
/// discovery (root `.`) applies all of it. An explicit root also searches the
/// default directory below it, for the default file and channel stores, and
/// reads no variable; fixtures match the source's own pattern. Its fixture layout is
/// also its real data-home layout, so a store-file source never identifies a
/// fixture root.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct StoreFiles {
    /// How messages name the store, such as "OpenCode database".
    pub label: &'static str,
    /// The data-home variable the harness reads on every platform (an empty
    /// value is unset), and the home-relative directory it otherwise uses.
    pub data_home_variable: &'static str,
    pub data_home_default: &'static str,
    /// The harness's directory under that data home.
    pub directory: &'static str,
    /// The default store, matched by its exact spelling.
    pub default_file: &'static str,
    /// Channel stores are `<prefix><channel><suffix>`, directly in the
    /// directory, where a channel is nonempty ASCII alphanumeric, `.`, `_` or
    /// `-`.
    pub channel_prefix: &'static str,
    pub channel_suffix: &'static str,
    /// Names one more exact file, absolute or relative to the directory. An
    /// empty value, or one of `override_unset_values`, names none.
    pub override_variable: &'static str,
    pub override_unset_values: &'static [&'static str],
}

/// Codex keeps its sources under one replaceable home.
pub mod codex {
    use super::{HomeReplacement, PathRoot};

    /// The root of every Codex source.
    pub const ROOT: PathRoot = PathRoot::CodexHome;

    /// How [`ROOT`] resolves.
    pub const HOME: HomeReplacement = HomeReplacement {
        variable: "CODEX_HOME",
        home_relative: ".codex",
    };
}

/// OpenCode keeps a default database and channel databases in its XDG data
/// directory, on every platform, and `OPENCODE_DB` names one more.
pub mod opencode {
    use super::{NativeSource, StoreFiles};

    pub const SOURCE: NativeSource = NativeSource::OPENCODE_SQLITE;

    pub const STORE_FILES: StoreFiles = StoreFiles {
        label: "OpenCode database",
        data_home_variable: "XDG_DATA_HOME",
        data_home_default: ".local/share",
        directory: "opencode",
        default_file: "opencode.db",
        channel_prefix: "opencode-",
        channel_suffix: ".db",
        override_variable: "OPENCODE_DB",
        override_unset_values: &[":memory:"],
    };
}

/// Root replacements, by the root each replaces.
pub(crate) const HOME_REPLACEMENTS: &[(PathRoot, &HomeReplacement)] =
    &[(codex::ROOT, &codex::HOME)];

/// The replacement a root resolves through, if any.
pub(crate) fn home_replacement(root: PathRoot) -> Option<&'static HomeReplacement> {
    HOME_REPLACEMENTS
        .iter()
        .find(|(replaced, _)| *replaced == root)
        .map(|(_, replacement)| *replacement)
}

/// Store-file layouts, by the native source that owns each. Watch's event
/// filter carries one override coordinate, so a second layout must extend it.
const STORE_LAYOUTS: &[(NativeSource, &StoreFiles)] = &[(opencode::SOURCE, &opencode::STORE_FILES)];

/// Whether exactly this `(client, source ID)` pair is a native source with a
/// store-file layout.
pub(crate) fn is_store_file_source(
    client: telltale_schema::clients::ClientId,
    source_id: &str,
) -> bool {
    STORE_LAYOUTS
        .iter()
        .any(|(source, _)| source.client() == client && source.source_id() == source_id)
}

/// The store-file layout of a source definition, selected by source ID alone,
/// as discovery always has, so a caller's bare registry keeps its behavior.
/// This selects discovery locations only: acquisition and detection still
/// accept a source only as its exact (client, source ID) pair.
pub(crate) fn store_files(source_def: &ClientSourceDef) -> Option<&'static StoreFiles> {
    STORE_LAYOUTS
        .iter()
        .find(|(source, _)| source.source_id() == source_def.id)
        .map(|(_, layout)| *layout)
}
