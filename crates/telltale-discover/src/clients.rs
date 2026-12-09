//! Source-discovery descriptors. The caller owns the registry and its order;
//! these types describe locations, never parser selection or broad inventory.

use std::path::{Path, PathBuf};

use telltale_schema::clients::{ClientId, SourceKind};

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
#[non_exhaustive]
pub enum PathRoot {
    CodexHome,
    Home,
    DataHome,
    ProjectLocal,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
#[non_exhaustive]
pub enum SourcePattern {
    Extension(&'static str),
    ExactFile(&'static str),
    /// An exact file name directly inside each immediate child directory.
    NestedFile(&'static str),
    FileNameContains(&'static str),
    /// A file name that contains `contains` and does not end with
    /// `excluded_suffix`: files the harness keeps beside its sources in a
    /// container the source's reader does not read.
    FileNameContainsExcept {
        contains: &'static str,
        excluded_suffix: &'static str,
    },
}

/// An environment variable the harness reads to move a source. Its value names
/// a directory, and the source's files lie under `<value>/<relative_path>`.
/// Only environment-resolved discovery (root `.`) reads it, in addition to the
/// default location; an explicit root never does. A value that is still
/// relative after home expansion is ignored: it resolves against the harness's
/// working directory, which discovery cannot know.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct Relocation {
    pub variable: &'static str,
    pub relative_path: &'static str,
    /// The harness expands a leading `~`, `~/` or `~\` to the home directory.
    pub expands_home: bool,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct ClientSourceDef {
    pub id: &'static str,
    pub kind: SourceKind,
    pub root: PathRoot,
    pub relative_path: &'static str,
    pub fixture_relative_path: &'static str,
    pub pattern: SourcePattern,
    pub recursive: bool,
    pub project_relative_path: Option<&'static str>,
    /// Relocation variables, in the harness's order of precedence.
    pub relocations: &'static [Relocation],
}

impl ClientSourceDef {
    pub fn fixture_path(self, fixture_root: &Path) -> PathBuf {
        fixture_root.join(self.fixture_relative_path)
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct ClientDef {
    pub id: ClientId,
    pub display_name: &'static str,
    pub sources: &'static [ClientSourceDef],
}
