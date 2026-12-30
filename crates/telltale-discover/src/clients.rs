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
    /// A file at exactly this `/`-separated path inside each immediate child
    /// directory. Nothing else in a child is listed, and no link is followed.
    NestedPath(&'static str),
    /// Every file with `extension`, at any depth, below each directory whose
    /// path in the store is one of `directories`. Such a path is `/`-separated,
    /// and a `*` part stands for any one directory name. No other directory is
    /// listed than those on the way, and no link is followed.
    ExtensionBelow {
        directories: &'static [&'static str],
        extension: &'static str,
    },
    FileNameContains(&'static str),
    /// A file name that contains `contains`, except the files the harness keeps
    /// beside its sources in a form the source's reader does not read: names
    /// ending with `excluded_suffix`, and names in which one of the
    /// `excluded_hex32_after` markers is followed by a `.`-separated part of
    /// exactly 32 lowercase hexadecimal digits.
    FileNameContainsExcept {
        contains: &'static str,
        excluded_suffix: &'static str,
        excluded_hex32_after: &'static [&'static str],
    },
}

/// Whether `name` has one of `markers` and, after its last occurrence, a
/// `.`-separated part of exactly 32 lowercase hexadecimal digits.
pub(crate) fn has_hex32_after(name: &str, markers: &[&str]) -> bool {
    markers.iter().any(|marker| {
        name.rsplit_once(marker).is_some_and(|(_, rest)| {
            rest.split('.').any(|part| {
                part.len() == 32 && part.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            })
        })
    })
}

/// An environment variable the harness reads to move a source. Its value names
/// a directory, and the source's files lie under `<value>/<relative_path>`.
/// Only environment-resolved discovery (root `.`) reads it, in addition to the
/// default location; an explicit root never does. A value that is still
/// relative after home expansion is ignored: it resolves against the harness's
/// working directory, which discovery cannot know.
///
/// `APPDATA` and `LOCALAPPDATA` are no relocations but directories of Windows: a
/// source that names one has a place in it on Windows alone. Below an explicit
/// root, or unset, each is where Windows has it in a home directory.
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
