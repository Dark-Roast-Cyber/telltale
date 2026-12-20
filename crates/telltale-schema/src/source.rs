//! The discovered `Source` value shared by discovery, acquisition and events.

use std::path::PathBuf;

use crate::clients::{ClientId, SourceKind};

/// One discovered session source: its exact identity and path.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct Source {
    /// The client that owns the source.
    pub client: ClientId,
    /// The source's container format.
    pub kind: SourceKind,
    /// The source ID within the client.
    pub source_id: String,
    /// The source path. Local only; events carry its hash.
    pub path: PathBuf,
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct SourceInventoryChangeSummary {
    pub baseline: bool,
    pub added: u32,
    pub removed: u32,
    pub unchanged: u32,
    pub hash: String,
}
