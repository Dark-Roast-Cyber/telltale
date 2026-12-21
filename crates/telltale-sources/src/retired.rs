//! Harness storage formats Telltale recognizes but no longer reads.
//!
//! A retired format is not a source identity: it has no reader, no
//! registration and no session semantics. Each owning adapter declares its
//! format as one constant and recognizes it from metadata alone (a SQLite
//! schema name check, or a file name under an approved root); nothing else is
//! read. Callers report a recognized format as a coverage limitation, never as
//! a failed or a clean scanned source.

use telltale_schema::clients::ClientId;

/// One retired harness storage format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct RetiredSourceFormat {
    /// The harness that wrote it.
    pub client: ClientId,
    /// Stable, closed code, such as `opencode_message_part`.
    pub code: &'static str,
    /// Plain operator text that follows the client's display name. Content
    /// free and fixed; it never names a path.
    pub summary: &'static str,
}

/// Every retired format, in a stable order.
pub const RETIRED_SOURCE_FORMATS: &[RetiredSourceFormat] =
    &[crate::sources::opencode::RETIRED_MESSAGE_PART];

/// The retired format with this code.
pub fn retired_source_format(code: &str) -> Option<&'static RetiredSourceFormat> {
    RETIRED_SOURCE_FORMATS
        .iter()
        .find(|format| format.code == code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_unique_and_resolve() {
        for format in RETIRED_SOURCE_FORMATS {
            assert_eq!(retired_source_format(format.code), Some(format));
            assert!(
                format
                    .code
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b == b'_'),
                "{}",
                format.code
            );
        }
        let mut codes: Vec<_> = RETIRED_SOURCE_FORMATS.iter().map(|f| f.code).collect();
        codes.sort_unstable();
        codes.dedup();
        assert_eq!(codes.len(), RETIRED_SOURCE_FORMATS.len());
        assert_eq!(retired_source_format("opencode_sqlite"), None);
    }
}
