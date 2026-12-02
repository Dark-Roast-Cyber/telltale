//! Bounded decoding of compressed native payloads.
//!
//! [`decode_zstd`] decodes one zstd frame (RFC 8878) up to a caller-given
//! output limit with the pure-Rust `ruzstd` decoder. Memory stays bounded by
//! the limit, not only the output: a frame whose declared window or content
//! size exceeds the limit is refused after its header is read and before any
//! block is decoded, and the output is read through a reader that stops one
//! byte past the limit. The frame's content checksum, when present, is
//! verified. Hostile input yields an error, never a panic.

use std::fmt;
use std::io::Read;

use ruzstd::decoding::StreamingDecoder;
use ruzstd::decoding::errors::FrameDecoderError;

/// Why a zstd frame was not decoded. It names a class of failure only, never
/// frame content.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ZstdError {
    /// The frame declares a content size over the limit, or decodes to more
    /// bytes than the limit.
    OutputLimit,
    /// The frame declares a window over the limit (for a single-segment
    /// frame the window is its content size).
    WindowLimit,
    /// Not exactly one well-formed zstd frame: a bad magic number, a
    /// malformed header or block, missing bytes, a content size that does not
    /// match the decoded bytes, or bytes after the frame.
    Malformed,
    /// The content checksum does not match the decoded bytes.
    ChecksumMismatch,
    /// The frame names a dictionary, which this decoder has none of.
    DictionaryRequired,
}

impl fmt::Display for ZstdError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::OutputLimit => "zstd frame output exceeds the limit",
            Self::WindowLimit => "zstd frame window exceeds the limit",
            Self::Malformed => "malformed or truncated zstd frame",
            Self::ChecksumMismatch => "zstd frame checksum mismatch",
            Self::DictionaryRequired => "zstd frame requires a dictionary",
        })
    }
}

impl std::error::Error for ZstdError {}

/// Decodes `frame`, which must hold exactly one zstd frame, into at most
/// `limit` bytes.
pub fn decode_zstd(frame: &[u8], limit: usize) -> Result<Vec<u8>, ZstdError> {
    let limit_u64 = u64::try_from(limit).unwrap_or(u64::MAX);
    let mut input = frame;
    // Reads the header only; the window is checked before any allocation.
    let mut stream = StreamingDecoder::new_with_max_window_size(&mut input, limit_u64)
        .map_err(|error| classify(&error))?;
    let declared = stream.decoder.content_size();
    if declared > limit_u64 {
        return Err(ZstdError::OutputLimit);
    }
    let mut output = Vec::new();
    (&mut stream)
        .take(limit_u64.saturating_add(1))
        .read_to_end(&mut output)
        .map_err(|error| {
            error
                .get_ref()
                .and_then(|inner| inner.downcast_ref::<FrameDecoderError>())
                .map_or(ZstdError::Malformed, classify)
        })?;
    if output.len() > limit {
        return Err(ZstdError::OutputLimit);
    }
    // `content_size` is 0 both when declared 0 and when absent.
    if declared != 0 && u64::try_from(output.len()).ok() != Some(declared) {
        return Err(ZstdError::Malformed);
    }
    if let Some(expected) = stream.decoder.get_checksum_from_data()
        && stream.decoder.get_calculated_checksum() != Some(expected)
    {
        return Err(ZstdError::ChecksumMismatch);
    }
    drop(stream);
    if !input.is_empty() {
        return Err(ZstdError::Malformed);
    }
    Ok(output)
}

fn classify(error: &FrameDecoderError) -> ZstdError {
    use ruzstd::decoding::errors::FrameHeaderError;
    match error {
        FrameDecoderError::WindowSizeTooBig { .. }
        | FrameDecoderError::FrameHeaderError(FrameHeaderError::WindowTooBig { .. }) => {
            ZstdError::WindowLimit
        }
        FrameDecoderError::DictNotProvided { .. } => ZstdError::DictionaryRequired,
        _ => ZstdError::Malformed,
    }
}

#[cfg(test)]
pub(crate) mod test_frames;
#[cfg(test)]
mod tests;
