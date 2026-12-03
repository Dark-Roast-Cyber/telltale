//! Synthetic zstd frames for tests.
//!
//! [`compress`] uses ruzstd's encoder, which writes a window, no content size
//! and a content checksum. The hand-built frames follow RFC 8878 section
//! 3.1.1: magic number, a frame header descriptor (bits 7-6 content size
//! flag, 5 single segment, 2 checksum, 1-0 dictionary id flag), a window
//! descriptor (window log = 10 + bits 7-3), optional dictionary id and
//! content size, then 3-byte little-endian block headers (bit 0 last, bits
//! 2-1 type: 0 raw, 1 RLE, 3 reserved; bits 23-3 size).

pub(crate) const MAGIC: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];
/// The window and RLE block size of the hand-built frames.
pub(crate) const WINDOW: usize = 128 * 1024;

pub(crate) fn compress(data: &[u8]) -> Vec<u8> {
    ruzstd::encoding::compress_to_vec(data, ruzstd::encoding::CompressionLevel::Fastest)
}

pub(crate) fn window_descriptor(window: usize) -> u8 {
    let log = window.trailing_zeros();
    assert!(window.is_power_of_two() && log >= 10, "window {window}");
    u8::try_from((log - 10) << 3).expect("window log")
}

/// A header with a window and no content size, checksum or dictionary.
pub(crate) fn header(window: usize) -> Vec<u8> {
    let mut frame = MAGIC.to_vec();
    frame.extend([0x00, window_descriptor(window)]);
    frame
}

/// A header that also declares a 4-byte content size.
pub(crate) fn header_with_size(window: usize, size: u32) -> Vec<u8> {
    let mut frame = MAGIC.to_vec();
    frame.extend([0x80, window_descriptor(window)]);
    frame.extend(size.to_le_bytes());
    frame
}

/// A header naming dictionary `id`, followed by one raw byte.
pub(crate) fn dictionary_frame(id: u8) -> Vec<u8> {
    let mut frame = MAGIC.to_vec();
    frame.extend([0x01, window_descriptor(WINDOW), id]);
    frame.extend(block_header(0, 1, true));
    frame.push(b'a');
    frame
}

pub(crate) fn block_header(block_type: u32, size: usize, last: bool) -> [u8; 3] {
    let size = u32::try_from(size).expect("block size");
    let value = u32::from(last) | block_type << 1 | size << 3;
    let bytes = value.to_le_bytes();
    [bytes[0], bytes[1], bytes[2]]
}

/// Appends `blocks` RLE blocks of `size` copies of `b'a'` each: four frame
/// bytes per block.
pub(crate) fn rle_blocks(frame: &mut Vec<u8>, blocks: usize, size: usize) {
    for index in 0..blocks {
        frame.extend(block_header(1, size, index + 1 == blocks));
        frame.push(b'a');
    }
}

/// About 16 KiB of frame that expands to 512 MiB.
pub(crate) fn bomb() -> Vec<u8> {
    let mut frame = header(WINDOW);
    rle_blocks(&mut frame, 4096, WINDOW);
    frame
}
