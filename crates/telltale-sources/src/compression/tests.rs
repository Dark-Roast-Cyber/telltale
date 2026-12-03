use super::test_frames::{
    MAGIC, WINDOW, block_header, bomb, compress, dictionary_frame, header, header_with_size,
    rle_blocks,
};
use super::{ZstdError, decode_zstd, decode_zstd_metered};

const KIB: usize = 1024;

fn entry(bytes: usize) -> Vec<u8> {
    let mut text = String::from(r#"{"type":"message","message":{"role":"toolResult","content":""#);
    while text.len() < bytes {
        text.push_str("synthetic tool output line\\n");
    }
    text.push_str(r#""}}"#);
    text.into_bytes()
}

#[test]
fn a_frame_within_the_limit_decodes_to_its_content() {
    let content = entry(4 * KIB);
    let frame = compress(&content);
    assert!(frame.len() < content.len());

    assert_eq!(decode_zstd(&frame, WINDOW), Ok(content));
}

#[test]
fn output_up_to_the_limit_decodes_and_one_byte_more_is_over_the_limit() {
    let mut frame = header(WINDOW);
    rle_blocks(&mut frame, 2, WINDOW);

    assert_eq!(
        decode_zstd(&frame, 2 * WINDOW).map(|out| out.len()),
        Ok(2 * WINDOW)
    );
    assert_eq!(
        decode_zstd(&frame, 2 * WINDOW - 1),
        Err(ZstdError::OutputLimit)
    );
}

#[test]
fn a_high_ratio_frame_stops_at_the_limit() {
    let frame = bomb();
    assert!(frame.len() < 17 * KIB);

    assert_eq!(
        decode_zstd(&frame, 8 * 1024 * KIB),
        Err(ZstdError::OutputLimit)
    );
}

#[test]
fn a_declared_content_size_over_the_limit_is_refused_before_any_block() {
    // No block follows the header: reading one would report a malformed frame.
    let frame = header_with_size(WINDOW, 2 * 128 * 1024 + 1);

    assert_eq!(decode_zstd(&frame, 2 * WINDOW), Err(ZstdError::OutputLimit));
}

#[test]
fn a_declared_window_over_the_limit_is_refused_before_any_block() {
    let frame = header(1024 * KIB);

    assert_eq!(
        decode_zstd(&frame, 1024 * KIB - 1),
        Err(ZstdError::WindowLimit)
    );
    // Within the limit the same header is read and the missing block found.
    assert_eq!(decode_zstd(&frame, 1024 * KIB), Err(ZstdError::Malformed));
}

#[test]
fn a_single_segment_window_is_its_declared_content_size() {
    // Single segment with a 4-byte content size and no window descriptor.
    let mut frame = MAGIC.to_vec();
    frame.push(0xA0);
    frame.extend(u32::try_from(3 * WINDOW).expect("size").to_le_bytes());

    assert_eq!(decode_zstd(&frame, 2 * WINDOW), Err(ZstdError::WindowLimit));
}

#[test]
fn a_content_checksum_that_does_not_match_is_refused() {
    let mut frame = compress(&entry(2 * KIB));
    let last = frame.len() - 1;
    frame[last] ^= 0x01;

    assert_eq!(
        decode_zstd(&frame, WINDOW),
        Err(ZstdError::ChecksumMismatch)
    );
}

#[test]
fn every_truncation_of_a_frame_is_malformed() {
    let frame = compress(&entry(2 * KIB));
    for end in 0..frame.len() {
        assert_eq!(
            decode_zstd(&frame[..end], WINDOW),
            Err(ZstdError::Malformed),
            "{end}"
        );
    }
}

#[test]
fn corrupt_frames_are_malformed() {
    let valid = compress(&entry(2 * KIB));

    let mut bad_magic = valid.clone();
    bad_magic[0] ^= 0xFF;
    let mut reserved_block = header(WINDOW);
    reserved_block.extend(block_header(3, 1, true));
    reserved_block.push(0);
    let mut trailing = valid.clone();
    trailing.push(0);
    let mut short_content = header_with_size(WINDOW, 2);
    short_content.extend(block_header(0, 1, true));
    short_content.push(b'a');

    for (name, frame) in [
        ("bad magic", bad_magic),
        ("reserved block type", reserved_block),
        ("bytes after the frame", trailing),
        ("content size mismatch", short_content),
        ("two frames", [valid.clone(), valid].concat()),
    ] {
        assert_eq!(
            decode_zstd(&frame, WINDOW),
            Err(ZstdError::Malformed),
            "{name}"
        );
    }
}

#[test]
fn a_frame_that_names_a_dictionary_is_not_decoded() {
    assert_eq!(
        decode_zstd(&dictionary_frame(7), WINDOW),
        Err(ZstdError::DictionaryRequired)
    );
}

#[test]
fn mutated_frames_return_bounded_results_without_panicking() {
    let frame = compress(&entry(2 * KIB));
    let limit = WINDOW;
    for index in 0..frame.len() {
        for mask in [0x01, 0x10, 0x80, 0xFF] {
            let mut mutated = frame.clone();
            mutated[index] ^= mask;
            if let Ok(output) = decode_zstd(&mutated, limit) {
                assert!(output.len() <= limit, "byte {index} mask {mask:#x}");
            }
        }
    }
}

#[test]
fn a_declared_content_size_of_zero_admits_no_output() {
    let mut frame = header_with_size(WINDOW, 0);
    frame.extend(block_header(0, 1, true));
    frame.push(b'a');

    assert_eq!(decode_zstd(&frame, WINDOW), Err(ZstdError::Malformed));
}

#[test]
fn a_checksummed_frame_of_exactly_the_limit_decodes_and_its_checksum_is_checked() {
    // Over the encoder's 128 KiB window, so the limit admits the window.
    let content = entry(130 * KIB);
    let frame = compress(&content);
    let limit = content.len();

    assert_eq!(decode_zstd(&frame, limit), Ok(content));
    let mut corrupt = frame;
    let last = corrupt.len() - 1;
    corrupt[last] ^= 0x01;
    assert_eq!(
        decode_zstd(&corrupt, limit),
        Err(ZstdError::ChecksumMismatch)
    );
}

#[test]
fn metered_decodes_report_the_bytes_produced_on_failure() {
    let limit = 8 * 1024 * KIB;
    assert_eq!(
        decode_zstd_metered(&bomb(), limit),
        (Err(ZstdError::OutputLimit), limit + 1)
    );
    assert_eq!(
        decode_zstd_metered(&header(1024 * KIB), 1024 * KIB - 1),
        (Err(ZstdError::WindowLimit), 0)
    );
    let mut corrupt = compress(&entry(2 * KIB));
    let last = corrupt.len() - 1;
    corrupt[last] ^= 0x01;
    let (decoded, produced) = decode_zstd_metered(&corrupt, WINDOW);
    assert_eq!(decoded, Err(ZstdError::ChecksumMismatch));
    assert!(produced >= 2 * KIB, "{produced}");
}
