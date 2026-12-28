//! JSON as JavaScript writes it. Its strings are UTF-16, so one that was cut by
//! length can hold half of a pair, which is written as an escape that is no
//! character. `serde_json` refuses the whole text for it.

use serde::de::DeserializeOwned;

/// Decodes JSON. Where that fails, halves of pairs are replaced and it is decoded
/// once more.
pub(crate) fn decode<T: DeserializeOwned>(json: &[u8]) -> serde_json::Result<T> {
    serde_json::from_slice(json).or_else(|error| match without_halves(json) {
        Some(whole) => serde_json::from_slice(&whole),
        None => Err(error),
    })
}

/// The text with each escaped half of a pair replaced, or `None` if it has none or
/// is no UTF-8. A half becomes U+FFFD. In the name of a member, and in the value of
/// one that is named as an ID, it becomes a private character of its own instead,
/// so that no two of them become the same.
pub(crate) fn without_halves(json: &[u8]) -> Option<Vec<u8>> {
    let mut whole = None;
    // Whether the last member is one of IDs.
    let mut is_id = false;
    let mut at = 0;
    while let Some(quote) = json[at..].iter().position(|byte| *byte == b'"') {
        let start = at + quote + 1;
        let (end, halves) = string(json, start);
        at = json.len().min(end + 1);
        let mut after = json[at..].iter();
        let is_name = after.find(|byte| !byte.is_ascii_whitespace()) == Some(&b':');
        for (half, code) in halves {
            let code = if is_name || is_id {
                code - 0xd800 + 0xe000
            } else {
                0xfffd
            };
            // An escape is as long as another, so nothing moves.
            let whole = whole.get_or_insert_with(|| json.to_vec());
            whole[half + 2..half + 6].copy_from_slice(format!("{code:04x}").as_bytes());
        }
        if is_name {
            let name = json[start..end].to_ascii_lowercase();
            is_id = name.ends_with(b"id") || name.ends_with(b"ids");
        }
    }
    whole.filter(|_| std::str::from_utf8(json).is_ok())
}

/// The end of the string that starts at `at`, and where in it halves of pairs are
/// escaped, each with its code.
fn string(json: &[u8], mut at: usize) -> (usize, Vec<(usize, u16)>) {
    let mut halves = Vec::new();
    let escaped = |at: usize| {
        let digits = json.get(at..at + 6)?.strip_prefix(b"\\u")?;
        let digits = digits.iter().all(u8::is_ascii_hexdigit).then_some(digits)?;
        u16::from_str_radix(std::str::from_utf8(digits).ok()?, 16).ok()
    };
    while let Some(byte) = json.get(at) {
        at += match (byte, escaped(at)) {
            (b'"', _) => break,
            (_, Some(0xd800..0xdc00)) if matches!(escaped(at + 6), Some(0xdc00..0xe000)) => 12,
            (_, Some(code @ 0xd800..0xe000)) => {
                halves.push((at, code));
                6
            }
            (b'\\', _) => 2,
            _ => 1,
        };
    }
    (at.min(json.len()), halves)
}
