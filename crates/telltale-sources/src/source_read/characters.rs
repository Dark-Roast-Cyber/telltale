//! JSON as JavaScript writes it. Its strings are UTF-16, so one that was cut by
//! length can hold half of a pair, which is written as an escape that is no
//! character. `serde_json` refuses the whole text for it.

use std::ops::Range;

use serde::de::DeserializeOwned;

/// Decodes JSON. Where that fails, halves of pairs are replaced and it is decoded
/// once more. So is JSON that is valid and has an ID with a U+FFFD, which could be
/// that of a replaced one otherwise.
pub(crate) fn decode<T: DeserializeOwned>(json: &[u8]) -> serde_json::Result<T> {
    let read = serde_json::from_slice(json);
    match rewritten(json, read.is_err()) {
        Some(whole) => serde_json::from_slice(&whole),
        None => read,
    }
}

/// The text with each escaped half of a pair replaced by U+FFFD, or `None` if it has
/// none or is no UTF-8. Names of members, and the values of those that are named as
/// an ID, stay apart: there the code of the half stands between two U+FFFD, and that
/// of a U+FFFD that was there as well. An ID with one is unusable to every reader
/// (see [`Containment`](crate::acquisition::containment::Containment)).
pub(crate) fn without_halves(json: &[u8]) -> Option<Vec<u8>> {
    rewritten(json, true)
}

/// [`without_halves`], or, if `halves` are not looked for, the text with only its IDs
/// rewritten. `None` if there is nothing to rewrite.
fn rewritten(json: &[u8], halves: bool) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(json).ok()?;
    let has_mark = || {
        ["\u{fffd}", "\\uf", "\\uF"]
            .iter()
            .any(|mark| text.contains(mark))
    };
    if !halves && !has_mark() {
        return None;
    }
    let mut whole = Vec::with_capacity(json.len());
    let mut is_changed = false;
    // Whether the last member is one of IDs.
    let mut is_id = false;
    let mut at = 0;
    while let Some(quote) = json[at..].iter().position(|byte| *byte == b'"') {
        let start = at + quote + 1;
        let (end, unclear) = string(json, start);
        let mut after = json[json.len().min(end + 1)..].iter();
        let is_name = after.find(|byte| !byte.is_ascii_whitespace()) == Some(&b':');
        whole.extend_from_slice(&json[at..start]);
        let name = whole.len();
        at = start;
        for (place, code) in unclear {
            let is_half = code != REPLACEMENT;
            is_changed |= if halves { is_half } else { is_id && !is_name };
            whole.extend_from_slice(&json[at..place.start]);
            if is_id && !is_name || is_name && halves {
                whole.extend_from_slice(format!("\u{fffd}{code:04x}\u{fffd}").as_bytes());
            } else {
                whole.extend_from_slice("\u{fffd}".as_bytes());
            }
            at = place.end;
        }
        whole.extend_from_slice(&json[at..end]);
        at = end;
        if is_name {
            is_id = names_ids(&whole[name..]);
        }
        if at < json.len() {
            whole.push(b'"');
            at += 1;
        }
    }
    whole.extend_from_slice(&json[at..]);
    is_changed.then_some(whole)
}

/// Whether the member of this name, as it is written, holds IDs.
fn names_ids(name: &[u8]) -> bool {
    let mut name = name.to_owned();
    if name.contains(&b'\\') {
        let text = [b"\"", &name[..], b"\""].concat();
        let Ok(read) = serde_json::from_slice::<String>(&text) else {
            return false;
        };
        name = read.into_bytes();
    }
    name.make_ascii_lowercase();
    name.ends_with(b"id") || name.ends_with(b"ids")
}

const REPLACEMENT: u16 = 0xfffd;

/// The end of the string that starts at `at`, and where in it halves of pairs are
/// escaped or a U+FFFD stands, each with its code.
fn string(json: &[u8], mut at: usize) -> (usize, Vec<(Range<usize>, u16)>) {
    let mut unclear = Vec::new();
    let escaped = |at: usize| {
        let digits = json.get(at..at + 6)?.strip_prefix(b"\\u")?;
        let digits = digits.iter().all(u8::is_ascii_hexdigit).then_some(digits)?;
        u16::from_str_radix(std::str::from_utf8(digits).ok()?, 16).ok()
    };
    while let Some(byte) = json.get(at) {
        at += match (byte, escaped(at)) {
            (b'"', _) => break,
            (_, Some(0xd800..0xdc00)) if matches!(escaped(at + 6), Some(0xdc00..0xe000)) => 12,
            (_, Some(code @ (0xd800..0xe000 | REPLACEMENT))) => {
                unclear.push((at..at + 6, code));
                6
            }
            (0xef, _) if json[at..].starts_with("\u{fffd}".as_bytes()) => {
                unclear.push((at..at + 3, REPLACEMENT));
                3
            }
            (b'\\', _) => 2,
            _ => 1,
        };
    }
    (at.min(json.len()), unclear)
}
