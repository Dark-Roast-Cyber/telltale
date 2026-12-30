//! Payload reading that several adapters share, for harnesses whose hook
//! protocol follows the same conventions.

use serde::{Deserialize, Deserializer};
use serde_json::Value;

/// A field read as `Some` whenever its key is present, `null` included. With
/// `#[serde(default, deserialize_with = "payload::present")]`, only an absent
/// key is `None`, which plain `Option` cannot tell from `null`.
pub fn present<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(deserializer).map(Some)
}

/// Whether the bounded prefix of an unparseable payload holds `"key":
/// "event"`: the test for a pre-execution event on a harness that writes its
/// event key before the tool input.
pub fn names_event_as(bytes: &[u8], key: &str, event: &str) -> bool {
    let head = &bytes[..bytes.len().min(64 * 1024)];
    let text = String::from_utf8_lossy(head);
    let key = format!("\"{key}\"");
    let event = format!("\"{event}\"");
    text.match_indices(key.as_str()).any(|(at, _)| {
        let rest = text[at + key.len()..].trim_start();
        rest.strip_prefix(':')
            .map(str::trim_start)
            .is_some_and(|value| value.starts_with(event.as_str()))
    })
}

/// The members of the top-level object of `bytes`, which may be damaged or cut
/// short: each complete key, with its value when that is a complete string. Both
/// are the raw text between the quotes, escapes included. It ends at a string
/// that does not close.
pub fn top_level_members(bytes: &[u8]) -> impl Iterator<Item = (&[u8], Option<&[u8]>)> {
    // The quote closing the string opened at `open`.
    let close = move |open: usize| {
        let mut at = open + 1;
        while at < bytes.len() {
            match bytes[at] {
                b'\\' => at += 2,
                b'"' => return Some(at),
                _ => at += 1,
            }
        }
        None
    };
    let (mut depth, mut at) = (0usize, 0usize);
    std::iter::from_fn(move || {
        while at < bytes.len() {
            match bytes[at] {
                b'{' | b'[' => depth += 1,
                b'}' | b']' => depth = depth.saturating_sub(1),
                b'"' => {
                    let Some(end) = close(at) else {
                        at = bytes.len();
                        return None;
                    };
                    let key = &bytes[at + 1..end];
                    at = end + 1;
                    let value = bytes[at..]
                        .trim_ascii_start()
                        .strip_prefix(b":")
                        .map(<[u8]>::trim_ascii_start);
                    if depth == 1
                        && let Some(value) = value
                    {
                        let open = bytes.len() - value.len();
                        let text = (value.first() == Some(&b'"'))
                            .then(|| close(open))
                            .flatten()
                            .map(|end| &bytes[open + 1..end]);
                        return Some((key, text));
                    }
                    continue;
                }
                _ => {}
            }
            at += 1;
        }
        None
    })
}

/// Text a tool result contributed, in the shape Telltale's `tool_result`
/// target reads. Bash results join stdout and stderr; Read results use the
/// file content; anything else is compact JSON.
pub fn tool_response_text(response: &Value) -> String {
    match response {
        Value::String(text) => text.clone(),
        Value::Object(map) => {
            if map.contains_key("stdout") || map.contains_key("stderr") {
                let stdout = map.get("stdout").and_then(Value::as_str).unwrap_or("");
                let stderr = map.get("stderr").and_then(Value::as_str).unwrap_or("");
                return match (stdout.is_empty(), stderr.is_empty()) {
                    (_, true) => stdout.to_owned(),
                    (true, false) => stderr.to_owned(),
                    (false, false) => format!("{stdout}\n{stderr}"),
                };
            }
            if let Some(content) = map
                .get("file")
                .and_then(|file| file.get("content"))
                .and_then(Value::as_str)
            {
                return content.to_owned();
            }
            if let Some(Value::Array(parts)) = map.get("content") {
                let text: Vec<&str> = parts
                    .iter()
                    .filter_map(|part| part.get("text").and_then(Value::as_str))
                    .collect();
                if !text.is_empty() {
                    return text.join("\n");
                }
            }
            response.to_string()
        }
        other => other.to_string(),
    }
}
