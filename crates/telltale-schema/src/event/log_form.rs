//! How `Debug` shows what must not stand in a log as it is: an ID by its hash, so that
//! two can be told apart. Every other field stays as the type has it. What is written
//! to the wire is not touched.

use std::fmt;

use serde::Serialize;
use serde_json::Value;

use super::evidence_hash;
use super::identifier::parse_canonical_opaque_identifier;

/// An ID of `kind` in `Debug` text: `[kind:<hash>]`. A marker stays the one that events
/// and records carry.
#[doc(hidden)]
pub fn id_for_logs(kind: &str, id: &str) -> String {
    if parse_canonical_opaque_identifier(id).is_some_and(|marker| marker.kind() == kind) {
        return id.to_owned();
    }
    let input = match kind {
        // As the marker of an ID that events do not show.
        "session" => format!("session-id:v1\0{id}"),
        _ => id.to_owned(),
    };
    format!("[{kind}:{}]", evidence_hash(&input))
}

/// [`id_for_logs`] of a session, which can be missing.
#[doc(hidden)]
pub fn session_for_logs(id: Option<&str>) -> Option<String> {
    id.map(|id| id_for_logs("session", id))
}

/// `Debug` with every field of a struct, of which some are shown in another form. It
/// does not compile while a field is missing, so a new one is thought about.
#[doc(hidden)]
#[macro_export]
macro_rules! debug_for_logs {
    ($name:ident { $($field:ident),* $(,)? } instead { $($id:ident: $shown:expr),* $(,)? }) => {
        impl ::std::fmt::Debug for $name {
            fn fmt(&self, formatter: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
                let $name { $($field,)* $($id,)* } = self;
                let mut shown = formatter.debug_struct(stringify!($name));
                $(shown.field(stringify!($field), $field);)*
                $(shown.field(stringify!($id), &$shown);)*
                shown.finish()
            }
        }
    };
}

/// Evidence text of a correlation, which names the sessions that take part.
pub(crate) fn evidence_for_logs(text: &str) -> String {
    const NAME: &str = "session_id=";
    let mut parts = text.split(NAME);
    let mut shown = parts.next().unwrap_or_default().to_owned();
    for part in parts {
        // The next name ends the ID, which can hold a semicolon itself.
        let end = part.find("; event_id=").unwrap_or(part.len());
        let (id, rest) = part.split_at(end);
        shown += NAME;
        shown += &id_for_logs("session", id);
        shown += rest;
    }
    shown
}

fn hide_ids(value: &mut Value) {
    match value {
        Value::Object(fields) => {
            let of_session = fields.get("risk_entity_type").and_then(Value::as_str);
            let of_session = of_session == Some("session");
            for (name, value) in fields {
                let is_id = name == "session_id" || (of_session && name == "risk_entity_value");
                match value {
                    Value::String(id) if is_id => *id = id_for_logs("session", id),
                    value => hide_ids(value),
                }
            }
        }
        Value::Array(values) => values.iter_mut().for_each(hide_ids),
        Value::String(text) => *text = evidence_for_logs(text),
        _ => {}
    }
}

/// `Debug` of a type as it is serialized.
pub(crate) fn fmt_serialized(
    formatter: &mut fmt::Formatter<'_>,
    name: &str,
    value: &impl Serialize,
) -> fmt::Result {
    match serde_json::to_value(value) {
        Ok(mut value) => {
            hide_ids(&mut value);
            write!(formatter, "{name}({value})")
        }
        Err(_) => write!(formatter, "{name}(invalid)"),
    }
}
