//! The values of a source that was read to its end, held compactly so that
//! several passes can go over them without the source.
//!
//! Each value is encoded in place of the memory a parsed one takes: a tag and
//! a length before the bytes of a string, its members after an array or an
//! object. No value takes more than it does parsed, which JSON text does not
//! promise (escapes and spaces make a line longer than what it says), and
//! decoding gives back exactly the value that was parsed.

use serde_json::{Map, Number, Value};

const NULL: u8 = 0;
const FALSE: u8 = 1;
const TRUE: u8 = 2;
const UNSIGNED: u8 = 3;
/// A negative integer, as the number of steps below -1.
const NEGATIVE: u8 = 4;
const FLOAT: u8 = 5;
/// A number only its own digits give back (`serde_json` can keep them).
const DIGITS: u8 = 6;
const STRING: u8 = 7;
const ARRAY: u8 = 8;
const OBJECT: u8 = 9;

/// Values are kept in segments, which a last pass frees one after another.
const SEGMENT_BYTES: usize = 1024 * 1024;

#[derive(Default)]
pub(crate) struct HeldValues {
    segments: Vec<Vec<u8>>,
}

impl HeldValues {
    pub(crate) fn push(&mut self, value: &Value) {
        let full = |segment: &Vec<u8>| segment.len() >= SEGMENT_BYTES;
        if self.segments.last().is_none_or(full) {
            self.segments.push(Vec::new());
        }
        if let Some(open) = self.segments.last_mut() {
            encode(value, open);
            if full(open) {
                // It grew by doubling.
                open.shrink_to_fit();
            }
        }
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = Value> {
        self.segments.iter().flat_map(|segment| {
            let mut at = 0;
            std::iter::from_fn(move || next(segment, &mut at))
        })
    }

    /// The values of a last pass, which frees what is behind it.
    pub(crate) fn into_values(self) -> impl Iterator<Item = Value> {
        self.segments.into_iter().flat_map(|segment| {
            let mut at = 0;
            std::iter::from_fn(move || next(&segment, &mut at))
        })
    }
}

fn next(segment: &[u8], at: &mut usize) -> Option<Value> {
    (*at < segment.len()).then(|| decode(segment, at))
}

fn put_length(mut length: u64, out: &mut Vec<u8>) {
    while length >= 0x80 {
        out.push(length as u8 | 0x80);
        length >>= 7;
    }
    out.push(length as u8);
}

fn put_text(text: &str, out: &mut Vec<u8>) {
    put_length(text.len() as u64, out);
    out.extend_from_slice(text.as_bytes());
}

fn encode(value: &Value, out: &mut Vec<u8>) {
    match value {
        Value::Null => out.push(NULL),
        Value::Bool(false) => out.push(FALSE),
        Value::Bool(true) => out.push(TRUE),
        Value::Number(number) => encode_number(number, out),
        Value::String(text) => {
            out.push(STRING);
            put_text(text, out);
        }
        Value::Array(items) => {
            out.push(ARRAY);
            put_length(items.len() as u64, out);
            items.iter().for_each(|item| encode(item, out));
        }
        Value::Object(members) => {
            out.push(OBJECT);
            put_length(members.len() as u64, out);
            for (key, member) in members {
                put_text(key, out);
                encode(member, out);
            }
        }
    }
}

fn encode_number(number: &Number, out: &mut Vec<u8>) {
    if let Some(integer) = number.as_u64().filter(|n| Number::from(*n) == *number) {
        out.push(UNSIGNED);
        put_length(integer, out);
    } else if let Some(integer) = number.as_i64().filter(|n| Number::from(*n) == *number) {
        out.push(NEGATIVE);
        put_length(!integer as u64, out);
    } else if let Some(float) = number
        .as_f64()
        .filter(|n| Number::from_f64(*n).as_ref() == Some(number))
    {
        out.push(FLOAT);
        out.extend_from_slice(&float.to_bits().to_le_bytes());
    } else {
        out.push(DIGITS);
        put_text(&number.to_string(), out);
    }
}

/// Decodes what [`encode`] wrote, so every read is within the segment.
fn decode(from: &[u8], at: &mut usize) -> Value {
    let tag = from[*at];
    *at += 1;
    match tag {
        NULL => Value::Null,
        FALSE => Value::Bool(false),
        TRUE => Value::Bool(true),
        UNSIGNED => Value::from(length(from, at)),
        NEGATIVE => Value::from(!(length(from, at) as i64)),
        FLOAT => {
            let mut bits = [0; 8];
            bits.copy_from_slice(&from[*at..*at + 8]);
            *at += 8;
            Value::from(f64::from_bits(u64::from_le_bytes(bits)))
        }
        DIGITS => {
            serde_json::from_str::<Number>(&text(from, at)).map_or(Value::Null, Value::Number)
        }
        STRING => Value::String(text(from, at)),
        ARRAY => {
            let items = length(from, at);
            Value::Array((0..items).map(|_| decode(from, at)).collect())
        }
        _ => {
            let members = length(from, at);
            Value::Object(
                (0..members)
                    .map(|_| (text(from, at), decode(from, at)))
                    .collect::<Map<_, _>>(),
            )
        }
    }
}

fn length(from: &[u8], at: &mut usize) -> u64 {
    let mut length = 0;
    let mut shift = 0;
    loop {
        let byte = from[*at];
        *at += 1;
        length |= u64::from(byte & 0x7f) << shift;
        if byte < 0x80 {
            return length;
        }
        shift += 7;
    }
}

fn text(from: &[u8], at: &mut usize) -> String {
    let end = length(from, at) as usize + *at;
    // Encoded from text, so this never fails.
    let text = String::from_utf8(from[*at..end].to_vec()).unwrap_or_default();
    *at = end;
    text
}

#[cfg(test)]
mod tests;
