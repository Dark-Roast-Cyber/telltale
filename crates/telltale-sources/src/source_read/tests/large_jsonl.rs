//! What a read passes on of each line, whatever the source's size, and how a
//! source over the whole-read limit is read as far as possible.
use super::super::*;
use serde_json::json;

/// Gives its bytes in parts of a size, and then an end or a failure.
struct Parts<'a> {
    bytes: &'a [u8],
    part: usize,
    fails: bool,
}

impl Read for Parts<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if self.bytes.is_empty() && self.fails {
            return Err(std::io::Error::other("synthetic"));
        }
        let read = self.part.min(self.bytes.len()).min(buffer.len());
        buffer[..read].copy_from_slice(&self.bytes[..read]);
        self.bytes = &self.bytes[read..];
        Ok(read)
    }
}

/// Reads `text` in parts of several sizes, as a large source and, where that
/// reads to the end, as one read whole. What is seen is the same each time.
fn read(text: &[u8], bytes: usize, units: fn(usize) -> usize, fails: bool) -> (String, JsonlRead) {
    let seen_of = |part, in_part| {
        let mut seen = String::new();
        let reader = Parts {
            bytes: text,
            part,
            fails,
        };
        let bounds = ReadBounds {
            bytes,
            units,
            in_part,
        };
        let end = read_jsonl(reader, bounds, false, |value| {
            seen += &value.map_or("- ".to_owned(), |value| format!("{} ", value["n"]));
            true
        });
        end.map(|end| (seen, end))
    };
    let (seen, end) = seen_of(1, true).unwrap();
    for part in [1, 7, 1 << 20] {
        let (also, other) = seen_of(part, true).unwrap();
        assert_eq!((&also, other.cut), (&seen, end.cut), "{part}");
        match seen_of(part, false) {
            Ok((whole, read)) => {
                assert_eq!((whole, read.bytes), (seen.clone(), text.len()), "{part}");
                assert_eq!((read.cut, end.cut), (None, None), "{part}");
            }
            Err(error) => {
                let limit = matches!(
                    error,
                    SourceReadError::Bounded(BoundedReadError::LimitExceeded)
                );
                let cut = if limit {
                    Cut::Ceiling
                } else {
                    Cut::Interrupted
                };
                assert_eq!(end.cut, Some(cut), "{part}");
            }
        }
    }
    (seen, end)
}

#[test]
fn each_line_gives_its_value_or_none() {
    let text = b"{\"n\":1}\n\n  \n{\n{\"n\":2}\r\n[]\n\xff\n{\"n\":3}";
    let (seen, end) = read(text, 1_000, |_| 100, false);
    assert_eq!(seen, "1 - 2 null - 3 ");
    assert_eq!((end.bytes, end.cut), (text.len(), None));
}

/// The writer of a live source has mostly not finished its last line.
#[test]
fn a_last_line_that_is_still_written_is_left_for_later() {
    let last = "{\"n\":2,\"m\":-0.5e-7,\"text\":\"\u{e9}\\u00e9\",\"more\":[true,1.5e3]}";
    let text = format!("{{\"n\":1}}\n{last}");
    for end in 8..text.len() {
        let (seen, read) = read(&text.as_bytes()[..end], 1_000, |_| 100, false);
        assert_eq!((seen.as_str(), read.cut), ("1 ", None), "{end}");
    }
    assert_eq!(read(text.as_bytes(), 1_000, |_| 100, false).0, "1 2 ");
    // More of a line does not make these ones, and a line feed ends the line.
    for text in ["{\"n\":1}\nx", "{\"n\":1}\n\0\0", "{\"n\":1}\n{\"n\":\n"] {
        assert_eq!(read(text.as_bytes(), 1_000, |_| 100, false).0, "1 - ");
    }
}

#[test]
fn a_read_ends_at_a_whole_line() {
    let text = b"{\"n\":1}\n{\"n\":2}\n{\"n\":3}\n";
    // One byte short of the third line, and exactly all of it.
    for (bytes, seen, cut) in [
        (text.len() - 1, "1 2 ", Some(Cut::Ceiling)),
        (17, "1 2 ", Some(Cut::Ceiling)),
        (text.len(), "1 2 3 ", None),
    ] {
        let (found, end) = read(text, bytes, |_| 100, false);
        assert_eq!((found.as_str(), end.cut), (seen, cut), "{bytes}");
        assert_eq!(end.bytes, bytes);
    }
    let (seen, end) = read(text, 1_000, |_| 2, false);
    assert_eq!((seen.as_str(), end.cut), ("1 2 ", Some(Cut::Ceiling)));
    assert_eq!(read(text, 1_000, |_| 3, false).1.cut, None);
    let (seen, end) = read(&text[..20], 1_000, |_| 100, true);
    assert_eq!((seen.as_str(), end.cut), ("1 2 ", Some(Cut::Interrupted)));
}

/// At both sizes, also where the line is the last one and never ends. Where every
/// line has to decode, it fails the read.
#[test]
fn a_line_over_the_record_limit_is_passed_over() {
    let mut text = b"{\"n\":1}\n{\"n\":\"".to_vec();
    text.resize(text.len() + 2 * PRODUCTION_RECORD_BYTES, b'x');
    let unended = text.len();
    text.extend_from_slice(b"\"}\n{\"n\":2}\n");
    for in_part in [true, false] {
        let bounds = ReadBounds {
            in_part,
            ..ReadBounds::whole(usize::MAX)
        };
        for (text, last) in [(&text[..], Some(json!({"n":2}))), (&text[..unended], None)] {
            let mut seen = Vec::new();
            let end = read_jsonl(text, bounds, false, |value| {
                seen.push(value);
                true
            })
            .unwrap();
            let expected = [Some(json!({"n":1})), None, last];
            let lines = if text.len() == unended { 2 } else { 3 };
            assert_eq!(seen, expected[..lines]);
            assert_eq!((end.bytes, end.cut), (text.len(), None));
        }
        assert!(matches!(
            read_jsonl(&text[..], bounds, true, |_| true),
            Err(SourceReadError::Bounded(BoundedReadError::LimitExceeded))
        ));
    }
}
