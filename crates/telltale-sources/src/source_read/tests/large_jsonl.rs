//! A source over the whole-read limit is read as far as possible.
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

fn read(text: &[u8], source_bytes: usize, units: usize, fails: bool) -> (String, LargeRead) {
    let mut first = None;
    for part in [1, 7, 1 << 20] {
        let mut seen = String::new();
        let bytes = Parts {
            bytes: text,
            part,
            fails,
        };
        let end = read_large_jsonl(bytes, source_bytes, units, |value| {
            seen += &value.map_or("- ".to_owned(), |value| format!("{} ", value["n"]));
            true
        });
        let (expected, _) = first.get_or_insert_with(|| (seen.clone(), end.cut));
        assert_eq!(&seen, expected, "{part}");
        if part == 1 << 20 {
            return (seen, end);
        }
    }
    unreachable!()
}

#[test]
fn each_line_gives_its_object_or_none() {
    let text = b"{\"n\":1}\n\n  \n{\n{\"n\":2}\r\n[]\n\xff\n{\"n\":3}";
    let (seen, end) = read(text, 1_000, 100, false);
    assert_eq!(seen, "1 - 2 - - 3 ");
    assert_eq!((end.bytes, end.cut), (text.len(), None));
}

/// The writer of a live source has mostly not finished its last line.
#[test]
fn a_last_line_that_is_still_written_is_left_for_later() {
    let last = "{\"n\":2,\"m\":-0.5e-7,\"text\":\"\u{e9}\\u00e9\",\"more\":[true,1.5e3]}";
    let text = format!("{{\"n\":1}}\n{last}");
    for end in 8..text.len() {
        let (seen, read) = read(&text.as_bytes()[..end], 1_000, 100, false);
        let cut = (end > 8).then_some(Cut::Unfinished);
        assert_eq!((seen.as_str(), read.cut), ("1 ", cut), "{end}");
    }
    assert_eq!(read(text.as_bytes(), 1_000, 100, false).0, "1 2 ");
    // More of a line does not make these ones, and a line feed ends the line.
    for text in ["{\"n\":1}\nx", "{\"n\":1}\n\0\0", "{\"n\":1}\n{\"n\":\n"] {
        assert_eq!(read(text.as_bytes(), 1_000, 100, false).0, "1 - ");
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
        let (found, end) = read(text, bytes, 100, false);
        assert_eq!((found.as_str(), end.cut), (seen, cut), "{bytes}");
        assert_eq!(end.bytes, bytes);
    }
    let (seen, end) = read(text, 1_000, 2, false);
    assert_eq!((seen.as_str(), end.cut), ("1 2 ", Some(Cut::Ceiling)));
    assert_eq!(read(text, 1_000, 3, false).1.cut, None);
    let (seen, end) = read(&text[..20], 1_000, 100, true);
    assert_eq!((seen.as_str(), end.cut), ("1 2 ", Some(Cut::Interrupted)));
}

#[test]
fn a_line_over_the_record_limit_is_passed_over() {
    let mut text = b"{\"n\":1}\n{\"n\":\"".to_vec();
    text.resize(text.len() + 2 * PRODUCTION_RECORD_BYTES, b'x');
    text.extend_from_slice(b"\"}\n{\"n\":2}\n");
    let mut seen = Vec::new();
    let end = read_large_jsonl(text.as_slice(), usize::MAX, 100, |value| {
        seen.push(value);
        true
    });
    assert_eq!(seen, [Some(json!({"n":1})), None, Some(json!({"n":2}))]);
    assert_eq!((end.bytes, end.cut), (text.len(), None));
}
