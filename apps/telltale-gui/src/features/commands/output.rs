//! A finished command's output, prepared off the UI thread for showing:
//! bounded, laid out by its shape, and with nothing in it that acts on the
//! text around it.

use std::ops::Range;
use std::sync::Arc;

use rune_kit::TreeModel;
use serde::de::IgnoredAny;

use crate::events::{inert, inert_line};

/// Most rows shown. The whole output can still be copied or saved.
const MAX_ROWS: usize = 100_000;
/// Longest row before it continues on the next one.
const MAX_ROW_BYTES: usize = 1_000;
/// Most JSON values offered as a tree.
const MAX_NODES: usize = 50_000;
const MAX_TREE_DEPTH: usize = 40;
const MAX_COLUMNS: usize = 12;

pub struct Shown {
    /// Exactly what the command printed.
    pub raw: Arc<str>,
    pub format: Format,
    pub text: Lines,
    pub errors: Lines,
    pub structure: Option<Structure>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Json,
    JsonLines,
    Table,
    Text,
}

impl Format {
    pub fn extension(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::JsonLines => "jsonl",
            Self::Table => "tsv",
            Self::Text => "txt",
        }
    }
}

pub enum Structure {
    Tree(Box<TreeModel<Node>>),
    Table(Table),
}

pub struct Node {
    pub label: String,
    /// How many values a list or object holds.
    pub count: Option<usize>,
}

pub struct Table {
    pub rows: Vec<Vec<String>>,
    /// The longest value of each column, in characters.
    pub widths: Vec<usize>,
}

/// Text cut into rows short enough to lay out one by one.
#[derive(Default)]
pub struct Lines {
    text: String,
    rows: Vec<Range<usize>>,
    pub cut: bool,
}

impl Lines {
    fn new(text: &str) -> Self {
        let mut lines = Self::default();
        for line in text.lines() {
            if !lines.push(line, 0) {
                break;
            }
        }
        lines
    }

    pub fn len(&self) -> usize {
        self.rows.len()
    }

    pub fn row(&self, at: usize) -> &str {
        self.rows
            .get(at)
            .map_or("", |range| &self.text[range.clone()])
    }

    /// Adds one line, indented; false once there is no room.
    fn push(&mut self, line: &str, indent: usize) -> bool {
        let mut start = self.text.len();
        self.text.extend(std::iter::repeat_n(' ', indent));
        for c in inert(line, usize::MAX).chars() {
            if self.text.len() - start >= MAX_ROW_BYTES {
                if !self.end_row(start) {
                    return false;
                }
                start = self.text.len();
            }
            self.text.push(c);
        }
        self.end_row(start)
    }

    fn end_row(&mut self, start: usize) -> bool {
        if self.rows.len() == MAX_ROWS {
            self.text.truncate(start);
            self.cut = true;
            return false;
        }
        self.rows.push(start..self.text.len());
        true
    }
}

impl Shown {
    pub fn new(stdout: String, stderr: &str) -> Self {
        let mut shown = Self {
            raw: Arc::from(stdout),
            format: Format::Text,
            text: Lines::default(),
            errors: Lines::new(stderr),
            structure: None,
        };
        if let Some(documents) = json_documents(&shown.raw) {
            shown.format = if documents.len() == 1 {
                Format::Json
            } else {
                Format::JsonLines
            };
            let values = JsonLine::read(&documents);
            for line in &values {
                if !shown.text.push(&line.text, line.depth.min(40) * 2) {
                    break;
                }
            }
            shown.structure = tree(&values).map(|tree| Structure::Tree(Box::new(tree)));
        } else {
            shown.text = Lines::new(&shown.raw);
            if let Some(table) = table(&shown.raw) {
                shown.format = Format::Table;
                shown.structure = Some(Structure::Table(table));
            }
        }
        shown
    }
}

/// The JSON objects and lists that make up all of `text`; `None` when it is
/// anything else.
fn json_documents(text: &str) -> Option<Vec<&str>> {
    let mut documents = Vec::new();
    let mut stream = serde_json::Deserializer::from_str(text).into_iter::<IgnoredAny>();
    let mut start = 0;
    while let Some(value) = stream.next() {
        value.ok()?;
        let document = text[start..stream.byte_offset()].trim();
        if !document.starts_with(['{', '[']) {
            return None;
        }
        documents.push(document);
        start = stream.byte_offset();
    }
    (!documents.is_empty()).then_some(documents)
}

/// One line of indented JSON. Keys, numbers and escapes stay as printed.
#[derive(Debug, PartialEq, Eq)]
struct JsonLine {
    depth: usize,
    text: String,
    kind: LineKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LineKind {
    Opens,
    Closes,
    Value,
}

impl JsonLine {
    /// The lines of valid `documents`, up to a little more than is shown.
    fn read(documents: &[&str]) -> Vec<Self> {
        let mut lines = Vec::new();
        for document in documents {
            read_document(document, &mut lines);
            if lines.len() > MAX_ROWS {
                break;
            }
        }
        lines
    }

    /// The key without its quotes, and the value without its comma.
    fn parts(&self) -> (Option<&str>, &str) {
        let line = self.text.strip_suffix(',').unwrap_or(&self.text);
        if self.depth == 0 || !line.starts_with('"') {
            return (None, line);
        }
        let end = string_end(line);
        match line[end..].strip_prefix(": ") {
            Some(value) => (Some(&line[1..end - 1]), value),
            None => (None, line),
        }
    }
}

fn read_document(document: &str, lines: &mut Vec<JsonLine>) {
    let (mut depth, mut line) = (0_usize, String::new());
    let mut rest = document;
    while let Some(c) = rest.chars().next() {
        if lines.len() > MAX_ROWS {
            return;
        }
        let mut end = |line: &mut String, depth, kind| {
            let text = std::mem::take(line);
            lines.push(JsonLine { depth, text, kind });
        };
        let mut taken = c.len_utf8();
        match c {
            '"' => {
                taken = string_end(rest);
                line.push_str(&rest[..taken]);
            }
            '{' | '[' => {
                line.push(c);
                let inside = rest[1..].trim_start();
                if inside.starts_with(['}', ']']) {
                    line.push_str(&inside[..1]);
                    taken = rest.len() - inside.len() + 1;
                } else {
                    end(&mut line, depth, LineKind::Opens);
                    depth += 1;
                }
            }
            '}' | ']' => {
                if !line.is_empty() {
                    end(&mut line, depth, LineKind::Value);
                }
                depth = depth.saturating_sub(1);
                line.push(c);
                // Its comma, if any, belongs on the same line.
                let after = rest[1..].trim_start();
                if after.starts_with(',') {
                    line.push(',');
                    taken = rest.len() - after.len() + 1;
                }
                end(&mut line, depth, LineKind::Closes);
            }
            ',' => {
                line.push(c);
                end(&mut line, depth, LineKind::Value);
            }
            ':' => line.push_str(": "),
            _ if c.is_ascii_whitespace() => {}
            _ => line.push(c),
        }
        rest = &rest[taken..];
    }
    if !line.is_empty() {
        lines.push(JsonLine {
            depth,
            text: line,
            kind: LineKind::Value,
        });
    }
}

/// The length of the JSON string that `text` starts with, quotes included.
fn string_end(text: &str) -> usize {
    let mut escaped = false;
    for (at, byte) in text.bytes().enumerate().skip(1) {
        match byte {
            _ if escaped => escaped = false,
            b'\\' => escaped = true,
            b'"' => return at + 1,
            _ => {}
        }
    }
    text.len()
}

/// The values as a tree, or `None` when there are too many to be useful.
fn tree(lines: &[JsonLine]) -> Option<TreeModel<Node>> {
    if lines.len() > MAX_NODES || lines.iter().any(|line| line.depth > MAX_TREE_DEPTH) {
        return None;
    }
    // A single object or list is not worth a row: show what is in it.
    let documents = lines.iter().filter(|line| line.depth == 0);
    let single = documents
        .filter(|line| line.kind != LineKind::Closes)
        .count()
        == 1;
    let lines = if single && lines.len() > 2 {
        &lines[1..lines.len() - 1]
    } else {
        lines
    };
    let mut model = TreeModel::<Node>::new().key("command-output-tree");
    // The open lists and objects, with how many values each has so far.
    let mut open: Vec<(String, usize)> = Vec::new();
    let mut top = 0;
    for (at, line) in lines.iter().enumerate() {
        if line.kind == LineKind::Closes {
            if let Some((id, count)) = open.pop()
                && let Some(node) = model.get_mut(&id)
            {
                node.count = Some(count);
            }
            continue;
        }
        let seen = match open.last_mut() {
            Some((_, count)) => count,
            None => &mut top,
        };
        *seen += 1;
        let number = *seen;
        let (key, value) = line.parts();
        let opens = line.kind == LineKind::Opens;
        let label = match (key, opens) {
            (Some(key), true) => key.to_owned(),
            (Some(key), false) => format!("{key}: {value}"),
            (None, true) => format!("{number}  {}", summary(line, &lines[at + 1..])),
            (None, false) => value.to_owned(),
        };
        let parent = open.last().map(|(id, _)| id.as_str());
        let id = at.to_string();
        let node = Node {
            label: inert_line(label.trim_end()),
            count: None,
        };
        model.insert(parent, id.clone(), node);
        if opens {
            open.push((id, 0));
        }
    }
    Some(model)
}

/// The first few short values of an object without a name of its own.
fn summary(object: &JsonLine, inside: &[JsonLine]) -> String {
    let members = inside
        .iter()
        .take_while(|line| line.depth > object.depth)
        .filter(|line| line.depth == object.depth + 1 && line.kind == LineKind::Value)
        .map(JsonLine::parts)
        .filter(|(_, value)| value.len() <= 32);
    let shown: Vec<String> = members
        .take(3)
        .map(|(key, value)| match key {
            Some(key) => format!("{key}: {value}"),
            None => value.to_owned(),
        })
        .collect();
    shown.join("  ")
}

/// Tab-separated rows of one width.
fn table(text: &str) -> Option<Table> {
    let mut rows = Vec::new();
    let mut widths = Vec::new();
    for line in text.lines().take(MAX_ROWS) {
        let row: Vec<String> = line.split('\t').map(inert_line).collect();
        if rows.is_empty() {
            widths = vec![0; row.len()];
        }
        if row.len() != widths.len() || !(2..=MAX_COLUMNS).contains(&row.len()) {
            return None;
        }
        for (width, value) in widths.iter_mut().zip(&row) {
            *width = value.chars().count().max(*width);
        }
        rows.push(row);
    }
    (!rows.is_empty()).then_some(Table { rows, widths })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rows(lines: &Lines) -> Vec<&str> {
        (0..lines.len()).map(|at| lines.row(at)).collect()
    }

    fn labels(shown: &Shown) -> Vec<String> {
        let Some(Structure::Tree(model)) = &shown.structure else {
            panic!("no tree")
        };
        let mut labels = Vec::new();
        let mut ids: Vec<&str> = model.children(None).collect();
        ids.reverse();
        while let Some(id) = ids.pop() {
            let node = model.get(id).unwrap();
            let depth = model.depth(id).unwrap() as usize;
            let count = node.count.map(|count| format!(" ({count})"));
            labels.push(format!(
                "{}{}{}",
                "  ".repeat(depth),
                node.label,
                count.unwrap_or_default()
            ));
            let children: Vec<&str> = model.children(Some(id)).collect();
            ids.extend(children.into_iter().rev());
        }
        labels
    }

    #[test]
    fn json_is_indented_without_changing_its_values() {
        let printed =
            r#"{"z":1.50,"a":[ {"k":"x: {,\" y"}, {} ],"big":123456789012345678901,"e":[]}"#;
        let shown = Shown::new(printed.into(), "");
        assert_eq!(shown.format, Format::Json);
        assert_eq!(
            rows(&shown.text),
            [
                "{",
                r#"  "z": 1.50,"#,
                r#"  "a": ["#,
                "    {",
                r#"      "k": "x: {,\" y""#,
                "    },",
                "    {}",
                "  ],",
                r#"  "big": 123456789012345678901,"#,
                r#"  "e": []"#,
                "}"
            ]
        );
        assert_eq!(
            labels(&shown),
            [
                "z: 1.50",
                "a (2)",
                r#"  1  k: "x: {,\" y" (1)"#,
                r#"    k: "x: {,\" y""#,
                "  {}",
                "big: 123456789012345678901",
                "e: []"
            ]
        );
        assert_eq!(&*shown.raw, printed);
    }

    #[test]
    fn json_lines_are_one_entry_each() {
        let shown = Shown::new("{\"id\":\"a\"}\n{\"id\":\"b\",\"n\":[1]}\n".into(), "");
        assert_eq!(shown.format, Format::JsonLines);
        assert_eq!(
            labels(&shown),
            [
                r#"1  id: "a" (1)"#,
                r#"  id: "a""#,
                r#"2  id: "b" (2)"#,
                r#"  id: "b""#,
                "  n (1)",
                "    1"
            ]
        );
    }

    #[test]
    fn text_that_only_starts_like_json_stays_text() {
        for text in ["{\"a\":1} and more", "[section]\nkey = 1", "42", "", "true"] {
            assert_eq!(Shown::new(text.into(), "").format, Format::Text, "{text}");
        }
    }

    #[test]
    fn tab_separated_rows_of_one_width_are_a_table() {
        let shown = Shown::new("a.rule\thigh\nb\tlow\n".into(), "");
        let Some(Structure::Table(table)) = &shown.structure else {
            panic!("no table")
        };
        assert_eq!((table.rows.len(), &table.widths[..]), (2, &[6, 4][..]));
        assert!(Shown::new("a\tb\nc\n".into(), "").structure.is_none());
    }

    #[test]
    fn characters_that_hide_or_reorder_text_are_spelled_out() {
        let shown = Shown::new("a\u{1b}[31m\u{202e}b\u{200b}\r\nc\rd".into(), "\u{7}");
        assert_eq!(
            rows(&shown.text),
            [r"a\u{1b}[31m\u{202e}b\u{200b}", r"c\u{d}d"]
        );
        assert_eq!(rows(&shown.errors), [r"\u{7}"]);
        let json = Shown::new("{\"k\u{202e}\":\"v\u{85}\"}".into(), "");
        assert_eq!(labels(&json), [r#"k\u{202e}: "v\u{85}""#]);
    }

    #[test]
    fn large_output_is_bounded_and_kept_whole_for_saving() {
        let long = "é".repeat(MAX_ROW_BYTES);
        let shown = Shown::new(long.clone(), "");
        assert_eq!(rows(&shown.text).concat(), long);
        assert!(rows(&shown.text).len() > 1);

        let many = "[1,\n".to_owned() + &"1,".repeat(MAX_ROWS + 10) + "1]";
        let shown = Shown::new(many.clone(), "");
        assert!(shown.text.cut && shown.text.len() == MAX_ROWS && shown.structure.is_none());
        assert_eq!(shown.raw.len(), many.len());
    }
}
