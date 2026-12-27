//! Which strings of a text no shell can run.
//!
//! A text can be data, a command, or data in a command, and quotes alone do not tell
//! which: in `X='{"value":" ' nc host 4444 #"}` a shell runs what reads as the value of
//! an object. [`quiet`] therefore reads a text as a POSIX shell, PowerShell and
//! `cmd.exe` each do, and calls a string quiet only where all three have it in a
//! string or in a line they do not run. Each string and here document can be a
//! command of its own (`bash -c "…"`), so those around it are read the same way. What
//! is in a comment is never quiet, as the next line is not in it.
//!
//! The readers know what changes where a string starts: quotes, escapes, comments, here
//! documents and commands in a string. Where one meets what it does not follow, nothing
//! after that is quiet to it. Two things count as not run though a shell could run them:
//!
//! - in `cmd.exe`, which takes any line for a command, a line that starts as data does
//!   (`{`, `[`, `- `, `name:`), nor do those that a string of it reaches;
//! - in `cmd.exe`, which ends a string with its line, the lines after the first of one.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::ops::Range;

use super::TRUNCATED_SUFFIX;

/// Commands and options that run text they are given as commands.
const RUNNERS: [&str; 28] = [
    "eval",
    "sh",
    "bash",
    "zsh",
    "dash",
    "ash",
    "ksh",
    "fish",
    "csh",
    "tcsh",
    "source",
    ".",
    "ssh",
    "su",
    "xargs",
    "parallel",
    "watch",
    "trap",
    "at",
    "iex",
    "invoke-expression",
    "powershell",
    "pwsh",
    "cmd",
    "-c",
    "-command",
    "/c",
    "/k",
];
/// The most strings inside strings that are read.
const MAX_LEVELS: usize = 12;
/// How often the length of a text is read before no more of its strings are quiet.
const MAX_READINGS: usize = 32;

/// For each of `strings` of `text`, the ranges between their quotes in order, whether it
/// is quiet. `is_end` tells whether the text ends there and was not cut.
pub(super) fn quiet(text: &str, is_end: bool, strings: &[Range<usize>]) -> Vec<bool> {
    let mut reader = Reader {
        strings,
        quiet: vec![true; strings.len()],
        left: text.len().saturating_mul(MAX_READINGS),
        is_cut: !is_end || text.ends_with(TRUNCATED_SUFFIX),
        read: BTreeSet::new(),
    };
    let whole = Part {
        bytes: text.as_bytes(),
        places: Cow::Borrowed(&[]),
        start: 0,
    };
    reader.read(&whole, 0);
    reader.quiet
}

/// A text, or what a string of one holds.
struct Part<'a> {
    bytes: &'a [u8],
    /// Where each byte, and the end, was in the text; empty where that is `start` on.
    places: Cow<'a, [usize]>,
    start: usize,
}

impl Part<'_> {
    fn place(&self, at: usize) -> usize {
        let at = at.min(self.bytes.len());
        self.places.get(at).copied().unwrap_or(self.start + at)
    }
}

struct Reader<'a> {
    strings: &'a [Range<usize>],
    quiet: Vec<bool>,
    /// How many bytes can still be read.
    left: usize,
    /// Whether the text was cut, so that what is open at its end may have been closed.
    is_cut: bool,
    /// The parts read, with how often each was decoded.
    read: BTreeSet<(usize, usize, usize)>,
}

/// What a shell makes of a part.
#[derive(Default)]
struct Reading {
    /// What it does not run, by its place in the text, and whether a line break ended it.
    quiet: Vec<(Range<usize>, bool)>,
    /// From where on it runs nothing, as something there is not closed.
    dead: Option<usize>,
    /// From where on nothing is quiet, if the text is whole: a quote that starts a word
    /// and that nothing closes is as likely the text of another shell.
    lost: Option<usize>,
    /// The strings and here documents in the part, and whether to decode their escapes.
    inner: Vec<(Range<usize>, bool)>,
    pipeline: Pipeline,
}

/// The commands that a POSIX shell joins with pipes, as far as they are read.
#[derive(Default)]
struct Pipeline {
    /// Where its current word starts.
    word: usize,
    /// How much was quiet before it.
    quiet: usize,
    /// Whether one of its words runs text, and whether one before it did.
    runs_text: bool,
    ran_text: bool,
    /// Which of what is quiet a variable takes, by its place in the list, and the name
    /// of the variable.
    assigned: Vec<(usize, Vec<u8>)>,
}

impl Reading {
    fn is_quiet(&self, string: &Range<usize>) -> bool {
        if self.lost.is_some_and(|lost| lost <= string.start) {
            return false;
        }
        if self.dead.is_some_and(|dead| dead <= string.start) {
            return true;
        }
        let after = self
            .quiet
            .partition_point(|(quiet, _)| quiet.start <= string.start);
        let around = after.checked_sub(1).map(|at| &self.quiet[at]);
        around.is_some_and(|(quiet, by_break)| {
            string.end <= quiet.end || *by_break && string.start <= quiet.end
        })
    }

    /// Read a word that ends at `at`. The next starts after it.
    fn end_word(&mut self, bytes: &[u8], at: usize) {
        let at = at.min(bytes.len());
        let word = &bytes[self.pipeline.word.min(at)..at];
        self.pipeline.word = at + 1;
        // Longer ones are paths.
        let word = word
            .rsplit(|b| *b == b'/')
            .next()
            .filter(|_| word.len() > 2)
            .unwrap_or(word);
        if word.len() > 64 {
            return;
        }
        let plain = word.iter().filter(|b| !b"\"'\\$".contains(b));
        let plain: Vec<u8> = plain.map(u8::to_ascii_lowercase).collect();
        let plain = plain.strip_suffix(b".exe").unwrap_or(&plain);
        self.pipeline.runs_text |= RUNNERS.iter().any(|runner| runner.as_bytes() == plain);
    }

    /// End the pipeline: what a command that runs text is given is not quiet.
    fn end_pipeline(&mut self) {
        if std::mem::take(&mut self.pipeline.runs_text) {
            self.quiet.truncate(self.pipeline.quiet);
            self.pipeline.ran_text = true;
        }
        self.pipeline.quiet = self.quiet.len();
    }

    /// End the last pipeline, and leave out what a variable can take to a command that
    /// runs text.
    fn end(&mut self, bytes: &[u8]) {
        self.end_word(bytes, bytes.len());
        self.end_pipeline();
        if !self.pipeline.ran_text || self.pipeline.assigned.is_empty() {
            return;
        }
        let mut read = BTreeSet::new();
        for (at, _) in bytes.iter().enumerate().filter(|(_, byte)| **byte == b'$') {
            let rest = &bytes[at + 1..];
            read.insert(variable(rest.strip_prefix(b"{").unwrap_or(rest)));
        }
        for (at, name) in std::mem::take(&mut self.pipeline.assigned) {
            if read.contains(name.as_slice())
                && let Some((quiet, by_break)) = self.quiet.get_mut(at)
            {
                (quiet.end, *by_break) = (quiet.start, false);
            }
        }
    }

    fn add(&mut self, part: &Part, range: Range<usize>) {
        let word = part
            .bytes
            .get(self.pipeline.word..range.start)
            .unwrap_or(&[]);
        let name = variable(word);
        if !name.is_empty() && matches!(word[name.len()..], [b'=', ..] | [b'+', b'=', ..]) {
            let assigned = (self.quiet.len(), name.to_vec());
            self.pipeline.assigned.push(assigned);
        }
        let place = part.place(range.start)..part.place(range.end);
        self.quiet.push((place, false));
    }

    /// Add a command in backticks, which is read on its own: what is quiet in it is.
    /// Not where it has one of `escaped` behind a backslash, which is no part of it then.
    fn add_command(&mut self, part: &Part, range: Range<usize>, escaped: &[u8]) {
        let is_escape = |pair: &[u8]| pair[0] == b'\\' && escaped.contains(&pair[1]);
        if !part.bytes[range.clone()].windows(2).any(is_escape) {
            self.add_string(part, range, false);
        }
    }

    /// Add a string whose escapes are to be decoded or not.
    fn add_string(&mut self, part: &Part, range: Range<usize>, decoded: bool) {
        self.add(part, range.clone());
        self.inner.push((range, decoded));
    }
}

impl Reader<'_> {
    fn read(&mut self, part: &Part, level: usize) {
        let from = self
            .strings
            .partition_point(|string| string.start <= part.place(0));
        let to = self
            .strings
            .partition_point(|string| string.start <= part.place(usize::MAX));
        if from >= to || !self.quiet[from..to].contains(&true) {
            return;
        }
        let size = part.bytes.len();
        let is_new = self
            .read
            .insert((part.place(0), part.place(size), part.places.len()));
        if !is_new {
            return;
        }
        if level > MAX_LEVELS || size > self.left {
            self.quiet[from..to].fill(false);
            return;
        }
        self.left -= size;
        let mut inner = Vec::new();
        for read in [posix, power_shell, cmd] {
            let mut reading = read(part);
            if self.is_cut {
                (reading.dead, reading.lost) = (None, None);
            }
            for (string, quiet) in self.strings[from..to].iter().zip(&mut self.quiet[from..to]) {
                *quiet &= reading.is_quiet(string);
            }
            inner.append(&mut reading.inner);
        }
        inner.extend(data_strings(part).map(|string| (string, true)));
        for (range, decoded) in inner {
            let bytes = &part.bytes[range.clone()];
            if decoded && bytes.contains(&b'\\') {
                let (bytes, places) = decode(part, range);
                let part = Part {
                    bytes: &bytes,
                    places: Cow::Owned(places),
                    start: 0,
                };
                self.read(&part, level + 1);
            } else {
                let places = part.places.get(range.start..=range.end).unwrap_or(&[]);
                let part = Part {
                    bytes,
                    places: Cow::Borrowed(places),
                    start: part.start + range.start,
                };
                self.read(&part, level + 1);
            }
        }
    }
}

/// The text of a string of `part` without one level of escapes, and where each byte was.
fn decode(part: &Part, range: Range<usize>) -> (Vec<u8>, Vec<usize>) {
    let (mut bytes, mut places) = (Vec::new(), Vec::new());
    let mut at = range.start;
    while at < range.end {
        let byte = part.bytes[at];
        let escaped = part.bytes[..range.end].get(at + 1).copied();
        let (byte, size) = match (byte, escaped) {
            (b'\\', Some(b'n')) => (b'\n', 2),
            (b'\\', Some(b'r')) => (b'\r', 2),
            (b'\\', Some(b't')) => (b'\t', 2),
            (b'\\', Some(b'u')) => {
                let code = part.bytes[..range.end].get(at + 2..at + 6);
                let code = code.and_then(|code| std::str::from_utf8(code).ok());
                let code = code.and_then(|code| u8::from_str_radix(code, 16).ok());
                code.map_or((byte, 1), |code| (code, 6))
            }
            (b'\\', Some(sign @ (b'"' | b'\\' | b'/' | b'$' | b'`'))) => (sign, 2),
            _ => (byte, 1),
        };
        bytes.push(byte);
        places.push(part.place(at));
        at += size;
    }
    places.push(part.place(range.end));
    (bytes, places)
}

/// The strings of `part` as data has them: in double quotes, with escapes.
fn data_strings<'a>(part: &'a Part) -> impl Iterator<Item = Range<usize>> + 'a {
    let mut at = 0;
    std::iter::from_fn(move || {
        let open = find_unescaped(part.bytes, at, b'"', b'\\')?;
        let close = find_unescaped(part.bytes, open + 1, b'"', b'\\').unwrap_or(part.bytes.len());
        at = close + 1;
        Some(open + 1..close)
    })
}

/// The name of a variable that `text` starts with.
fn variable(text: &[u8]) -> &[u8] {
    let is_part = |b: &&u8| b.is_ascii_alphanumeric() || **b == b'_';
    &text[..text.iter().take_while(is_part).count()]
}

/// The first `sign` from `at` on that no `escape` stands before.
fn find_unescaped(bytes: &[u8], mut at: usize, sign: u8, escape: u8) -> Option<usize> {
    while let Some(byte) = bytes.get(at) {
        if *byte == sign {
            return Some(at);
        }
        at += if *byte == escape { 2 } else { 1 };
    }
    None
}

/// The first `found` from `at` on.
fn find(bytes: &[u8], at: usize, found: &[u8]) -> Option<usize> {
    let rest = bytes.get(at..)?;
    let place = rest.windows(found.len()).position(|part| part == found);
    place.map(|place| at + place)
}

fn starts(bytes: &[u8], at: usize, with: &[u8]) -> bool {
    bytes.get(at..).is_some_and(|rest| rest.starts_with(with))
}

fn line_end(bytes: &[u8], at: usize) -> usize {
    find(bytes, at, b"\n").unwrap_or(bytes.len())
}

/// The end of a `${…}` or `$((…))` from `at` on, unless it holds what could end it or
/// a string otherwise than it seems.
fn past_plain(bytes: &[u8], at: usize, close: &[u8]) -> Option<usize> {
    let end = find(bytes, at, close)?;
    let is_plain = |byte: &u8| !b"\"'`\\\n<#(".contains(byte);
    bytes[at..end]
        .iter()
        .all(is_plain)
        .then_some(end + close.len())
}

/// A string in double quotes that is open.
struct Open {
    quote: usize,
    /// Where its part after the last command in it starts.
    part: usize,
    /// Within a command in it (`$(…)`), the brackets open there.
    command: Option<usize>,
}

/// The strings in double quotes that are open, each in a command of the one before.
struct Opens(Vec<Open>);

impl Opens {
    /// The string that what follows stands in, if it is not in a command.
    fn string(&mut self) -> Option<&mut Open> {
        self.0.last_mut().filter(|open| open.command.is_none())
    }

    fn push(&mut self, quote: usize, part: usize) {
        self.0.push(Open {
            quote,
            part,
            command: None,
        });
    }

    /// Read a bracket at `at` outside a string.
    fn bracket(&mut self, at: usize, opens: bool) {
        let Some(open) = self.0.last_mut() else {
            return;
        };
        open.command = match open.command {
            Some(brackets) if opens => Some(brackets + 1),
            Some(0) => {
                open.part = at + 1;
                None
            }
            brackets => brackets.map(|brackets| brackets - 1),
        };
    }

    /// End `reading` at the end of the part, or at something at `at` that is not closed.
    fn end(
        mut self,
        part: &Part,
        mut reading: Reading,
        at: Option<usize>,
        decoded: bool,
    ) -> Reading {
        let end = part.bytes.len();
        if let Some(open) = self.string()
            && at.is_none()
        {
            reading.add(part, open.part..end);
            reading.inner.push((open.quote + 1..end, decoded));
        }
        let first = self.0.first().map(|open| open.quote).or(at);
        reading.dead = first.map(|first| part.place(first));
        reading
    }
}

/// A here document that starts after its line.
struct Document {
    end: Vec<u8>,
    /// Whether the shell runs no commands in it.
    is_plain: bool,
    after_tabs: bool,
}

impl Document {
    /// The one whose `<<` ends before `at`, and where its word ends.
    fn new(bytes: &[u8], mut at: usize) -> Option<(Self, usize)> {
        let after_tabs = starts(bytes, at, b"-");
        at += usize::from(after_tabs);
        while matches!(bytes.get(at), Some(b' ' | b'\t')) {
            at += 1;
        }
        let word = bytes[at..].iter();
        let word = word.take_while(|b| !b.is_ascii_whitespace() && !b";|&<>()".contains(b));
        let word = &bytes[at..at + word.count()];
        let is_sign = |byte: &u8| b"\"'\\".contains(byte);
        let end: Vec<u8> = word.iter().copied().filter(|b| !is_sign(b)).collect();
        let marks = word.iter().filter(|b| b"\"'".contains(b)).count();
        let is_word = !end.is_empty() && !end.iter().any(|b| b"$`".contains(b)) && marks % 2 == 0;
        is_word.then(|| {
            let document = Self {
                is_plain: word.iter().any(is_sign),
                end,
                after_tabs,
            };
            (document, at + word.len())
        })
    }

    /// Read it from `at` on. Returns where the text after it starts.
    fn read(&self, part: &Part, reading: &mut Reading, start: usize) -> usize {
        let bytes = part.bytes;
        let mut at = start;
        let (end, after) = loop {
            if at >= bytes.len() {
                break (bytes.len(), bytes.len());
            }
            let end = line_end(bytes, at);
            let mut line = &bytes[at..end];
            while self.after_tabs && line.starts_with(b"\t") {
                line = &line[1..];
            }
            if line == self.end {
                break (at, end + 1);
            }
            at = end + 1;
        };
        let start = start.min(end);
        let body = &bytes[start..end];
        if self.is_plain || !body.contains(&b'`') && find(body, 0, b"$(").is_none() {
            reading.add(part, start..end);
        }
        reading.inner.push((start..end, false));
        after
    }
}

/// `part` as `sh`, `bash` and `zsh` read it.
fn posix(part: &Part) -> Reading {
    let mut reading = posix_until_lost(part);
    reading.end(part.bytes);
    reading
}

/// [`posix`] up to the end, or what it does not follow.
fn posix_until_lost(part: &Part) -> Reading {
    let bytes = part.bytes;
    let mut reading = Reading::default();
    let mut opens = Opens(Vec::new());
    let mut documents: Vec<Document> = Vec::new();
    let (mut at, mut starts_word) = (0, true);
    while let Some(byte) = bytes.get(at) {
        if starts(bytes, at, b"${") {
            let Some(end) = past_plain(bytes, at + 2, b"}") else {
                return reading;
            };
            (at, starts_word) = (end, false);
            continue;
        }
        if starts(bytes, at, b"((") || starts(bytes, at, b"$((") {
            let start = at + 2 + usize::from(*byte == b'$');
            // In a string, brackets without a `$` are text.
            let end = if *byte == b'(' && opens.string().is_some() {
                Some(start)
            } else {
                past_plain(bytes, start, b"))")
            };
            let Some(end) = end else {
                return reading;
            };
            (at, starts_word) = (end, false);
            continue;
        }
        if let Some(open) = opens.string() {
            match byte {
                b'\\' => at += 2,
                b'"' => {
                    reading.add(part, open.part..at);
                    reading.inner.push((open.quote + 1..at, true));
                    opens.0.pop();
                    (at, starts_word) = (at + 1, false);
                }
                b'`' => {
                    reading.add(part, open.part..at);
                    let Some(end) = find_unescaped(bytes, at + 1, b'`', b'\\') else {
                        return opens.end(part, reading, Some(at), true);
                    };
                    reading.add_command(part, at + 1..end, br#"`$\""#);
                    at = end + 1;
                    open.part = at;
                }
                b'$' if starts(bytes, at, b"$(") => {
                    reading.add(part, open.part..at);
                    open.command = Some(0);
                    (at, starts_word) = (at + 2, true);
                }
                // The document can start in the string or after it.
                b'\n' if !documents.is_empty() => return reading,
                _ => at += 1,
            }
            continue;
        }
        let started = std::mem::replace(&mut starts_word, false);
        match byte {
            b'\\' => at += 2,
            b'\'' | b'$' if *byte == b'\'' || starts(bytes, at, b"$'") => {
                let is_escaped = *byte == b'$';
                let start = at + 1 + usize::from(is_escaped);
                let end = find(bytes, start, b"'");
                reading.add_string(part, start..end.unwrap_or(bytes.len()), is_escaped);
                let Some(end) = end else {
                    reading.lost = started.then(|| part.place(at));
                    return opens.end(part, reading, Some(at), true);
                };
                // Not every shell goes on in the string after `\'`.
                if bytes[start..end].ends_with(b"\\") {
                    return reading;
                }
                at = end + 1;
            }
            b'"' => {
                opens.push(at, at + 1);
                at += 1;
            }
            b'`' => {
                let Some(end) = find_unescaped(bytes, at + 1, b'`', b'\\') else {
                    return opens.end(part, reading, Some(at), true);
                };
                reading.add_command(part, at + 1..end, br"`$\");
                at = end + 1;
            }
            b'#' if started => {
                let end = line_end(bytes, at);
                reading.pipeline.word = end;
                // The lines of a text can have been joined, and `zsh` reads comments only
                // in scripts.
                let quotes = bytes[at..end].iter().filter(|b| **b == b'"').count();
                if end == bytes.len() || quotes % 2 == 1 {
                    return reading;
                }
                at = end;
            }
            b'<' if starts(bytes, at, b"<<<") => at += 3,
            b'<' if starts(bytes, at, b"<<") => {
                let document = Document::new(bytes, at + 2);
                // The lines of a text can have been joined.
                let Some((document, end)) =
                    document.filter(|(_, end)| find(bytes, *end, b"\n").is_some())
                else {
                    return reading;
                };
                documents.push(document);
                at = end;
            }
            b'\n' => {
                reading.end_word(bytes, at);
                if opens.0.is_empty() {
                    reading.end_pipeline();
                }
                at += 1;
                for document in documents.drain(..) {
                    at = document.read(part, &mut reading, at);
                }
                starts_word = true;
                reading.pipeline.word = at;
            }
            // Its patterns end with brackets that nothing opens.
            b'c' if started && !opens.0.is_empty() && starts(bytes, at, b"case") => {
                return reading;
            }
            _ => {
                if matches!(byte, b'(' | b')') {
                    opens.bracket(at, *byte == b'(');
                }
                starts_word = byte.is_ascii_whitespace() || b";&|()<>".contains(byte);
                if starts_word {
                    reading.end_word(bytes, at);
                }
                if matches!(byte, b';' | b'&') && opens.0.is_empty() {
                    reading.end_pipeline();
                }
                at += 1;
            }
        }
    }
    opens.end(part, reading, None, true)
}

/// The quote at `at` as PowerShell reads it, also a curly one: `"` or `'`, and its size.
fn power_shell_quote(bytes: &[u8], at: usize) -> Option<(u8, usize)> {
    match bytes.get(at..)? {
        [mark @ (b'"' | b'\''), ..] => Some((*mark, 1)),
        [0xe2, 0x80, 0x98..=0x9b, ..] => Some((b'\'', 3)),
        [0xe2, 0x80, 0x9c..=0x9e, ..] => Some((b'"', 3)),
        _ => None,
    }
}

/// Whether PowerShell finds an error in the object or list that starts at `at`, outside
/// a string, and so runs nothing of the text: `{"name":`, and `["` where a command starts.
fn is_power_shell_error(bytes: &[u8], at: usize) -> bool {
    let past_blanks = |at: usize| {
        let rest = bytes.get(at..).unwrap_or(&[]).iter();
        at + rest.take_while(|b| b.is_ascii_whitespace()).count()
    };
    let start = past_blanks(at + 1);
    let Some(mark @ (b'"' | b'\'')) = bytes.get(start) else {
        return false;
    };
    if bytes[at] == b'[' {
        let mut before = bytes[..at].iter().rev();
        let before = before.find(|b| !b" \t\r".contains(b));
        let mut text = bytes[..at].iter().rev();
        let text = text.find(|b| !b.is_ascii_whitespace());
        // A command can go on in the next line.
        return matches!(before, None | Some(b'\n')) && !matches!(text, Some(b'`' | b','));
    }
    let Some(end) = find(bytes, start + 1, &[*mark]) else {
        return false;
    };
    let after = past_blanks(end + 1);
    !bytes[start..end].iter().any(|b| b"`$\n".contains(b))
        && starts(bytes, after, b":")
        && !starts(bytes, after, b"::")
}

/// `part` as PowerShell reads it.
fn power_shell(part: &Part) -> Reading {
    let bytes = part.bytes;
    let mut reading = Reading::default();
    let mut opens = Opens(Vec::new());
    let (mut at, mut starts_word) = (0, true);
    while let Some(byte) = bytes.get(at) {
        let quote = power_shell_quote(bytes, at);
        if let Some(open) = opens.string() {
            match (byte, quote) {
                (b'`', _) => at += 2,
                (_, Some((b'"', size))) => {
                    reading.add(part, open.part..at);
                    if let Some((b'"', more)) = power_shell_quote(bytes, at + size) {
                        // Two are one of the text.
                        at += size + more;
                        open.part = at;
                        continue;
                    }
                    reading.inner.push((open.quote + 1..at, false));
                    opens.0.pop();
                    (at, starts_word) = (at + size, false);
                }
                (b'$', _) if starts(bytes, at, b"$(") => {
                    reading.add(part, open.part..at);
                    open.command = Some(0);
                    (at, starts_word) = (at + 2, true);
                }
                _ => at += 1,
            }
            continue;
        }
        let started = std::mem::replace(&mut starts_word, false);
        match byte {
            b'`' => at += 2,
            b'@' if matches!(power_shell_quote(bytes, at + 1), Some((_, 1)))
                && bytes[at + 2..line_end(bytes, at)].trim_ascii().is_empty() =>
            {
                let mark = bytes[at + 1];
                let start = line_end(bytes, at);
                let Some(end) = find(bytes, start, &[b'\n', mark, b'@']) else {
                    return opens.end(part, reading, Some(at), false);
                };
                if mark == b'\'' || find(&bytes[start..end], 0, b"$(").is_none() {
                    reading.add(part, start..end);
                }
                reading.inner.push((start..end, false));
                at = end + 3;
            }
            b'<' if starts(bytes, at, b"<#") => {
                let Some(end) = find(bytes, at + 2, b"#>") else {
                    return opens.end(part, reading, Some(at), false);
                };
                at = end + 2;
            }
            b'#' if started => {
                at = line_end(bytes, at);
                if at == bytes.len() {
                    return reading;
                }
            }
            // What follows goes to a program as it is.
            b'-' if started && starts(bytes, at, b"--%") => return reading,
            b'{' | b'[' if is_power_shell_error(bytes, at) => {
                reading.quiet = vec![(0..usize::MAX, false)];
                return reading;
            }
            _ => match quote {
                Some((b'"', size)) => {
                    opens.push(at + size - 1, at + size);
                    at += size;
                }
                Some((_, size)) => {
                    let start = at + size;
                    let mut end = start;
                    let close = loop {
                        match power_shell_quote(bytes, end) {
                            Some((b'\'', size)) => match power_shell_quote(bytes, end + size) {
                                Some((b'\'', more)) => end += size + more,
                                _ => break Some(size),
                            },
                            _ if end >= bytes.len() => break None,
                            _ => end += 1,
                        }
                    };
                    reading.add_string(part, start..end, false);
                    let Some(size) = close else {
                        return opens.end(part, reading, Some(at), false);
                    };
                    at = end + size;
                }
                None => {
                    if matches!(byte, b'(' | b')') {
                        opens.bracket(at, *byte == b'(');
                    }
                    starts_word = byte.is_ascii_whitespace() || b";|&(){},=".contains(byte);
                    at += 1;
                }
            },
        }
    }
    opens.end(part, reading, None, false)
}

/// Whether a line starts as one of an object or a list does, and not as a command.
fn is_data(line: &[u8]) -> bool {
    let line = line.trim_ascii_start();
    if line.starts_with(b"- ") || line.first().is_some_and(|b| b"{}[]".contains(b)) {
        return true;
    }
    let key = line.strip_prefix(b"\"").or(line.strip_prefix(b"'"));
    let key = key.unwrap_or(line);
    let is_key = |b: &&u8| b.is_ascii_alphanumeric() || b"_-.".contains(b);
    let size = key.iter().take_while(is_key).count();
    let rest = &key[size..];
    let rest = rest.strip_prefix(b"\"").or(rest.strip_prefix(b"'"));
    let rest = rest.unwrap_or(&key[size..]).trim_ascii_start();
    size > 1 && rest.first() == Some(&b':') && rest.get(1).is_none_or(|b| b" \t\r\"'[{".contains(b))
}

/// Whether a line of `cmd.exe` is a comment.
fn is_cmd_comment(line: &[u8]) -> bool {
    let line = line.trim_ascii_start();
    let line = line.strip_prefix(b"@").unwrap_or(line);
    let is_rem = |word: &[u8]| word.eq_ignore_ascii_case(b"rem");
    line.starts_with(b"::")
        || line.get(..3).is_some_and(is_rem) && line.get(3).is_none_or(u8::is_ascii_whitespace)
}

/// `part` as `cmd.exe` reads it.
fn cmd(part: &Part) -> Reading {
    let bytes = part.bytes;
    let mut reading = Reading::default();
    let mut at = 0;
    // The lines of a text can have been joined, and one can have ended in a string with
    // a blank, or been a comment. After that, one with another command in it is not
    // quiet, and after a comment none.
    let is_line = !bytes.contains(&b'\n');
    let mut was_joined = false;
    // Whether a string of a line of data goes on in the next.
    let mut goes_on = false;
    while at < bytes.len() {
        let end = line_end(bytes, at);
        let line = &bytes[at..end];
        if is_cmd_comment(line) {
            // Without its line breaks a text can seem all comment.
        } else if goes_on || is_data(line) {
            let mut quotes = 0;
            let mut next = 0;
            while let Some(quote) = find_unescaped(line, next, b'"', b'\\') {
                (quotes, next) = (quotes + 1, quote + 1);
            }
            goes_on ^= quotes % 2 == 1;
            let place = part.place(at)..part.place(end);
            reading.quiet.push((place, true));
        } else {
            let from = at;
            let mut open = None;
            while at < end {
                match bytes[at] {
                    // Before a line break it takes the next line to this one.
                    b'^' if open.is_none() => at += 1,
                    b'"' => match open.take() {
                        Some(open) => {
                            let string = &bytes[open + 1..at];
                            if !was_joined || !string.iter().any(|b| b"&|".contains(b)) {
                                reading.add(part, open + 1..at);
                            }
                            was_joined |= is_line && string.iter().any(u8::is_ascii_whitespace);
                        }
                        None => open = Some(at),
                    },
                    b' ' if is_line && open.is_none() && is_cmd_comment(&line[at + 1 - from..]) => {
                        return reading;
                    }
                    _ => {}
                }
                at += 1;
            }
            if let Some(open) = open {
                let place = part.place(open + 1)..part.place(end);
                reading.quiet.push((place, true));
            }
        }
        at = end + 1;
    }
    reading
}
