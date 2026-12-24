//! What evidence may show of a command's words once they stand apart from it.
//!
//! The `file_path` of an action holds the words of its command, one to a line,
//! in each way a shell may read them, without the word a stage starts with and
//! most of them once. A secret's value can stand there without its name, so
//! redaction cannot find it. Its evidence therefore shows only the words that the
//! redacted command shows, and [`super::cover()`] puts a marker over every other.
//! The command is redacted without masking a token beside a letter of another
//! script: that marker would split a word into parts the command does not show on
//! their own (`café` of `caféBasic …`). The evidence can still show such a part
//! beside the marker it gets over that token itself.

use std::collections::HashSet;
use std::ops::Range;

use super::cover::secret_breaks;
use super::declared_values::word_end;
use super::{
    ENCODED_BLOB, ENCODED_DECODER_RE, PACKAGE_MANAGER_RE, REDACTED_SECRET, REPLACEMENT_MARKERS,
    SENSITIVE_PATH, redact_multiline_full_values, token_spans,
};

/// The words a redacted command shows.
#[doc(hidden)]
pub struct ShownWords {
    words: HashSet<String>,
    /// Whether the command masks anything, so that its words count.
    masks: bool,
    /// The parts of its words that it no longer shows once the values that only a
    /// neighbour names are masked too.
    named: HashSet<String>,
    /// Words the command's evidence masks behind a quote that nothing closes.
    masked: HashSet<String>,
    /// What stands for a word the command does not show.
    pub(super) marker: &'static str,
}

impl ShownWords {
    /// The words `command` shows, or `None` when it masks nothing. `breaks` are the
    /// line breaks a shell reader put into it, and `given` the paths the call names
    /// itself, which are no words of the command.
    ///
    /// This is one redaction of the command, which is no longer than any other
    /// value, and is not charged: a share of the work budget could fail an
    /// evaluation that finishes without it.
    pub fn of(command: &str, breaks: &[usize], given: &str) -> Option<Self> {
        let [redacted, named] = redact_private_text(command);
        let named = if named == redacted {
            HashSet::new()
        } else {
            let shown: HashSet<_> = [&named, given].into_iter().flat_map(word_parts).collect();
            let mut parts: HashSet<_> = word_parts(&redacted).collect();
            parts.retain(|part| !shown.contains(part));
            parts
        };
        let masked: HashSet<String> = secret_breaks(command, breaks.iter().copied())
            .into_iter()
            .flat_map(|at| {
                let first = command.len() - command[at..].trim_start().len();
                words(&command[first..word_end(command, first)])
            })
            .collect();
        let marker = [REDACTED_SECRET, SENSITIVE_PATH, ENCODED_BLOB]
            .into_iter()
            .find(|marker| redacted.contains(marker))
            .or((!masked.is_empty()).then_some(REDACTED_SECRET));
        if marker.is_none() && named.is_empty() {
            return None;
        }
        // A plain reading ends a word at a line break a shell takes out.
        let split = redacted.replace("\\\n", "\n");
        let words = [&redacted, &split, given].into_iter().flat_map(words);
        Some(Self {
            words: words.collect(),
            masks: marker.is_some(),
            named,
            masked,
            marker: marker.unwrap_or(REDACTED_SECRET),
        })
    }

    /// The tokens of `redacted` with a word the command does not show.
    pub(super) fn hidden(&self, redacted: &str) -> Vec<Range<usize>> {
        if !self.masks {
            return Vec::new();
        }
        let shows = |word: String| self.words.contains(&word) && !self.masked.contains(&word);
        let mut tokens = token_spans(redacted);
        tokens.retain(|token| !words(&redacted[token.clone()]).into_iter().all(shows));
        tokens
    }

    /// The parts of the words of `redacted` that the command shows only as values
    /// that a neighbour names. What stands beside one in its word stays.
    pub(super) fn named(&self, redacted: &str) -> Vec<Range<usize>> {
        if self.named.is_empty() {
            return Vec::new();
        }
        let is_named = |part: &&str| self.named.contains(&plain(part));
        redacted
            .split(|c: char| c.is_whitespace() || ends_part(c))
            .filter(is_named)
            .map(|part| {
                let signs = |c| "\\\"'".contains(c);
                let start = part.as_ptr() as usize - redacted.as_ptr() as usize;
                let start = start + part.len() - part.trim_start_matches(signs).len();
                start..start + part.trim_matches(signs).len()
            })
            .collect()
    }
}

/// The parts of the words of `text` between what separates a name and its value.
fn word_parts(text: &str) -> impl Iterator<Item = String> {
    let parts = words(text).into_iter().flat_map(|word| {
        let parts = word.split(ends_part).map(str::to_owned);
        parts.collect::<Vec<_>>()
    });
    parts.filter(|part| part.contains(char::is_alphanumeric))
}

fn ends_part(character: char) -> bool {
    ";|&<>(){}`,:=[]".contains(character)
}

/// `part` as a shell reads it, without quotes and escapes.
fn plain(part: &str) -> String {
    part.replace(['\\', '"', '\''], "")
}

/// `text` as [`redact_multiline_full_values`] shows it, with the words of a package
/// manager or a decoder command in place: their markers name a kind of command and
/// hide nothing private.
fn redact_private_text(text: &str) -> [String; 2] {
    // A control character ends the match and no value, quote or path.
    let apart = |found: &regex::Captures<'_>| found[0].replacen(char::is_whitespace, "\u{1} ", 1);
    let text = PACKAGE_MANAGER_RE.replace_all(text, apart);
    let text = ENCODED_DECODER_RE.replace_all(&text, apart);
    redact_multiline_full_values(&text).map(|text| text.replace('\u{1}', ""))
}

/// The words of `text` as a shell may read them: without quotes, escapes and
/// markers, apart at blanks and at what a shell reads as no part of a word. One
/// without a letter or digit, such as `:=`, shows nothing and is left out.
fn words(text: &str) -> Vec<String> {
    let mut plain = text.replace("\\\n", "");
    for marker in REPLACEMENT_MARKERS {
        if plain.contains(marker) {
            plain = plain.replace(marker, " ");
        }
    }
    self::plain(&plain)
        .split(|c: char| c.is_whitespace() || ";|&<>(){}`".contains(c))
        .filter(|word| word.contains(char::is_alphanumeric))
        .map(str::to_owned)
        .collect()
}
