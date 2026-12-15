//! What evidence may show of a command's words once they stand apart from it.
//!
//! The `file_path` of an action holds the words of its command, one to a line,
//! in each way a shell may read them, without the word a stage starts with and
//! most of them once. A secret's value can stand there without its name, so
//! redaction cannot find it. Its evidence therefore shows only the words that the
//! redacted command shows, and [`super::cover()`] puts a marker over every other.
//! The command is redacted without masking a token or encoded run beside a letter
//! of another script: that marker would split a word into parts the command does
//! not show on their own (`café` of `caféBasic …`). The evidence can still show
//! such a part beside the marker it gets over that token itself.

use std::collections::HashSet;
use std::ops::Range;

use super::cover::secret_breaks;
use super::declared_values::word_end;
use super::{
    ENCODED_BLOB, ENCODED_DECODER_RE, MAX_INPUT_BYTES, MAX_MULTILINE_INPUT_BYTES,
    PACKAGE_MANAGER_RE, REDACTED_SECRET, REPLACEMENT_MARKERS, SENSITIVE_PATH,
    redact_session_text_full, token_spans,
};

/// The words a redacted command shows.
#[doc(hidden)]
pub struct ShownWords {
    words: HashSet<String>,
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
        let redacted = redact_private_text(command);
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
            .or((!masked.is_empty()).then_some(REDACTED_SECRET))?;
        // A plain reading ends a word at a line break a shell takes out.
        let split = redacted.replace("\\\n", "\n");
        let words = [&redacted, &split, given].into_iter().flat_map(words);
        Some(Self {
            words: words.collect(),
            masked,
            marker,
        })
    }

    /// The tokens of `redacted` with a word the command does not show.
    pub(super) fn hidden(&self, redacted: &str) -> Vec<Range<usize>> {
        let shows = |word: String| self.words.contains(&word) && !self.masked.contains(&word);
        let mut tokens = token_spans(redacted);
        tokens.retain(|token| !words(&redacted[token.clone()]).into_iter().all(shows));
        tokens
    }
}

/// `text` as [`super::redact_multiline_full`] shows it before it masks a token or
/// encoded run beside a letter of another script, with the words of a package
/// manager or a decoder command in place: their markers name a kind of command and
/// hide nothing private.
fn redact_private_text(text: &str) -> String {
    // A control character ends the match and no value, quote or path.
    let apart = |found: &regex::Captures<'_>| found[0].replacen(char::is_whitespace, "\u{1} ", 1);
    let text = PACKAGE_MANAGER_RE.replace_all(text, apart);
    let text = ENCODED_DECODER_RE.replace_all(&text, apart);
    let (redacted, _) =
        redact_session_text_full(&text, MAX_INPUT_BYTES, MAX_MULTILINE_INPUT_BYTES, false);
    redacted.replace('\u{1}', "")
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
    plain
        .replace(['\\', '"', '\''], "")
        .split(|c: char| c.is_whitespace() || ";|&<>(){}`".contains(c))
        .filter(|word| word.contains(char::is_alphanumeric))
        .map(str::to_owned)
        .collect()
}
