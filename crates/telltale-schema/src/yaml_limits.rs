//! What a YAML configuration file may hold, checked before it is parsed.
//!
//! The time of the YAML scanner grows with the depth of nested `[` and `{` for
//! every token, so with the square of the depth: a file of 200 KB took it a
//! minute. Everything else it reads in linear time. The parser refuses more than
//! [`MAX_FLOW_NESTING`] levels too, but only after that.

use std::path::Path;

/// The most levels of `[` and `{`, the parser's own limit.
pub const MAX_FLOW_NESTING: usize = 128;

/// The largest rule file.
pub const MAX_RULE_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// The largest override, policy, allowlist, outputs or project file.
pub const MAX_CONFIG_FILE_BYTES: u64 = 1024 * 1024;

const BYTE_ORDER_MARK: &[u8] = "\u{feff}".as_bytes();

/// Text or a file past one of the limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum YamlLimitError {
    TooLarge(u64),
    TooDeep,
}

impl std::fmt::Display for YamlLimitError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLarge(limit) => write!(formatter, "larger than {limit} bytes"),
            Self::TooDeep => write!(
                formatter,
                "[ and {{ are nested more than {MAX_FLOW_NESTING} levels deep"
            ),
        }
    }
}

impl std::error::Error for YamlLimitError {}

/// Reads a UTF-8 file of at most [`MAX_RULE_FILE_BYTES`], the largest limit;
/// [`check_yaml`] has that of its kind.
pub fn read_yaml_file(path: &Path) -> std::io::Result<String> {
    read_yaml(std::fs::File::open(path)?)
}

/// [`read_yaml_file`] for an open file.
pub fn read_yaml(source: impl std::io::Read) -> std::io::Result<String> {
    use std::io::{Error, ErrorKind, Read};
    let mut bytes = Vec::new();
    source
        .take(MAX_RULE_FILE_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_RULE_FILE_BYTES {
        return Err(Error::new(
            ErrorKind::FileTooLarge,
            YamlLimitError::TooLarge(MAX_RULE_FILE_BYTES),
        ));
    }
    String::from_utf8(bytes).map_err(|error| Error::new(ErrorKind::InvalidData, error))
}

/// Refuses text of more than `limit` bytes, or nested too deep.
pub fn check_yaml(text: &str, limit: u64) -> Result<(), YamlLimitError> {
    if text.len() as u64 > limit {
        return Err(YamlLimitError::TooLarge(limit));
    }
    check_yaml_nesting(text.as_bytes())
}

/// Refuses text that nests `[` and `{` too deep. Brackets in comments, quotes,
/// block scalars and plain text are content and do not count. A byte order mark
/// before a token does not hide it.
pub fn check_yaml_nesting(text: &[u8]) -> Result<(), YamlLimitError> {
    let mut scan = Scan {
        bytes: text,
        at: 0,
        line: 0,
        token: None,
        parent: None,
        token_may_start: true,
        plain: false,
    };
    let mut depth = 0_usize;
    while let Some(&byte) = scan.bytes.get(scan.at) {
        let line_break = scan.line_break();
        if line_break > 0 {
            scan.next_line(line_break, depth > 0);
            continue;
        }
        if scan.at == scan.line && scan.token_may_start && scan.byte_order_mark() {
            // The parser drops the one that starts the text and takes any other
            // for one column.
            let columns = usize::from(scan.at > 0);
            scan.at += BYTE_ORDER_MARK.len();
            scan.line = scan.at - columns;
            continue;
        }
        if scan.at == scan.line && scan.document_marker() {
            (depth, scan.parent, scan.plain) = (0, None, false);
            scan.token_may_start = true;
            scan.at += 3;
            continue;
        }
        let blank_next = scan.blank(scan.at + 1);
        match byte {
            b' ' | b'\t' => {}
            b'#' if scan.token_may_start || scan.blank(scan.at - 1) => {
                scan.skip_line();
                scan.plain = false;
                continue;
            }
            b'[' | b'{' if depth > 0 || scan.token_may_start => {
                depth += 1;
                if depth > MAX_FLOW_NESTING {
                    return Err(YamlLimitError::TooDeep);
                }
                scan.start_token(true);
            }
            b']' | b'}' if depth > 0 => {
                depth -= 1;
                scan.token_may_start = false;
                scan.plain = false;
            }
            b',' if depth > 0 => scan.start_token(true),
            b':' if blank_next || (depth > 0 && !scan.plain) => {
                if depth == 0 {
                    scan.parent = Some(scan.token.unwrap_or(scan.at - scan.line));
                }
                scan.start_token(true);
                scan.token = None;
            }
            b'-' | b'?' if scan.token_may_start && blank_next => {
                if depth == 0 {
                    scan.parent = Some(scan.at - scan.line);
                }
            }
            b'"' | b'\'' if scan.token_may_start => {
                scan.start_token(false);
                scan.skip_quoted(byte);
                continue;
            }
            b'!' | b'&' | b'*' if scan.token_may_start => {
                scan.start_token(true);
                while scan.at < scan.bytes.len()
                    && !scan.blank(scan.at)
                    && !(depth > 0 && matches!(scan.bytes[scan.at], b',' | b']' | b'}'))
                {
                    scan.at += 1;
                }
                continue;
            }
            b'|' | b'>' if scan.token_may_start && depth == 0 => {
                scan.skip_block_scalar();
                continue;
            }
            _ => {
                scan.start_token(false);
                scan.plain = true;
            }
        }
        scan.at += 1;
    }
    Ok(())
}

struct Scan<'a> {
    bytes: &'a [u8],
    at: usize,
    /// Where the current line starts.
    line: usize,
    /// The column of the first token since the last indicator on this line: a key
    /// if a `:` follows.
    token: Option<usize>,
    /// The column of the block collection that the next scalar belongs to.
    parent: Option<usize>,
    /// Whether the next character can start a token, or goes on with one.
    token_may_start: bool,
    /// Whether an unquoted scalar has begun and not ended.
    plain: bool,
}

impl Scan<'_> {
    /// The length of the line break at the current position, or 0. YAML 1.1 also
    /// breaks lines at NEL, LS and PS.
    fn line_break(&self) -> usize {
        match &self.bytes[self.at..] {
            [b'\r', b'\n', ..] => 2,
            [b'\r' | b'\n', ..] => 1,
            [0xc2, 0x85, ..] => 2,
            [0xe2, 0x80, 0xa8 | 0xa9, ..] => 3,
            _ => 0,
        }
    }

    /// Whether a space, a line break or the end is at `at`.
    fn blank(&self, at: usize) -> bool {
        matches!(
            self.bytes.get(at..).unwrap_or_default(),
            [] | [b' ' | b'\t' | b'\r' | b'\n', ..]
                | [0xc2, 0x85, ..]
                | [0xe2, 0x80, 0xa8 | 0xa9, ..]
        )
    }

    /// A token starts here. `may_start` tells whether another can start after it
    /// with nothing between, as after an indicator or a tag.
    fn start_token(&mut self, may_start: bool) {
        self.token.get_or_insert(self.at - self.line);
        self.token_may_start = may_start;
        self.plain = false;
    }

    /// Goes past the line break of `length`. An unquoted scalar goes on in a line
    /// that is indented deeper than what it belongs to.
    fn next_line(&mut self, length: usize, in_flow: bool) {
        self.at += length;
        self.line = self.at;
        self.token = None;
        let goes_on = in_flow || self.indented() || self.line_break_ahead();
        self.plain &= goes_on;
        self.token_may_start = !self.plain;
    }

    fn line_break_ahead(&self) -> bool {
        self.at < self.bytes.len() && self.line_break() > 0
    }

    /// Whether the line that starts here is indented deeper than the parent.
    fn indented(&self) -> bool {
        let indent = self.bytes[self.at..]
            .iter()
            .take_while(|byte| **byte == b' ')
            .count();
        self.parent.is_none_or(|parent| indent > parent)
    }

    fn byte_order_mark(&self) -> bool {
        self.bytes[self.at..].starts_with(BYTE_ORDER_MARK)
    }

    fn document_marker(&self) -> bool {
        let line = &self.bytes[self.at..];
        (line.starts_with(b"---") || line.starts_with(b"...")) && self.blank(self.at + 3)
    }

    fn skip_line(&mut self) {
        while self.at < self.bytes.len() && self.line_break() == 0 {
            self.at += 1;
        }
    }

    fn skip_quoted(&mut self, quote: u8) {
        self.at += 1;
        while let Some(&byte) = self.bytes.get(self.at) {
            let next = self.bytes.get(self.at + 1);
            if byte == b'\\' && quote == b'"'
                || byte == b'\'' && quote == byte && next == Some(&byte)
            {
                self.at += 2;
            } else if byte == quote {
                self.at += 1;
                return;
            } else {
                self.at += 1;
            }
        }
    }

    /// Goes to the end of a `|` or `>` scalar: its lines are blank or indented
    /// deeper than the parent.
    fn skip_block_scalar(&mut self) {
        loop {
            self.skip_line();
            if self.at >= self.bytes.len() {
                return;
            }
            let break_at = self.at;
            self.at += self.line_break();
            let blank = {
                let rest = &self.bytes[self.at..];
                let spaces = rest.iter().take_while(|byte| **byte == b' ').count();
                self.blank(self.at + spaces) && rest.get(spaces) != Some(&b'\t')
            };
            if self.document_marker() || !(blank || self.indented()) {
                // The main loop goes on at the line break.
                self.at = break_at;
                self.plain = false;
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests;
