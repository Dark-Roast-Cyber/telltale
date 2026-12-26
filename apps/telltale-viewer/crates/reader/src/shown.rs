//! Text that is safe to put on a screen.

use std::fmt;

/// Most characters kept of a one-line value, such as a tool name or a rule ID.
const LINE_CHARS: usize = 512;
/// Most characters kept of a block of evidence.
const BLOCK_CHARS: usize = 8_192;
/// Most lines kept of a block of evidence.
const BLOCK_LINES: usize = 200;
/// Combining marks kept on one character. More than this paints over the neighbouring rows.
const STACKED_MARKS: usize = 3;

/// Text from the log, made safe to display.
///
/// The only ways to build one from log text are [`Shown::line`] and [`Shown::block`], so a view
/// that takes `&Shown` cannot be handed raw log text by mistake.
///
/// Nothing is dropped silently. A character that would not be visible, or that would change how
/// its neighbours are drawn, is written out as `\u{202e}`. Cut text ends by saying how much was
/// cut.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Shown(Box<str>);

impl Shown {
    /// One line. Line breaks become a visible `\n`.
    pub fn line(raw: &str) -> Self {
        Self(clean(raw, LINE_CHARS, 1))
    }

    /// A block that keeps its line breaks.
    pub fn block(raw: &str) -> Self {
        Self(clean(raw, BLOCK_CHARS, BLOCK_LINES))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Display for Shown {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for Shown {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

fn clean(raw: &str, max_chars: usize, max_lines: usize) -> Box<str> {
    let mut out = String::with_capacity(raw.len().min(max_chars) + 16);
    let mut written = 0;
    let mut lines = 1;
    let mut marks = 0;
    let mut chars = raw.chars().peekable();
    while let Some(&c) = chars.peek() {
        if written >= max_chars {
            break;
        }
        // "\r\n" is one line break.
        if c == '\r' && raw_next_is_newline(&chars) {
            chars.next();
            continue;
        }
        if c == '\n' && max_lines > 1 {
            if lines == max_lines {
                break;
            }
            lines += 1;
            marks = 0;
            out.push('\n');
            written += 1;
            chars.next();
            continue;
        }
        chars.next();
        marks = if is_combining(c) { marks + 1 } else { 0 };
        if c == '\t' {
            out.push_str("    ");
            written += 4;
        } else if c == '\n' {
            out.push_str("\\n");
            written += 2;
        } else if is_hidden(c) || marks > STACKED_MARKS {
            let before = out.len();
            out.extend(c.escape_unicode());
            written += out.len() - before;
        } else {
            out.push(c);
            written += 1;
        }
    }
    let left = chars.count();
    if left > 0 {
        out.push_str(&format!(" … {left} more characters"));
    }
    out.into_boxed_str()
}

fn raw_next_is_newline(chars: &std::iter::Peekable<std::str::Chars<'_>>) -> bool {
    let mut ahead = chars.clone();
    ahead.next();
    ahead.next() == Some('\n')
}

/// Characters a reader could not see, or that reorder or hide the text around them.
fn is_hidden(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{00AD}'                  // soft hyphen
            | '\u{034F}'                // combining grapheme joiner
            | '\u{061C}'                // Arabic letter mark
            | '\u{115F}' | '\u{1160}'   // Hangul fillers
            | '\u{17B4}' | '\u{17B5}'   // Khmer inherent vowels
            | '\u{180B}'..='\u{180F}'   // Mongolian selectors
            | '\u{200B}'..='\u{200F}'   // zero width characters and direction marks
            | '\u{2028}'..='\u{202E}'   // line separators and bidirectional overrides
            | '\u{2060}'..='\u{206F}'   // word joiner, isolates and deprecated format characters
            | '\u{3164}' | '\u{FFA0}'   // Hangul fillers
            | '\u{FEFF}'                // byte order mark
            | '\u{FFF0}'..='\u{FFFB}'   // interlinear annotation
            | '\u{1BCA0}'..='\u{1BCA3}' // shorthand format controls
            | '\u{1D173}'..='\u{1D17A}' // musical format controls
            | '\u{E0000}'..='\u{E0FFF}' // tag characters and extra variation selectors
        )
}

fn is_combining(c: char) -> bool {
    matches!(c,
        '\u{0300}'..='\u{036F}'
        | '\u{0483}'..='\u{0489}'
        | '\u{1AB0}'..='\u{1AFF}'
        | '\u{1DC0}'..='\u{1DFF}'
        | '\u{20D0}'..='\u{20FF}'
        | '\u{FE20}'..='\u{FE2F}')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_text_is_unchanged() {
        for s in ["", "curl -s https://example.com", "naïve café", "日本語", "مرحبا", "a\u{301}"] {
            assert_eq!(Shown::line(s).as_str(), s);
        }
    }

    #[test]
    fn terminal_escapes_are_written_out() {
        assert_eq!(Shown::line("\x1b[31mred\x07\u{9b}").as_str(), "\\u{1b}[31mred\\u{7}\\u{9b}");
    }

    #[test]
    fn text_that_hides_or_reorders_is_written_out() {
        // "Trojan Source" override, zero width space, and tag characters that spell "hi".
        assert_eq!(Shown::line("a\u{202E}b").as_str(), "a\\u{202e}b");
        assert_eq!(Shown::line("a\u{200B}b").as_str(), "a\\u{200b}b");
        assert_eq!(Shown::line("\u{E0068}\u{E0069}").as_str(), "\\u{e0068}\\u{e0069}");
    }

    #[test]
    fn line_breaks_stay_only_in_a_block() {
        assert_eq!(Shown::line("a\r\nb\nc").as_str(), "a\\nb\\nc");
        assert_eq!(Shown::block("a\r\nb\nc").as_str(), "a\nb\nc");
        assert_eq!(Shown::block("over\rwrite").as_str(), "over\\u{d}write");
    }

    #[test]
    fn length_and_lines_are_bounded_and_the_cut_is_stated() {
        let long = Shown::block(&"x".repeat(1_000_000));
        assert!(long.as_str().ends_with(" … 991808 more characters"));
        assert_eq!(long.as_str().chars().filter(|c| *c == 'x').count(), BLOCK_CHARS);

        let tall = Shown::block(&"y\n".repeat(5_000));
        assert_eq!(tall.as_str().lines().count(), BLOCK_LINES);
        assert!(tall.as_str().contains("more characters"));

        // Escapes are longer than the character they stand for, so they count at full length.
        let escapes = Shown::line(&"\u{202E}".repeat(100_000));
        assert!(escapes.as_str().len() < LINE_CHARS + 64);
    }

    #[test]
    fn stacked_marks_are_bounded() {
        let zalgo = format!("a{}", "\u{0301}".repeat(50));
        let shown = Shown::line(&zalgo);
        assert_eq!(shown.as_str().chars().filter(|c| *c == '\u{0301}').count(), STACKED_MARKS);
    }

    #[test]
    fn no_character_that_hides_survives() {
        for c in (0..=0x10FFFF_u32).filter_map(char::from_u32) {
            let s = Shown::block(&format!("a{c}b"));
            assert!(!s.as_str().chars().any(|c| c != '\n' && is_hidden(c)), "{:x}", c as u32);
        }
    }
}
