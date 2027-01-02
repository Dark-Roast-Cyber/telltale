//! Text from a session or another program, made safe to show.

use unicode_general_category::{GeneralCategory, get_general_category};

/// Combining marks shown on one character; more paint over other lines.
const STACKED_MARKS: usize = 3;
/// Longest label.
const MAX_LINE: usize = 300;

/// `value` with every character that is invisible, controls a terminal or
/// reorders the text around it written out, as in `\u{202e}`. A value longer
/// than `max_chars` is cut and says so.
pub fn inert(value: &str, max_chars: usize) -> String {
    written_out(value, max_chars, true)
}

/// [`inert`] for a label: of moderate length and on one line, with a line
/// break written out as `\n`.
pub fn inert_line(value: &str) -> String {
    written_out(value, MAX_LINE, false)
}

/// [`inert_line`] for a name. Where Telltale put a hash in place of one it does
/// not know, `[tool:<64 digits>]`, that is "Unknown tool,
/// name hidden".
pub fn name(value: &str) -> String {
    match hidden(value) {
        Some(kind) => format!("Unknown {kind}, name hidden"),
        None => inert_line(value),
    }
}

/// The kind of name behind a hash.
pub fn hidden(value: &str) -> Option<&str> {
    let (kind, hash) = value
        .strip_prefix('[')?
        .strip_suffix(']')?
        .split_once(':')?;
    let is_kind = !kind.is_empty() && kind.bytes().all(|b| b.is_ascii_lowercase());
    let is_hash = hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit());
    (is_kind && is_hash).then_some(kind)
}

fn written_out(value: &str, max_chars: usize, keep_lines: bool) -> String {
    let mut shown = String::with_capacity(value.len().min(max_chars));
    let (mut written, mut marks) = (0, 0);
    let mut chars = value.chars().peekable();
    while written < max_chars {
        let Some(character) = chars.next() else { break };
        // "\r\n" is one line break.
        if character == '\r' && chars.peek() == Some(&'\n') {
            continue;
        }
        marks = if is_combining(character) {
            marks + 1
        } else {
            0
        };
        let hidden = character.is_control() || is_invisible(character) || marks > STACKED_MARKS;
        // What is written out counts at its full length.
        written += match character {
            '\n' if keep_lines => {
                shown.push('\n');
                1
            }
            '\n' => {
                shown.push_str("\\n");
                2
            }
            '\t' => {
                shown.push_str("    ");
                4
            }
            _ if hidden => {
                let before = shown.len();
                shown.extend(character.escape_unicode());
                shown.len() - before
            }
            _ => {
                shown.push(character);
                1
            }
        };
    }
    let rest = chars.count();
    if rest > 0 {
        shown.push_str(&format!("\u{2026} ({rest} more characters)"));
    }
    shown
}

fn is_invisible(character: char) -> bool {
    matches!(
        u32::from(character),
        0xAD | 0x34F
            | 0x61C
            | 0x115F..=0x1160
            | 0x17B4..=0x17B5
            | 0x180B..=0x180F
            | 0x200B..=0x200F
            | 0x2028..=0x202E
            | 0x2060..=0x206F
            | 0x3164
            | 0xFE00..=0xFE0F
            | 0xFEFF
            | 0xFFA0
            | 0xFFF0..=0xFFFB
            | 0x1BCA0..=0x1BCA3
            | 0x1D173..=0x1D17A
            | 0xE0000..=0xE0FFF
    )
}

fn is_combining(character: char) -> bool {
    use GeneralCategory::{EnclosingMark, NonspacingMark};
    matches!(
        get_general_category(character),
        EnclosingMark | NonspacingMark
    )
}

/// Whether showing `character` could mislead; for tests of what is on screen.
#[cfg(test)]
pub fn misleads(character: char) -> bool {
    character != '\n' && (character.is_control() || is_invisible(character))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_whole_hash_reads_as_a_hidden_name() {
        let hash = "0a".repeat(32);
        assert_eq!(name(&format!("[tool:{hash}]")), "Unknown tool, name hidden");
        for shown in [
            "bash".to_owned(),
            "[tool:bash]".to_owned(),
            format!("[tool:{hash}] x"),
            format!("[:{hash}]"),
            format!("[Run this:{hash}]"),
        ] {
            assert_eq!(name(&shown), shown);
        }
    }

    #[test]
    fn plain_text_is_unchanged() {
        for plain in [
            "",
            "ls -la /tmp",
            "naïve café",
            "日本語",
            "مرحبا",
            "a\u{301}",
        ] {
            assert_eq!(inert(plain, 100), plain);
            assert_eq!(inert_line(plain), plain);
        }
    }

    #[test]
    fn terminal_escapes_are_written_out() {
        assert_eq!(
            inert("\u{1b}[31mred\u{7}\u{9b}", 100),
            r"\u{1b}[31mred\u{7}\u{9b}"
        );
        assert_eq!(inert("over\rwrite", 100), r"over\u{d}write");
    }

    #[test]
    fn text_that_hides_or_reorders_is_written_out() {
        assert_eq!(inert("a\u{202e}b\u{200b}c", 100), r"a\u{202e}b\u{200b}c");
        // Tag characters can spell a hidden message.
        assert_eq!(
            inert("\u{e0068}\u{e0069}\u{1d173}", 100),
            r"\u{e0068}\u{e0069}\u{1d173}"
        );
    }

    #[test]
    fn line_breaks_stay_only_in_a_block() {
        assert_eq!(inert("a\r\nb\nc\td", 100), "a\nb\nc    d");
        assert_eq!(inert_line("a\r\nb\nc"), r"a\nb\nc");
    }

    #[test]
    fn long_values_are_cut_and_say_so() {
        assert_eq!(inert("abcdef", 4), "abcd\u{2026} (2 more characters)");
        assert!(inert(&"\u{202e}".repeat(100_000), 500).chars().count() < 550);
    }

    #[test]
    fn stacked_marks_are_bounded() {
        // Latin, Hebrew, Arabic and Thai marks.
        for mark in ['\u{301}', '\u{5b0}', '\u{651}', '\u{e49}'] {
            let stacked = inert(&format!("a{}", mark.to_string().repeat(50)), 1_000);
            assert_eq!(stacked.matches(mark).count(), STACKED_MARKS);
            let written = mark.escape_unicode().to_string();
            assert_eq!(stacked.matches(&written).count(), 50 - STACKED_MARKS);
        }
    }

    #[test]
    fn no_character_that_misleads_is_ever_shown() {
        for character in (0..=0x10_FFFF).filter_map(char::from_u32) {
            let block = inert(&format!("a{character}b"), 100);
            let line = inert_line(&format!("a{character}b"));
            let code = u32::from(character);
            assert!(!block.contains(misleads), "{code:x}");
            assert!(!line.contains(|c| c == '\n' || misleads(c)), "{code:x}");
        }
    }
}
