use super::*;

/// Whether 129 more levels after `before` are too many, so whether the check
/// takes a bracket there for an indicator.
fn counts_after(before: &str) -> bool {
    check_yaml_nesting(format!("{before}{}", "[".repeat(129)).as_bytes()).is_err()
}

#[test]
fn the_limit_is_the_number_of_open_levels() {
    let nested = |open: &str, close: &str, depth: usize| {
        let text = format!("a: {}{}\n", open.repeat(depth), close.repeat(depth));
        check_yaml_nesting(text.as_bytes())
    };
    for (open, close) in [("[", "]"), ("{", "}"), ("{a: ", "}"), ("[\n ", "]")] {
        assert_eq!(nested(open, close, 128), Ok(()));
        assert_eq!(nested(open, close, 129), Err(YamlLimitError::TooDeep));
    }
    let many = "- [a, {b: [c]}]\n".repeat(1000);
    assert_eq!(check_yaml_nesting(many.as_bytes()), Ok(()));
}

#[test]
fn a_bracket_counts_where_a_token_starts() {
    for before in [
        "",
        "a: ",
        "a:\n  ",
        "- ",
        "- a: ",
        "? ",
        "--- ",
        "---\n",
        "# text\n",
        "a: b\nc: ",
        "a: 'it''s' \nc: ",
        "a: \"\\\"\" \nc: ",
        "'a': ",
        "a: !tag ",
        "a: &anchor ",
        "a: |\n  [ text\nb: ",
        "- |\n [ text\n- ",
        "a: |\n  text\n---\n",
        "a: b\n---\n",
        "a: [b, ",
        "a: [b ",
        "a: {'b':",
        "a: # text\u{85}  ",
        "\u{feff}",
        "\u{feff}\u{feff}",
        "\u{feff}a: ",
        "\u{feff}# text\n",
        "\u{feff}--- ",
        "a: b\n\u{feff}",
        "- 'a'\n\u{feff}# text\n",
    ] {
        assert!(counts_after(before), "{before:?}");
    }
}

#[test]
fn a_bracket_in_content_does_not_count() {
    for before in [
        "a: b",
        "a: b ",
        "a: b\n  ",
        "a: b\n\n  ",
        "# ",
        "a: b # ",
        "a: '",
        "a: '\n  ",
        "a: \"\\\"",
        "a: |\n  ",
        "a: >-\n\n  text\n  ",
        "- a: |\n    text\n\n    ",
        "- |\n ",
        "a: ['",
        "a: !tag",
        "\u{feff}# ",
        "\u{feff}a: b ",
        "\u{feff}a: |\n  ",
        "a: b\u{feff}",
    ] {
        assert!(!counts_after(before), "{before:?}");
    }
}

#[test]
fn size_is_checked_and_a_file_is_read_no_further() {
    assert_eq!(check_yaml("a: b", 4), Ok(()));
    assert_eq!(check_yaml("a: bc", 4), Err(YamlLimitError::TooLarge(4)));
    let endless = std::io::repeat(0xc3);
    let error = read_yaml(endless).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::FileTooLarge);
    assert_eq!(error.to_string(), "larger than 4194304 bytes");
    let error = read_yaml(&[0xc3_u8][..]).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
}
