use crate::acquisition::transcript::holds_element;

const ELEMENTS: [&str; 3] = ["bash-stdout", "bash-stderr", "user_shell_command"];

/// The rule as its documentation states it, which looks behind every opening tag.
fn stated(text: &str, elements: &[&str]) -> bool {
    let text = text.to_ascii_lowercase();
    elements.iter().any(|element| {
        let open = format!("<{element}");
        let close = format!("</{element}>");
        let is_open_tag = |after: &str| {
            after.is_empty()
                || after.starts_with(|next: char| matches!(next, '>' | '/') || next.is_whitespace())
        };
        text.split(['\n', '\r']).any(|line| {
            line.trim_start_matches(|lead: char| !lead.is_alphanumeric() && lead != '<')
                .strip_prefix(&open)
                .is_some_and(is_open_tag)
        }) || text.match_indices(&open).any(|(at, _)| {
            let after = &text[at + open.len()..];
            is_open_tag(after) && after.contains(&close)
        })
    })
}

/// Tags, halves of them and what may stand around them, in every order.
#[test]
fn one_look_for_a_closing_tag_finds_what_a_look_behind_each_opening_tag_does() {
    const PIECES: [&str; 20] = [
        "<bash-stdout",
        "</bash-stdout>",
        "<BASH-stdout>",
        "</Bash-Stdout",
        "<bash-stderr",
        "</bash-stderr>",
        "<user_shell_command",
        "</user_shell_command>",
        "<bash-",
        "stdout",
        "<",
        "/",
        ">",
        " ",
        "\n",
        "\r",
        "x",
        "\u{e9}",
        "\u{2028}",
        "\u{feff}",
    ];
    // An LCG, so that a failing text is the same anywhere.
    let mut state = 1_u64;
    let mut below = |bound: usize| {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        (state >> 33) as usize % bound
    };
    let mut held = [0_usize; 2];
    for _ in 0..50_000 {
        // Most texts start with a word, as one that starts with a tag holds it.
        let mut text = ["", "x", "x", "x"][below(4)].to_owned();
        for _ in 0..=below(9) {
            text += PIECES[below(PIECES.len())];
        }
        let expected = stated(&text, &ELEMENTS);
        assert_eq!(
            holds_element(&text, &ELEMENTS, &mut 0),
            expected,
            "{text:?}"
        );
        held[usize::from(expected)] += 1;
    }
    assert!(held.iter().all(|texts| *texts > 5_000), "{held:?}");
}

/// Opening tags without a closing one cost a look each, not a look at all that follows.
#[test]
fn many_opening_tags_are_searched_behind_once() {
    for element in ELEMENTS {
        let text = format!("x{}", format!("<{element}>").repeat(2_000));
        let mut searched = 0;
        assert!(!holds_element(&text, &ELEMENTS, &mut searched));
        assert!(
            searched <= text.len(),
            "{searched} bytes for {}",
            text.len()
        );
    }
}
