//! Recognition work per string is bounded by construction: a string whose
//! searches cover more than its re-scan allowance stops recognizing and is
//! incomplete. Assertions are on the accounted bytes, never on wall time.

use crate::observation::{JsonValue, ObservationBody};

use super::fixtures::{run, spec, text_message, token};
use crate::tokenization::recognize::{rescan_allowance, select_spans};
use crate::tokenization::{OnIncomplete, Slot, TokenFamily, TokenizationConfig};

/// The longest message text this fixture's observation admits (its
/// semantic encoding is bounded at 64 KiB).
const LEN: usize = 65_523;

fn config_with(
    on_incomplete: OnIncomplete,
    builtin: bool,
    patterns: &[(&str, &str)],
) -> TokenizationConfig {
    let mut spec = spec(&[TokenFamily::Message], builtin, patterns);
    spec.on_incomplete = on_incomplete;
    TokenizationConfig::new(spec).unwrap()
}

/// A name, whether the built-in class is on, operator patterns, and text.
type Shape = (
    &'static str,
    bool,
    Vec<(&'static str, &'static str)>,
    String,
);

/// (a) a `value` group shorter than its match: every search reads to the
/// end of the run; (b) one class's span covers the start of another class's
/// candidate on every match, so that class re-reads to the end each time.
fn shapes() -> [Shape; 3] {
    [
        (
            "value group shorter than its match",
            false,
            vec![("custom.run", "(?P<value>aaa)a*")],
            "a".repeat(LEN),
        ),
        (
            "an operator candidate overlapped on every span",
            false,
            vec![("custom.abc", "abc"), ("custom.tail", "c[abc]*")],
            "abc".repeat(LEN / 3),
        ),
        (
            "the built-in class overlapping an operator tail",
            true,
            vec![("custom.tail", "X.*")],
            // Each credential's body starts with `X`, where the operator's
            // candidate starts and runs to the end of the text.
            format!("{} ", token("Over"))
                .replacen("_", "_X", 1)
                .repeat(LEN / 39),
        ),
    ]
}

#[test]
fn quadratic_shapes_stop_at_the_allowance() {
    for (name, builtin, patterns, text) in shapes() {
        let config = config_with(OnIncomplete::Withhold, builtin, &patterns);
        let allowance = rescan_allowance(&config, text.len());
        let selection = select_spans(&config, &text);
        assert!(selection.bounded, "{name}: scanned {}", selection.scanned);
        // One search past the allowance at most.
        assert!(
            selection.scanned <= allowance + text.len(),
            "{name}: scanned {} of {allowance}",
            selection.scanned
        );
    }
}

fn content(observation: &crate::observation::CanonicalObservationV2) -> Option<&JsonValue> {
    let ObservationBody::Message(message) = observation.body() else {
        unreachable!()
    };
    message.content()
}

#[test]
fn a_bounded_string_is_withheld_or_keeps_its_raw_tail() {
    for (name, builtin, patterns, text) in shapes() {
        let input = [text_message(&text)];

        let withhold = config_with(OnIncomplete::Withhold, builtin, &patterns);
        let tokenized = run(&input, &withhold);
        let report = tokenized.report.observation(0).unwrap();
        assert!(
            matches!(content(&tokenized.observations[0]), Some(JsonValue::Null)),
            "{name}: the message is withheld"
        );
        assert!(report.incomplete(), "{name}");
        assert_eq!(report.bounded(TokenFamily::Message), 1, "{name}");
        assert_eq!(report.withheld(TokenFamily::Message), 1, "{name}");
        assert!(!report.emitted(Slot::new(2).unwrap()), "{name}");

        let pass_raw = config_with(OnIncomplete::PassRaw, builtin, &patterns);
        let tokenized = run(&input, &pass_raw);
        let report = tokenized.report.observation(0).unwrap();
        assert_eq!(report.bounded(TokenFamily::Message), 1, "{name}");
        assert_eq!(report.passed_raw(TokenFamily::Message), 1, "{name}");
        let Some(JsonValue::String(kept)) = content(&tokenized.observations[0]) else {
            panic!("{name}: pass_raw keeps the string");
        };
        // The spans found before the bound are replaced; the rest is raw.
        assert!(kept.len() <= text.len(), "{name}");
        assert!(
            kept.starts_with(crate::tokenization::is_slot_char),
            "{name}"
        );
        let tail = &text[text.len() - 64..];
        assert!(kept.ends_with(tail), "{name}: the tail stays as it was");
    }
}

#[test]
fn a_too_short_match_is_not_reported_as_bounded() {
    let config = config_with(OnIncomplete::Withhold, false, &[("custom.short", "Q")]);
    let tokenized = run(&[text_message("a Q b")], &config);
    let report = tokenized.report.observation(0).unwrap();
    assert_eq!(report.withheld(TokenFamily::Message), 1);
    assert_eq!(report.bounded(TokenFamily::Message), 0);
}

#[test]
fn dense_ordinary_text_stays_well_inside_the_allowance() {
    // Hundreds of credentials and operator values, no class overlapping
    // another, filling one result-sized string.
    let mut text = String::new();
    let mut line = 0;
    while text.len() < LEN - 200 {
        text.push_str(&format!(
            "row {line}: token={} employee EMP-{:06} note plain words; ",
            token(&format!("D{:03}", line % 1000)),
            line
        ));
        line += 1;
    }
    let config = config_with(
        OnIncomplete::Withhold,
        true,
        &[("custom.employee", r"\bEMP-[0-9]{6}\b")],
    );
    let selection = select_spans(&config, &text);
    let allowance = rescan_allowance(&config, text.len());
    assert!(!selection.bounded);
    assert!(
        selection.spans.len() >= 2 * line - 2,
        "{}",
        selection.spans.len()
    );
    assert!(selection.spans.iter().all(|span| !span.incomplete));
    // About once per class (two here), well under the allowance of eight
    // times the length.
    assert!(
        selection.scanned <= 2 * text.len() + text.len() / 8,
        "scanned {} of {allowance} over {} bytes",
        selection.scanned,
        text.len()
    );
    let tokenized = run(&[text_message(&text)], &config);
    let report = tokenized.report.observation(0).unwrap();
    assert!(!report.incomplete());
    assert_eq!(report.bounded(TokenFamily::Message), 0);
}
