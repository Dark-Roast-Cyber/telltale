//! A secret's quoted value with a real line break in it (`password="a` and
//! `b"` on the next line), and controls where a command follows a quote that
//! nothing closes. The table records which parts each output shows.

use crate::clients::ClientId;
use crate::event::{
    Event, Event3Family, Event3Record, Evidence, ProcessChainEventInput, ProcessContext,
    evidence_hash, process_chain_event, redact_multiline_bounded, redact_multiline_full,
};
use crate::scoring::{RiskContribution, RiskContributionType};

use super::super::{PrivacySanitizer as P, SanitizationContext};

pub(super) const FIRST: &str = "QxFirst01";
pub(super) const SECOND: &str = "QxSec02";
pub(super) const COMMAND: &str = "printf";
pub(super) const ARGUMENT: &str = "NextCommand";

/// The lead of the synthetic text the shapes are built from: a token beside a
/// letter of another script, a marker, assignments, a token before a `//`, and
/// an escaped terminal colour.
fn parts() -> [String; 6] {
    let body = "SyntheticFixtureTokenBodyValueAbCd";
    [
        format!("令牌{}-{body}", "xoxc"),
        "[redacted-secret]".to_owned(),
        "token=x;".repeat(7),
        format!("令牌{}_{body}//example.com/x", "hf"),
        "\\u001b[32m".to_owned(),
        format!("password=\"{FIRST}\n{SECOND}\""),
    ]
}

/// The 38 shapes: 29 whose value closes on a later line, and 9 controls (a
/// command after a quote that nothing closes, and the value on one line).
fn shapes() -> Vec<(String, String)> {
    let p = parts();
    let (slash, esc, pw) = (&p[3], &p[4], &p[5]);
    let mut rows = vec![("whole".to_owned(), p.join("\t"))];
    for (id, pre) in [
        ("plain", String::new()),
        ("slash", format!("{slash}\t")),
        ("escape", format!("{esc}\t")),
        ("both", format!("{slash}\t{esc}\t")),
        ("minusSlash", format!("{}\t{esc}\t", p[..3].join("\t"))),
        ("minusEscape", format!("{}\t", p[..4].join("\t"))),
        ("minusBoth", format!("{}\t", p[..3].join("\t"))),
        ("backslash", "\\ ".into()),
        ("literal", "x ".into()),
        ("u6", format!("{} ", &esc[..6])),
        ("u2", format!("{} ", &esc[..2])),
        ("bracket", "[ ".into()),
        ("bsX", "\\x ".into()),
        ("bsN", "\\n ".into()),
        ("bsTab", "\\t ".into()),
        ("bsQuote", "\\\" ".into()),
        ("bsQuoteTight", "\\\"".into()),
        ("quote", "\" ".into()),
        ("quoteTight", "\"".into()),
        ("bsBracket", "\\[ ".into()),
        ("noBS", format!("{} ", &esc[1..])),
        ("uBracket", format!("{} ", &esc[..7])),
    ] {
        rows.push((id.into(), format!("{pre}{pw}")));
    }
    for (id, pre) in [
        ("plain", String::new()),
        ("escape", format!("{esc} ")),
        ("full", format!("{}\t", p[..5].join("\t"))),
    ] {
        for (label, value) in [
            ("CRLF", pw.replace('\n', "\r\n")),
            ("oneLine", pw.replace('\n', " ")),
            (
                "nextCmd",
                format!("password=\"{FIRST}\n{COMMAND} {ARGUMENT}"),
            ),
            (
                "nextQuoted",
                format!("password=\"{FIRST}\n{COMMAND} \"{ARGUMENT}\""),
            ),
            ("closedCmd", format!("{pw}\n{COMMAND} {ARGUMENT}")),
        ] {
            rows.push((format!("{id}.{label}"), format!("{pre}{value}")));
        }
    }
    rows
}

/// Whether a shape is a control: the value does not close on a later line.
fn is_control(id: &str) -> bool {
    id.ends_with("nextCmd") || id.ends_with("nextQuoted") || id.ends_with("oneLine")
}

fn process(text: &str, risk: RiskContribution) -> Event {
    let evidence = [
        "text",
        "command",
        "tool_result",
        "error",
        "url",
        "file_path",
    ]
    .into_iter()
    .map(|field| Evidence {
        field: field.into(),
        redacted_value: text.into(),
        hash: None,
        rule_id: Some("rule.test.atomic".into()),
    })
    .collect();
    process_chain_event(ProcessChainEventInput {
        risk_thresholds: Default::default(),
        client: ClientId::Codex,
        agent: None,
        model: None,
        provider: None,
        session_id: "test-session".into(),
        source_path_hash: "a".repeat(64),
        tool_name: Some("shell".into()),
        rule_ids: vec!["rule.test.atomic".into()],
        categories: vec!["execution".into()],
        detection_classes: vec!["security_detection".into()],
        signal_types: vec!["chain".into()],
        analytic_intents: vec!["alert".into()],
        tags: vec![],
        evidence,
        risk_contributions: vec![risk],
        event_time: Some("2026-05-01T00:00:00Z".into()),
        confidence: "high".into(),
        detection_reason: text.into(),
        mitre_attack_techniques: vec!["T1059".into()],
        risk_entity_type: "host".into(),
        risk_entity_value: Some("test-host".into()),
        process: ProcessContext {
            host: Some("test-host".into()),
            user: None,
            source_process_name: "shell".into(),
            source_process_path: None,
            source_process_id: Some(10),
            source_process_command_line: Some(text.into()),
            target_process_name: "printf".into(),
            target_process_path: None,
            target_process_id: Some(11),
            target_process_command_line: Some(text.into()),
            parent_process_name: None,
            parent_process_path: None,
            source_event_id: Some("test-source-event".into()),
            source_process_inferred: false,
            rule_name: "test-rule".into(),
            secondary_rule_ids: vec![],
            investigation_fields: vec![],
            falsepositives: vec![],
            dedup_key: "test-dedup".into(),
            suppression_window_seconds: 60,
            rule_severity: "high".into(),
            risk_adjustment: None,
        },
    })
    .expect("process event")
}

/// The fields of the table, in its column order, in groups.
const FIELDS: [&[&str]; 7] = [
    &[
        "Evidence",
        "Diagnostic",
        "CommandResult",
        "Summary",
        "Metadata",
        "Path",
        "Url",
    ],
    &["record", "excerpt", "cmdExcerpt"],
    &["session.full", "session.64", "session.200", "session.4096"],
    &["rationale"],
    &[
        "wire.text",
        "wire.command",
        "wire.tool_result",
        "wire.error",
        "wire.url",
        "wire.file_path",
    ],
    &[
        "wire.reason",
        "wire.source_cmd",
        "wire.target_cmd",
        "wire.rationale",
    ],
    &["pre.Evidence", "prewire.command"],
];

/// What `output` shows, as one hex digit: 1 the first line of the value, 2 the
/// second, 4 the next command, 8 its argument.
fn shown(output: &str) -> u8 {
    [FIRST, SECOND, COMMAND, ARGUMENT]
        .iter()
        .enumerate()
        .filter(|(_, part)| output.contains(**part))
        .fold(0, |bits, (bit, _)| bits | 1 << bit)
}

/// Every field's output for `text`, by name; `None` where the field does not
/// exist (a rationale the scorer refuses).
pub(super) fn outputs(text: &str) -> Vec<(&'static str, Option<String>)> {
    let charge = &mut |_| Ok::<_, std::convert::Infallible>(());
    let mut out: Vec<(&'static str, Option<String>)> = Vec::new();
    for (name, context) in FIELDS[0].iter().zip([
        SanitizationContext::Evidence,
        SanitizationContext::Diagnostic,
        SanitizationContext::CommandResult,
        SanitizationContext::Summary,
        SanitizationContext::Metadata,
        SanitizationContext::Path,
        SanitizationContext::Url,
    ]) {
        out.push((name, Some(P::sanitize(context, text))));
    }
    out.push((
        "record",
        Some(P::try_sanitize_record_text(text, charge).unwrap()),
    ));
    out.push((
        "excerpt",
        Some(P::try_sanitize_excerpt(text, None, charge).unwrap().text),
    ));
    let breaks = text
        .match_indices('\n')
        .map(|(at, _)| at)
        .collect::<Vec<_>>();
    out.push((
        "cmdExcerpt",
        Some(
            P::try_sanitize_command_excerpt(text, &breaks, None, None, charge)
                .unwrap()
                .text,
        ),
    ));
    out.push(("session.full", Some(redact_multiline_full(text).0)));
    for (name, cap) in [
        ("session.64", 64),
        ("session.200", 200),
        ("session.4096", 4096),
    ] {
        out.push((name, Some(redact_multiline_bounded(text, cap).0)));
    }
    let risk = |text: &str| {
        RiskContribution::new(
            "rule.test.atomic",
            RiskContributionType::DeterministicRule,
            2,
            text,
        )
    };
    let admitted = risk(text).ok();
    out.push((
        "rationale",
        admitted.as_ref().map(|risk| risk.rationale().to_owned()),
    ));
    let event = process(
        text,
        admitted
            .clone()
            .unwrap_or_else(|| risk("synthetic control").unwrap()),
    );
    let bytes = serde_json::to_vec(&event).expect("wire");
    let wire: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    for entry in wire["evidence"].as_array().unwrap() {
        let name = FIELDS[4]
            .iter()
            .find(|name| name[5..] == *entry["field"].as_str().unwrap())
            .unwrap();
        out.push((name, Some(entry["redacted_value"].as_str().unwrap().into())));
    }
    let pointer = |path: &str| Some(wire.pointer(path).unwrap().as_str().unwrap().to_owned());
    out.push(("wire.reason", pointer("/detection_reason")));
    out.push((
        "wire.source_cmd",
        pointer("/process/source_process_command_line"),
    ));
    out.push((
        "wire.target_cmd",
        pointer("/process/target_process_command_line"),
    ));
    out.push((
        "wire.rationale",
        admitted
            .is_some()
            .then(|| pointer("/risk_contributions/0/rationale").unwrap()),
    ));

    // The reader takes what the writer wrote.
    let read = Event3Record::from_json(&bytes).expect("reader accepts the event");
    let Event3Family::ProcessChain(chain) = read.family() else {
        panic!("process chain family");
    };
    for entry in &read.common().evidence {
        let written = &wire["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .find(|written| written["field"] == entry.field.as_str())
            .unwrap()["redacted_value"];
        assert_eq!(
            shown(written.as_str().unwrap()),
            shown(&entry.redacted_value)
        );
    }
    assert_eq!(
        Some(chain.detection_reason.clone()),
        pointer("/detection_reason")
    );

    let prepared =
        P::try_sanitize_event3_evidence(SanitizationContext::Evidence, text, charge).unwrap();
    out.push(("pre.Evidence", Some(prepared.clone())));
    let mut prepared_event = event;
    for evidence in &mut prepared_event.evidence {
        evidence.redacted_value = prepared.clone();
        evidence.hash = Some(evidence_hash(text));
    }
    let bytes = serde_json::to_vec(&prepared_event).expect("prepared wire");
    let wire: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let command = wire["evidence"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["field"] == "command")
        .unwrap();
    out.push((
        "prewire.command",
        Some(command["redacted_value"].as_str().unwrap().into()),
    ));
    Event3Record::from_json(&bytes).expect("reader accepts the prepared event");

    let names = FIELDS.iter().flat_map(|group| group.iter());
    assert!(out.iter().map(|(name, _)| name).eq(names));
    out
}

/// One row of the table: the shape, then a digit per field (`-` where the
/// field does not exist), in groups.
fn row(id: &str, text: &str) -> String {
    let outputs = outputs(text);
    let mut digits = outputs.iter().map(|(_, output)| {
        output.as_deref().map_or('-', |output| {
            char::from_digit(u32::from(shown(output)), 16).unwrap()
        })
    });
    let groups = FIELDS
        .iter()
        .map(|group| digits.by_ref().take(group.len()).collect::<String>())
        .collect::<Vec<_>>();
    format!("{id:<18} {}", groups.join(" "))
}

/// Columns: Evidence Diagnostic CommandResult Summary Metadata Path Url |
/// record excerpt cmdExcerpt | session full, 64, 200, 4096 | rationale |
/// wire evidence text command tool_result error url file_path | wire
/// detection_reason source_cmd target_cmd rationale | prepared evidence,
/// prepared wire command. Digit: 1 first line, 2 second line, 4 next
/// command, 8 its argument.
const SHOWN: &str = "
whole              0000000 000 0000 0 000000 0000 00
plain              0000000 000 0000 0 000000 0000 00
slash              0000000 000 0000 0 000000 0000 00
escape             0000000 000 0000 0 000000 0000 00
both               0000000 000 0000 0 000000 0000 00
minusSlash         0000000 000 0000 0 000000 0000 00
minusEscape        0000000 000 0000 0 000000 0000 00
minusBoth          0000000 000 0000 0 000000 0000 00
backslash          0000000 000 0000 0 000000 0000 00
literal            0000000 000 0000 0 000000 0000 00
u6                 0000000 000 0000 0 000000 0000 00
u2                 0000000 000 0000 0 000000 0000 00
bracket            0000000 000 0000 0 000000 0000 00
bsX                0000000 000 0000 0 000000 0000 00
bsN                0000000 000 0000 0 000000 0000 00
bsTab              0000000 000 0000 0 000000 0000 00
bsQuote            0000000 000 0000 0 000000 0000 00
bsQuoteTight       0000000 000 0000 0 000000 0000 00
quote              0000000 000 0000 0 000000 0000 00
quoteTight         0000000 000 0000 0 000000 0000 00
bsBracket          0000000 000 0000 0 000000 0000 00
noBS               0000000 000 0000 0 000000 0000 00
uBracket           0000000 000 0000 0 000000 0000 00
plain.CRLF         0000000 000 0000 0 000000 0000 00
plain.oneLine      0000000 000 0000 0 000000 0000 00
plain.nextCmd      ccccccc 000 cccc c cccccc cccc c0
plain.nextQuoted   ccccccc 888 cccc c cccccc cccc c8
plain.closedCmd    ccccccc ccc cccc c cccccc cccc cc
escape.CRLF        0000000 000 0000 0 000000 0000 00
escape.oneLine     0000000 000 0000 0 000000 0000 00
escape.nextCmd     ccccccc ccc cccc c cccccc cccc cc
escape.nextQuoted  ccccccc ccc cccc c cccccc cccc cc
escape.closedCmd   ccccccc ccc cccc c cccccc cccc cc
full.CRLF          0000000 000 0000 0 000000 0000 00
full.oneLine       0000000 000 0000 0 000000 0000 00
full.nextCmd       c0ccc0c ccc c00c 0 ccc0c0 ccc0 cc
full.nextQuoted    c0ccc0c ccc c00c 0 ccc0c0 ccc0 cc
full.closedCmd     c0ccc0c ccc c00c 0 ccc0c0 ccc0 cc
";

#[test]
fn multiline_quoted_values_show_what_the_table_says() {
    let shapes = shapes();
    assert_eq!(shapes.len(), 38);
    assert_eq!(shapes.iter().filter(|(id, _)| !is_control(id)).count(), 29);
    let table = shapes
        .iter()
        .map(|(id, text)| row(id, text))
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(table, SHOWN.trim(), "\n{table}\n");
}

/// What every output of `text` shows of `part`, by field name.
pub(super) fn fields_showing(text: &str, part: &str) -> Vec<&'static str> {
    outputs(text)
        .into_iter()
        .filter(|(_, output)| {
            output
                .as_deref()
                .is_some_and(|output| output.contains(part))
        })
        .map(|(name, _)| name)
        .collect()
}

/// The shapes and outputs that a second redaction changes: the two controls
/// whose quote nothing closes, once their lines are joined. Where values ended
/// on their first line, 129 outputs of 19 shapes changed so.
const NOT_IDEMPOTENT: &str = "
plain.nextCmd Evidence
plain.nextCmd Diagnostic
plain.nextCmd Url
plain.nextCmd Path
plain.nextCmd Summary
plain.nextCmd Metadata
plain.nextCmd sensitive
plain.nextQuoted Evidence
plain.nextQuoted Diagnostic
plain.nextQuoted Url
plain.nextQuoted Path
plain.nextQuoted Summary
plain.nextQuoted Metadata
plain.nextQuoted sensitive
";

#[test]
fn a_second_redaction_changes_what_it_changed_before() {
    use super::super::redact_sensitive_text;
    let charge = &mut |_| Ok::<_, std::convert::Infallible>(());
    let mut changed = Vec::new();
    for (id, text) in shapes() {
        let mut check = |field: &str, once: &str, again: &str| {
            if once != again {
                changed.push(format!("{id} {field}"));
            }
        };
        for context in super::EVERY_CONTEXT {
            let once = P::sanitize(context, &text);
            check(&format!("{context:?}"), &once, &P::sanitize(context, &once));
        }
        let once = redact_sensitive_text(&text);
        check("sensitive", &once, &redact_sensitive_text(&once));
        let record = P::try_sanitize_record_text(&text, charge).unwrap();
        let again = P::try_sanitize_record_text(&record, charge).unwrap();
        check("record", &record, &again);
        let (full, _) = redact_multiline_full(&text);
        check("session.full", &full, &redact_multiline_full(&full).0);
        let (bounded, _) = redact_multiline_bounded(&text, 4096);
        check(
            "session.4096",
            &bounded,
            &redact_multiline_bounded(&bounded, 4096).0,
        );
    }
    assert_eq!(
        changed.join("\n"),
        NOT_IDEMPOTENT.trim(),
        "\n{}\n",
        changed.join("\n")
    );
}

/// Lines before a value that closes on a later line, so that a chunk cut falls
/// before, inside and after it, and a command after it.
fn straddling(lead: usize, breaks: &str, quote: char) -> String {
    let lines = (0..lead)
        .map(|at| format!("echo step{at}{breaks}"))
        .collect::<String>();
    format!(
        "{lines}password={quote}{FIRST}{breaks}mid words{breaks}{SECOND}{quote}{breaks}{COMMAND} {ARGUMENT}{breaks}echo tail"
    )
}

/// Chunked session text against one reading where a value straddles a cut,
/// per chunk size and path (full, bounded): how often it equals one reading,
/// is withheld from a cut on, or shows part of the value; LF and CRLF, both
/// quotes, 0 to 11 lines before the value.
#[test]
fn chunked_session_text_reads_a_straddling_value_as_one_reading() {
    use super::super::{
        MAX_INPUT_BYTES, MAX_MULTILINE_INPUT_BYTES, redact_multiline_full_with_limits,
        redact_multiline_with_limits,
    };
    let shows = |output: &str| {
        [FIRST, "mid", SECOND]
            .iter()
            .any(|part| output.contains(part))
    };
    let mut rows = Vec::new();
    let mut whole_shows = 0;
    for chunk in [16, 24, 33, 41, 64, 97] {
        let mut counts = [[0; 3]; 2];
        for breaks in ["\n", "\r\n"] {
            for quote in ['"', '\''] {
                for lead in 0..12 {
                    let text = straddling(lead, breaks, quote);
                    let (whole, _) = redact_multiline_full(&text);
                    whole_shows += usize::from(shows(&whole) && chunk == 16);
                    assert!(whole.contains(&format!("{COMMAND} {ARGUMENT}")), "{whole}");
                    let full =
                        redact_multiline_full_with_limits(&text, chunk, MAX_MULTILINE_INPUT_BYTES);
                    let bounded = redact_multiline_with_limits(
                        &text,
                        MAX_INPUT_BYTES,
                        chunk,
                        MAX_MULTILINE_INPUT_BYTES,
                    );
                    for (path, (output, cut)) in [full, bounded].into_iter().enumerate() {
                        let kind = if shows(&output) {
                            2
                        } else if output == whole {
                            0
                        } else {
                            assert!(cut, "{lead} {chunk}: {output}");
                            1
                        };
                        counts[path][kind] += 1;
                    }
                }
            }
        }
        rows.push(format!(
            "{chunk} full {:?} bounded {:?}",
            counts[0], counts[1]
        ));
    }
    rows.push(format!("one reading shows the value: {whole_shows} of 48"));
    let table = rows.join("\n");
    assert_eq!(table, STRADDLING.trim(), "\n{table}\n");
}

/// Per chunk size: [equal to one reading, withheld from a cut on, shows part
/// of the value], of 48 texts each.
const STRADDLING: &str = "
16 full [0, 48, 0] bounded [0, 48, 0]
24 full [0, 48, 0] bounded [0, 48, 0]
33 full [0, 48, 0] bounded [0, 48, 0]
41 full [0, 48, 0] bounded [0, 48, 0]
64 full [48, 0, 0] bounded [48, 0, 0]
97 full [48, 0, 0] bounded [48, 0, 0]
one reading shows the value: 0 of 48
";

/// Known limit: a quote after a blank and before one is read as the closing
/// one, so the word before it goes behind the marker.
#[test]
fn known_limit_a_quote_between_blanks_closes_the_value() {
    let text = format!("password=\"{FIRST}\necho \" done\"");
    assert!(fields_showing(&text, "echo").is_empty());
    assert!(!fields_showing(&text, "done").is_empty());
}

/// Known limit: a second line with a quoted word in it opens a string there,
/// so the value ends on its first line as before and the second line shows.
#[test]
fn known_limit_an_inner_quoted_word_leaves_the_second_line_readable() {
    let text = format!("password=\"{FIRST}\n{SECOND} \"word\" more\"");
    assert!(fields_showing(&text, FIRST).is_empty());
    assert!(fields_showing(&text, SECOND).contains(&"Evidence"));
}

/// Known limit: a value whose closing quote comes after more than eight line
/// breaks ends on its first line as before.
#[test]
fn known_limit_a_value_longer_than_the_bound_shows() {
    let middle = (0..8).map(|at| format!("part{at}\n")).collect::<String>();
    let text = format!("password=\"{FIRST}\n{middle}{SECOND}\"");
    assert!(fields_showing(&text, "part0").contains(&"Evidence"));
    assert!(fields_showing(&text, SECOND).contains(&"Evidence"));
    let middle = (0..7).map(|at| format!("part{at}\n")).collect::<String>();
    let text = format!("password=\"{FIRST}\n{middle}{SECOND}\"");
    assert!(fields_showing(&text, "part0").is_empty());
}

/// Known limit: a comment's quote that nothing closes on its line pairs with
/// a later one, and hides the lines between, up to the bound.
#[test]
fn known_limit_a_comment_pair_hides_up_to_the_bound() {
    let lines = (0..7)
        .map(|at| format!("run{at} --flag\n"))
        .collect::<String>();
    let text = format!("# key=\"\n{lines}echo {COMMAND}\"");
    for at in 0..7 {
        assert!(
            fields_showing(&text, &format!("run{at}")).is_empty(),
            "{at}"
        );
    }
    let lines = (0..8)
        .map(|at| format!("run{at} --flag\n"))
        .collect::<String>();
    let text = format!("# key=\"\n{lines}echo {COMMAND}\"");
    assert!(fields_showing(&text, "run0").contains(&"Evidence"));
}

/// Adversarial: a value nothing closes on its line, seven command lines after
/// it, and a quote or apostrophe that closes it on the eighth. Each row: the
/// command lines that no field shows, of seven, and the fields that still show
/// the word after the closing quote.
#[test]
fn adversarial_a_later_stray_quote_hides_the_commands_before_it() {
    let mut rows = Vec::new();
    for (opening, closer) in [
        ("password=\"x", "echo 5\" done"),
        ("token='x", "echo it's done"),
        ("TOKEN='x", "printf don't done"),
        ("--password \"x", "echo a\"b done"),
        ("\\\"password\\\": \\\"x", "end\\\" done"),
        ("password=\"x", "echo \"quoted\" done"),
    ] {
        let lines = (0..7)
            .map(|at| format!("make target{at} && echo built\n"))
            .collect::<String>();
        let text = format!("{opening}\n{lines}{closer}");
        let hidden = (0..7)
            .filter(|at| fields_showing(&text, &format!("target{at}")).is_empty())
            .count();
        rows.push(format!(
            "{opening} | {closer} | {hidden} | {}",
            fields_showing(&text, "done").len()
        ));
    }
    assert_eq!(
        rows.join("\n"),
        ADVERSARIAL.trim(),
        "\n{}\n",
        rows.join("\n")
    );
}

const ADVERSARIAL: &str = "
password=\"x | echo 5\" done | 7 | 27
token='x | echo it's done | 7 | 27
TOKEN='x | printf don't done | 7 | 27
--password \"x | echo a\"b done | 7 | 27
\\\"password\\\": \\\"x | end\\\" done | 7 | 27
password=\"x | echo \"quoted\" done | 0 | 20
";

/// A value in escaped quotes closes on a later line the same way.
#[test]
fn an_escaped_quote_value_closes_on_a_later_line() {
    let text = format!("tool \\\"password\\\": \\\"{FIRST}\n{SECOND}\\\" && {COMMAND} {ARGUMENT}");
    assert!(fields_showing(&text, FIRST).is_empty());
    assert!(fields_showing(&text, SECOND).is_empty());
    assert!(fields_showing(&text, ARGUMENT).contains(&"Evidence"));
}

/// A typed declaration closes where an assignment's value closes.
#[test]
fn a_typed_declaration_closes_on_a_later_line() {
    let text = format!("password: str = \"{FIRST}\n{SECOND}\"\n{COMMAND} {ARGUMENT}");
    assert!(fields_showing(&text, FIRST).is_empty());
    assert!(fields_showing(&text, SECOND).is_empty());
    assert!(fields_showing(&text, ARGUMENT).contains(&"Evidence"));
}

/// The shapes and fields that show a token body of the lead text, a token
/// beside a letter of another script that rule 6 masks only where the rest of
/// the text settles: 192 outputs, where values ended on their first line 201.
const TOKEN_SHOWN: &str = "
whole Evidence,CommandResult,Summary,Metadata,Url,record,excerpt,cmdExcerpt,session.full,session.4096,rationale,wire.text,wire.command,wire.tool_result,wire.url,wire.reason,wire.source_cmd,wire.target_cmd,pre.Evidence,prewire.command
slash Evidence,Diagnostic,CommandResult,Summary,Metadata,Path,Url,record,excerpt,cmdExcerpt,session.full,session.64,session.200,session.4096,rationale,wire.text,wire.command,wire.tool_result,wire.error,wire.url,wire.file_path,wire.reason,wire.source_cmd,wire.target_cmd,pre.Evidence,prewire.command
both Evidence,Diagnostic,CommandResult,Summary,Metadata,Path,Url,record,excerpt,cmdExcerpt,session.full,session.64,session.200,session.4096,rationale,wire.text,wire.command,wire.tool_result,wire.error,wire.url,wire.file_path,wire.reason,wire.source_cmd,wire.target_cmd,pre.Evidence,prewire.command
minusEscape Evidence,CommandResult,Summary,Metadata,Url,record,excerpt,cmdExcerpt,session.full,session.4096,rationale,wire.text,wire.command,wire.tool_result,wire.url,wire.reason,wire.source_cmd,wire.target_cmd,pre.Evidence,prewire.command
full.CRLF Evidence,CommandResult,Summary,Metadata,Url,record,excerpt,cmdExcerpt,session.full,session.4096,rationale,wire.text,wire.command,wire.tool_result,wire.url,wire.reason,wire.source_cmd,wire.target_cmd,pre.Evidence,prewire.command
full.oneLine Evidence,CommandResult,Summary,Metadata,Url,record,excerpt,cmdExcerpt,session.full,session.4096,rationale,wire.text,wire.command,wire.tool_result,wire.url,wire.reason,wire.source_cmd,wire.target_cmd,pre.Evidence,prewire.command
full.nextCmd Evidence,CommandResult,Summary,Metadata,Url,record,excerpt,cmdExcerpt,session.full,session.4096,rationale,wire.text,wire.command,wire.tool_result,wire.url,wire.reason,wire.source_cmd,wire.target_cmd,pre.Evidence,prewire.command
full.nextQuoted Evidence,CommandResult,Summary,Metadata,Url,record,excerpt,cmdExcerpt,session.full,session.4096,rationale,wire.text,wire.command,wire.tool_result,wire.url,wire.reason,wire.source_cmd,wire.target_cmd,pre.Evidence,prewire.command
full.closedCmd Evidence,CommandResult,Summary,Metadata,Url,record,excerpt,cmdExcerpt,session.full,session.4096,rationale,wire.text,wire.command,wire.tool_result,wire.url,wire.reason,wire.source_cmd,wire.target_cmd,pre.Evidence,prewire.command
";

#[test]
fn the_lead_tokens_show_where_they_showed() {
    let mut shown = Vec::new();
    for (id, text) in shapes() {
        let fields = outputs(&text)
            .into_iter()
            .filter(|(_, output)| {
                output
                    .as_deref()
                    .is_some_and(|output| output.contains("SyntheticFixtureTokenBody"))
            })
            .map(|(name, _)| name)
            .collect::<Vec<_>>();
        if !fields.is_empty() {
            shown.push(format!("{id} {}", fields.join(",")));
        }
    }
    assert_eq!(
        shown.join("\n"),
        TOKEN_SHOWN.trim(),
        "\n{}\n",
        shown.join("\n")
    );
}
