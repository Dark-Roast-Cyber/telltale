//! Every credential shape redaction has a rule for, at every place where long
//! text was once cut, in long arguments and messages of every client: no
//! record, event or action shows one. All values are synthetic.

use super::*;
use telltale_core::DetailedEvaluationOptions;
use telltale_schema::event::redact_multiline_full;

/// Mixed enough for the rules that ask for it; no part of it is a real value.
const BODY: &str = "Zq3Wt9LmP2kR7vX4nB8cY1dF6hJ0sA5uE3iO";

/// A credential as text holds it, and the part of it no output may show.
pub(super) struct Shape {
    pub(super) text: String,
    pub(super) secret: &'static str,
}

impl Shape {
    /// One shape of each rule, for the texts that take long to read.
    fn stands_for_its_rule(&self) -> bool {
        [
            "ghp_",
            "github_pat_",
            "sk-Z",
            "xoxb-",
            "glpat-",
            "hf_",
            "Bearer",
            "Basic",
            "Zq3",
            "AKIA",
            "eyJ",
            "-----BEGIN RSA",
            "password=",
            "\"password\"",
            "--api-key",
            "https://user",
        ]
        .iter()
        .any(|start| self.text.starts_with(start))
    }

    /// Whether the text after the value is hidden with it: an authorization
    /// value runs to the end of its line, and a call's text is one line.
    fn hides_its_line(&self) -> bool {
        self.text.contains("authorization")
    }

    /// Whether `output` shows the value or eight characters of it in a row.
    pub(super) fn shown_in(&self, output: &str) -> bool {
        (0..=self.secret.len() - 8).any(|at| output.contains(&self.secret[at..at + 8]))
    }
}

pub(super) fn shapes() -> Vec<Shape> {
    let mut shapes = Vec::new();
    let mut add = |text: String, secret: &'static str| {
        assert!(text.contains(secret), "{text}");
        shapes.push(Shape { text, secret });
    };
    for prefix in [
        // GitHub, OpenAI-style and Slack tokens.
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "sk-",
        "sk-proj-",
        "xoxa-",
        "xoxb-",
        "xoxc-",
        "xoxd-",
        "xoxe-",
        "xoxp-",
        "xoxr-",
        "xoxs-",
        // Every GitLab prefix the redactor documents, Hugging Face and npm.
        "glpat-",
        "gloas-",
        "gldt-",
        "glrt-",
        "glrtr-",
        "glcbt-",
        "glptt-",
        "glft-",
        "glimt-",
        "glagent-",
        "glwt-",
        "glsoat-",
        "glffct-",
        "hf_",
        "npm_",
        // A scheme, and a long encoded run on its own.
        "Bearer ",
        "Basic ",
        "",
    ] {
        add(format!("{prefix}{BODY}"), BODY);
    }
    add("AKIAZQ3WT9LMP2KR7VX4".to_owned(), "ZQ3WT9LMP2KR7VX4");
    add(format!("eyJhbGciOiJub25l.{BODY}.synthetic0signature"), BODY);
    for armor in [
        "PRIVATE KEY",
        "RSA PRIVATE KEY",
        "OPENSSH PRIVATE KEY",
        "PGP PRIVATE KEY BLOCK",
    ] {
        add(
            format!("-----BEGIN {armor}-----\nKx7Vb.body.Qz4Rt\n-----END {armor}-----"),
            "Kx7Vb.body.Qz4Rt",
        );
    }
    // Values only the name before them tells: each name in one way to write
    // it, and one name in every way.
    const VALUE: &str = "Synth.val-9x";
    let ways = |name: &str| {
        [
            format!("{name}={VALUE}"),
            format!("{name}: {VALUE}"),
            format!("\"{name}\": \"{VALUE}\""),
            format!("--{} {VALUE}", name.replace('_', "-")),
        ]
    };
    for way in ways("password") {
        add(way, VALUE);
    }
    for (index, name) in [
        "token",
        "access_token",
        "access_key",
        "api_key",
        "client_secret",
        "credential",
        "credentials",
        "passwd",
        "secret",
        "authorization",
        "private_key",
        "DB_PASSWORD",
    ]
    .into_iter()
    .enumerate()
    {
        add(ways(name)[index % 4].clone(), VALUE);
    }
    for url in [
        format!("https://user:{VALUE}@host.example.invalid/x"),
        format!("https://host.example.invalid/x?access_token={VALUE}"),
        format!("https%3A%2F%2Fuser%3A{VALUE}%40host.example.invalid%2Fx"),
    ] {
        add(url, VALUE);
    }
    shapes
}

/// How the text around a value is written.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Form {
    /// Lines, as a prompt or a script has them.
    Plain,
    /// One line that holds JSON text: every line break and quote is an
    /// escape, and a value stands directly after `\n`.
    Escaped,
}

impl Form {
    fn write(self, text: &str) -> String {
        match self {
            Self::Plain => text.to_owned(),
            Self::Escaped => {
                let encoded = Value::from(text).to_string();
                encoded[1..encoded.len() - 1].to_owned()
            }
        }
    }
}

const MARKER: &str = "synthetic-marker";

/// Text of about `length` bytes that holds `value` at its start, around its
/// middle, across each of `cuts` and as its last bytes.
pub(super) fn text_with(value: &str, form: Form, cuts: &[usize], length: usize) -> String {
    let line = form.write("echo synthetic step, done\n");
    let lead = form.write(&format!("; echo {MARKER}\n"));
    let value = form.write(value);
    let after = form.write("\n");
    let mut text = format!("{value}{after}");
    let mut places: Vec<usize> = cuts.iter().map(|cut| cut - value.len() / 2).collect();
    places.push(length / 2);
    places.sort_unstable();
    places.push(length);
    for place in places {
        while text.len() + line.len() + lead.len() <= place {
            text.push_str(&line);
        }
        // So that the value starts at `place`.
        while text.len() + lead.len() < place {
            text.push('.');
        }
        text.push_str(&lead);
        text.push_str(&value);
        if place != length {
            text.push_str(&after);
        }
    }
    text
}

/// Runs `check` over one store of every client, each on a thread of its own.
fn for_every_client(check: impl Fn(&Case) + Sync) {
    std::thread::scope(|scope| {
        let mut clients = Vec::new();
        for case in cases() {
            if clients.contains(&case.client) {
                continue;
            }
            clients.push(case.client);
            let check = &check;
            scope.spawn(move || check(&case));
        }
    });
}

/// The case's session with its prompt and its command replaced.
fn session(case: &Case, prompt: &str, command: &str) -> String {
    let old = Value::from(format!("deploy with token {}", secret())).to_string();
    // Codex holds a call's arguments as JSON text.
    let encode = |command: &str| {
        let encoded = Value::from(command).to_string();
        if case.client == ClientId::Codex {
            let text = Value::from(encoded).to_string();
            text[1..text.len() - 1].to_owned()
        } else {
            encoded
        }
    };
    let echo = encode("echo synthetic");
    assert!(case.body.contains(&old), "{}: prompt", case.id);
    assert_eq!(case.body.matches(&echo).count(), 1, "{}: command", case.id);
    case.body
        .replace(&echo, &encode(command))
        .replace(&old, &Value::from(prompt).to_string())
}

/// Nothing `redact_multiline_full` returns shows a value across the bound of
/// what it reads, or before it.
#[test]
fn no_shape_shows_across_the_input_bound() {
    const BOUND: usize = 262_144;
    let shapes: Vec<Shape> = shapes()
        .into_iter()
        .filter(Shape::stands_for_its_rule)
        .collect();
    std::thread::scope(|scope| {
        for part in shapes.chunks(shapes.len().div_ceil(8)) {
            scope.spawn(move || {
                for shape in part {
                    for form in [Form::Plain, Form::Escaped] {
                        let text = text_with(&shape.text, form, &[BOUND], BOUND + 1_000);
                        let (shown, cut) = redact_multiline_full(&text);
                        assert!(cut, "{} {form:?}", shape.text);
                        // An open quote on the one line of escaped text can
                        // withhold all of it.
                        assert!(form == Form::Escaped || shown.len() > 200_000);
                        assert!(!shape.shown_in(&shown), "{} {form:?}", shape.text);
                    }
                }
            });
        }
    });
}

#[test]
fn no_record_shows_a_credential_of_any_shape() {
    let shapes = shapes();
    for_every_client(|case| {
        for shape in &shapes {
            for form in [Form::Plain, Form::Escaped] {
                let label = format!("{} {} {form:?}", case.id, shape.text);
                let command = text_with(&shape.text, form, &[4_096], 5_200);
                let prompt = if shape.stands_for_its_rule() {
                    text_with(&shape.text, form, &[4_096, 65_536], 66_500)
                } else {
                    command.clone()
                };
                let root = tempfile::tempdir().unwrap();
                let path = write(
                    root.path(),
                    case.relative,
                    &session(case, &prompt, &command),
                );
                let source = source(case.client, case.source_id, case.kind, path);
                for options in [full_options(), transcript(None)] {
                    let page =
                        read(&source, &options).unwrap_or_else(|code| panic!("{label}: {code}"));
                    assert_eq!(kinds(&page), case.expected, "{label}: kinds");
                    for record in page.records() {
                        assert!(!shape.shown_in(record.text()), "{label}: shown");
                    }
                    // The text between the values is shown, so each was read.
                    if options == full_options() && !shape.hides_its_line() {
                        for (kind, text) in [
                            (SessionRecordKind::UserMessage, &prompt),
                            (SessionRecordKind::ToolCall, &command),
                        ] {
                            let record = page.records().iter().find(|r| r.kind() == kind).unwrap();
                            assert!(!record.truncated(), "{label}: truncated");
                            assert_eq!(
                                record.text().matches(MARKER).count(),
                                text.matches(MARKER).count(),
                                "{label}: text"
                            );
                        }
                    }
                }
            }
        }
    });
}

fn full_options() -> SessionRecordOptions {
    SessionRecordOptions::full_transcript()
}

/// Detections of the marker beside each value, whose evidence is the text
/// around it.
pub(super) const RULES: &str = r#"
title: Synthetic command
id: 00000000-0000-4000-8000-000000000001
name: synthetic.shape.command
taxonomy: telltale
logsource:
    product: ai_agent
    category: tool_activity
detection:
    selection:
        - tool.command|re: 'synthetic-marker'
    condition: selection
level: low
telltale:
    category: synthetic
    score: 1
    explanation: 'Synthetic test.'
---
title: Synthetic prompt
id: 00000000-0000-4000-8000-000000000003
name: synthetic.shape.prompt
taxonomy: telltale
logsource:
    product: ai_agent
    category: message
detection:
    selection:
        - message.user_text|re: 'synthetic-marker'
    condition: selection
level: low
telltale:
    category: synthetic
    score: 1
    explanation: 'Synthetic test.'
"#;

/// `text` with only its `keep`th marker left.
fn with_marker(text: &str, keep: usize) -> String {
    let count = text.matches(MARKER).count();
    let mut out = String::with_capacity(text.len());
    for (index, part) in text.split(MARKER).enumerate() {
        if index > 0 {
            out.push_str(if index - 1 == keep % count {
                MARKER
            } else {
                "synthetic-reader"
            });
        }
        out.push_str(part);
    }
    out
}

#[test]
fn no_event_or_action_shows_a_credential_of_any_shape() {
    let shapes = shapes();
    let pipeline = Pipeline::builder()
        .without_bundled_defaults()
        .rules_document(RULES)
        .build()
        .unwrap();
    let mut options = DetailedEvaluationOptions::default();
    options.process_chain = true;
    let place = |case: &Case| case.client as usize;
    for_every_client(|case| {
        for (index, shape) in shapes.iter().enumerate() {
            for (nth, form) in [Form::Plain, Form::Escaped].into_iter().enumerate() {
                let label = format!("{} {} {form:?}", case.id, shape.text);
                // Between them, the clients match beside every place.
                let text = text_with(&shape.text, form, &[4_096], 5_200);
                let text = with_marker(&text, index + nth + place(case));
                let root = tempfile::tempdir().unwrap();
                let path = write(root.path(), case.relative, &session(case, &text, &text));
                let source = source(case.client, case.source_id, case.kind, path);
                let scan = pipeline
                    .scan_sources_detailed(std::slice::from_ref(&source), &options)
                    .unwrap()
                    .remove(0);
                check_evaluation(shape, &scan, &label);
            }
        }
    });
}

/// Both rules of [`RULES`] matched, and neither an event nor an action shows
/// the value.
pub(super) fn check_evaluation(shape: &Shape, scan: &telltale_core::SourceScan, label: &str) {
    assert!(scan.failure().is_none(), "{label}: scan");
    let events = serde_json::to_string(&scan.events).unwrap();
    let mut actions = Vec::new();
    for action in &scan.action_findings {
        actions.push(format!("{action:?}"));
        actions.extend(action.rule_ids().iter().cloned());
        let evidence = action.evidence().iter();
        actions.extend(evidence.map(|item| item.redacted_value().to_owned()));
        let context = action.context().iter();
        actions.extend(context.map(|entry| entry.redacted_text().to_owned()));
        let contributions = action.contributions().iter();
        actions.extend(contributions.map(|item| item.rationale().to_owned()));
    }
    let actions = actions.join("\n");
    for (kind, output) in [("events", events), ("actions", actions)] {
        for rule in ["synthetic.shape.command", "synthetic.shape.prompt"] {
            assert!(output.contains(rule), "{label}: {kind}: {rule}");
        }
        assert!(!shape.shown_in(&output), "{label}: {kind}: shown");
    }
}
