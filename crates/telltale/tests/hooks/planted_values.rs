//! A value planted under a secret's name is in no output. The generator builds each text
//! itself, so it knows the value, and the judge only searches every output for it: it
//! knows no rule of redaction. Beside each text stands a control, the same with an
//! ordinary name, whose value has to be shown. All values are synthetic.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};
use telltale_core::{
    ClientId, DetailedEvaluationOptions, Pipeline, SessionRecordContent, SessionRecordOptions,
    Source, SourceKind, read_session_records,
};

use crate::common::{Harness, generous};

/// Matches a bundled rule, so that there is evidence of the text around it.
const TOKEN: &str = "sk-synthetic-result-token-000000";
const SEED: u64 = 0x51ed_270b_9f4a_7c15;
const CASES: usize = 160;

/// Texts with a value `V` under the name `N`, and `I` for a number of other items.
const SHAPES: &[(&str, &str)] = &[
    ("json member", r#"{"a": 1, "N": "V", "b": 2}"#),
    ("json list", r#"{"N": [I"V"], "b": 2}"#),
    ("json list in a value", r#"{"N": {"value": [I"V"]}}"#),
    ("json list of lists", r#"{"N": [["plainitem"], [I"V"]]}"#),
    ("json name, value", r#"{"name": "N", "value": "V"}"#),
    ("json value, name", r#"{"value": "V", "name": "N"}"#),
    ("json flag", r#"["tool", I"--N", "V"]"#),
    ("json flag and value", r#"["tool", "--N=V", "b"]"#),
    ("json line of env", r#"{"env": [I"N=V"]}"#),
    ("json header", r#"{"headers": {"X-N": "V"}}"#),
    ("single quotes", "{'a': 1, 'N': 'V'}"),
    ("single quotes list", "{'N': ['plainitem', 'V'], 'b': 2}"),
    ("call", r#"set(name="N", value="V")"#),
    ("yaml", "a: 1\nN: V\nb: 2"),
    ("yaml quotes", "a: 1\nN: \"V\"\nb: 2"),
    ("yaml block", "N: |\n  plain line\n  V\nb: 2"),
    ("yaml list in brackets", "N: [I\"V\"]\nb: 2"),
    ("yaml name, value", "env:\n  - name: N\n    value: V\nb: 2"),
    ("toml", "[a]\nN = \"V\"\nb = 2"),
    ("toml list", "N = [I\"V\"]\nb = 2"),
    ("toml table", "a = {b = 1, N = \"V\"}"),
    ("env", "A=1\nN=V\nB=2"),
    ("export", "export N=\"V\""),
    ("export single quotes", "export N='V' && run"),
    ("powershell", "$env:N = \"V\""),
    ("flag", "tool --N V run"),
    ("flag quotes", "tool --N \"V\" run"),
    ("flag equals", "tool --N=V run"),
    ("header", "X-N: V"),
    (
        "header in quotes",
        "curl -H 'X-N: V' https://a.example.invalid/",
    ),
    ("bearer", "Authorization: Bearer V"),
    ("query", "https://a.example.invalid/x?a=1&N=V&b=2"),
    ("xml attributes", "<add key=\"N\" value=\"V\"/>"),
];

/// What `docs/privacy-model.md` says is not masked: once one of these is, it can stand
/// above.
const NOT_MASKED: &[(&str, &str)] = &[
    ("yaml items", "N:\n  - plainitem\n  - V\nb: 2"),
    ("entry of an object", r#"{"N": {"prod": "V"}}"#),
    ("second entry", "N:\n  prod: plainitem\n  dev: V\n"),
    ("items without quotes", "N: [plainitem, V]"),
    ("list beside a name", r#"[{"key": "N", "values": [I"V"]}]"#),
    ("xml element", "<N>V</N>"),
    ("table", "| N | V |"),
];

const NAMES: &[(&str, &str)] = &[
    ("password", "region"),
    ("api_key", "api_kind"),
    ("DB_PASSWORD", "DB_REGION"),
    ("clientSecret", "clientRegion"),
    ("auth-token", "auth-region"),
    ("LONG_password", "LONG_region"),
    ("prod/password", "prod/region"),
    ("/app/db/api_key", "/app/db/api_kind"),
];

/// What stands before a text, and what stands there in the control.
const FRONTS: &[(&str, &str)] = &[
    ("", ""),
    ("", ""),
    ("", ""),
    ("some words ", "some words "),
    ("credentials:\n", "settings:\n"),
    ("credentials: ", "settings: "),
    ("{\"secret\": ", "{\"setting\": "),
    ("--token ", "--region "),
    ("token=", "region="),
    ("npm run ", "npm run "),
    ("pnpm add x ", "pnpm add x "),
    ("pip install ", "pip install "),
    ("[", "["),
    ("{", "{"),
    ("|", "|"),
    ("a=b ", "a=b "),
    ("\\", "\\"),
];

/// Odd ends, which nothing closes.
const ENDS: &[&str] = &[
    "", "", "", "", " words", "]", "}", "[", "{", "|", "\"", "'", ",", " a=b", ": >", "\\", " //",
];

/// The outputs, and the places of which each shows short texts. Events have evidence of
/// commands and results alone, and hooks see no message.
const OUTPUTS: &[(&str, &[&str])] = &[
    ("event", &["command", "result", "cut"]),
    ("action v1", PLACES),
    ("action v2", PLACES),
    ("session record", PLACES),
    ("full session record", PLACES),
    (
        "hooks record",
        &["command", "content", "member", "result", "cut"],
    ),
];

const PLACES: &[&str] = &["command", "content", "member", "result", "cut", "message"];

struct Random(u64);

impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 20) as usize % n
    }

    fn of<T: Copy>(&mut self, all: &[T]) -> T {
        all[self.below(all.len())]
    }
}

/// A text with a planted value, and what it was made of.
#[derive(Clone)]
struct Case {
    shape: &'static str,
    place: &'static str,
    made_of: String,
    /// What the planted value starts with, holds and ends with.
    parts: [String; 3],
    /// Whether the value has to be shown, as a control.
    has_control: bool,
    /// Whether every output of such a place shows it, see [`OUTPUTS`].
    is_short: bool,
    text: String,
    cuts: Vec<usize>,
}

fn case(shapes: &[(&'static str, &str)], random: &mut Random, number: usize) -> [Case; 2] {
    let (shape, template) = random.of(shapes);
    let names = match shape {
        // A path names a value beside it, or as a member.
        _ if shape.contains("name") => NAMES,
        _ => &NAMES[..6],
    };
    let (secret, ordinary) = random.of(names);
    let items = random.of(&[0, 1, 3, 40, 400, 1_500]);
    let strings = random.of(&[0, 0, 0, 1, 2, 3]);
    let (front, plain_front) = random.of(FRONTS);
    let end = random.of(ENDS);
    let place = random.of(PLACES);
    let long = "a".repeat(random.of(&[20, 118, 119, 120, 400]));
    let has_token_first = random.below(3) == 0;
    let splits = [(); 3].map(|()| random.below(10_000));
    let made = |name: &str, front: &str, kind: char| {
        let parts = ["Start", "Mid", "End"].map(|part| format!("{part}{kind}{number:06}"));
        let value = parts.join("-");
        // The name and the value last: they can hold the letters of the template.
        let mut text = String::new();
        for c in template.chars() {
            match c {
                'I' => text.push_str(&"\"plainitem\", ".repeat(items)),
                'N' => text.push_str(&name.replace("LONG", &long)),
                'V' => text.push_str(&value),
                c => text.push(c),
            }
        }
        for _ in 0..strings {
            text = Value::from(text).to_string();
        }
        text = if has_token_first {
            format!("{TOKEN}\n{front}{text}{end}\nmore words")
        } else {
            format!("{front}{text}{end}\n{TOKEN} words")
        };
        // Between blocks a line break is put. One before a separator (`"password"`, then
        // `: "…"`) or in an address is no form that is read, cut or not.
        let is_border = |at: &usize| text[..*at].ends_with(['\n', ',', '{', '[', '(']);
        let borders: Vec<_> = (1..text.len()).filter(is_border).collect();
        let mut cuts = splits.map(|at| borders[at % borders.len()]).to_vec();
        cuts.sort_unstable();
        Case {
            shape,
            place,
            made_of: format!("{front:?} {secret} items={items} strings={strings} {end:?}"),
            parts,
            has_control: false,
            is_short: false,
            text,
            cuts,
        }
    };
    let hidden = made(secret, front, 's');
    let mut control = made(ordinary, plain_front, 'o');
    // What a package manager installs is masked whatever it is, and so is what follows
    // `Bearer`; a text whose names a cut left out can be withheld. A long text is not
    // shown in full.
    let is_masked = front.contains("npm") || front.contains("pip") || shape == "bearer";
    control.is_short = !is_masked && items <= 3 && long.len() <= 120;
    control.has_control = !is_masked && items < 400 && place != "cut";
    [hidden, control]
}

impl Case {
    /// The input of a tool call that holds the text, and its result.
    fn call(&self) -> (&'static str, Value, Value) {
        let text = &self.text;
        match self.place {
            "command" => ("Bash", json!({"command": text}), json!("done")),
            "content" => {
                let input = json!({"file_path": "/synthetic/a.txt", "content": text});
                ("Write", input, json!("done"))
            }
            "member" => {
                // As values of the input itself, where the text is such.
                let own = text.split('\n').find_map(|line| {
                    let own = serde_json::from_str::<Value>(line).ok();
                    own.filter(|own| own.is_object() || own.is_array())
                });
                let own = own.unwrap_or_else(|| Value::from(text.as_str()));
                let input = json!({"config": own, "note": TOKEN});
                ("mcp__server__run", input, json!("done"))
            }
            "cut" => {
                let filler = |bytes: usize| "some plain words\n".repeat(bytes / 17);
                let mut blocks = vec![filler(self.cuts[0] % 5 * 15_000)];
                let mut start = 0;
                for at in self.cuts.iter().copied().chain([text.len()]) {
                    blocks.push(text[start..at].to_owned());
                    start = at;
                }
                blocks.push(filler(self.cuts[1] % 5 * 15_000));
                blocks.push(format!("{TOKEN} last"));
                let blocks = blocks.into_iter().filter(|text| !text.is_empty());
                let blocks = blocks.map(|text| json!({"type": "text", "text": text}));
                ("mcp__server__run", json!({"q": 1}), blocks.collect())
            }
            _ => ("mcp__server__run", json!({"q": 1}), json!(text)),
        }
    }
}

/// Every output of a scan of `cases` as one session, and of the session reader.
fn scan_outputs(pipeline: &Pipeline, cases: &[&Case]) -> Vec<(&'static str, String)> {
    let mut body = String::new();
    for (n, case) in cases.iter().enumerate() {
        let time = format!("2026-11-29T10:00:{n:02}.000Z");
        let mut line = |kind: &str, content: Value| {
            let line = json!({"type": kind, "uuid": format!("{kind}{n}"), "sessionId": "s-1",
                "timestamp": time, "message": {"role": kind, "content": content}});
            body.push_str(&format!("{line}\n"));
        };
        if case.place == "message" {
            line("user", json!(case.text));
            continue;
        }
        let (name, input, result) = case.call();
        let id = format!("call-{n}");
        line(
            "assistant",
            json!([{"type": "tool_use", "id": id, "name": name, "input": input}]),
        );
        line(
            "user",
            json!([{"type": "tool_result", "tool_use_id": id, "content": result}]),
        );
    }
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("synthetic.jsonl");
    std::fs::write(&path, body).unwrap();
    let source = Source {
        client: ClientId::Claude,
        source_id: "claude.projects".into(),
        kind: SourceKind::Jsonl,
        path,
    };
    let mut options = DetailedEvaluationOptions::default();
    options.context.before = 2;
    options.context.tool_arguments = true;
    options.context.user_text = true;
    let scans = pipeline.scan_sources_detailed(std::slice::from_ref(&source), &options);
    let scan = scans.unwrap().remove(0);
    let sessions = |options: &SessionRecordOptions| {
        let page = read_session_records(&source, options).unwrap();
        let texts = page.records().iter().map(|record| record.text());
        texts.collect::<Vec<_>>().join("\n")
    };
    let mut bounded = SessionRecordOptions::default();
    bounded.content = SessionRecordContent::all();
    let mut full = SessionRecordOptions::full_transcript();
    full.content = SessionRecordContent::all();
    vec![
        ("event", json!(scan.events).to_string()),
        ("action v1", json!(scan.action_records()).to_string()),
        ("action v2", json!(scan.action_records_v2()).to_string()),
        ("session record", sessions(&bounded)),
        ("full session record", sessions(&full)),
    ]
}

/// What the hooks write to their telemetry for the calls of `cases`, and answer.
fn hooks_outputs(cases: &[&Case]) -> Vec<(&'static str, String)> {
    let mut harness = Harness::with_limits(generous(), |_| {});
    let mut answers = String::new();
    for (n, case) in cases.iter().enumerate() {
        let (name, input, result) = case.call();
        let id = format!("toolu_{n}");
        let answer = if case.place == "message" {
            None
        } else if case.place == "cut" {
            harness.pre(name, &id, input.clone());
            harness.post(name, &id, input, json!({"content": result}))
        } else if let Some(text) = result.as_str().filter(|text| *text != "done") {
            harness.pre_bash(&id, "synthetic-print");
            harness.post_bash(&id, "synthetic-print", text)
        } else {
            harness.pre(name, &id, input)
        };
        answers.push_str(&answer.unwrap_or_default().to_string());
    }
    let records = std::fs::read_to_string(harness.telemetry_path()).unwrap_or_default();
    vec![("hooks record", records), ("hooks answer", answers)]
}

/// The outputs that show each value.
type Shown = BTreeMap<String, BTreeSet<&'static str>>;

fn judged(
    shapes: &[(&'static str, &str)],
    seed: u64,
    count: usize,
    with_hooks: bool,
) -> (Vec<[Case; 2]>, Shown) {
    let mut random = Random(seed);
    let cases: Vec<_> = (0..count).map(|n| case(shapes, &mut random, n)).collect();
    let pipeline = Pipeline::builder().build().unwrap();
    let mut shown = Shown::new();
    for cases in cases.chunks(8) {
        for kind in 0..2 {
            let cases: Vec<_> = cases.iter().map(|pair| &pair[kind]).collect();
            let mut outputs = scan_outputs(&pipeline, &cases);
            if with_hooks {
                outputs.extend(hooks_outputs(&cases));
            }
            for case in &cases {
                for (output, text) in &outputs {
                    // Any part of it: a value can be cut short at both ends.
                    if case.parts.iter().any(|part| text.contains(part)) {
                        let shown = shown.entry(case.parts[0].clone()).or_default();
                        shown.insert(output);
                    }
                }
            }
        }
    }
    (cases, shown)
}

#[test]
fn a_planted_value_is_in_no_output() {
    let (cases, shown) = judged(SHAPES, SEED, CASES, true);
    let mut wrong = Vec::new();
    let mut add = |what: String, case: &Case| {
        let (shape, place, made_of) = (case.shape, case.place, &case.made_of);
        let start: String = case.text.chars().take(300).collect();
        wrong.push(format!("{what}: {shape}, {place}, {made_of}: {start:?}"));
    };
    for [secret, control] in &cases {
        if let Some(outputs) = shown.get(&secret.parts[0]) {
            add(format!("shown in {outputs:?}"), secret);
        }
        if control.has_control && !shown.contains_key(&control.parts[0]) {
            add("a control is not shown".to_owned(), control);
        }
    }
    // An output that shows nothing would hide every value.
    for (output, places) in OUTPUTS {
        for place in *places {
            let controls = cases.iter().map(|[_, control]| control);
            let controls = controls.filter(|case| case.is_short && case.place == *place);
            let (shows, not): (Vec<_>, Vec<_>) = controls.partition(|case| {
                let outputs = shown.get(&case.parts[0]);
                outputs.is_some_and(|outputs| outputs.contains(output))
            });
            // What is left of a cut result can be withheld, or its end be out of reach.
            let is_enough = if *place == "cut" {
                shows.len() > 2
            } else {
                shows.len() > 2 && not.is_empty()
            };
            if !is_enough {
                wrong.push(format!(
                    "{output} shows {} controls, not {}: {place}, {:?}",
                    shows.len(),
                    not.len(),
                    not.first().map(|case| &case.text)
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{}: {wrong:#?}", wrong.len());
}

/// Hooks read a bare list of text blocks as the JSON that it is. A name in another block
/// than its value is not masked there, as the documentation says.
#[test]
fn a_bare_list_of_blocks_is_read_block_by_block_in_hooks() {
    let shows = |blocks: [&str; 3]| {
        let blocks = blocks.map(|text| json!({"type": "text", "text": text}));
        let of = |response: Value| {
            let mut harness = Harness::with_limits(generous(), |_| {});
            harness.pre("mcp__server__run", "toolu_a", json!({"q": 1}));
            harness.post("mcp__server__run", "toolu_a", json!({"q": 1}), response);
            let records = std::fs::read_to_string(harness.telemetry_path()).unwrap();
            assert!(records.contains("result_finding"), "{records}");
            records.contains("Planted000001")
        };
        [of(json!(blocks)), of(json!({"content": blocks}))]
    };
    let one = r#"set(name="password", value="Planted000001")"#;
    assert_eq!(shows(["words", one, TOKEN]), [false, false]);
    let (name, value) = one.split_at(21);
    assert_eq!(shows([name, value, TOKEN]), [true, false]);
}

#[test]
fn what_is_not_masked_is_what_the_documentation_says() {
    for gap in NOT_MASKED {
        let (cases, shown) = judged(std::slice::from_ref(gap), SEED, 8, false);
        let is_shown = |[secret, _]: &[Case; 2]| shown.contains_key(&secret.parts[0]);
        assert!(cases.iter().any(is_shown), "{} is masked now", gap.0);
    }
}
