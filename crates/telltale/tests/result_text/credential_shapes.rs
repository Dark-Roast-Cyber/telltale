//! Every credential shape redaction has a rule for, in a text block beside an
//! image and in an embedded resource: no record, event or action shows one.
//! All values are synthetic.

use super::*;
use telltale_core::{
    SessionRecordContent, SessionRecordOptions, SessionRecordText, read_session_records,
};
use telltale_schema::event::redact_multiline_full;

/// Mixed enough for the rules that ask for it; no part of it is a real value.
const BODY: &str = "Zq3Wt9LmP2kR7vX4nB8cY1dF6hJ0sA5uE3iO";
const VALUE: &str = "Synth.val-9x";

/// Each credential as text holds it, with the part no output may show. The
/// first of each group stands for its rule in texts that take long to read.
fn shapes() -> Vec<(String, &'static str, bool)> {
    let mut shapes = Vec::new();
    for group in [
        &["ghp_", "gho_", "ghu_", "ghs_", "ghr_"][..],
        &["github_pat_"],
        &["sk-", "sk-proj-"],
        &[
            "xoxb-", "xoxa-", "xoxc-", "xoxd-", "xoxe-", "xoxp-", "xoxr-", "xoxs-",
        ],
        &[
            "glpat-", "gloas-", "gldt-", "glrt-", "glrtr-", "glcbt-", "glptt-", "glft-", "glimt-",
            "glagent-", "glwt-", "glsoat-", "glffct-",
        ],
        &["hf_", "npm_"],
        &["Bearer ", "Basic "],
        // A long encoded run on its own.
        &[""],
    ] {
        for (index, prefix) in group.iter().enumerate() {
            shapes.push((format!("{prefix}{BODY}"), BODY, index == 0));
        }
    }
    shapes.push(("AKIAZQ3WT9LMP2KR7VX4".to_owned(), "ZQ3WT9LMP2KR7VX4", true));
    let token = format!("eyJhbGciOiJub25l.{BODY}.synthetic0signature");
    shapes.push((token, BODY, true));
    for (index, armor) in [
        "RSA PRIVATE KEY",
        "PRIVATE KEY",
        "OPENSSH PRIVATE KEY",
        "PGP PRIVATE KEY BLOCK",
    ]
    .into_iter()
    .enumerate()
    {
        let body = "Kx7Vb.body.Qz4Rt";
        let block = format!("-----BEGIN {armor}-----\n{body}\n-----END {armor}-----");
        shapes.push((block, body, index == 0));
    }
    // Values only the name before them tells, in each way to write one.
    let names = [
        "password",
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
    ];
    for name in names {
        for text in [
            format!("{name}={VALUE}"),
            format!("{name}: {VALUE}"),
            format!("\"{name}\": \"{VALUE}\""),
            format!("--{} {VALUE}", name.replace('_', "-")),
        ] {
            shapes.push((text, VALUE, name == "password"));
        }
    }
    for url in [
        format!("https://user:{VALUE}@host.example.invalid/x"),
        format!("https://host.example.invalid/x?access_token={VALUE}"),
        format!("https%3A%2F%2Fuser%3A{VALUE}%40host.example.invalid%2Fx"),
    ] {
        shapes.push((url, VALUE, true));
    }
    shapes
}

/// JSON text in one line, where each line break and quote is an escape.
fn escaped(text: &str) -> String {
    let encoded = Value::from(text).to_string();
    encoded[1..encoded.len() - 1].to_owned()
}

/// Up to `length` bytes with `credential` near the start, where evidence shows
/// text, and starting at each of `places`. Each stands on a line of its own.
fn text_with(credential: &str, json: bool, places: &[usize], length: usize) -> String {
    let write = |text: &str| if json { escaped(text) } else { text.to_owned() };
    let (credential, line, lead, end) = (
        write(credential),
        write("synthetic step\n"),
        write("result-needle\n"),
        write("\n"),
    );
    let mut text = format!("{lead}{credential}{end}");
    for &place in places {
        while text.len() + line.len() + lead.len() <= place {
            text.push_str(&line);
        }
        text.extend(std::iter::repeat_n('.', place - lead.len() - text.len()));
        text.push_str(&lead);
        text.push_str(&credential);
        if text.len() + end.len() <= length {
            text.push_str(&end);
        }
    }
    while text.len() + line.len() <= length {
        text.push_str(&line);
    }
    text
}

/// Everything a consumer gets of a source: records with whole and with cut
/// text, events and actions, with the bundled rules and with one that matches
/// beside each credential. Also whether that one matched text read whole.
fn outputs(source: &Source, pipelines: &[Pipeline]) -> (String, bool) {
    let mut output = String::new();
    let mut read = false;
    for pipeline in pipelines {
        let mut scans = pipeline
            .scan_sources_detailed(
                std::slice::from_ref(source),
                &DetailedEvaluationOptions::default(),
            )
            .unwrap();
        let scan = scans.remove(0);
        assert!(scan.failure().is_none() && scan.quarantined().is_empty());
        read |= !findings(&scan).0.is_empty() && scan.bounded_units().is_empty();
        output += &serde_json::to_string(&scan.events).unwrap();
        output += &format!("{:?}{:?}", scan.action_findings, scan.bounded_units());
        for finding in &scan.action_findings {
            output += &format!("{:?}", finding.rule_ids());
        }
    }
    for text in [SessionRecordText::Full, SessionRecordText::Bounded] {
        let mut options = SessionRecordOptions::default();
        options.content = SessionRecordContent::all();
        options.text = text;
        options.session_id = Some(
            if source.client == ClientId::OpenCode {
                "ses_1"
            } else {
                SESSION
            }
            .to_owned(),
        );
        let page = read_session_records(source, &options).unwrap();
        for record in page.records() {
            output += record.text();
            output.push('\n');
        }
    }
    (output, read)
}

/// Whether `output` shows the value or eight characters of it in a row.
fn shows(output: &str, secret: &str) -> bool {
    (0..=secret.len() - 8).any(|at| output.contains(&secret[at..at + 8]))
}

/// A result, its name in a failure, the value no output may show, and whether
/// its text is within the bound.
struct Case {
    name: String,
    content: Value,
    secret: &'static str,
    read: bool,
}

/// Checks each result in the first source and in one other, by turns: every
/// source hands the same text to the same redaction. One thread per source.
fn check(cases: &[Case]) {
    let kinds = sources(tempfile::tempdir().unwrap().path(), &json!([])).len();
    std::thread::scope(|scope| {
        for kind in 0..kinds {
            scope.spawn(move || {
                let pipelines = [synthetic(), Pipeline::builder().build().unwrap()];
                for (index, case) in cases.iter().enumerate() {
                    if kind != 0 && kind != 1 + index % (kinds - 1) {
                        continue;
                    }
                    let directory = tempfile::tempdir().unwrap();
                    let (client, source) = sources(directory.path(), &case.content).remove(kind);
                    let (output, read) = outputs(&source, &pipelines);
                    assert!(!shows(&output, case.secret), "{client}: {}", case.name);
                    // The text was there to be shown.
                    assert_eq!(read, case.read, "{client}: {}", case.name);
                }
            });
        }
    });
}

/// Across the old cut at 4,096 bytes and at the end of the text.
#[test]
fn no_shape_beside_an_image_is_shown() {
    let mut cases = Vec::new();
    for (credential, secret, _) in shapes() {
        for json in [false, true] {
            let length = if json {
                escaped(&credential).len()
            } else {
                credential.len()
            };
            let places = [4_096 - length / 2, 5_000 - length];
            let text = text_with(&credential, json, &places, 5_000);
            let name = format!("{} json {json}", credential.replace(secret, "…"));
            cases.push(Case {
                name,
                content: json!([text_block(&text), image(), resource(&text)]),
                secret,
                read: true,
            });
        }
    }
    check(&cases);
}

/// At the end of the longest text that is read, beside what else a call
/// holds, and across the text bound, where the text is replaced and none of it
/// is shown.
#[test]
fn no_shape_at_the_text_bound_is_shown() {
    const BOUND: usize = 65_536;
    const READ: usize = 60_000;
    let mut cases = Vec::new();
    for (credential, secret, _) in shapes().into_iter().filter(|shape| shape.2) {
        for json in [false, true] {
            let length = if json {
                escaped(&credential).len()
            } else {
                credential.len()
            };
            let name = format!("{} json {json}", credential.replace(secret, "…"));
            let full = text_with(&credential, json, &[READ - length], READ);
            assert_eq!(full.len(), READ);
            let over = text_with(&credential, json, &[BOUND - length / 2], BOUND + length);
            for (place, text) in [("end", full), ("across", over)] {
                let read = place == "end";
                cases.push(Case {
                    name: format!("{name} text {place}"),
                    content: json!([image(), text_block(&text)]),
                    secret,
                    read,
                });
                cases.push(Case {
                    name: format!("{name} resource {place}"),
                    content: json!([resource(&text), image()]),
                    secret,
                    read,
                });
            }
        }
    }
    check(&cases);
}

/// A credential split over two blocks reads as one split by a line break, as
/// in a result that is text alone: the halves are not joined, each is masked
/// as far as a rule knows it by itself, and an unnamed rest stays.
#[test]
fn a_credential_split_over_two_blocks_reads_as_one_split_over_two_lines() {
    let pipeline = synthetic();
    for (first, second, shown) in [
        (
            "result-needle ghp_Zq3Wt9LmP2kR7vX4",
            "nB8cY1dF6hJ0sA5uE3iO",
            "result-needle [redacted-secret] [encoded-blob]",
        ),
        (
            "result-needle password=",
            "Synth.val-9x",
            "result-needle password= [redacted-secret]",
        ),
        (
            "result-needle password=Synth",
            ".val-9x",
            "result-needle password=[redacted-secret] .val-9x",
        ),
    ] {
        for blocks in [
            json!([text_block(first), text_block(second)]),
            json!([text_block(first), image(), text_block(second)]),
            json!([text_block(first), resource(second)]),
        ] {
            let directory = tempfile::tempdir().unwrap();
            for (case, source) in sources(directory.path(), &blocks) {
                let evidence = findings(&scan(&pipeline, &source, case)).0;
                assert_eq!(evidence, vec![shown; held(case)], "{case}");
            }
        }
    }
}

/// A session record of a list result never shows a value that the evidence of
/// the same result masks, wherever the list splits it.
#[test]
fn a_record_masks_what_evidence_masks_of_a_split_credential() {
    let pipeline = synthetic();
    let mut options = SessionRecordOptions::default();
    options.content = SessionRecordContent::all();
    let mut shown = Vec::new();
    for (first, second, masked) in [
        ("result-needle password=", "Synth.val-9x", "Synth.val-9x"),
        ("result-needle api_key:", "Synth.val-9x", "Synth.val-9x"),
        (
            "result-needle Authorization: Bearer",
            "Synth.val-9x7Kq2",
            "Synth.val-9x7Kq2",
        ),
        ("result-needle password=Synth", ".val-9x", "password=Synth"),
        ("result-needle --password", "Synth.val-9x", "Synth.val-9x"),
        (
            "result-needle -----BEGIN PRIVATE KEY-----",
            "U3ludGhldGljS2V5Qm9keQ\n-----END PRIVATE KEY-----",
            "U3ludGhldGljS2V5Qm9keQ",
        ),
        (
            "result-needle ghp_Zq3Wt9LmP2kR7vX4",
            "nB8cY1dF6hJ0sA5uE3iO",
            "nB8cY1dF6hJ0sA5uE3iO",
        ),
    ] {
        for (shape, blocks) in [
            ("text", json!([text_block(first), text_block(second)])),
            (
                "image between",
                json!([text_block(first), image(), text_block(second)]),
            ),
            (
                "resource",
                json!([text_block(first), image(), resource(second)]),
            ),
            (
                "metadata",
                json!([{"type": "text", "text": first, "annotations": {"priority": 1}},
                    image(), text_block(second)]),
            ),
        ] {
            let directory = tempfile::tempdir().unwrap();
            for (case, source) in sources(directory.path(), &blocks) {
                let evidence = findings(&scan(&pipeline, &source, case)).0;
                let opencode = source.client == ClientId::OpenCode;
                options.session_id = Some(if opencode { "ses_1" } else { SESSION }.to_owned());
                let page = read_session_records(&source, &options).unwrap();
                let records = page.records().iter().map(|record| record.text());
                let records = records.collect::<Vec<_>>().join("\n");
                assert!(records.contains("result-needle"), "{case} {shape}");
                if evidence.iter().all(|text| !text.contains(masked)) && records.contains(masked) {
                    shown.push(format!("{case}: {shape}: {first}"));
                }
            }
        }
    }
    assert!(shown.is_empty(), "{} shown: {shown:#?}", shown.len());
}

/// A name in a text that is left out, and its value at the start of the next:
/// what redaction hides of the two together is not shown.
#[test]
fn no_value_is_shown_whose_name_was_left_out() {
    let mut cases = Vec::new();
    for (credential, secret, _) in shapes() {
        let (name, value) = credential.split_at(credential.find(secret).unwrap());
        let complete = format!("synthetic step\n{name}\n{value}\nresult-needle");
        if shows(&redact_multiline_full(&complete).0, secret) {
            continue;
        }
        let long = text_block(&format!("{}{name}", "synthetic step\n".repeat(4_400)));
        let value = text_block(&format!("{value}\nresult-needle"));
        let kept = text_block("result-needle");
        for images in [1, 70] {
            let mut content = vec![long.clone(), value.clone()];
            content.extend(vec![image(); images]);
            content.push(kept.clone());
            cases.push(Case {
                name: format!("{name}… beside {images} images"),
                content: json!(content),
                secret,
                read: false,
            });
        }
    }
    assert!(cases.len() > 20, "{}", cases.len());
    check(&cases);
}

/// The same of a value that an item or a member beside it names, in either order
/// and as far away as redaction looks.
#[test]
fn no_value_is_shown_whose_neighbours_name_was_left_out() {
    const FAKE: &str = "FAKEhunter2value";
    let mut cases = Vec::new();
    for (first, second) in [
        (r#"["x","--password","#, r#""FAKE","db"]"#),
        (r#"["sshpass","-p","#, r#""FAKE","ssh","h"]"#),
        ("- name: DB_PASSWORD", "  value: FAKE"),
        ("- value: 'FAKE two'", "  name: DB_PASSWORD"),
        (r#"{"password":"#, r#""FAKE"}"#),
        (r#"{"name":"DB_PASSWORD","#, r#""value":"FAKE"}"#),
        (r#"{"value":"FAKE","#, r#""name":"DB_PASSWORD"}"#),
        (r#"{"value":"FAKE","#, r#""key":"DB_PASSWORD"}"#),
    ] {
        let [first, second] = [first, second].map(|text| text.replace("FAKE", FAKE));
        let value_first = first.contains(FAKE);
        for words in [0, 16, 35, 50, 63] {
            let members = (0..10).map(|n| format!(r#""n{n}": "{}","#, "words ".repeat(words)));
            let members = members.collect::<Vec<_>>().join(" ");
            for near_value in [false, true] {
                let (mut before, mut after) = (first.clone(), second.clone());
                if words > 0 && near_value == value_first {
                    before += &members;
                } else if words > 0 {
                    after.insert_str(0, &members);
                }
                let complete = format!("{before}\n{after}\nresult-needle");
                if shows(&redact_multiline_full(&complete).0, FAKE) {
                    continue;
                }
                let long = "synthetic step\n".repeat(4_400);
                let texts = if value_first {
                    [
                        format!("result-needle\n{before}"),
                        format!("{after}\n{long}"),
                    ]
                } else {
                    [format!("{long}{before}"), format!("{after}\nresult-needle")]
                };
                for images in [1, 70] {
                    let mut content = texts
                        .iter()
                        .map(|text| text_block(text))
                        .collect::<Vec<_>>();
                    content.extend(vec![image(); images]);
                    content.push(text_block("result-needle"));
                    cases.push(Case {
                        name: format!("{first} {words} words {near_value} beside {images} images"),
                        content: json!(content),
                        secret: FAKE,
                        read: false,
                    });
                }
            }
        }
    }
    assert!(!cases.is_empty());
    check(&cases);
}

/// Texts of which the last holds the value. Redaction hides it beside all of them, but
/// not beside the first 26 and the one before it alone.
fn far_name() -> Vec<String> {
    // Reduced from a random list. `<.9>` and `<w9>` stand for nine dots or words.
    let mixed = [
        "password:\n'':['',",
        "'",
        "',{''",
        "''},''",
        ",l,'',",
        "'',[],'",
        "',.,'',",
        "'',{'''",
        "'['']''[''[{''",
        "'",
        "'[",
        "'",
        "']''}'",
        "'",
        "'']''{'",
        "'}'",
        "'",
        "'",
        "'",
        "'",
        "'[''",
        "'']''[''][[",
        "'",
        "']]''{'''",
        "'}''",
        "'",
        "'[''['']",
        ".],'Synth00099val-9x7Kq2<.213>', {'name': 'region', 'value",
        "',\n'name': 'password'}, 'Synth00104val-9x7Kq2', 'Synth00105val-9x7Kq2<.294>', 'Synth00106val-9x7Kq2<.188> more words', null,",
        " Synth00107val-9x7Kq2<.22>, Synth00108val-9x7Kq2<.80>, 'Synth00109val-9x7Kq2 more words', 'two Synth00110val-9x7Kq2', '<w195>', Synth00111val-9x7Kq2<.157>, '<w171>', null, 'Synth00112val-9x7Kq2<.153>', 'Synth00113val-9x7Kq2",
        "..', Synth00114val-9x7Kq2<.83>, 'Synth00115val-9x7Kq2<.215>', 'Synth00116val-9x7Kq2', null,{'note': 'Synth00117val-9x7Kq2',",
        " 'secrets':Synth00118val-9x7Kq2<.33>}, 'Synth00119val-9x7Kq2<.138>', 'two Synth00120val-9x7Kq2<.223>', 'Synth00121val-9x7Kq2<.53>', [\n'<w5>'], 'Synth00122val-9x7Kq2', 'two Synth00123val-9x7Kq2<.295>', Synth00124val-9x7Kq2<.10>,",
        " {'api_key': {'api_key'=[\n]}}, 'two Synth00125val-9x7Kq2', 'Synth00126val-9x7Kq2', 'Synth00127val-9x7Kq2<.250> more words",
        "', 'Synth00128val-9x7Kq2<.201> more words', Synth00129val-9x7Kq2<.123>,",
        "'two Synth00130val-9x7Kq2<.263>', 'Synth00131val-9x7Kq2'",
        ", 'Synth00132val-9x7Kq2<.40>', null, 'Synth00133val-9x7Kq2<.214>', {'name': 'api_token',\n    '",
        "'}",
        ",'Synth00140val-9x7Kq2",
    ];
    let filled = |text: &str| {
        let mut parts = text.split('<');
        let mut filled = parts.next().unwrap().to_owned();
        for part in parts {
            let (count, rest) = part.split_once('>').unwrap();
            let (sign, count) = count.split_at(1);
            let sign = if sign == "w" { "w " } else { sign };
            filled += &sign.repeat(count.parse().unwrap());
            filled += rest;
        }
        filled
    };
    mixed.map(filled).to_vec()
}

/// Every text and digest of a source's scan and records that a reader can see, with the
/// findings themselves apart: what matched, its scores and identities.
pub(super) fn seen(source: &Source, rules: &Pipeline) -> (String, Vec<Value>, Vec<(String, bool)>) {
    let scan = scan(rules, source, "seen");
    let mut found = Vec::new();
    let mut output = String::new();
    for event in &scan.events {
        let event = serde_json::to_value(event).unwrap();
        found.push(json!([
            event["rule_ids"],
            event["risk_score"],
            event["severity"]
        ]));
        output += &event.to_string();
    }
    for action in &scan.action_findings {
        let score = action.promotion_score();
        found.push(json!([
            action.rule_ids(),
            score,
            action.severity().as_str()
        ]));
        output += &format!("{action:?}");
    }
    let mut records = Vec::new();
    for text in [SessionRecordText::Full, SessionRecordText::Bounded] {
        let mut options = SessionRecordOptions::default();
        options.content = SessionRecordContent::all();
        options.text = text;
        let is_opencode = source.client == ClientId::OpenCode;
        options.session_id = Some(if is_opencode { "ses_1" } else { SESSION }.to_owned());
        for record in read_session_records(source, &options).unwrap().records() {
            if record.kind().as_str() == "tool_result" {
                records.push((record.text().to_owned(), record.truncated()));
            }
        }
    }
    (output, found, records)
}

/// Redaction reads nothing after a text that it cannot divide. A result that is cut there
/// is read by the rules, and withheld from every output, which says so: evidence and
/// records hold a marker, and no digest of the text.
#[test]
fn a_cut_result_that_cannot_be_judged_is_detected_and_withheld() {
    let mut long = far_name();
    let value = "Synth00140val-9x7Kq2.".repeat(239);
    *long.last_mut().unwrap() = format!(",'{value}{}", "x".repeat(5_000));
    let rules = synthetic();
    for (far, tail) in [(far_name(), 16_343), (long, 9_000)] {
        let mut blocks = vec!["w ".repeat(16_061), "x".repeat(5_000)];
        blocks.extend(far);
        blocks.push(format!("result-needle {}", "w ".repeat(tail)));
        let blocks = json!(
            blocks
                .iter()
                .map(|text| text_block(text))
                .collect::<Vec<_>>()
        );
        let directory = tempfile::tempdir().unwrap();
        let mut read = 0;
        for (case, source) in sources(directory.path(), &blocks) {
            let (output, found, records) = seen(&source, &rules);
            assert!(!output.contains("Synth00140val"), "{case}, {tail}");
            let mut shown = records.iter().map(|(text, _)| text);
            assert!(
                shown.all(|text| !text.contains("Synth00140val")),
                "{case}, {tail}"
            );
            if found.is_empty() {
                continue;
            }
            read += 1;
            assert!(!output.contains("result-needle"), "{case}, {tail}");
            assert_eq!(records.len(), 2, "{case}");
            for (text, truncated) in records {
                assert_eq!((text.as_str(), truncated), ("[redacted]", true), "{case}");
            }
            let scan = scan(&rules, &source, case);
            for event in &scan.events {
                let event = serde_json::to_value(event).unwrap();
                for item in event["evidence"].as_array().unwrap() {
                    if item["field"] == "tool_result" {
                        assert_eq!(item["redacted_value"], "[redacted]", "{case}");
                        assert_eq!(item.get("hash"), None, "{case}");
                    }
                }
            }
            for evidence in scan
                .action_findings
                .iter()
                .flat_map(|action| action.evidence())
            {
                assert_eq!(evidence.redacted_value(), "[redacted]", "{case}");
                assert_eq!(evidence.highlight(), None, "{case}");
                assert!(
                    evidence.elided_before() && evidence.elided_after(),
                    "{case}"
                );
            }
        }
        assert!(read > 3, "the end is read of most: {read}");
    }
}

/// The findings of a cut result do not depend on whether it is withheld.
#[test]
fn a_withheld_result_has_the_findings_of_one_that_is_shown() {
    let rules = synthetic();
    let of = |first: &str| {
        let blocks = json!([
            text_block(first),
            text_block("result-needle Synth42"),
            image(),
        ]);
        let directory = tempfile::tempdir().unwrap();
        let sources = sources(directory.path(), &blocks);
        let seen = sources
            .iter()
            .map(|(case, source)| (*case, seen(source, &rules)));
        seen.collect::<Vec<_>>()
    };
    let (words, undivided) = ("some plain words\n".repeat(4_000), "x".repeat(68_000));
    let (shown, withheld) = (of(&words), of(&undivided));
    for ((case, shown), (_, withheld)) in shown.into_iter().zip(withheld) {
        assert!(!shown.1.is_empty(), "{case}");
        assert_eq!(shown.1, withheld.1, "{case}");
        assert!(shown.0.contains("result-needle Synth42"), "{case}");
        assert!(!withheld.0.contains("Synth42"), "{case}");
        assert!(
            shown
                .2
                .iter()
                .all(|(text, _)| text.contains("result-needle")),
            "{case}"
        );
        assert!(
            withheld.2.iter().all(|(text, _)| text == "[redacted]"),
            "{case}"
        );
    }
}

/// What fits an event is counted with the texts themselves, so an event of withheld
/// results holds as many matches as one of results that are shown.
#[test]
fn withheld_results_take_the_room_of_shown_ones_in_an_event() {
    // Each of five rules shows the text: few calls fill an event.
    let mut rules = Pipeline::builder().without_bundled_defaults();
    for n in 0..5 {
        let rule = RULES.replace("synthetic.result", &format!("synthetic.result{n}"));
        rules = rules.rules_document(rule.replace("5a5b6c1e", &format!("5a5b6c1{n}")));
    }
    let rules = rules.build().unwrap();
    let event_of = |first: &str| {
        let needle = format!("result-needle {}", "w ".repeat(400));
        let blocks = json!([text_block(first), text_block(&needle), image()]);
        let lines = (0..400).map(|call| {
            let id = format!("call-{call}");
            json!({"type": "user", "uuid": format!("u{call}"), "sessionId": SESSION,
                "timestamp": TIME, "message": {"role": "user", "content": [
                    {"type": "tool_result", "tool_use_id": id, "content": blocks}]}})
        });
        let directory = tempfile::tempdir().unwrap();
        let lines = lines.collect::<Vec<_>>();
        let source = jsonl(
            directory.path(),
            ClientId::Claude,
            "claude.projects",
            &lines,
        );
        let scan = scan(&rules, &source, "sizes");
        let mut texts = 0;
        let mut items = Vec::new();
        for event in &scan.events {
            let event = serde_json::to_value(event).unwrap();
            for item in event["evidence"].as_array().unwrap() {
                let is_shown = item["redacted_value"].to_string().contains("result-needle");
                texts += usize::from(is_shown);
                let omitted = item["field"].as_str().unwrap().contains("omitted");
                let count = omitted.then(|| item["redacted_value"].clone());
                items.push(json!([item["field"], item["rule_id"], count]));
            }
            items.push(json!([event["event_type"], event["timeline_anchors"]]));
        }
        (texts, items)
    };
    let shown = event_of(&"some plain words\n".repeat(4_000));
    let withheld = event_of(&"x".repeat(68_000));
    assert!(shown.0 > 0 && shown.0 < 2_000, "{}", shown.0);
    assert_eq!(withheld.0, 0);
    assert_eq!(shown.1, withheld.1);
}
