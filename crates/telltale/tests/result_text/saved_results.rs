//! Results that Claude Code saved to a file, of which the call keeps both ends.

use super::*;

const LINE: &str = "a line of ordinary synthetic output, as a build writes it.\n";
/// About where what is kept of each end stops.
const EDGE: std::ops::Range<usize> = 22_000..36_000;

/// What Claude Code writes in the session for a result that it saved: the start of it, to
/// a line end if there is one in its second half.
fn notice_of(text: &str) -> String {
    let start = text.as_bytes()[..text.len().min(2_000)]
        .utf8_chunks()
        .next();
    let start = start.map_or("", |start| start.valid());
    let end = start.rfind('\n').filter(|end| *end > 1_000);
    let start = &start[..end.unwrap_or(start.len())];
    format!(
        "<persisted-output>\nOutput too large (90KB). Full output saved to: \
        /p/s/tool-results/r.txt\n\nPreview (first 2KB):\n{start}\n...\n</persisted-output>"
    )
}

/// A session whose one result was saved as `text`.
fn saved(directory: &Path, text: &str) -> Source {
    let results = directory.join(SESSION).join("tool-results");
    std::fs::create_dir_all(&results).unwrap();
    std::fs::write(results.join("r.txt"), text).unwrap();
    let notice = notice_of(text);
    let record = json!({"type": "user", "uuid": "u1", "sessionId": SESSION, "timestamp": TIME,
        "message": {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "call-1", "content": notice}]}});
    let path = directory.join(format!("{SESSION}.jsonl"));
    std::fs::write(&path, format!("{record}\n")).unwrap();
    source(ClientId::Claude, "claude.projects", SourceKind::Jsonl, path)
}

/// Whether a saved result is shown is decided on all that was read of it, and the rules
/// read what is kept of it either way.
#[test]
fn a_saved_result_that_cannot_be_judged_is_detected_and_withheld() {
    let rules = synthetic();
    let needle = "result-needle Synth42\n";
    let undivided = format!("{}\n", "x".repeat(68_000));
    let of = |text: &str| {
        let directory = tempfile::tempdir().unwrap();
        credential_shapes::seen(&saved(directory.path(), text), &rules)
    };
    let shown = of(&format!("{}{needle}", LINE.repeat(3_000)));
    assert!(shown.1.len() > 1);
    assert!(shown.0.contains("Synth42"));
    // A bounded record holds the start alone.
    assert!(shown.2.iter().any(|(text, _)| text.contains("Synth42")));
    for (case, text) in [
        (
            "cut beside a line that redaction cannot divide",
            format!("{undivided}{needle}"),
        ),
        (
            "longer than redaction reads, at the end",
            format!("{}{needle}", LINE.repeat(6_000)),
        ),
        (
            "longer, at the start",
            format!("{needle}{}", LINE.repeat(6_000)),
        ),
        ("not read whole", format!("{needle}{}", LINE.repeat(30_000))),
    ] {
        let (output, found, records) = of(&text);
        assert_eq!(found, shown.1, "{case}");
        assert!(!output.contains("Synth42"), "{case}");
        assert_eq!(records.len(), 2, "{case}");
        for (text, truncated) in records {
            assert_eq!((text.as_str(), truncated), ("[redacted]", true), "{case}");
        }
        assert!(!output.contains("\"hash\":\"sha256"), "{case}");
    }
}

/// Whether the rule matched. A result that was cut has an entry of its own without one.
fn is_found(found: &[Value]) -> bool {
    found.iter().any(|entry| entry[0][0] == "synthetic.result")
}

/// Of a file that was read in part, nothing tells what the rest makes of it, whatever
/// lines remain. The rules read them.
#[test]
fn a_file_that_was_read_in_part_is_withheld_whatever_is_left_of_it() {
    let rules = synthetic();
    let padding = "x".repeat(1_200_000);
    let cases = [
        format!(
            "{{\"value\":\"result-needle Synth42\",\n\"name\":\"DB_PASSWORD\",\"data\":\"{padding}\"}}"
        ),
        format!("result-needle Synth42\n{padding}\n"),
    ];
    for (case, text) in cases.iter().enumerate() {
        let directory = tempfile::tempdir().unwrap();
        let seen = credential_shapes::seen(&saved(directory.path(), text), &rules);
        assert!(is_found(&seen.1), "case {case}");
        assert!(!seen.0.contains("Synth42"), "case {case}");
        let mut records = seen.2.iter();
        assert!(records.all(|(text, _)| text == "[redacted]"), "case {case}");
    }
}

/// How the room is shared goes by what was read, not by the lines that remain of it.
#[test]
fn the_start_of_a_file_that_was_read_in_part_has_all_the_room() {
    let mut text = LINE.repeat(40_000 / LINE.len());
    text.push_str("result-needle\n");
    text.push_str(&LINE.repeat(56 * 1024 / LINE.len()));
    text.push_str(&"x".repeat(1_200_000));
    let directory = tempfile::tempdir().unwrap();
    let source = saved(directory.path(), &text);
    assert!(is_found(&credential_shapes::seen(&source, &synthetic()).1));
}

/// A first line that has no room is left out, but its start is in the session. The rules
/// read it there, and it is shown as little as the file is: what it names can be behind.
#[test]
fn the_preview_of_a_line_that_is_left_out_is_read_and_withheld() {
    let rules = synthetic();
    let long = "x ".repeat(40_000);
    let start = "{\"value\":\"result-needle Synth42\",\"data\":\"";
    let lines = format!("\n{}", LINE.repeat(2_000));
    for (case, end) in ["", "\ndone", "\ndone\n", &lines].iter().enumerate() {
        let text = format!("{start}{long}\",\"name\":\"DB_PASSWORD\"}}{end}");
        let directory = tempfile::tempdir().unwrap();
        let (output, found, records) =
            credential_shapes::seen(&saved(directory.path(), &text), &rules);
        assert!(is_found(&found), "case {case}");
        assert_eq!(found.len(), 3, "case {case}: found once");
        assert!(!output.contains("Synth42"), "case {case}");
        let mut records = records.iter();
        assert!(records.all(|(text, _)| text == "[redacted]"), "case {case}");
    }
    // What is kept of the file is read beside it.
    let text = format!("{long}\n{}result-needle\n", LINE.repeat(2_000));
    let directory = tempfile::tempdir().unwrap();
    let seen = credential_shapes::seen(&saved(directory.path(), &text), &rules);
    assert!(is_found(&seen.1));
}

/// All that a scan gives out.
fn output(pipeline: &Pipeline, text: &str) -> String {
    let directory = tempfile::tempdir().unwrap();
    let scan = scan(pipeline, &saved(directory.path(), text), "saved");
    assert_eq!(scan.bounded_units().len(), 1);
    let events = serde_json::to_string(&scan.events).unwrap();
    format!("{events}{:?}", scan.action_findings)
}

#[test]
fn a_command_result_past_the_preview_is_found_at_both_ends() {
    let pipeline = synthetic();
    let filler = LINE.repeat(3_000);
    for (text, found) in [
        (format!("{LINE}result-needle\n{filler}"), true),
        (format!("{filler}result-needle\n{LINE}"), true),
        (format!("{filler}result-needle\n{filler}"), false),
    ] {
        assert_eq!(output(&pipeline, &text).contains("result-needle"), found);
    }
}

/// A secret that stands across what is kept and what is not: no part of it is given
/// out, whichever part is kept.
#[test]
fn no_part_of_a_secret_at_an_edge_is_given_out() {
    check_secrets_at_an_edge(output);
}

/// `output` is all that a scan of a result with this text gives out.
pub(super) fn check_secrets_at_an_edge(output: impl Fn(&Pipeline, &str) -> String) {
    let pipelines = [synthetic(), Pipeline::builder().build().unwrap()];
    let value = "Zx9KqL27vbTn48RwYs61Hd";
    let key_line = "Qm7RtXw2LpVz8NcBk5JsYf3HgDa9UeTo4MiPq6WnZr1SxCv0EbKyGuLhAjFdOt2";
    // One is longer than all that is kept of an end.
    let key = |lines: usize| {
        let body = format!("{key_line}\n").repeat(lines);
        format!("-----BEGIN RSA PRIVATE KEY-----\n{body}-----END RSA PRIVATE KEY-----")
    };
    let secrets = [
        format!("password=\n{value}"),
        format!("{{\n  \"client_secret\":\n    \"{value}\",\n"),
        format!("Authorization: Bearer\n  sk-synthetic-{value}"),
        key(30),
        key(900),
    ];
    let mut kept = 0;
    for (index, secret) in secrets.iter().enumerate() {
        for at in EDGE.step_by(5_000) {
            let near = LINE.repeat(at / LINE.len());
            let far = LINE.repeat(1_200);
            // The needles are words that the synthetic rule quotes with what is beside.
            let secret = format!("result-needle {secret}\nresult-needle\n");
            for text in [
                format!("{near}{secret}{far}"),
                format!("{far}{secret}{near}"),
            ] {
                for pipeline in &pipelines {
                    let output = output(pipeline, &text);
                    kept += usize::from(output.contains("result-needle"));
                    for whole in [value, key_line] {
                        for part in 0..=whole.len() - 8 {
                            let is_shown = output.contains(&whole[part..part + 8]);
                            assert!(!is_shown, "secret {index} near {at}, from {part}");
                        }
                    }
                }
            }
        }
    }
    assert!(kept > 10, "{kept}");
}
