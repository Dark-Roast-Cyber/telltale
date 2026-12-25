//! Observations handed over while a source is acquired.

use super::super::super::{AccountingCoverage, LargeSource, ObservationSink, acquire_large_source};
use super::*;
use crate::acquisition::{LargeSourceBytes, LatestSessions};
use telltale_schema::observation::SourceScale;

/// Keeps what a sink is told.
#[derive(Default)]
struct Told {
    scale: Option<SourceScale>,
    observations: Vec<CanonicalObservationV2>,
    parts: usize,
    discarded: bool,
    /// How often it may be asked before it stops.
    asked: Option<usize>,
}

impl ObservationSink for Told {
    fn start(&mut self, scale: SourceScale, latest: &LatestSessions) {
        assert!(self.scale.is_none() && self.observations.is_empty());
        assert!(!latest.leaves_out());
        self.scale = Some(scale);
    }

    fn stops(&mut self) -> bool {
        self.asked.as_mut().is_some_and(|left| {
            *left = left.saturating_sub(1);
            *left == 0
        })
    }

    fn take(&mut self, mut observations: Vec<CanonicalObservationV2>) {
        assert!(self.scale.is_some() && !observations.is_empty() && !self.discarded);
        self.parts += 1;
        self.observations.append(&mut observations);
    }

    fn discard(&mut self) {
        self.discarded = true;
    }
}

/// A sink takes what a batch holds, a record at a time, and the rest of the
/// batch is the same, quarantined and replaced units and tool counts included.
#[test]
fn a_sink_takes_the_observations_of_a_batch() {
    let long = "x".repeat(100_000);
    let envelope = |session: &str| {
        vec![
            json!({"type":"user",session:"s","content":"a"}),
            json!({"type":"tool_call",session:"s","call_id":"c","name":"unlisted","arguments":{"command":long}}),
            json!({"type":"tool_call",session:"s","call_id":"d","name":"bad name\u{1}","arguments":{}}),
            json!({"type":"tool_result",session:"s","call_id":"c","result":"ok"}),
        ]
    };
    let cases = [
        (
            ClientId::Claude,
            "claude.projects",
            vec![
                json!({"type":"user","sessionId":"s","message":{"role":"user","content":"a"}}),
                json!({"type":"assistant","sessionId":"s","message":{"role":"assistant","content":[
                    {"type":"text","text":"b"},
                    {"type":"tool_use","id":"c","name":"Unlisted","input":{"command":long}}]}}),
                json!({"type":"assistant","sessionId":"s","message":{"role":"assistant","content":[
                    {"type":"tool_use","id":"d","name":"bad\u{1}","input":{}}]}}),
            ],
        ),
        (
            ClientId::Codex,
            "codex.sessions",
            vec![
                json!({"type":"session_meta","payload":{"id":"s"}}),
                codex_message("m", Some("t"), &["a"]),
                codex_event("a"),
                codex_message("n", Some("t"), &["b"]),
                codex_call("c"),
            ],
        ),
        (
            ClientId::OpenClaw,
            "openclaw.agents",
            envelope("session_id"),
        ),
        (ClientId::Qwen, "qwen.projects", envelope("sessionId")),
        (
            ClientId::Pi,
            "pi.sessions",
            vec![
                json!({"type":"message","message":{"role":"user","content":"a"}}),
                json!({"type":"session","id":"s"}),
                json!({"type":"message","message":{"role":"assistant","model":"m","content":[
                    {"type":"toolCall","id":"c","name":"unlisted","arguments":{"command":long}}]}}),
            ],
        ),
    ];
    for (client, source_id, lines) in cases {
        let directory = tempdir().unwrap();
        let path = directory.path().canonicalize().unwrap().join("s.jsonl");
        let text = |lines: &[Value]| lines.iter().map(|l| format!("{l}\n")).collect::<String>();
        std::fs::write(&path, text(&lines)).unwrap();
        let source = jsonl_source(client, source_id, path);
        let expected = acquire_source(&source, options()).unwrap();
        let mut told = Told::default();
        let LargeSource {
            batch,
            activity_incomplete,
            read_in_part,
            may_read_more,
        } = acquire_large_source(&source, options(), LargeSourceBytes::default(), &mut told)
            .unwrap();
        assert!(!activity_incomplete && !read_in_part && !may_read_more);
        assert!(batch.observations.is_empty());
        let shown = |observations: &[CanonicalObservationV2]| format!("{observations:?}");
        assert_eq!(
            shown(&told.observations),
            shown(&expected.observations),
            "{client:?}"
        );
        assert!(told.parts > 1 && !told.discarded, "{client:?}");
        assert_eq!(told.scale, Some(expected.source_scale));
        assert_eq!(batch.accounting, expected.accounting, "{client:?}");
        assert_eq!(batch.quarantined, expected.quarantined, "{client:?}");
        assert_eq!(batch.bounded, expected.bounded, "{client:?}");
        assert!(
            !expected.quarantined.is_empty()
                || !expected.bounded.is_empty()
                || client == ClientId::Codex
        );

        // What cannot be read is passed over, and the rest is the same.
        let mut broken = lines.iter().map(|l| format!("{l}\n")).collect::<Vec<_>>();
        broken.insert(2, "{\n".to_owned());
        broken.push("[1]\n\n{\"type\":\n".to_owned());
        std::fs::write(&source.path, broken.concat()).unwrap();
        assert!(acquire_source(&source, options()).is_err());
        let mut told = Told::default();
        let large =
            acquire_large_source(&source, options(), LargeSourceBytes::default(), &mut told)
                .unwrap();
        assert_eq!(told.observations.len(), expected.observations.len());
        let text = |o: &CanonicalObservationV2| format!("{:?} {:?}", o.session_id(), o.body());
        for (whole, large) in expected.observations.iter().zip(&told.observations) {
            assert_eq!(text(whole), text(large), "{client:?}");
        }
        let unreadable = large.batch.quarantined.iter();
        let unreadable = unreadable.filter(|unit| unit.code == "unreadable_record");
        let places = unreadable.map(|unit| unit.source_sequence);
        let count = lines.len() as u64;
        assert_eq!(places.collect::<Vec<_>>(), [2, count + 1, count + 2]);
        let accounting = large.batch.accounting;
        assert_eq!(accounting.coverage, AccountingCoverage::PartialSource);
        assert_eq!(
            accounting.sessions, expected.accounting.sessions,
            "{client:?}"
        );
    }
}

/// A source of which every record fails is a failure, not an empty source.
#[test]
fn a_large_source_without_a_valid_record_fails() {
    for text in ["{\n[]\n", "\u{1}\n"] {
        let directory = tempdir().unwrap();
        let path = directory.path().canonicalize().unwrap().join("s.jsonl");
        std::fs::write(&path, text).unwrap();
        let source = jsonl_source(ClientId::Claude, "claude.projects", path);
        let mut told = Told::default();
        let error =
            acquire_large_source(&source, options(), LargeSourceBytes::default(), &mut told).err();
        assert_eq!(error, Some(AcquisitionError::SourceRead));
        assert!(told.scale.is_none() && told.observations.is_empty());
    }
}

fn large(client: ClientId, source_id: &str, lines: &[String]) -> (Told, LargeSource) {
    let directory = tempdir().unwrap();
    let path = directory.path().canonicalize().unwrap().join("s.jsonl");
    std::fs::write(&path, lines.join("\n")).unwrap();
    let source = jsonl_source(client, source_id, path);
    let mut told = Told::default();
    let large =
        acquire_large_source(&source, options(), LargeSourceBytes::default(), &mut told).unwrap();
    (told, large)
}

/// A rollout that numbers its records goes on after one that is damaged, or whose
/// number is not the next: each is known by the number it has. One that repeats
/// a number is not read, because two records would be the same one. Where numbers
/// break off and no unreadable line stands for them, records are missing.
#[test]
fn a_large_rollout_goes_on_after_a_wrong_ordinal() {
    let line = |ordinal: u64| {
        let text = format!("text {ordinal}");
        let mut message = codex_message(&text, Some("t"), &[&text]);
        message["ordinal"] = json!(ordinal);
        message.to_string()
    };
    let header = json!({"type":"session_meta","ordinal":0,
        "payload":{"id":"s","history_mode":"paginated"}});
    let bad = |text: &str| text.to_owned();
    // It has a number, and is not wrapped as it must be.
    let numbered = |ordinal: u64| {
        json!({"ordinal":ordinal,"type":"event_msg","payload":{"type":"web_search_call"}})
            .to_string()
    };
    let (unread, missing) = ("unreadable_record", "missing_records");
    for (rest, units, read) in [
        // In place of a record, and between two.
        (
            vec![line(1), bad("{"), line(3), line(4)],
            vec![(2, unread)],
            vec![1, 3, 4],
        ),
        (
            vec![line(1), bad("{"), line(2), line(3)],
            vec![(2, unread)],
            vec![1, 2, 3],
        ),
        (
            vec![line(1), bad("{}"), line(3), line(4)],
            vec![(2, unread)],
            vec![1, 3, 4],
        ),
        (
            vec![line(1), bad("{}"), line(2), line(3)],
            vec![(2, unread)],
            vec![1, 2, 3],
        ),
        // Two for two, and one for more than one.
        (
            vec![line(1), bad("{"), bad("{}"), line(4)],
            vec![(2, unread), (3, unread)],
            vec![1, 4],
        ),
        (
            vec![line(1), bad("{"), line(4), line(5)],
            vec![(2, unread), (3, missing)],
            vec![1, 4, 5],
        ),
        // Deleted, reordered and replayed ones.
        (
            vec![line(1), line(4), line(5)],
            vec![(2, missing)],
            vec![1, 4, 5],
        ),
        (
            vec![line(1), line(9), line(2), line(3)],
            vec![(2, missing), (3, missing)],
            vec![1, 9, 2, 3],
        ),
        (
            vec![line(1), line(2), line(1), line(3)],
            vec![(3, unread)],
            vec![1, 2, 3],
        ),
        (
            vec![line(5), line(6), line(5), line(7)],
            vec![(1, missing), (3, unread)],
            vec![5, 6, 7],
        ),
        (
            vec![line(u64::MAX), line(1), line(2)],
            vec![(1, missing), (2, missing)],
            vec![u64::MAX, 1, 2],
        ),
        // A replayed one does not stand for one that is missing.
        (
            vec![line(1), line(2), line(1), line(4)],
            vec![(3, unread), (4, missing)],
            vec![1, 2, 4],
        ),
        // One that cannot be read itself tells that others are missing before it.
        (
            vec![line(1), numbered(4), line(5)],
            vec![(2, missing), (2, unread)],
            vec![1, 5],
        ),
    ] {
        let lines = [vec![header.to_string()], rest].concat();
        let (told, large) = large(ClientId::Codex, "codex.sessions", &lines);
        let listed = large.batch.quarantined.iter();
        let listed = listed.map(|unit| (unit.source_sequence, unit.code));
        assert_eq!(listed.collect::<Vec<_>>(), units, "{lines:?}");
        assert_eq!(large.read_in_part, !units.is_empty());
        let sequences = told.observations.iter();
        let sequences = sequences.map(|o| o.source().source_sequence().unwrap());
        assert_eq!(sequences.collect::<Vec<_>>(), read, "{lines:?}");
    }
}

/// A subagent's rollout starts with copies of its parent's records. One among its
/// own that has the number of a copy is not where it should be, and copies can be
/// missing.
#[test]
fn a_large_rollout_reports_a_broken_inherited_history() {
    let line = |ordinal: u64| {
        let text = format!("text {ordinal}");
        let mut message = codex_message(&text, Some("t"), &[&text]);
        message["ordinal"] = json!(ordinal);
        message.to_string()
    };
    let header = json!({"type":"session_meta","ordinal":0,"payload":{"id":"s",
        "history_mode":"paginated","subagent_history_start_ordinal":3}});
    let missing = "missing_records";
    for (ordinals, units, read) in [
        (vec![1, 2, 3, 4], vec![], vec![3, 4]),
        (vec![1, 3, 4], vec![(2, missing)], vec![3, 4]),
        (
            vec![1, 3, 2, 4],
            vec![(2, missing), (3, missing), (4, missing)],
            vec![3, 4],
        ),
        // It ends before its own history.
        (vec![1], vec![(2, missing)], vec![]),
    ] {
        let rest = ordinals.iter().map(|ordinal| line(*ordinal));
        let lines = [header.to_string()].into_iter().chain(rest);
        let (told, large) = large(
            ClientId::Codex,
            "codex.sessions",
            &lines.collect::<Vec<_>>(),
        );
        let listed = large.batch.quarantined.iter();
        let listed = listed.filter(|unit| unit.code != "foreign_thread_item");
        let listed = listed.map(|unit| (unit.source_sequence, unit.code));
        assert_eq!(listed.collect::<Vec<_>>(), units, "{ordinals:?}");
        assert_eq!(large.read_in_part, !units.is_empty(), "{ordinals:?}");
        let sequences = told.observations.iter();
        let sequences = sequences.map(|o| o.source().source_sequence().unwrap());
        assert_eq!(sequences.collect::<Vec<_>>(), read, "{ordinals:?}");
    }
}

/// The results a session keeps in files of their own are read with it: what is read
/// of both is at most the limit, and both count for the work it is allowed.
#[test]
fn a_large_session_and_its_saved_results_share_the_limit() {
    let directory = tempdir().unwrap();
    let project = directory.path().canonicalize().unwrap();
    let results = project.join("s/tool-results");
    std::fs::create_dir_all(&results).unwrap();
    let saved = "x".repeat(60_000);
    std::fs::write(results.join("one.txt"), &saved).unwrap();
    let notice = "<persisted-output>\nOutput too large (1MB). Full output saved to: /s/tool-results/one.txt\n</persisted-output>";
    let lines = (0..3).map(|at| {
        json!({"type":"user","sessionId":"s","message":{"role":"user","content":[
            {"type":"tool_result","tool_use_id":format!("c{at}"),"content":notice}]}})
        .to_string()
    });
    let path = project.join("s.jsonl");
    let mut text = lines.collect::<Vec<_>>().join("\n") + "\n";
    // Nothing is read of what this is.
    let filler = json!({"type":"file-history-snapshot"}).to_string();
    text += &format!("{filler}{}\n", " ".repeat(1 << 20)).repeat(127);
    std::fs::write(&path, &text).unwrap();
    let source = jsonl_source(ClientId::Claude, "claude.projects", path);
    let read = |most: usize| {
        let mut told = Told::default();
        let most = LargeSourceBytes::admitted_by(Some(most as u64));
        acquire_large_source(&source, options(), most, &mut told).unwrap();
        let results = told.observations.iter().filter(|o| match o.body() {
            ObservationBody::Tool(tool) => tool.result() == Some(&JsonValue::string(&saved)),
            _ => false,
        });
        (results.count(), told.scale.unwrap())
    };
    let scale = |saved: usize| SourceScale::for_source_bytes(text.len() + saved);
    assert_eq!(read(200 << 20), (3, scale(3 * saved.len())));
    assert_eq!(read(text.len() + 150_000), (2, scale(150_000)));
    // What is no text was read all the same.
    std::fs::write(results.join("two.txt"), vec![0xff; 60_000]).unwrap();
    let text = text.replacen("one.txt", "two.txt", 1);
    std::fs::write(&source.path, &text).unwrap();
    assert_eq!(read(text.len() + 150_000).0, 1);
}

/// A last line that nothing finishes is reported once nothing wrote to the file for
/// some time. A file whose time is still to come tells no such time, so it is not
/// waited for.
#[test]
fn an_unfinished_line_is_reported_whatever_the_time_of_the_file() {
    use std::time::{Duration, SystemTime};
    let directory = tempdir().unwrap();
    let path = directory.path().canonicalize().unwrap().join("s.jsonl");
    let record = json!({"type":"user","sessionId":"s","message":{"role":"user","content":"a"}});
    std::fs::write(&path, format!("{record}\n{{\"type\":")).unwrap();
    let source = jsonl_source(ClientId::Claude, "claude.projects", path.clone());
    let now = SystemTime::now();
    let hour = Duration::from_secs(3_600);
    for (time, reported) in [(now, false), (now - hour, true), (now + hour, true)] {
        let file = std::fs::File::options().write(true).open(&path).unwrap();
        file.set_modified(time).unwrap();
        let mut told = Told::default();
        let large =
            acquire_large_source(&source, options(), LargeSourceBytes::default(), &mut told);
        let units = large.unwrap().batch.quarantined;
        let codes = units.iter().map(|unit| unit.code).collect::<Vec<_>>();
        let expected: &[&str] = if reported {
            &["source_ends_unfinished"]
        } else {
            &[]
        };
        assert_eq!(codes, expected);
    }
}

/// A record whose session or metadata is refused is withheld by itself, and one
/// that cannot be mapped too.
#[test]
fn a_record_that_fails_leaves_the_rest() {
    let user =
        |session: &str, text: &str| json!({"type":"user","session_id":session,"content":text});
    let lines = [
        user("s", "a"),
        user("bad\u{1}session", "b"),
        json!({"type":"nothing known","session_id":"s","content":"c"}),
        user("s", "d"),
    ];
    let lines = lines.map(|line| line.to_string());
    let (told, large) = large(ClientId::OpenClaw, "openclaw.agents", &lines);
    let codes = large.batch.quarantined.iter().map(|unit| unit.code);
    assert_eq!(
        codes.collect::<Vec<_>>(),
        ["invalid_session_attestation", "unknown_discriminator"]
    );
    assert_eq!(told.observations.len(), 2);
    assert!(large.read_in_part);
}

/// Accounting holds a number of hosts. A source with more is evaluated all the
/// same, and says that its activity is incomplete.
#[test]
fn full_accounting_leaves_the_observations() {
    let lines = (0..crate::acquisition::MAX_CONTRIBUTION_KEYS + 10)
        .map(|at| {
            json!({"type":"tool_call","session_id":"s","call_id":format!("c{at}"),"name":"exec",
                "arguments":{"command":format!("curl https://host-{at}.example/")}})
            .to_string()
        })
        .collect::<Vec<_>>();
    let (told, large) = large(ClientId::OpenClaw, "openclaw.agents", &lines);
    assert_eq!(told.observations.len(), lines.len());
    assert!(large.activity_incomplete && large.batch.quarantined.is_empty());
    assert_eq!(
        large.batch.accounting.coverage,
        AccountingCoverage::PartialSource
    );
}

/// A sink that stops is asked at every record of each pass, and gets no more.
#[test]
fn a_large_source_is_read_no_further_once_its_sink_stops() {
    let line = json!({"type":"user","session_id":"s","content":"a"}).to_string();
    let directory = tempdir().unwrap();
    let path = directory.path().canonicalize().unwrap().join("s.jsonl");
    std::fs::write(&path, format!("{line}\n").repeat(5)).unwrap();
    let source = jsonl_source(ClientId::OpenClaw, "openclaw.agents", path);
    let read = |asked: usize| {
        let mut told = Told {
            asked: Some(asked),
            ..Told::default()
        };
        let most = LargeSourceBytes::default();
        let read = acquire_large_source(&source, options(), most, &mut told);
        (read.is_ok(), told.observations.len())
    };
    // While it is read, while it is counted, and while it is handed over.
    for asked in 1..=15 {
        assert_eq!(read(asked), (false, asked.saturating_sub(11)), "{asked}");
    }
    assert_eq!(read(16), (true, 5));
}

/// What is over the limit of the read is reported, and the rest valid.
#[test]
fn a_large_source_is_read_up_to_its_limit() {
    let line = |text: &str| json!({"type":"user","session_id":"s","content":text}).to_string();
    let directory = tempdir().unwrap();
    let path = directory.path().canonicalize().unwrap().join("s.jsonl");
    std::fs::write(&path, [line("a"), line("b"), line("c")].join("\n")).unwrap();
    let source = jsonl_source(ClientId::OpenClaw, "openclaw.agents", path);
    let bytes = |lines: u64| Some(lines * (line("a").len() as u64 + 1));
    for (limit, read) in [(bytes(2), 2), (bytes(3), 3), (Some(u64::MAX), 3), (None, 3)] {
        let mut told = Told::default();
        let most = LargeSourceBytes::admitted_by(limit);
        let large = acquire_large_source(&source, options(), most, &mut told).unwrap();
        assert_eq!(told.observations.len(), read);
        let codes = large.batch.quarantined.iter().map(|unit| unit.code);
        let expected = (read == 2).then_some("source_ceiling_exceeded");
        assert_eq!(codes.collect::<Vec<_>>(), Vec::from_iter(expected));
        assert_eq!(large.read_in_part, read == 2);
        // Another read would end there too.
        assert!(!large.may_read_more);
    }
}

/// The start of a record at the end may still be written, so it is said only of a
/// source nothing wrote to for a while, and read again until then. However many
/// records are listed before it, the end of a source is.
#[test]
fn a_last_record_that_stays_unfinished_is_reported() {
    let line = json!({"type":"user","session_id":"s","content":"a"}).to_string();
    let directory = tempdir().unwrap();
    let path = directory.path().canonicalize().unwrap().join("s.jsonl");
    let bad = "{\n".repeat(65_536);
    for before in ["", bad.as_str()] {
        std::fs::write(&path, format!("{line}\n{before}{}", &line[..20])).unwrap();
        let file = std::fs::File::options().write(true).open(&path).unwrap();
        for (minutes, reported) in [(0, false), (9, false), (11, true)] {
            let age = std::time::Duration::from_secs(minutes * 60);
            file.set_modified(std::time::SystemTime::now() - age)
                .unwrap();
            let source = jsonl_source(ClientId::OpenClaw, "openclaw.agents", path.clone());
            let mut told = Told::default();
            let most = LargeSourceBytes::default();
            let large = acquire_large_source(&source, options(), most, &mut told).unwrap();
            assert_eq!(told.observations.len(), 1);
            let end = large.batch.quarantined.last();
            let end = end.filter(|unit| unit.code == "source_ends_unfinished");
            assert_eq!(end.is_some(), reported, "{minutes}");
            assert_eq!(large.read_in_part, reported || !before.is_empty());
            assert_eq!(large.may_read_more, !reported || !before.is_empty());
        }
    }
}
