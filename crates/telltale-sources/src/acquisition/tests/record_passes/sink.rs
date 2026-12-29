//! Observations handed over while a source is acquired.

use super::super::super::{AccountingCoverage, LargeSource, ObservationSink, acquire_large_source};
use super::*;
use crate::acquisition::{LargeSourceBytes, LatestSessions};
use telltale_schema::observation::SourceScale;

/// Keeps what a sink is told.
#[derive(Default)]
pub(super) struct Told {
    scale: Option<SourceScale>,
    pub(super) observations: Vec<CanonicalObservationV2>,
    parts: usize,
    /// The most observations that came at once.
    pub(super) most: usize,
    /// How many observations it takes before it stops.
    pub(super) holds: Option<usize>,
    discarded: bool,
    discards: usize,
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
        if self
            .holds
            .is_some_and(|most| self.observations.len() >= most)
        {
            return true;
        }
        self.asked.as_mut().is_some_and(|left| {
            *left = left.saturating_sub(1);
            *left == 0
        })
    }

    fn take(&mut self, mut observations: Vec<CanonicalObservationV2>) {
        assert!(self.scale.is_some() && !observations.is_empty() && !self.discarded);
        self.parts += 1;
        self.most = self.most.max(observations.len());
        self.observations.append(&mut observations);
    }

    fn discard(&mut self) {
        self.discarded = true;
        self.discards += 1;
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
            read_in_part,
            may_read_more,
            unlisted_bounded,
        } = acquire_large_source(&source, options(), LargeSourceBytes::default(), &mut told)
            .unwrap();
        assert!(!read_in_part && !may_read_more && unlisted_bounded == 0);
        assert_eq!(batch.skipped_contributions, expected.skipped_contributions);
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
        // Two Codex messages that decide together stay beside each other.
        let at = if client == ClientId::Codex { 1 } else { 2 };
        broken.insert(at, "{\n".to_owned());
        broken.push("[1]\n\n{\"type\":\n".to_owned());
        std::fs::write(&source.path, broken.concat()).unwrap();
        let whole = acquire_source(&source, options()).unwrap();
        let mut told = Told::default();
        let large =
            acquire_large_source(&source, options(), LargeSourceBytes::default(), &mut told)
                .unwrap();
        assert_eq!(shown(&told.observations), shown(&whole.observations));
        assert_eq!(large.batch.quarantined, whole.quarantined, "{client:?}");
        assert_eq!(large.batch.accounting, whole.accounting, "{client:?}");
        assert!(!large.read_in_part && !large.may_read_more);
        assert_eq!(told.observations.len(), expected.observations.len());
        let text = |o: &CanonicalObservationV2| format!("{:?} {:?}", o.session_id(), o.body());
        for (whole, large) in expected.observations.iter().zip(&told.observations) {
            assert_eq!(text(whole), text(large), "{client:?}");
        }
        let unreadable = large.batch.quarantined.iter();
        let unreadable = unreadable.filter(|unit| unit.code == "unreadable_record");
        let places = unreadable.map(|unit| unit.source_sequence);
        let count = lines.len() as u64;
        assert_eq!(
            places.collect::<Vec<_>>(),
            [at as u64, count + 1, count + 2]
        );
        let accounting = large.batch.accounting;
        assert_eq!(accounting.coverage, AccountingCoverage::PartialSource);
        // Of a file with an owner its damaged lines are the owner's too.
        let ([session], [clean]) = (&accounting.sessions[..], &expected.accounting.sessions[..])
        else {
            panic!("{client:?}: one session")
        };
        let owned = matches!(client, ClientId::Codex | ClientId::Pi);
        let damaged = if owned { 3 } else { 0 };
        let (counts, clean) = (&session.counts, &clean.counts);
        assert_eq!(counts.native_units, clean.native_units + damaged);
        assert_eq!(accounting.unscoped.native_units, 3 - damaged);
        assert_eq!(counts.tool_calls, clean.tool_calls);
        assert_eq!(counts.contributions, clean.contributions);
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
        assert_eq!(error.unwrap().code(), "malformed_source");
        assert_eq!(error, acquire_source(&source, options()).err());
        assert!(told.scale.is_none() && told.observations.is_empty());
    }
}

/// Reads the lines as a large source, which gives what a source held whole does.
pub(super) fn large(client: ClientId, source_id: &str, lines: &[String]) -> (Told, LargeSource) {
    let directory = tempdir().unwrap();
    let path = directory.path().canonicalize().unwrap().join("s.jsonl");
    std::fs::write(&path, lines.join("\n")).unwrap();
    let source = jsonl_source(client, source_id, path);
    let whole = acquire_source(&source, options()).unwrap();
    let mut told = Told::default();
    let large =
        acquire_large_source(&source, options(), LargeSourceBytes::default(), &mut told).unwrap();
    let batch = &large.batch;
    assert_eq!(batch.quarantined, whole.quarantined, "{lines:?}");
    assert_eq!(batch.bounded, whole.bounded, "{lines:?}");
    assert_eq!(batch.accounting, whole.accounting, "{lines:?}");
    assert_eq!(batch.skipped_contributions, whole.skipped_contributions);
    let shown = |observations: &[CanonicalObservationV2]| format!("{observations:?}");
    assert_eq!(shown(&told.observations), shown(&whole.observations));
    assert!(!large.read_in_part && !large.may_read_more);
    (told, large)
}

/// A rollout that numbers its records goes on after one that is damaged, or whose
/// number is not the next: each is known by the number it has, and one that
/// repeats a number by one that no record has. Where numbers break off and no
/// unreadable line stands for them, records are missing.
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
    let (unread, missing) = ("unreadable_record", MISSING_RECORDS);
    let wrong = UNUSABLE_RECORD_ID;
    // The number of a record that has none, by the one it should have.
    let no = |ordinal: u64| UNNUMBERED + ordinal;
    for (rest, units, read) in [
        // In place of a record, and between two.
        (
            vec![line(1), bad("{"), line(3), line(4)],
            vec![(no(2), unread)],
            vec![1, 3, 4],
        ),
        (
            vec![line(1), bad("{"), line(2), line(3)],
            vec![(no(2), unread)],
            vec![1, 2, 3],
        ),
        (
            vec![line(1), bad("{}"), line(3), line(4)],
            vec![(no(2), unread)],
            vec![1, 3, 4],
        ),
        (
            vec![line(1), bad("{}"), line(2), line(3)],
            vec![(no(2), unread)],
            vec![1, 2, 3],
        ),
        // Two for two, and one for more than one.
        (
            vec![line(1), bad("{"), bad("{}"), line(4)],
            vec![(no(2), unread), (no(3), unread)],
            vec![1, 4],
        ),
        (
            vec![line(1), bad("{"), line(4), line(5)],
            vec![(no(2), unread), (4, missing)],
            vec![1, 4, 5],
        ),
        // Deleted, reordered and replayed ones.
        (
            vec![line(1), line(4), line(5)],
            vec![(4, missing)],
            vec![1, 4, 5],
        ),
        (
            vec![line(1), line(9), line(2), line(3)],
            vec![(9, missing), (2, missing)],
            vec![1, 9, 2, 3],
        ),
        (
            vec![line(1), line(2), line(1), line(3)],
            vec![(no(3), wrong)],
            vec![1, 2, no(3), 3],
        ),
        (
            vec![line(5), line(6), line(5), line(7)],
            vec![(5, missing), (no(7), wrong)],
            vec![5, 6, no(7), 7],
        ),
        (
            vec![line(u64::MAX), line(1), line(2)],
            vec![(no(1), wrong)],
            vec![no(1), 1, 2],
        ),
        // A replayed one does not stand for one that is missing.
        (
            vec![line(1), line(2), line(1), line(4)],
            vec![(no(3), wrong), (4, missing)],
            vec![1, 2, no(3), 4],
        ),
        // One that cannot be read itself tells that others are missing before it.
        (
            vec![line(1), numbered(4), line(5)],
            vec![(4, missing), (4, unread)],
            vec![1, 5],
        ),
    ] {
        let lines = [vec![header.to_string()], rest].concat();
        let (told, large) = large(ClientId::Codex, "codex.sessions", &lines);
        let listed = large.batch.quarantined.iter();
        let listed = listed.map(|unit| (unit.source_sequence, unit.code));
        assert_eq!(listed.collect::<Vec<_>>(), units, "{lines:?}");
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
    let missing = MISSING_RECORDS;
    for (ordinals, units, read) in [
        (vec![1, 2, 3, 4], vec![], vec![3, 4]),
        (vec![1, 3, 4], vec![(3, missing)], vec![3, 4]),
        (
            vec![1, 3, 2, 4],
            vec![
                (3, missing),
                (2, missing),
                (2, UNUSABLE_RECORD_ID),
                (4, missing),
            ],
            vec![3, 2, 4],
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

/// The start of a last line is not reported, whatever the time of the file: a later
/// read has it whole. Neither is it read for a line that is damaged.
#[test]
fn an_unfinished_last_line_is_left_for_a_later_read() {
    use std::time::{Duration, SystemTime};
    let directory = tempdir().unwrap();
    let path = directory.path().canonicalize().unwrap().join("s.jsonl");
    let record = json!({"type":"user","sessionId":"s","message":{"role":"user","content":"a"}});
    std::fs::write(&path, format!("{record}\n{{\"type\":")).unwrap();
    let source = jsonl_source(ClientId::Claude, "claude.projects", path.clone());
    let now = SystemTime::now();
    let hour = Duration::from_secs(3_600);
    for time in [now, now - hour, now + hour] {
        let file = std::fs::File::options().write(true).open(&path).unwrap();
        file.set_modified(time).unwrap();
        let mut told = Told::default();
        let most = LargeSourceBytes::default();
        let large = acquire_large_source(&source, options(), most, &mut told).unwrap();
        let whole = acquire_source(&source, options()).unwrap();
        assert!(!large.read_in_part && !large.may_read_more);
        for batch in [large.batch, whole] {
            assert!(batch.quarantined.is_empty());
            let coverage = batch.accounting.coverage;
            assert_eq!(coverage, AccountingCoverage::CompleteSource);
        }
        assert_eq!(told.observations.len(), 1);
    }
}

/// A record whose session cannot be one is evaluated under a session of its own,
/// one that states two sessions is left out, and one that cannot be mapped too.
#[test]
fn a_record_that_fails_leaves_the_rest() {
    let user =
        |session: &str, text: &str| json!({"type":"user","session_id":session,"content":text});
    let lines = [
        user("s", "a"),
        user("bad\u{1}session", "b"),
        json!({"type":"nothing known","session_id":"s","content":"c"}),
        json!({"type":"user","session_id":"s","sessionID":"t","content":"c"}),
        user("s", "d"),
    ];
    let lines = lines.map(|line| line.to_string());
    let (told, large) = large(ClientId::OpenClaw, "openclaw.agents", &lines);
    let codes = large.batch.quarantined.iter().map(|unit| unit.code);
    assert_eq!(
        codes.collect::<Vec<_>>(),
        [
            "unusable_session_id",
            "unreadable_record",
            "conflicting_session_ids"
        ]
    );
    assert_eq!(told.observations.len(), 3);
}

/// Whose the records of a file are has to be known, in a file of any size.
#[test]
fn a_file_that_names_no_one_owner_fails_as_a_whole() {
    let user = codex_message("m", Some("t"), &["a"]);
    let meta = |id: &str| json!({"type":"session_meta","payload":{"id":id}});
    let mut two = meta("s");
    two["session_id"] = json!("other");
    let entry = json!({"type":"message","message":{"role":"user","content":"a"}});
    let header = |id: &str| json!({"type":"session","id":id});
    let (conflict, malformed) = ("conflicting_session_ownership", "malformed_source");
    let codex = (ClientId::Codex, "codex.sessions");
    let pi = (ClientId::Pi, "pi.sessions");
    for ((client, source_id), lines, code) in [
        (codex, vec![json!("damaged"), user.clone()], malformed),
        (codex, vec![two.clone(), user.clone()], conflict),
        (pi, vec![header("s"), entry, header("other")], conflict),
    ] {
        let directory = tempdir().unwrap();
        let path = directory.path().canonicalize().unwrap().join("s.jsonl");
        let lines = lines.iter().map(|line| format!("{line}\n"));
        std::fs::write(&path, lines.collect::<String>()).unwrap();
        let source = jsonl_source(client, source_id, path);
        let whole = acquire_source(&source, options()).err().unwrap();
        let mut told = Told::default();
        let most = LargeSourceBytes::default();
        let large = acquire_large_source(&source, options(), most, &mut told).err();
        assert_eq!((whole.code(), large), (code, Some(whole)));
        assert!(told.observations.is_empty());
    }
    // Metadata that names one makes up for it, and takes nothing from an owner
    // that is known.
    for (lines, read) in [
        (vec![two.clone(), user.clone(), meta("s"), user.clone()], 1),
        (vec![meta("s"), user.clone(), two, user], 2),
    ] {
        let lines = lines.iter().map(Value::to_string).collect::<Vec<_>>();
        let (told, large) = large(codex.0, codex.1, &lines);
        assert_eq!(told.observations.len(), read);
        for observation in &told.observations {
            assert_eq!(observation.session_id().unwrap().value(), "s");
        }
        let units = large.batch.quarantined;
        assert_eq!(units.len(), 3 - read);
        assert!(
            units
                .iter()
                .all(|unit| unit.code == "conflicting_session_ids")
        );
    }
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
    assert!(large.batch.skipped_contributions > 0 && large.batch.quarantined.is_empty());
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

/// Whatever a source fails with once its observations may come, a stop included, its
/// sink is told once. It is not where nothing could come, or what came is kept.
#[test]
fn a_failure_after_the_start_discards_once() {
    let user = json!({"type":"user","session_id":"s","content":"a"});
    let mut two = user.clone();
    two["sessionID"] = json!("other");
    let directory = tempdir().unwrap();
    let path = directory.path().canonicalize().unwrap().join("s.jsonl");
    let source = jsonl_source(ClientId::OpenClaw, "openclaw.agents", path);
    let read = |lines: &[&Value], most: Option<u64>, asked: Option<usize>| {
        let lines = lines.iter().map(|line| format!("{line}\n"));
        std::fs::write(&source.path, lines.collect::<String>()).unwrap();
        let mut told = Told {
            asked,
            ..Told::default()
        };
        let most = LargeSourceBytes::admitted_by(most);
        let read = acquire_large_source(&source, options(), most, &mut told);
        (read.is_ok(), told.scale.is_some(), told.discards)
    };
    let mut started = 0;
    for asked in 1..=9 {
        let (read, start, discards) = read(&[&user; 3], None, Some(asked));
        assert!(!read);
        assert_eq!(discards, usize::from(start), "{asked}");
        started += discards;
    }
    assert_eq!(started, 3);
    // No record has a session that is known.
    assert_eq!(read(&[&two], None, None), (false, true, 1));
    // It has no records at all.
    assert_eq!(read(&[&json!([])], None, None), (false, false, 0));
    assert_eq!(read(&[&user, &two], None, None), (true, true, 0));
    let first = user.to_string().len() as u64 + 1;
    assert_eq!(read(&[&user; 2], Some(first), None), (true, true, 0));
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

/// Of very many damaged records the first are listed and the others counted, but a
/// kind of damage and a session that come only after them are listed too, and so is
/// that the source has no end.
#[test]
fn what_comes_after_very_many_damaged_records_is_told() {
    let user = |session: &str| json!({"type":"user","session_id":session,"content":"a"});
    let mut two = user("s");
    two["sessionID"] = json!("other");
    let mut unnamed = json!({"type":"tool_call","session_id":"s","call_id":5,"name":"exec",
        "arguments":{"command":"true"}});
    let lines = [
        user("s").to_string() + "\n",
        "{\n".repeat(65_540),
        format!("{two}\n{two}\n{unnamed}\n{unnamed}\n"),
        {
            unnamed["session_id"] = json!("later");
            format!("{unnamed}\n{unnamed}\n")
        },
        // Reported as the first is, and no damage.
        format!("{}\n{1}\n{1}\n", user("K"), user("\u{212a}")),
        user("end").to_string(),
    ]
    .concat();
    let directory = tempdir().unwrap();
    let path = directory.path().canonicalize().unwrap().join("s.jsonl");
    std::fs::write(&path, &lines).unwrap();
    let source = jsonl_source(ClientId::OpenClaw, "openclaw.agents", path);
    let mut told = Told::default();
    let most = LargeSourceBytes::admitted_by(Some(lines.len() as u64 - 1));
    let large = acquire_large_source(&source, options(), most, &mut told).unwrap();
    let units = large.batch.quarantined;
    let after = units[65_536..].iter();
    let after = after.map(|unit| (unit.code, unit.session_id.as_deref(), unit.source_sequence));
    assert_eq!(
        after.collect::<Vec<_>>(),
        [
            ("conflicting_session_ids", None, 65_541),
            ("unusable_call_id", Some("s"), 65_543),
            ("unusable_call_id", Some("later"), 65_545),
            ("ambiguous_session_identity", Some("\u{212a}"), 65_548),
            ("damaged_records_not_named", None, 2),
            ("records_not_named", None, 1),
            ("unread_records_not_named", None, 5),
            ("source_ceiling_exceeded", None, 65_550),
        ]
    );
    assert!(
        units[..65_536]
            .iter()
            .all(|u| u.code == "unreadable_record")
    );
    let damaged = |unit: &&super::super::super::QuarantinedUnit| unit.is_damage();
    let counted = units.iter().filter(damaged);
    let counted = counted
        .map(|unit| unit.stands_for().unwrap_or(1))
        .sum::<u64>();
    assert_eq!(counted, 65_546);
    assert_eq!(told.observations.len(), 6);
}

/// Whether Claude Code's note of a call is only that is told by a later record.
#[test]
fn a_large_transcript_knows_the_calls_that_come_after_their_notes() {
    let started = |id: &str| {
        json!({"type":"call-started","sessionId":"s","toolUseId":id,"name":"Bash",
            "promptUuid":"p","lastRowUuid":"r","timestamp":"2026-10-16T00:00:00Z",
            "input":{"command":"true"}})
    };
    let call = json!({"type":"assistant","sessionId":"s","message":{"role":"assistant","content":[
        {"type":"tool_use","id":"c1","name":"Bash","input":{"command":"true"}}]}});
    let lines = [started("c1"), started("c2"), call].map(|line| line.to_string());
    let (_, large) = large(ClientId::Claude, "claude.projects", &lines);
    let units = large.batch.quarantined.iter();
    let units: Vec<_> = units
        .map(|unit| (unit.source_sequence, unit.code))
        .collect();
    assert_eq!(units, [(1, "unknown_discriminator")]);
}
