//! Observations handed over while a source is acquired.

use super::super::super::{
    AccountingCoverage, LargeSource, ObservationSink, QuarantinedUnit, acquire_large_source,
};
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
}

impl ObservationSink for Told {
    fn start(&mut self, scale: SourceScale, latest: &LatestSessions) {
        assert!(self.scale.is_none() && self.observations.is_empty());
        assert!(!latest.leaves_out());
        self.scale = Some(scale);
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
        } = acquire_large_source(&source, options(), LargeSourceBytes::default(), &mut told)
            .unwrap();
        assert!(!activity_incomplete && !read_in_part);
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

/// An unreadable line of a rollout with ordinals had the ordinal of its place.
#[test]
fn an_unreadable_line_keeps_its_ordinal() {
    let line = |ordinal: u64, text: &str| {
        let mut message = codex_message(text, Some("t"), &[text]);
        message["ordinal"] = json!(ordinal);
        message.to_string()
    };
    let header = json!({"type":"session_meta","ordinal":0,
        "payload":{"id":"s","history_mode":"paginated"}});
    let lines = [
        header.to_string(),
        line(1, "a"),
        "{".to_owned(),
        line(3, "b"),
        line(9, "out of order"),
        line(4, "c"),
    ];
    let (told, large) = large(ClientId::Codex, "codex.sessions", &lines);
    let places = |unit: &QuarantinedUnit| (unit.source_sequence, unit.code);
    assert_eq!(
        large
            .batch
            .quarantined
            .iter()
            .map(places)
            .collect::<Vec<_>>(),
        [(2, "unreadable_record"), (4, "unreadable_record")]
    );
    assert!(large.read_in_part);
    let sequences = told
        .observations
        .iter()
        .map(|o| o.source().source_sequence());
    assert_eq!(sequences.collect::<Vec<_>>(), [Some(1), Some(3), Some(4)]);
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
    }
}
