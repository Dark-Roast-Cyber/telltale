//! Observations handed over while a source is acquired.

use super::super::super::{ObservationSink, acquire_resolved_source_into};
use super::*;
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
    fn start(&mut self, scale: SourceScale) {
        assert!(self.scale.is_none() && self.observations.is_empty());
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
        let batch = acquire_resolved_source_into(&source, options(), &mut told).unwrap();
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

        // A source that does not read whole never reaches the sink.
        std::fs::write(&source.path, text(&lines) + "{\n").unwrap();
        let mut told = Told::default();
        let error = acquire_resolved_source_into(&source, options(), &mut told)
            .err()
            .unwrap();
        assert_eq!(error, acquire_source(&source, options()).err().unwrap());
        assert!(
            told.scale.is_none() && told.observations.is_empty(),
            "{client:?}"
        );
    }
    // One that fails to be accounted tells the sink to let go.
    for (client, source_id, [_, _, (unaccounted, code)]) in pass_failures() {
        let directory = tempdir().unwrap();
        let path = directory.path().canonicalize().unwrap().join("s.jsonl");
        std::fs::write(&path, unaccounted).unwrap();
        let source = jsonl_source(client, source_id, path);
        let mut told = Told::default();
        let error = acquire_resolved_source_into(&source, options(), &mut told)
            .err()
            .unwrap();
        assert_eq!(error.code(), code, "{client:?}");
        assert!(told.discarded, "{client:?}");
    }
}
