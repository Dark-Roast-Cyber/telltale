use super::*;

/// A JSONL source can hold records of several sessions, and two of their ids
/// can be equal once normalized. Only the one stored as it is reported is
/// evaluated; the unrelated session is untouched.
#[test]
fn records_of_a_session_id_equal_to_another_once_normalized_are_quarantined() {
    let directory = tempdir().unwrap();
    for (client, source_id) in [
        (ClientId::Claude, "claude.projects"),
        (ClientId::Codex, "codex.sessions"),
        (ClientId::OpenClaw, "openclaw.agents"),
        (ClientId::Qwen, "qwen.projects"),
    ] {
        let source = Source {
            client,
            source_id: source_id.into(),
            kind: SourceKind::Jsonl,
            path: directory.path().join("synthetic.jsonl"),
        };
        let sessions = ["cafe\u{301}", "caf\u{e9}", "other"];
        let records = sessions.map(|session| {
            format!(
                "{{\"type\":\"user\",\"session_id\":\"{session}\",\"content\":\"synthetic\"}}\n"
            )
        });
        std::fs::write(&source.path, records.concat()).unwrap();
        let batch = acquire_source(&source, options()).unwrap();
        let [unit] = batch.quarantined.as_slice() else {
            panic!("{source_id}: {:?}", batch.quarantined)
        };
        assert_eq!(unit.session_id.as_deref(), Some(sessions[0]), "{source_id}");
        assert_eq!(unit.code, "ambiguous_session_identity", "{source_id}");
        let accounted = batch
            .accounting
            .sessions
            .iter()
            .map(|session| session.session_id.value())
            .collect::<Vec<_>>();
        assert_eq!(accounted, sessions[1..], "{source_id}");
        assert_eq!(batch.accounting.unscoped.native_units, 1, "{source_id}");
        assert_eq!(batch.accounting.coverage, AccountingCoverage::PartialSource);
        assert_eq!(batch.observations.len(), 2, "{source_id}");

        // A look-alike of a plain ASCII id cannot displace it.
        for sessions in [["\u{212a}1", "K1"], ["K1", "\u{212a}1"]] {
            let records = sessions.map(|session| {
                format!(
                    "{{\"type\":\"user\",\"session_id\":\"{session}\",\"content\":\"synthetic\"}}\n"
                )
            });
            std::fs::write(&source.path, records.concat()).unwrap();
            let batch = acquire_source(&source, options()).unwrap();
            let [unit] = batch.quarantined.as_slice() else {
                panic!("{source_id}: {:?}", batch.quarantined)
            };
            assert_eq!(unit.session_id.as_deref(), Some("\u{212a}1"), "{source_id}");
            assert_eq!(unit.code, "ambiguous_session_identity", "{source_id}");
            let [session] = batch.accounting.sessions.as_slice() else {
                panic!("{source_id}: one session")
            };
            assert_eq!(session.session_id.value(), "K1", "{source_id}");
            assert_eq!(batch.observations.len(), 1, "{source_id}");
        }

        // None is stored as reported, so none is evaluated.
        let ambiguous = ["\u{212b}\u{327}", "A\u{30a}\u{327}"];
        for sessions in [ambiguous, [ambiguous[1], ambiguous[0]]] {
            let records = [sessions[0], "other", sessions[1]].map(|session| {
                format!(
                    "{{\"type\":\"user\",\"session_id\":\"{session}\",\"content\":\"synthetic\"}}\n"
                )
            });
            std::fs::write(&source.path, records.concat()).unwrap();
            let batch = acquire_source(&source, options()).unwrap();
            let quarantined = batch
                .quarantined
                .iter()
                .map(|unit| unit.session_id.as_deref().unwrap())
                .collect::<Vec<_>>();
            assert_eq!(quarantined, sessions, "{source_id}");
            assert_eq!(batch.accounting.sessions.len(), 1, "{source_id}");
            assert_eq!(batch.observations.len(), 1, "{source_id}");
        }
    }
}

#[test]
fn a_record_of_two_sessions_is_left_out_alone_and_private() {
    let directory = tempdir().unwrap();
    for (client, source_id) in [
        (ClientId::Claude, "claude.projects"),
        (ClientId::Codex, "codex.sessions"),
        (ClientId::OpenClaw, "openclaw.agents"),
        (ClientId::Qwen, "qwen.projects"),
    ] {
        let source = Source {
            client,
            source_id: source_id.into(),
            kind: SourceKind::Jsonl,
            path: directory.path().join("synthetic.jsonl"),
        };
        for conflict in [
            r#"{"type":"user","session_id":"PRIVATE-A","sessionID":"PRIVATE-B","content":"synthetic"}"#,
            r#"{"type":"user","session_id":"PRIVATE-A","message":{"sessionId":"PRIVATE-B","content":"synthetic"}}"#,
        ] {
            std::fs::write(&source.path, format!("{{\"type\":\"user\",\"session_id\":\"valid\",\"content\":\"synthetic\"}}\n{conflict}\n")).unwrap();
            let batch = acquire_source(&source, options()).expect(source_id);
            assert_eq!(damage(&batch), [(1, "conflicting_session_ids")]);
            assert_eq!(batch.observations.len(), 1, "{source_id}");
            assert_eq!(batch.accounting.unscoped.native_units, 1);
            let [session] = &batch.accounting.sessions[..] else {
                panic!("{source_id}: one session")
            };
            assert_eq!(session.session_id.value(), "valid");
            assert_eq!(session.counts.native_units, 1);
            assert!(!format!("{:?}", batch.quarantined).contains("PRIVATE"));
            // Alone it fails the source, of which nothing is read.
            std::fs::write(&source.path, conflict).unwrap();
            let error = acquire_source(&source, options()).err().expect(source_id);
            assert_eq!(error.code(), "conflicting_session_ownership");
            assert!(!format!("{error} {error:?}").contains("PRIVATE"));
        }
        std::fs::write(&source.path, r#"{"type":"user","session_id":"same","sessionID":"same","message":{"sessionId":"same","content":"synthetic"}}"#).unwrap();
        let batch = acquire_source(&source, options()).unwrap();
        assert_eq!(batch.accounting.sessions[0].session_id.value(), "same");
        assert_eq!(batch.accounting.sessions[0].counts.native_units, 1);
    }
}
