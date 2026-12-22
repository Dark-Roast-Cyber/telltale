use super::*;

#[test]
fn conflicting_jsonl_ownership_is_atomic_and_private() {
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
