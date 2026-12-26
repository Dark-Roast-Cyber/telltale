use super::*;

#[test]
fn basic_conversation_without_source_session_is_replay_unverifiable() {
    let mut source = fixture_source("session_stores/claude/projects/project-a/session-a.jsonl");
    let temp = tempfile::tempdir().unwrap();
    let input = std::fs::read_to_string(&source.path).unwrap();
    source.path = temp.path().join("session-a.jsonl");
    std::fs::write(
        &source.path,
        input.replace("\"sessionId\":\"session-a\",", ""),
    )
    .unwrap();
    let projection = project_claude_native_records(
        &super::super::super::native::extract_claude_native_records(&source).unwrap(),
        &ClaudeCanonicalOptions::new(ObservedAt::new(OBSERVED_AT).unwrap()),
    )
    .unwrap();
    assert!(projection.observations.is_empty());
    assert_eq!(projection.contained.unwrap().code(), "replay_unverifiable");
}

#[test]
fn capability_fidelity_and_source_provenance_are_explicit() {
    let observations = project("session_stores/claude/projects/project-b/session-tool-use.jsonl");
    for observation in observations {
        assert_eq!(
            observation.source().ingestion_mode(),
            IngestionMode::SessionStore
        );
        assert_eq!(observation.source().adapter_type(), "claude_code");
        assert_eq!(observation.source().adapter_id(), "claude.projects");
        assert_eq!(observation.source().adapter_version(), None);
        assert_eq!(observation.source().fidelity(), Fidelity::PartialStructured);
        assert_eq!(observation.source().native_id(), None);
        assert_eq!(observation.source().source_path_hash(), None);
        let capabilities = observation.capability_context().unwrap();
        assert_eq!(capabilities.overrides().len(), 3);
        assert_eq!(
            capabilities.resolve(CapabilityId::ToolCall),
            CapabilityAvailability::Supported
        );
        assert_eq!(
            capabilities.resolve(CapabilityId::ToolExecution),
            CapabilityAvailability::Unsupported
        );
        assert_eq!(
            capabilities.resolve(CapabilityId::UserContext),
            CapabilityAvailability::Supported
        );
    }
}
