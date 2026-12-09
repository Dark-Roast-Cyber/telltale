use super::*;

const SESSION_SOURCES: [(ClientId, &str); 2] = [
    (ClientId::Claude, "claude.projects"),
    (ClientId::Codex, "codex.sessions"),
];

fn project_named(
    (client, source_id): (ClientId, &str),
    file_name: &str,
    contents: &str,
) -> (TempDir, Vec<CanonicalObservationV2>) {
    let (directory, observations) =
        project_as(client, source_id, SourceKind::Jsonl, file_name, contents);
    (directory, observations.expect(source_id))
}

#[test]
fn scoped_identity_is_stable_across_artifact_moves_and_detects_content_change() {
    for identity in SESSION_SOURCES {
        let contents =
            r#"{"type":"user","sessionId":"synthetic-session","content":"Synthetic message."}"#;
        let (_first_directory, first) = project_named(identity, "first-name.jsonl", contents);
        let (_second_directory, moved) = project_named(identity, "moved-name.jsonl", contents);
        assert_eq!(first[0].observation_id(), moved[0].observation_id());
        assert_eq!(first[0].session_id().unwrap().value(), "synthetic-session");

        let (_changed_directory, changed) = project_named(
            identity,
            "changed.jsonl",
            r#"{"type":"user","sessionId":"synthetic-session","content":"Synthetic changed message."}"#,
        );
        assert_eq!(first[0].observation_id(), changed[0].observation_id());
        assert_eq!(
            first[0]
                .semantic_comparison()
                .compare(changed[0].semantic_comparison()),
            telltale_schema::observation::SemanticReplayVerdict::Mutated
        );
    }
}

#[test]
fn different_source_sessions_scope_local_ordinals() {
    for identity in SESSION_SOURCES {
        let (_first_directory, first) = project_named(
            identity,
            "session-a.jsonl",
            r#"{"type":"user","sessionId":"synthetic-session-a","content":"Synthetic message."}"#,
        );
        let (_second_directory, second) = project_named(
            identity,
            "session-b.jsonl",
            r#"{"type":"user","sessionId":"synthetic-session-b","content":"Synthetic message."}"#,
        );
        assert_ne!(first[0].observation_id(), second[0].observation_id());
    }
}
