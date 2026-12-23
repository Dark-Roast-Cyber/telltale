use super::*;

#[test]
fn openclaw_qwen_acquisition_preserves_coordinates_and_evidence_strength() {
    use telltale_schema::observation::{
        CapabilityAvailability, CapabilityId, JsonValue, ObservationStage,
    };
    let directory = tempdir().unwrap();
    let path = directory.path().join("synthetic-evidence.jsonl");
    let moved_path = directory.path().join("renamed-evidence.jsonl");
    let input = concat!(
        "{\"type\":\"user\",\"id\":\"native-message\",\"sessionId\":\"source-session\",\"content\":\"synthetic native message\"}\n",
        "{\"type\":\"user\",\"sessionId\":\"source-session\",\"content\":\"synthetic scoped message\"}\n",
        "{\"type\":\"tool_call\",\"sessionId\":\"source-session\",\"callID\":\"source-call\",\"name\":\"shell\",\"input\":{\"command\":\"printf synthetic\",\"path\":\"README.md\"}}\n",
        "{\"type\":\"tool_result\",\"sessionId\":\"source-session\",\"callID\":\"source-call\",\"tool\":\"shell\",\"output\":{\"text\":\"synthetic result\"},\"timestamp\":\"invalid-source-time\"}\n"
    );
    std::fs::write(&path, input).unwrap();
    std::fs::write(&moved_path, input).unwrap();
    for (client, source_id) in [
        (ClientId::OpenClaw, "openclaw.agents"),
        (ClientId::Qwen, "qwen.projects"),
    ] {
        let source = Source {
            client,
            source_id: source_id.to_owned(),
            kind: SourceKind::Jsonl,
            path: path.clone(),
        };
        let batch = super::super::acquire_source(&source, options()).unwrap();
        let relocated = super::super::acquire_source(
            &Source {
                path: moved_path.clone(),
                ..source.clone()
            },
            options(),
        )
        .unwrap();
        let adapter = if client == ClientId::OpenClaw {
            &crate::sources::openclaw::native::ADAPTER
        } else {
            &crate::sources::qwen::native::ADAPTER
        };
        let reference = super::super::project_envelope_records(
            &super::super::extract_envelope_records(adapter, &source).unwrap(),
            &super::super::EnvelopeCanonicalOptions::new(adapter, options().observed_at),
        )
        .unwrap()
        .observations;
        assert_eq!(batch.progress, AcquisitionProgress::None);
        assert_eq!(batch.observations.len(), 4);
        assert_eq!(
            batch.observations[0].source().native_id(),
            Some("native-message")
        );
        assert!(batch.observations[1].source().native_id().is_none());
        for ((actual, moved), expected) in batch
            .observations
            .iter()
            .zip(&relocated.observations)
            .zip(&reference)
        {
            assert_eq!(actual.observation_id(), moved.observation_id());
            assert_eq!(actual.session_id(), moved.session_id());
            assert_eq!(actual.session_id().unwrap().value(), "source-session");
            assert_eq!(actual.observed_at().as_str(), OBSERVED_AT);
            assert!(actual.occurred_at().is_none());
            assert_eq!(actual.body(), expected.body());
            assert_eq!(actual.correlation(), expected.correlation());
            assert_eq!(actual.capability_context(), expected.capability_context());
            for (capability, availability) in [
                (CapabilityId::ToolCall, CapabilityAvailability::Supported),
                (CapabilityId::UserContext, CapabilityAvailability::Supported),
                (CapabilityId::ToolExecution, CapabilityAvailability::Unknown),
            ] {
                assert_eq!(
                    actual.capability_context().unwrap().resolve(capability),
                    availability
                );
            }
            assert!(matches!(
                actual.body(),
                ObservationBody::Message(_) | ObservationBody::Tool(_)
            ));
            assert!(matches!(
                actual.stage(),
                ObservationStage::MessageObserved
                    | ObservationStage::ToolRequested
                    | ObservationStage::ToolResultReturned
            ));
        }
        for observation in &batch.observations[2..] {
            assert_eq!(
                observation.correlation().call_id().unwrap().value(),
                "source-call"
            );
        }
        let ObservationBody::Tool(request) = batch.observations[2].body() else {
            panic!("expected tool request")
        };
        assert_eq!(
            request.arguments(),
            Some(
                &JsonValue::try_from_source_value(
                    &serde_json::json!({"command":"printf synthetic", "path":"README.md"})
                )
                .unwrap()
            )
        );
        let ObservationBody::Tool(result) = batch.observations[3].body() else {
            panic!("expected tool result")
        };
        assert_eq!(
            result.result(),
            Some(
                &JsonValue::try_from_source_value(&serde_json::json!({"text":"synthetic result"}))
                    .unwrap()
            )
        );

        std::fs::write(
            &moved_path,
            format!("{{\"type\":\"session_meta\"}}\n{input}"),
        )
        .unwrap();
        let shifted = super::super::acquire_source(
            &Source {
                path: moved_path.clone(),
                ..source
            },
            options(),
        )
        .unwrap();
        assert_eq!(
            batch.observations[0].observation_id(),
            shifted.observations[0].observation_id()
        );
        assert_ne!(
            batch.observations[1].observation_id(),
            shifted.observations[1].observation_id()
        );
        std::fs::write(&moved_path, input).unwrap();
    }
}
