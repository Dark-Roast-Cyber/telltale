//! Behavior every envelope adapter shares runs once per adapter, here and in
//! `payload`. `adapter_differences` pins what an adapter declares.

use std::fs;

use tempfile::tempdir;

use telltale_schema::clients::{ClientId, SourceKind};
use telltale_schema::observation::{
    CanonicalFieldCategory, CanonicalObservationV2, CapabilityAvailability, CapabilityId,
    ContentPartKind, IdentityCoordinateKind, IdentityCoordinateValue, JsonValue, MessageRole,
    ObservationBody, ObservationFamily, ObservationStage, ObservedAt, SemanticReplayVerdict,
};
use telltale_schema::source::Source;

use super::EnvelopeAdapter;
use super::canonical::{EnvelopeCanonicalOptions, project_envelope_records};
use super::native::{EnvelopeRecord, extract_envelope_records};
use crate::acquisition::{CanonicalError, RecordProjection};
use crate::source_read::SourceReadError;

pub(crate) const OBSERVED_AT: &str = "2026-09-04T12:00:00Z";

#[derive(Clone, Copy)]
pub(crate) struct Harness {
    pub(crate) client: ClientId,
    pub(crate) adapter: &'static EnvelopeAdapter,
}

pub(crate) const QWEN: Harness = Harness {
    client: ClientId::Qwen,
    adapter: &crate::sources::qwen::native::ADAPTER,
};
pub(crate) const OPENCLAW: Harness = Harness {
    client: ClientId::OpenClaw,
    adapter: &crate::sources::openclaw::native::ADAPTER,
};
mod acquisition;
mod adapter_differences;
mod payload;

const HARNESSES: [Harness; 2] = [QWEN, OPENCLAW];

impl Harness {
    pub(crate) fn source(self, path: std::path::PathBuf) -> Source {
        Source {
            client: self.client,
            kind: SourceKind::Jsonl,
            source_id: self.adapter.identity.source_id().to_owned(),
            path,
        }
    }

    pub(crate) fn extract(self, source: &Source) -> Result<Vec<EnvelopeRecord>, SourceReadError> {
        extract_envelope_records(self.adapter, source)
    }

    pub(crate) fn try_project(self, source: &Source) -> Result<RecordProjection, CanonicalError> {
        project_envelope_records(
            &self.extract(source).unwrap(),
            &EnvelopeCanonicalOptions::new(self.adapter, ObservedAt::new(OBSERVED_AT).unwrap()),
        )
    }

    /// The failure of a source of which nothing can be read.
    pub(crate) fn failure(self, source: &Source) -> CanonicalError {
        let projection = self.try_project(source).unwrap();
        assert!(projection.observations.is_empty());
        projection.contained.expect("no record is readable")
    }

    pub(crate) fn project(self, path: std::path::PathBuf) -> Vec<CanonicalObservationV2> {
        let projection = self
            .try_project(&self.source(path))
            .expect("canonical observations");
        assert!(projection.quarantined.is_empty());
        projection.observations
    }

    /// Projects `records` written as one JSONL file.
    fn project_lines(
        self,
        records: &[&str],
    ) -> Result<Vec<CanonicalObservationV2>, CanonicalError> {
        let projection = self.try_project_lines(records)?;
        assert!(projection.quarantined.is_empty());
        Ok(projection.observations)
    }

    fn try_project_lines(self, records: &[&str]) -> Result<RecordProjection, CanonicalError> {
        let directory = tempdir().unwrap();
        let path = directory.path().join("records.jsonl");
        fs::write(&path, records.join("\n")).unwrap();
        self.try_project(&self.source(path))
    }
}

#[test]
fn non_object_envelope_is_schema_drift() {
    for harness in HARNESSES {
        let source = harness.source(crate::test_fixture_path(
            "parser_maturity/non_discovered/schema-drift.jsonl",
        ));
        let error = harness.extract(&source).err().expect("drift");
        assert!(matches!(error, SourceReadError::SchemaDrift { .. }));
        assert!(error.to_string().contains("schema drift"));
    }
}

#[test]
fn a_source_of_no_decodable_line_is_a_read_error() {
    for harness in HARNESSES {
        let source = harness.source(crate::test_fixture_path(
            "parser_maturity/non_discovered/malformed-known-parser.jsonl",
        ));
        let error = harness.extract(&source).err().expect("malformed");
        assert!(matches!(error, SourceReadError::SchemaDrift { .. }));
    }
}

#[test]
fn empty_jsonl_has_no_native_records() {
    for harness in HARNESSES {
        let temp = tempdir().expect("tempdir");
        let path = temp.path().join("empty.jsonl");
        fs::write(&path, b"\n  \n").expect("empty fixture");
        assert!(
            harness
                .extract(&harness.source(path))
                .expect("empty")
                .is_empty()
        );
    }
}

#[test]
fn native_records_keep_source_sequence_and_tool_identity() {
    for harness in HARNESSES {
        let temp = tempdir().unwrap();
        let path = temp.path().join("native-parity.jsonl");
        fs::write(
            &path,
            b"{\"type\":\"session_meta\",\"agent\":\"fixture-agent\",\"provider\":\"fixture-provider\",\"model\":\"fixture-model\"}\n{\"type\":\"assistant\",\"content\":\"Synthetic response.\",\"tool_calls\":[{\"id\":\"fixture-call\",\"name\":\"read_file\",\"arguments\":{\"path\":\"synthetic.txt\"}}]}\n",
        )
        .unwrap();
        let source = harness.source(path);

        let native = harness.extract(&source).expect("native records");
        assert_eq!(native.len(), 2);
        assert_eq!(native[0].source_sequence, 0);
        assert_eq!(native[1].source_sequence, 1);
        assert_eq!(native[1].attestation.as_ref().unwrap().agent.known(), None);
        assert_eq!(native[1].tool_calls.len(), 1);
        assert_eq!(
            native[1].tool_calls[0].call_id.as_deref(),
            Some("fixture-call")
        );
    }
}

#[test]
fn explicit_call_id_forms_are_correlation_not_native_identity() {
    for harness in HARNESSES {
        let directory = tempdir().unwrap();
        let path = directory.path().join("call-id-forms.jsonl");
        let keys = [
            "tool_call_id",
            "call_id",
            "callID",
            "callId",
            "toolCallId",
            "tool_use_id",
        ];
        let contents = keys
            .iter()
            .enumerate()
            .map(|(index, key)| {
                format!(
                    "{{\"type\":\"tool_result\",\"sessionId\":\"call-id-session\",\"{key}\":\"call-{index}\",\"content\":{{\"ok\":true}}}}"
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        fs::write(&path, contents).unwrap();
        let observations = harness.project(path);
        assert_eq!(observations.len(), keys.len());
        for (index, observation) in observations.iter().enumerate() {
            assert_eq!(observation.source().native_id(), None);
            assert_eq!(
                observation.correlation().call_id().unwrap().value(),
                format!("call-{index}")
            );
        }
    }
}

#[test]
fn generic_tool_snapshots_only_emit_direct_facts() {
    for harness in HARNESSES {
        let directory = tempdir().unwrap();
        let path = directory.path().join("generic-tools.jsonl");
        fs::write(
            &path,
            r#"{"type":"tool","sessionId":"generic-session","tool":"shell","tool_call_id":"call-running","state":{"status":"running","input":{"command":"printf synthetic"}}}
{"type":"tool","sessionId":"generic-session","tool":"shell","callID":"call-completed","state":{"status":"completed","output":{"status":"ok"}}}"#,
        )
        .unwrap();
        let observations = harness.project(path);
        assert_eq!(observations.len(), 3);
        assert_eq!(observations[0].stage(), ObservationStage::ToolRequested);
        assert_eq!(observations[1].stage(), ObservationStage::ToolRequested);
        assert_eq!(
            observations[2].stage(),
            ObservationStage::ToolResultReturned
        );
        let ObservationBody::Tool(result) = observations[2].body() else {
            panic!("expected returned result")
        };
        assert_eq!(
            observations[0].facets()["command.text"].value(),
            &JsonValue::string("printf synthetic")
        );
        assert_eq!(
            observations[0].fact_metadata()["command.text"].provenance(),
            telltale_schema::observation::FactProvenance::Parsed
        );
        assert_eq!(
            result.result(),
            Some(&JsonValue::object([("status".to_owned(), JsonValue::string("ok"))]).unwrap())
        );
        assert!(observations.iter().all(|observation| !matches!(
            observation.stage(),
            ObservationStage::ToolExecutionStarted | ObservationStage::ToolExecutionCompleted
        )));
    }
}

#[test]
fn session_metadata_does_not_copy_onto_later_records() {
    for harness in HARNESSES {
        let directory = tempdir().unwrap();
        let path = directory.path().join("metadata.jsonl");
        fs::write(
            &path,
            b"{\"type\":\"session_meta\",\"sessionId\":\"metadata-session\",\"agent\":\"fixture-agent\",\"provider\":\"fixture-provider\",\"model\":\"fixture-model\"}\n{\"type\":\"assistant\",\"sessionId\":\"metadata-session\",\"content\":\"Synthetic response.\"}\n",
        )
        .unwrap();
        let source = harness.source(path.clone());
        let native = harness.extract(&source).expect("native records");
        assert_eq!(
            native[0].attestation.as_ref().unwrap().provider.known(),
            Some("fixture-provider")
        );
        assert_eq!(
            native[1].attestation.as_ref().unwrap().provider.known(),
            None
        );
        assert_eq!(native[1].attestation.as_ref().unwrap().agent.known(), None);

        let observations = harness.project(path);
        assert_eq!(observations.len(), 1);
        assert_eq!(
            observations[0].session_id().unwrap().value(),
            "metadata-session"
        );
    }
}

#[test]
fn session_meta_does_not_supply_canonical_session_identity() {
    for harness in HARNESSES {
        let directory = tempdir().unwrap();
        let path = directory.path().join("session-meta-only.jsonl");
        fs::write(
            &path,
            b"{\"type\":\"session_meta\",\"sessionId\":\"meta-session\"}\n{\"type\":\"assistant\",\"content\":\"Synthetic response.\"}\n",
        )
        .unwrap();
        let source = harness.source(path.clone());
        let projection = harness.try_project(&source).unwrap();
        assert!(projection.contained.is_none());
        let [observation] = projection.observations.as_slice() else {
            panic!("the message is evaluated in a session of its own")
        };
        let session = observation.session_id().unwrap().value();
        assert!(session.starts_with("unusable-session-"));
        assert_eq!(
            harness.extract(&source).unwrap()[1].session_id.as_deref(),
            Some(session)
        );
    }
}

#[test]
fn identity_uses_coordinates_not_content_or_artifact_paths() {
    for harness in HARNESSES {
        let first_directory = tempdir().unwrap();
        let second_directory = tempdir().unwrap();
        let first_path = first_directory.path().join("first.jsonl");
        let second_path = second_directory.path().join("moved.jsonl");
        fs::write(
            &first_path,
            r#"{"type":"user","sessionId":"stable-session","content":"Synthetic first message."}"#,
        )
        .unwrap();
        fs::write(
            &second_path,
            r#"{"type":"user","sessionId":"stable-session","content":"Synthetic changed message."}"#,
        )
        .unwrap();
        let first = harness.project(first_path);
        let changed = harness.project(second_path);
        assert_eq!(first[0].observation_id(), changed[0].observation_id());
        assert_eq!(
            first[0]
                .semantic_comparison()
                .compare(changed[0].semantic_comparison()),
            SemanticReplayVerdict::Mutated
        );
        assert!(matches!(
            first[0].identity_basis().coordinate().unwrap().1,
            telltale_schema::observation::IdentityCoordinateValue::SourceSequence {
                namespace,
                ordinal: 0
            } if namespace == "stable-session"
        ));
    }
}

#[test]
fn unknown_canonical_inputs_fail_privately() {
    for harness in HARNESSES {
        let unknown =
            crate::test_fixture_path("parser_maturity/non_discovered/unknown-variant.jsonl");
        let error = harness.failure(&harness.source(unknown.clone()));
        assert_eq!(error.code(), "unknown_discriminator");
        assert!(!error.to_string().contains("Synthetic unknown"));
        assert!(!format!("{error:?}").contains("Synthetic unknown"));

        let directory = tempdir().unwrap();
        let path = directory.path().join("payload-unknown.jsonl");
        fs::write(
            &path,
            r#"{"payload":{"type":"future_payload_kind","content":"Synthetic payload secret."}}"#,
        )
        .unwrap();
        let error = harness.failure(&harness.source(path.clone()));
        assert_eq!(error.code(), "unknown_discriminator");
        assert!(!error.to_string().contains("Synthetic payload secret"));
        assert!(!format!("{error:?}").contains("payload-unknown.jsonl"));

        let directory = tempdir().unwrap();
        let path = directory.path().join("unknown-block.jsonl");
        fs::write(
            &path,
            br#"{"type":"assistant","sessionId":"unknown-block","content":[{"type":"future_block","value":"synthetic payload"}]}"#,
        )
        .unwrap();
        let error = harness.failure(&harness.source(path.clone()));
        assert_eq!(error.code(), "unknown_content_block");
        assert!(!error.to_string().contains("synthetic payload"));
    }
}

#[test]
fn source_read_failure_is_distinct() {
    for harness in HARNESSES {
        let source = harness.source(crate::test_fixture_path(
            "parser_maturity/non_discovered/schema-drift.jsonl",
        ));
        let error = crate::acquisition::acquire_source(
            &source,
            crate::acquisition::AcquisitionOptions::new(ObservedAt::new(OBSERVED_AT).unwrap()),
        )
        .err()
        .expect("schema drift must remain a source error");
        assert_eq!(error.code(), "malformed_source");
        for rendered in [error.to_string(), format!("{error:?}")] {
            assert!(!rendered.contains("schema-drift.jsonl"));
            assert!(!rendered.contains("Synthetic"));
        }
    }
}
