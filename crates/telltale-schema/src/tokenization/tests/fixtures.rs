//! Synthetic observations and walker-independent views of them.

use std::collections::BTreeSet;
use std::convert::Infallible;

use crate::observation::{
    ArgumentText, CanonicalObservationV2, ContentPart, ContentPartKind, CorrelationId,
    CorrelationIds, FactMetadata, Fidelity, IngestionMode, JsonValue, MessageObservation,
    MessageRole, ObservationBody, ObservationStage, ObservedAt, SemanticFacet, SourceProvenance,
    SourceTimestamp, ToolKind, ToolObservation, ToolOperation, ToolStatus, canonical_identity_json,
};
use crate::tokenization::{
    OnIncomplete, PatternSpec, TokenFamily, TokenizationConfig, TokenizationSpec, Tokenized,
    tokenize,
};

pub(super) const OBSERVED_AT: &str = "2026-09-02T12:00:00Z";
/// Every canary token carries this fragment.
pub(super) const CANARY: &str = "SyntheticFixture";
/// Room for the bounded-value records a withheld tool family adds.
const RECORD_SLACK: usize = 256;

/// A synthetic Hugging Face-shaped token: `hf_` and a 34-character body
/// ending in `tag` (four ASCII letters).
pub(super) fn token(tag: &str) -> String {
    assert_eq!(tag.len(), 4);
    format!(
        "{}{}{}{tag}",
        "h",
        "f_",
        concat!("Synthetic", "Fixture", "TokenBodyValue")
    )
}

pub(super) fn source(native_id: &str) -> SourceProvenance {
    SourceProvenance::new(
        IngestionMode::Harness,
        "synthetic",
        "fixture",
        Fidelity::FullNative,
    )
    .unwrap()
    .with_native_id(native_id)
    .unwrap()
}

/// The content sites of the maximal fixtures: tag and family.
pub(super) const SITES: [(&str, TokenFamily); 17] = [
    ("Cmda", TokenFamily::ToolArguments),
    ("Hdra", TokenFamily::ToolArguments),
    ("Lsta", TokenFamily::ToolArguments),
    ("Srha", TokenFamily::ToolArguments),
    ("Opcm", TokenFamily::ToolArguments),
    ("Wrta", TokenFamily::ToolArguments),
    ("Rdpa", TokenFamily::ToolArguments),
    ("Urla", TokenFamily::ToolArguments),
    ("Auta", TokenFamily::ToolArguments),
    ("Fcmd", TokenFamily::ToolArguments),
    ("Fres", TokenFamily::ToolArguments),
    ("Outa", TokenFamily::ToolResult),
    ("Resa", TokenFamily::ToolResult),
    ("Srra", TokenFamily::ToolResult),
    ("Msga", TokenFamily::Message),
    ("Prta", TokenFamily::Message),
    ("Prtb", TokenFamily::Message),
];

/// Identifiers and names that must never change.
pub(super) const GROUP_B: [&str; 6] = [
    "synthetic_tool",
    "call-0001",
    "session-0001",
    "workflow-0001",
    "native-tool-call",
    "completed",
];

/// A tool call holding a distinct canary in every argument-family string.
pub(super) fn tool_call() -> CanonicalObservationV2 {
    let arguments = JsonValue::object([
        (
            "command".to_owned(),
            JsonValue::string(format!(
                "curl -H 'auth: {}' https://host.invalid",
                token("Cmda")
            )),
        ),
        (
            "options".to_owned(),
            JsonValue::object([
                (
                    "header".to_owned(),
                    JsonValue::string(format!("x={}", token("Hdra"))),
                ),
                (
                    "list".to_owned(),
                    JsonValue::Array(vec![
                        JsonValue::string(token("Lsta")),
                        JsonValue::Integer(3),
                        JsonValue::Bool(true),
                        JsonValue::Null,
                    ]),
                ),
            ])
            .unwrap(),
        ),
        // Room for the declared operands, which never exceed the arguments.
        ("padding".to_owned(), JsonValue::string("p".repeat(600))),
    ])
    .unwrap();
    let operation = ToolOperation::new(ToolKind::Shell)
        .with_command(format!("run {}", token("Opcm")))
        .with_written_path(format!("/tmp/out/{}", token("Wrta")))
        .with_read_path(format!("/srv/{}", token("Rdpa")))
        .with_url(format!("https://host.invalid/?k={}", token("Urla")))
        .with_authored_content(format!("key: {}", token("Auta")))
        .with_authored_key("command");
    let tool = ToolObservation::new()
        .with_name("synthetic_tool")
        .unwrap()
        .with_arguments(arguments)
        .with_searchable_arguments(format!("search {}", token("Srha")))
        .unwrap()
        .with_operation(operation)
        .with_argument_text(ArgumentText::new().with_key("command").with_strict());
    CanonicalObservationV2::builder(
        ObservationBody::Tool(tool),
        ObservationStage::ToolRequested,
        ObservedAt::new(OBSERVED_AT).unwrap(),
        source("native-tool-call"),
    )
    .occurred_at(SourceTimestamp::new("2026-09-02T11:59:00Z").unwrap())
    .sequence(7)
    .session_id(CorrelationId::source_reported("session-0001").unwrap())
    .workflow_id(CorrelationId::source_reported("workflow-0001").unwrap())
    .correlation(
        CorrelationIds::new().with_call_id(CorrelationId::source_reported("call-0001").unwrap()),
    )
    .fact_metadata("tool.name", FactMetadata::reported().unwrap())
    .fact_metadata("tool.arguments", FactMetadata::reported().unwrap())
    .fact_metadata("tool.searchable_arguments", FactMetadata::parsed().unwrap())
    .facet(
        "command.text",
        SemanticFacet::new(JsonValue::string(format!("echo {}", token("Fcmd")))),
    )
    .unwrap()
    .fact_metadata("command.text", FactMetadata::parsed().unwrap())
    .facet(
        "resource.path",
        SemanticFacet::new(JsonValue::string(format!("/repo/{}", token("Fres")))),
    )
    .unwrap()
    .fact_metadata("resource.path", FactMetadata::parsed().unwrap())
    .facet(
        "tool.source_status",
        SemanticFacet::new(JsonValue::string("completed")),
    )
    .unwrap()
    .fact_metadata("tool.source_status", FactMetadata::reported().unwrap())
    .build()
    .unwrap()
}

pub(super) fn tool_result() -> CanonicalObservationV2 {
    let tool = ToolObservation::new()
        .with_name("synthetic_tool")
        .unwrap()
        .with_result(
            JsonValue::object([
                (
                    "stdout".to_owned(),
                    JsonValue::string(format!("ok {}", token("Outa"))),
                ),
                (
                    "nested".to_owned(),
                    JsonValue::Array(vec![JsonValue::string(token("Resa"))]),
                ),
            ])
            .unwrap(),
        )
        .with_searchable_result(format!("found {}", token("Srra")))
        .unwrap()
        .with_reported_status(ToolStatus::Succeeded);
    CanonicalObservationV2::builder(
        ObservationBody::Tool(tool),
        ObservationStage::ToolResultReturned,
        ObservedAt::new(OBSERVED_AT).unwrap(),
        source("native-tool-result"),
    )
    .session_id(CorrelationId::source_reported("session-0001").unwrap())
    .correlation(
        CorrelationIds::new().with_call_id(CorrelationId::source_reported("call-0001").unwrap()),
    )
    .fact_metadata("tool.name", FactMetadata::reported().unwrap())
    .fact_metadata("tool.result", FactMetadata::reported().unwrap())
    .fact_metadata("tool.searchable_result", FactMetadata::parsed().unwrap())
    .fact_metadata("tool.reported_status", FactMetadata::reported().unwrap())
    .build()
    .unwrap()
}

pub(super) fn message() -> CanonicalObservationV2 {
    message_with(
        JsonValue::string(format!("here {}", token("Msga"))),
        vec![
            ContentPart::new(ContentPartKind::Text, JsonValue::string(token("Prta"))),
            ContentPart::new(
                ContentPartKind::Other,
                JsonValue::object([("detail".to_owned(), JsonValue::string(token("Prtb")))])
                    .unwrap(),
            ),
        ],
    )
}

pub(super) fn message_with(content: JsonValue, parts: Vec<ContentPart>) -> CanonicalObservationV2 {
    let has_parts = !parts.is_empty();
    let message = parts.into_iter().fold(
        MessageObservation::new(MessageRole::Assistant).with_content(content),
        MessageObservation::with_content_part,
    );
    let mut builder = CanonicalObservationV2::builder(
        ObservationBody::Message(message),
        ObservationStage::MessageObserved,
        ObservedAt::new(OBSERVED_AT).unwrap(),
        source("native-message"),
    )
    .session_id(CorrelationId::source_reported("session-0001").unwrap())
    .fact_metadata("message.role", FactMetadata::reported().unwrap())
    .fact_metadata("message.content", FactMetadata::reported().unwrap());
    if has_parts {
        builder = builder.fact_metadata("message.content_parts", FactMetadata::reported().unwrap());
    }
    builder.build().unwrap()
}

pub(super) fn text_message(text: &str) -> CanonicalObservationV2 {
    message_with(JsonValue::string(text), Vec::new())
}

pub(super) fn maximal() -> Vec<CanonicalObservationV2> {
    vec![tool_call(), tool_result(), message()]
}

pub(super) fn spec(
    families: &[TokenFamily],
    builtin: bool,
    patterns: &[(&str, &str)],
) -> TokenizationSpec {
    TokenizationSpec {
        families: families.iter().copied().collect::<BTreeSet<_>>(),
        builtin_api_key: builtin,
        patterns: patterns
            .iter()
            .map(|(id, pattern)| PatternSpec {
                id: (*id).to_owned(),
                pattern: (*pattern).to_owned(),
            })
            .collect(),
        on_incomplete: OnIncomplete::Withhold,
    }
}

pub(super) fn config(
    families: &[TokenFamily],
    builtin: bool,
    patterns: &[(&str, &str)],
) -> TokenizationConfig {
    TokenizationConfig::new(spec(families, builtin, patterns)).unwrap()
}

pub(super) fn run(
    observations: &[CanonicalObservationV2],
    config: &TokenizationConfig,
) -> Tokenized {
    tokenize::<Infallible>(observations, config, &mut |_| Ok(())).unwrap()
}

/// Every string an observation exposes through its public getters and its
/// semantic field export, in a form a substring search can read. Built
/// without the tokenizer's walker.
pub(super) fn dump(observation: &CanonicalObservationV2) -> String {
    let mut out = String::new();
    for (path, value) in observation.body().semantic_fields() {
        out.push_str(&path);
        out.push_str(&String::from_utf8(canonical_identity_json(&value).unwrap()).unwrap());
    }
    out.push_str(&format!("{:?}", observation.body()));
    for (name, facet) in observation.facets() {
        out.push_str(name);
        out.push_str(&String::from_utf8(canonical_identity_json(facet.value()).unwrap()).unwrap());
    }
    out.push_str(&format!(
        "{:?}{:?}{:?}{:?}{:?}{:?}{:?}",
        observation.source(),
        observation.correlation(),
        observation.session_id(),
        observation.workflow_id(),
        observation.occurred_at(),
        observation.fact_metadata(),
        observation.local(),
    ));
    out
}

/// Every content string and key, collected through public getters only.
pub(super) fn exposed_strings(observation: &CanonicalObservationV2) -> Vec<String> {
    fn json(value: &JsonValue, out: &mut Vec<String>) {
        match value {
            JsonValue::String(text) => out.push(text.clone()),
            JsonValue::Array(items) => items.iter().for_each(|item| json(item, out)),
            JsonValue::Object(members) => {
                for (key, item) in members {
                    out.push(key.clone());
                    json(item, out);
                }
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    for (_, value) in observation.body().semantic_fields() {
        json(&value, &mut out);
    }
    for facet in observation.facets().values() {
        json(facet.value(), &mut out);
    }
    if let ObservationBody::Tool(tool) = observation.body() {
        if let Some(operation) = tool.operation() {
            for list in [
                operation.commands(),
                operation.written_paths(),
                operation.read_paths(),
                operation.urls(),
                operation.authored_contents(),
                operation.authored_keys(),
                operation.replaced_keys(),
            ] {
                out.extend(list.iter().cloned());
            }
        }
        out.extend(tool.argument_text().keys().iter().cloned());
        out.extend(
            tool.bounded_values()
                .iter()
                .map(|entry| entry.pointer().to_owned()),
        );
    }
    out
}

/// Everything outside content is unchanged.
pub(super) fn assert_identity_kept(
    input: &CanonicalObservationV2,
    output: &CanonicalObservationV2,
) {
    assert_eq!(output.observation_id(), input.observation_id());
    assert!(output.identity_basis() == input.identity_basis());
    assert!(output.semantic_comparison() == input.semantic_comparison());
    assert_eq!(output.stage(), input.stage());
    assert_eq!(output.kind(), input.kind());
    assert_eq!(output.occurred_at(), input.occurred_at());
    assert_eq!(output.observed_at(), input.observed_at());
    assert_eq!(output.sequence(), input.sequence());
    assert_eq!(output.session_id(), input.session_id());
    assert_eq!(output.workflow_id(), input.workflow_id());
    assert_eq!(output.correlation(), input.correlation());
    assert_eq!(output.source(), input.source());
    assert_eq!(output.capability_context(), input.capability_context());
    // An active configuration drops local evidence; otherwise it is kept.
    assert!(output.local().is_none() || output.local() == input.local());
    for (name, facet) in input.facets() {
        if !["command.text", "resource.path"].contains(&name.as_str()) {
            assert_eq!(output.facets().get_key_value(name), Some((name, facet)));
        }
    }
    for (path, item) in output.fact_metadata() {
        // A withheld tool family adds the record the builder fixes.
        if path == "tool.bounded_values" && !input.fact_metadata().contains_key(path) {
            assert_eq!(
                item.provenance(),
                crate::observation::FactProvenance::Derived
            );
            continue;
        }
        assert_eq!(
            input.fact_metadata().get(path),
            Some(item),
            "metadata {path}"
        );
    }
    if let (ObservationBody::Tool(before), ObservationBody::Tool(after)) =
        (input.body(), output.body())
    {
        assert_eq!(after.name(), before.name());
        assert_eq!(after.reported_status(), before.reported_status());
        assert_eq!(after.is_error(), before.is_error());
        assert_eq!(after.exit_code(), before.exit_code());
        assert_eq!(
            after.operation().map(ToolOperation::kind),
            before.operation().map(ToolOperation::kind)
        );
    }
    if let (ObservationBody::Message(before), ObservationBody::Message(after)) =
        (input.body(), output.body())
    {
        assert_eq!(after.role(), before.role());
        let kinds = |message: &MessageObservation| {
            message
                .content_parts()
                .iter()
                .map(ContentPart::kind)
                .collect::<Vec<_>>()
        };
        assert_eq!(kinds(after), kinds(before));
    }
    // Content only shrinks, except where a withheld family adds its
    // bounded-value record or a short string becomes `null`.
    assert!(output.retained_byte_len() <= input.retained_byte_len() + RECORD_SLACK);
    output.validate().unwrap();
    for text in exposed_strings(output) {
        assert!(unicode_normalization::is_nfc(&text), "output is not NFC");
    }
}

/// Equal in every exposed part, including the retained byte count.
pub(super) fn assert_same(left: &CanonicalObservationV2, right: &CanonicalObservationV2) {
    assert_identity_kept(left, right);
    assert_eq!(left.body(), right.body());
    assert_eq!(left.facets(), right.facets());
    assert_eq!(left.fact_metadata(), right.fact_metadata());
    assert_eq!(left.retained_byte_len(), right.retained_byte_len());
    assert_eq!(dump(left), dump(right));
}
