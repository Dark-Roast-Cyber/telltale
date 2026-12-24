//! What looking a selector up is charged.
use super::*;

/// Resolving a selector is charged at least the text it copies, and nothing
/// for fields it does not read: the charge grows with the field, whatever the
/// rest of the observation holds.
#[test]
fn a_selector_is_charged_for_the_fields_it_reads() {
    use super::super::super::super::{SelectorId, SelectorRegistry};

    let built = |tool: ToolObservation| {
        CanonicalObservationV2::builder(
            ObservationBody::Tool(tool.with_name("Write").unwrap()),
            ObservationStage::ToolRequested,
            ObservedAt::new("2026-10-06T12:00:00Z").unwrap(),
            SourceProvenance::new(
                IngestionMode::SessionStore,
                "claude_code",
                "claude.projects",
                Fidelity::FullNative,
            )
            .unwrap()
            .with_native_id("synthetic-call")
            .unwrap(),
        )
        .session_id(CorrelationId::source_reported("synthetic-session").unwrap())
        .fact_metadata("tool.name", metadata())
        .fact_metadata("tool.arguments", metadata())
        .fact_metadata("tool.result", metadata())
        .build()
        .unwrap()
    };
    let call = |arguments: JsonValue, result: usize| {
        built(
            ToolObservation::new()
                .with_arguments(arguments)
                .with_result(JsonValue::string("r".repeat(result))),
        )
    };
    let object = |members: &[(&str, usize)]| {
        JsonValue::object(
            members
                .iter()
                .map(|(key, bytes)| ((*key).to_owned(), JsonValue::string("v".repeat(*bytes)))),
        )
        .unwrap()
    };
    let charged = |selector: SelectorId, observation: &CanonicalObservationV2| {
        let work = EvaluationWorkBudget::default();
        let mut budget = RetentionBudget::with_work(work.used.clone(), work.scale);
        let resolution = SelectorRegistry::new()
            .try_resolve(selector, observation, &mut budget)
            .unwrap();
        let copied = match resolution.value() {
            Some(JsonValue::String(text)) => text.len(),
            _ => 0,
        };
        assert!(work.used_bytes() >= copied, "{selector:?}");
        (work.used_bytes(), copied)
    };
    let text = |bytes: usize| {
        message(
            "synthetic-text",
            Some("s"),
            &"m".repeat(bytes),
            CapabilityAvailability::Supported,
        )
    };
    // (selector, its field at a size)
    type Sized<'a> = (SelectorId, &'a dyn Fn(usize) -> CanonicalObservationV2);
    let reads: [Sized; 4] = [
        (SelectorId::CompatUrl, &|bytes| {
            call(object(&[("url", bytes)]), 1)
        }),
        (SelectorId::CompatWrittenPath, &|bytes| {
            call(object(&[("file_path", bytes)]), 1)
        }),
        (SelectorId::CompatArguments, &|bytes| {
            call(JsonValue::string("a".repeat(bytes)), 1)
        }),
        (SelectorId::MessageContent, &text),
    ];
    for (selector, at) in reads {
        let ((small, _), (large, copied)) =
            (charged(selector, &at(500)), charged(selector, &at(4_000)));
        assert_eq!(copied, 4_000, "{selector:?}");
        assert!(
            large - small >= 3_500 && large < 4 * 4_000,
            "{selector:?}: {small} {large}"
        );
    }
    // What a call keeps of arguments that were replaced costs the same as the
    // same members of arguments kept whole.
    let replaced = |bytes: usize| {
        let mut source =
            serde_json::json!({"file_path": "p".repeat(bytes), "url": "u".repeat(bytes)});
        for index in 0..200 {
            source[format!("other{index}")] = serde_json::json!(index);
        }
        let (arguments, entries) =
            JsonValue::try_from_source_tool_arguments_bounded(&ArgumentText::new(), &source)
                .unwrap();
        assert_eq!(arguments, JsonValue::Null);
        built(
            ToolObservation::new()
                .with_arguments(arguments)
                .with_bounded_values(entries)
                .with_operands_of(&source)
                .with_result(JsonValue::string("r")),
        )
    };
    for selector in [SelectorId::CompatUrl, SelectorId::CompatWrittenPath] {
        let whole = call(object(&[("file_path", 4_000), ("url", 4_000)]), 1);
        let (work, copied) = charged(selector, &replaced(4_000));
        assert_eq!(copied, 4_000, "{selector:?}");
        assert_eq!((work, copied), charged(selector, &whole), "{selector:?}");
    }
    // What it does not read costs it nothing.
    for selector in [
        SelectorId::SessionId,
        SelectorId::MessageRole,
        SelectorId::MessageContent,
        SelectorId::ToolReportedStatus,
        SelectorId::ToolIsError,
        SelectorId::ToolExitCode,
        SelectorId::CompatToolKind,
        SelectorId::CompatArguments,
        SelectorId::CompatUrl,
        SelectorId::CompatWrittenPath,
    ] {
        let at = |bytes| {
            charged(
                selector,
                &call(object(&[("content", bytes), ("url", 9)]), bytes),
            )
        };
        assert_eq!(at(10), at(4_000), "{selector:?}");
    }
    // Keys are read to select among them.
    let keys = |count: usize| {
        let keys = (0..count).map(|index| (format!("key{index:04}"), JsonValue::Bool(true)));
        call(JsonValue::object(keys).unwrap(), 1)
    };
    let (few, many) = (
        charged(SelectorId::CompatUrl, &keys(8)).0,
        charged(SelectorId::CompatUrl, &keys(30)).0,
    );
    assert!(many - few >= 22 * 7, "{few} {many}");
}

/// A lookup copies the metadata of the field it reads. Its charge follows that
/// field's fingerprint and no other field's.
#[test]
fn a_lookup_is_charged_for_the_metadata_it_copies() {
    let tagged = |path: &str, epoch: usize| {
        let fingerprint = KeyedFingerprint::from_digest(
            path,
            "e".repeat(epoch),
            format!("hmac-sha256:v1:{}", "a".repeat(64)),
        )
        .unwrap();
        FactMetadata::new(FactProvenance::Reported, Sensitivity::Secret)
            .unwrap()
            .with_keyed_fingerprint(fingerprint)
            .unwrap()
    };
    // Both fields carry the epoch, and only the name is looked up.
    let charge = |epoch: usize| {
        let observation = CanonicalObservationV2::builder(
            ObservationBody::Tool(
                ToolObservation::new()
                    .with_name("Bash")
                    .unwrap()
                    .with_arguments(
                        JsonValue::try_from_source_value(&serde_json::json!({"command": "ls"}))
                            .unwrap(),
                    ),
            ),
            ObservationStage::ToolRequested,
            ObservedAt::new("2026-10-06T12:00:00Z").unwrap(),
            SourceProvenance::new(
                IngestionMode::SessionStore,
                "claude_code",
                "claude.projects",
                Fidelity::FullNative,
            )
            .unwrap()
            .with_native_id("synthetic-metadata")
            .unwrap()
            .with_producer_identity_key_ref(
                LocalReference::new("producerkey:v2:synthetic", "identity_key").unwrap(),
            )
            .unwrap(),
        )
        .fact_metadata("tool.name", tagged("tool.name", epoch))
        .fact_metadata("tool.arguments", tagged("tool.arguments", epoch))
        .build()
        .unwrap();
        let mut budget = RetentionBudget::new();
        let resolved = super::super::super::super::SelectorRegistry::new()
            .try_resolve(
                super::super::super::super::SelectorId::ToolName,
                &observation,
                &mut budget,
            )
            .unwrap();
        let [copied] = resolved.metadata().unwrap().keyed_fingerprints() else {
            panic!("the name's own fingerprint");
        };
        assert_eq!(copied.key_epoch_ref().len(), epoch);
        budget.work_bytes.load(Ordering::Relaxed)
    };
    assert_eq!(charge(100_000) - charge(8), 100_000 - 8);
}
