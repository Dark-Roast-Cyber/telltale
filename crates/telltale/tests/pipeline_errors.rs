use std::error::Error;
use telltale_core::{
    ClockError, CompilationError, DetailedEvaluationOptions, DiscoveryError, ObservationError,
    Pipeline, PipelineError, RuleCompileError, RuleContentError, RuleContentErrorCode,
};

const RULE: &str = r#"
title: synthetic
id: 7f2d6606-179f-483e-836d-76cd06ce9b3b
name: custom.error_contract
taxonomy: telltale
logsource:
    product: ai_agent
    category: tool_activity
detection:
    selection:
        - tool.arguments|re: 'needle'
    condition: selection
level: low
telltale:
    category: custom
    score: 10
    explanation: 'synthetic'
    tags: [synthetic]
"#;

fn synthetic_package(document: &str) -> String {
    format!(
        "format: telltale-rule-package/v2\nid: custom.synthetic\ntitle: Synthetic\nversion: 1.0.0\npublisher: Synthetic\nlicense: Apache-2.0\nrule_namespace: custom\n---\n{}\n",
        document.trim()
    )
}

#[test]
fn accepted_detection_severities_have_shared_canonical_and_embedding_parity() {
    for severity in telltale_schema::event::VALID_DETECTION_SEVERITIES {
        let document = RULE.replace("level: low", &format!("level: {severity}"));
        let compiled = telltale_rules::load_rule_set_from_documents(&[&document], None)
            .expect("supported detection severity");
        let plan = telltale_detect::v2::compile_rule_v1(&compiled.compatibility_export())
            .expect("canonical severity parity");
        assert_eq!(plan.detectors().len(), 1);
        for builder in [
            Pipeline::builder()
                .without_bundled_defaults()
                .rules_document(&document),
            Pipeline::builder()
                .without_bundled_defaults()
                .rule_package(synthetic_package(&document)),
        ] {
            let pipeline = builder.build().expect("embedding severity parity");
            assert_eq!(pipeline.rule_count(), 1);
        }
    }
}

#[test]
fn unsupported_detection_severities_fail_shared_compilation_for_documents_and_packages() {
    for severity in ["warning", "catastrophic"] {
        let document = RULE.replace("level: low", &format!("level: {severity}"));
        for builder in [
            Pipeline::builder()
                .without_bundled_defaults()
                .rules_document(&document),
            Pipeline::builder()
                .without_bundled_defaults()
                .rule_package(synthetic_package(&document)),
        ] {
            let error = builder.build().err().expect("unsupported severity");
            assert!(matches!(error, PipelineError::Compilation(_)));
            // A document or package that does not load is a coded error
            // without document text.
            assert_eq!(
                error.source().unwrap().to_string(),
                "rule_content_invalid_document"
            );
        }
    }
}

#[test]
fn pipeline_error_characterization_builder_diagnostics() {
    let error = Pipeline::builder()
        .without_bundled_defaults()
        .build()
        .err()
        .expect("missing documents");
    assert!(matches!(error, PipelineError::InvalidConfiguration));
    assert_eq!(error.to_string(), "pipeline_no_rule_documents");
    assert!(error.source().is_none());

    // Rule v1, an unknown field, an invalid regex and an unsupported level.
    for document in [
        format!("version: 1\n{RULE}"),
        RULE.replace("tool.arguments|re", "tool.unknown|re"),
        RULE.replace("'needle'", "'['"),
        RULE.replace("level: low", "level: catastrophic"),
    ] {
        let error = Pipeline::builder()
            .without_bundled_defaults()
            .rules_document(document)
            .build()
            .err()
            .expect("invalid rules");
        assert!(matches!(error, PipelineError::Compilation(_)));
        assert_eq!(error.to_string(), "pipeline_compilation_failed");
        assert_eq!(
            format!("{:?}", error.source().unwrap()),
            "RuleContentError { code: InvalidDocument, document: Some(\"explicit:1\") }"
        );
    }
    let duplicate = Pipeline::builder()
        .without_bundled_defaults()
        .rules_document(RULE)
        .rules_document(RULE)
        .build()
        .err()
        .expect("duplicate");
    assert_eq!(duplicate.to_string(), "pipeline_compilation_failed");
    assert_eq!(
        duplicate.source().unwrap().to_string(),
        "rule_content_duplicate_id"
    );
    assert!(matches!(duplicate, PipelineError::Compilation(_)));
    assert!(
        Pipeline::builder()
            .rules_document("rules: [")
            .build()
            .is_err()
    );
    assert!(
        Pipeline::builder()
            .policy_document("categories: [")
            .build()
            .is_err()
    );
}

#[test]
fn pipeline_error_characterization_canonical_rejection_fails_build() {
    let error = Pipeline::builder()
        .without_bundled_defaults()
        .rules_document(RULE.replace(
            "    tags: [synthetic]",
            "    tags: [synthetic]\n    detection_class: operational_health",
        ))
        .build()
        .err()
        .expect("canonical detection class rejection at build");
    assert_eq!(error.to_string(), "pipeline_compilation_failed");
    assert_eq!(
        error.source().unwrap().to_string(),
        "unmappable_detection_class"
    );
}

#[test]
fn pipeline_error_characterization_checked_discovery() {
    let root = tempfile::tempdir().unwrap();
    let missing = root.path().join("missing");
    let pipeline = Pipeline::builder().build().unwrap();
    let expected = format!(
        "discovery root is not a readable directory: {}",
        missing.display()
    );
    let error = pipeline
        .scan_root_detailed(&missing, &DetailedEvaluationOptions::default())
        .err()
        .expect("discovery");
    assert_eq!(error.to_string(), "pipeline_discovery_failed");
    assert_eq!(error.source().unwrap().to_string(), expected);
}

#[test]
fn pipeline_error_typed_public_operations() -> Result<(), PipelineError> {
    let pipeline = Pipeline::builder().build()?;
    let root = tempfile::tempdir().unwrap();
    let absent = root.path().join("absent");
    let options = DetailedEvaluationOptions::default();
    assert!(matches!(
        pipeline
            .scan_root_detailed(&absent, &options)
            .err()
            .unwrap(),
        PipelineError::Discovery(DiscoveryError::InvalidRoot { .. })
    ));
    let error = Pipeline::builder()
        .without_bundled_defaults()
        .rules_document(RULE.replace(
            "    tags: [synthetic]",
            "    tags: [synthetic]\n    detection_class: operational_health",
        ))
        .build()
        .err()
        .unwrap();
    assert!(matches!(error, PipelineError::Compilation(_)));
    assert!(matches!(
        error
            .source()
            .and_then(|cause| cause.downcast_ref::<RuleCompileError>()),
        Some(RuleCompileError::UnmappableDetectionClass)
    ));
    assert!(pipeline.scan_sources_detailed(&[], &options)?.is_empty());
    Ok(())
}

#[test]
fn pipeline_error_typed_conversions_preserve_sources_and_display() {
    fn send_sync<T: Send + Sync + 'static>() {}
    send_sync::<PipelineError>();
    send_sync::<CompilationError>();
    send_sync::<ClockError>();

    let discovery = DiscoveryError::InvalidRoot {
        root: "synthetic-missing".into(),
    };
    let observation: ObservationError =
        telltale_schema::observation::ObservedAt::new("not-a-timestamp")
            .err()
            .unwrap();
    let clock = time::Date::from_calendar_date(2026, time::Month::October, 4)
        .unwrap()
        .format(&time::format_description::parse_borrowed::<1>("[offset_hour]").unwrap())
        .unwrap_err();
    let errors: [PipelineError; 5] = [
        discovery.into(),
        RuleCompileError::ScoreOutOfRange.into(),
        observation.into(),
        clock.into(),
        Pipeline::builder()
            .without_bundled_defaults()
            .rules_document(RULE)
            .rules_document(RULE)
            .build()
            .err()
            .expect("duplicate"),
    ];
    for error in &errors {
        assert!(error.source().is_some());
        assert!(!error.to_string().contains("synthetic"));
        assert!(!format!("{error:?}").contains("synthetic"));
    }
    assert!(matches!(errors[0], PipelineError::Discovery(_)));
    assert_eq!(
        errors[1]
            .source()
            .unwrap()
            .downcast_ref::<RuleCompileError>(),
        Some(&RuleCompileError::ScoreOutOfRange)
    );
    assert!(matches!(
        &errors[1],
        PipelineError::Compilation(CompilationError::RuleCompile(_))
    ));
    assert!(matches!(errors[2], PipelineError::Observation(_)));
    let PipelineError::Clock(clock) = &errors[3] else {
        panic!("clock");
    };
    assert_eq!(clock.to_string(), "clock_format_failed");
    assert!(
        clock
            .source()
            .unwrap()
            .downcast_ref::<time::error::Format>()
            .is_some()
    );
    assert_eq!(
        errors[4]
            .source()
            .unwrap()
            .downcast_ref::<RuleContentError>()
            .map(RuleContentError::code),
        Some(RuleContentErrorCode::DuplicateId)
    );
}

/// Conflicting packages name host-chosen IDs and namespaces; the error keeps
/// a closed code and the input label only.
#[test]
fn conflicting_rule_packages_fail_with_a_closed_code_and_no_package_text() {
    // The same package twice: resolution names its ID in a message.
    let package = format!(
        "format: telltale-rule-package/v2\nid: acme.private_canary\ntitle: Synthetic pack\n\
         version: \"1.0.0\"\npublisher: Synthetic\nlicense: Apache-2.0\nrule_namespace: custom\n---\n{RULE}"
    );
    let error = Pipeline::builder()
        .rule_package(package.clone())
        .rule_package(package)
        .build()
        .err()
        .expect("duplicate package");
    let PipelineError::Compilation(CompilationError::RuleContent(cause)) = &error else {
        panic!("rule content error, got {error}");
    };
    assert_eq!(cause.code(), RuleContentErrorCode::DuplicateId);
    let mut rendered = vec![error.to_string(), format!("{error:?}")];
    let mut source = error.source();
    while let Some(cause) = source {
        rendered.push(cause.to_string());
        rendered.push(format!("{cause:?}"));
        source = cause.source();
    }
    for text in rendered {
        assert!(!text.contains("canary"), "{text}");
    }
}
