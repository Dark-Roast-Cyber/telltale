use super::*;

#[test]
fn compatibility_views_preserve_roles_and_truthful_absence() {
    let registry = SelectorRegistry::new();
    assert_eq!(
        SelectorId::CompatUrl.required_capability(),
        Some(CapabilityId::ToolCall)
    );
    assert_ne!(
        SelectorId::CompatUrl.required_capability(),
        Some(CapabilityId::ToolExecution)
    );
    let assistant = message(
        MessageRole::Assistant,
        "synthetic assistant context",
        "assistant",
    );
    let user = message(MessageRole::User, "synthetic user context", "user");
    let command = add_facet(
        tool("synthetic arguments", "command"),
        "command.text",
        "synthetic command",
        FactProvenance::Parsed,
    );
    let path = add_facet(
        tool("synthetic arguments", "path"),
        "resource.path",
        "synthetic-resource",
        FactProvenance::Parsed,
    );
    let url = add_facet(
        tool("synthetic arguments", "url"),
        "network.url",
        "https://example.invalid/synthetic",
        FactProvenance::Parsed,
    );
    let result = tool_with_result(ObservationStage::ToolResultReturned, "result");

    for (selector, observation, expected) in [
        (
            SelectorId::CompatArguments,
            tool("synthetic arguments", "arguments"),
            true,
        ),
        (SelectorId::CompatAssistantContext, assistant.clone(), true),
        (SelectorId::CompatCommand, command, true),
        (SelectorId::CompatFilePath, path, true),
        (
            SelectorId::CompatToolName,
            tool("synthetic arguments", "name"),
            true,
        ),
        (SelectorId::CompatToolResult, result, true),
        (SelectorId::CompatUrl, url, false),
        (SelectorId::CompatUserContext, user, true),
    ] {
        let resolution = registry.resolve(selector, &observation).unwrap();
        assert_eq!(resolution.is_present(), expected, "{}", selector.as_str());
        assert_eq!(resolution.selector(), selector);
    }
    assert!(
        !registry
            .resolve(
                SelectorId::CompatCommand,
                &tool_with_object_arguments("name-only")
            )
            .unwrap()
            .is_present(),
        "tool name and unrelated arguments must not become command evidence"
    );

    // No URL-keyed argument is an evaluated absence, not a visibility gap; a
    // network facet alone is not a tool-argument URL.
    let url = |arguments, native_id| {
        registry
            .resolve(SelectorId::CompatUrl, &tool(arguments, native_id))
            .unwrap()
    };
    assert_eq!(
        url("synthetic arguments", "url-capability").presence(),
        SelectorPresence::Absent
    );
    assert_eq!(
        url(r#"{"url":"https://example"}"#, "url-argument").value(),
        Some(&JsonValue::string("https://example"))
    );
}

#[test]
fn canonical_fields_cover_tool_lifecycle_and_governed_facets() {
    let detector = rule_detector(&["tool.name"], "shell");
    for (stage, native_id) in [
        (ObservationStage::ToolProposed, "proposed"),
        (ObservationStage::ToolRequested, "requested"),
        (ObservationStage::ToolExecutionStarted, "started"),
        (ObservationStage::ToolExecutionCompleted, "completed"),
        (ObservationStage::ToolResultReturned, "returned"),
    ] {
        let observation = if matches!(
            stage,
            ObservationStage::ToolExecutionCompleted | ObservationStage::ToolResultReturned
        ) {
            tool_with_result(stage, native_id)
        } else {
            tool_with_stage(stage, "synthetic arguments", native_id)
        };
        assert_eq!(
            detector.evaluate(&observation).unwrap().evaluation_status(),
            EvaluationStatus::EvaluatedMatch,
            "{}",
            stage.as_str()
        );
    }

    for selector in [
        "message.text",
        "tool.arguments.text",
        "tool.arguments.keys",
        "tool.result.text",
        "tool.result.is_error",
        "tool.result.exit_code",
        "process.name",
        "inference.provider",
        "runtime.execution_mode",
        "browser.navigation_id",
    ] {
        assert!(
            SelectorId::parse(selector).is_ok(),
            "registered selector {selector}"
        );
    }
}

#[test]
fn typed_body_selectors_preserve_body_metadata() {
    let registry = SelectorRegistry::new();
    let inference = body_observation(
        ObservationBody::Inference(
            InferenceObservation::new()
                .with_provider("synthetic-provider")
                .expect("provider")
                .with_streaming(true),
        ),
        ObservationStage::InferenceCompleted,
        "body-inference",
        &[
            ("inference.provider", FactProvenance::Reported),
            ("inference.streaming", FactProvenance::Reported),
        ],
    );
    assert_selector_value(
        &registry,
        SelectorId::parse("inference.provider").expect("selector"),
        &inference,
        JsonValue::string("synthetic-provider"),
        FactProvenance::Reported,
    );

    let network = body_observation(
        ObservationBody::Network(
            NetworkObservation::new()
                .with_operation("connect")
                .expect("operation")
                .with_domain("example.invalid")
                .expect("domain")
                .with_protocol("https")
                .expect("protocol")
                .with_port(443),
        ),
        ObservationStage::NetworkObserved,
        "body-network",
        &[
            ("network.operation", FactProvenance::Observed),
            ("network.domain", FactProvenance::Reported),
            ("network.protocol", FactProvenance::Reported),
            ("network.port", FactProvenance::Reported),
        ],
    );
    assert_selector_value(
        &registry,
        SelectorId::parse("network.domain").expect("selector"),
        &network,
        JsonValue::string("example.invalid"),
        FactProvenance::Reported,
    );
    assert_selector_value(
        &registry,
        SelectorId::parse("network.port").expect("selector"),
        &network,
        JsonValue::Unsigned(443),
        FactProvenance::Reported,
    );

    let process = body_observation(
        ObservationBody::Process(
            ProcessObservation::new()
                .with_operation("start")
                .expect("operation")
                .with_name("synthetic-process")
                .expect("name")
                .with_pid(u64::MAX),
        ),
        ObservationStage::ProcessObserved,
        "body-process",
        &[
            ("process.operation", FactProvenance::Observed),
            ("process.name", FactProvenance::Reported),
            ("process.pid", FactProvenance::Reported),
        ],
    );
    assert_selector_value(
        &registry,
        SelectorId::parse("process.pid").expect("selector"),
        &process,
        JsonValue::Unsigned(u64::MAX),
        FactProvenance::Reported,
    );

    let runtime = body_observation(
        ObservationBody::Runtime(
            RuntimeObservation::new()
                .with_state_marker("observed")
                .expect("state")
                .with_execution_mode("sandbox")
                .expect("execution mode")
                .with_isolation_state("isolated")
                .expect("isolation state"),
        ),
        ObservationStage::RuntimeObserved,
        "body-runtime",
        &[
            ("runtime.state_marker", FactProvenance::Reported),
            ("runtime.execution_mode", FactProvenance::Reported),
            ("runtime.isolation_state", FactProvenance::Reported),
        ],
    );
    assert_selector_value(
        &registry,
        SelectorId::parse("runtime.isolation.state").expect("selector"),
        &runtime,
        JsonValue::string("isolated"),
        FactProvenance::Reported,
    );

    let browser = body_observation(
        ObservationBody::Browser(
            BrowserObservation::new()
                .with_state_marker("observed")
                .expect("state")
                .with_surface("synthetic-browser")
                .expect("surface")
                .with_origin_class("synthetic-origin")
                .expect("origin"),
        ),
        ObservationStage::BrowserObserved,
        "body-browser",
        &[
            ("browser.state_marker", FactProvenance::Reported),
            ("browser.surface", FactProvenance::Reported),
            ("browser.origin_class", FactProvenance::Reported),
        ],
    );
    assert_selector_value(
        &registry,
        SelectorId::parse("browser.surface").expect("selector"),
        &browser,
        JsonValue::string("synthetic-browser"),
        FactProvenance::Reported,
    );

    let mcp = body_observation(
        ObservationBody::Mcp(
            McpObservation::new("changed")
                .expect("change")
                .with_server_id("synthetic-server")
                .expect("server")
                .with_tool_name("synthetic-tool")
                .expect("tool")
                .with_transport("stdio")
                .expect("transport"),
        ),
        ObservationStage::McpInventoryChanged,
        "body-mcp",
        &[
            ("mcp.change", FactProvenance::Reported),
            ("mcp.server_id", FactProvenance::Reported),
            ("mcp.tool_name", FactProvenance::Reported),
            ("mcp.transport", FactProvenance::Reported),
        ],
    );
    assert_selector_value(
        &registry,
        SelectorId::parse("mcp.server.id").expect("selector"),
        &mcp,
        JsonValue::string("synthetic-server"),
        FactProvenance::Reported,
    );
}

#[test]
fn derived_argument_keys_have_derived_provenance() {
    let observation = tool_with_object_arguments("derived-argument-keys");
    let resolution = SelectorRegistry::new()
        .resolve(
            SelectorId::parse("tool.arguments.keys").expect("selector"),
            &observation,
        )
        .unwrap();
    assert_eq!(resolution.presence(), SelectorPresence::Present);
    assert_eq!(
        resolution.value(),
        Some(&JsonValue::Array(vec![
            JsonValue::string("alpha"),
            JsonValue::string("beta"),
        ]))
    );
    assert_eq!(
        resolution
            .metadata()
            .expect("derived metadata")
            .provenance(),
        FactProvenance::Derived
    );
}

#[test]
fn scalar_selector_views_preserve_backing_fact_provenance() {
    let registry = SelectorRegistry::new();
    let message_observation = replace_metadata(
        &message(MessageRole::User, "synthetic message", "message-text"),
        "message.content",
        FactProvenance::Parsed,
    );
    assert_selector_value(
        &registry,
        SelectorId::parse("message.text").expect("message text selector"),
        &message_observation,
        JsonValue::string("synthetic message"),
        FactProvenance::Parsed,
    );
    let command = add_facet(
        tool("synthetic arguments", "command-text"),
        "command.text",
        "synthetic command",
        FactProvenance::Parsed,
    );
    for selector in [SelectorId::CommandText, SelectorId::CompatCommand] {
        assert_selector_value(
            &registry,
            selector,
            &command,
            JsonValue::string("synthetic command"),
            FactProvenance::Parsed,
        );
    }
    let direct_arguments = replace_metadata(
        &tool("synthetic direct arguments", "arguments-direct"),
        "tool.arguments",
        FactProvenance::Observed,
    );
    assert_selector_value(
        &registry,
        SelectorId::parse("tool.arguments.text").expect("arguments text selector"),
        &direct_arguments,
        JsonValue::string("synthetic direct arguments"),
        FactProvenance::Observed,
    );

    let arguments_observation = body_observation(
        ObservationBody::Tool(
            ToolObservation::new()
                .with_name("shell")
                .expect("tool name")
                .with_arguments(JsonValue::string("synthetic raw arguments"))
                .with_searchable_arguments("synthetic searchable arguments")
                .expect("searchable arguments"),
        ),
        ObservationStage::ToolRequested,
        "arguments-text",
        &[
            ("tool.name", FactProvenance::Reported),
            ("tool.arguments", FactProvenance::Parsed),
            ("tool.searchable_arguments", FactProvenance::Inferred),
        ],
    );
    assert_selector_value(
        &registry,
        SelectorId::parse("tool.arguments.text").expect("arguments text selector"),
        &arguments_observation,
        JsonValue::string("synthetic searchable arguments"),
        FactProvenance::Inferred,
    );

    let result_observation = body_observation(
        ObservationBody::Tool(
            ToolObservation::new()
                .with_name("shell")
                .expect("tool name")
                .with_result(JsonValue::string("synthetic raw result"))
                .with_searchable_result("synthetic searchable result")
                .expect("searchable result"),
        ),
        ObservationStage::ToolResultReturned,
        "result-text",
        &[
            ("tool.name", FactProvenance::Reported),
            ("tool.result", FactProvenance::Parsed),
            ("tool.searchable_result", FactProvenance::Observed),
        ],
    );
    assert_selector_value(
        &registry,
        SelectorId::parse("tool.result.text").expect("result text selector"),
        &result_observation,
        JsonValue::string("synthetic searchable result"),
        FactProvenance::Observed,
    );
    let direct_result = replace_metadata(
        &tool_with_result(ObservationStage::ToolResultReturned, "result-direct"),
        "tool.result",
        FactProvenance::Parsed,
    );
    assert_selector_value(
        &registry,
        SelectorId::parse("tool.result.text").expect("result text selector"),
        &direct_result,
        JsonValue::string("synthetic result"),
        FactProvenance::Parsed,
    );
}

#[test]
fn tool_status_selectors_read_the_reported_exit_code_and_error() {
    let registry = SelectorRegistry::new();
    for exit_code in [3, -1, i64::MIN, i64::MAX] {
        let observation = tool_with_result_exit(
            ObservationStage::ToolResultReturned,
            "tool-status",
            exit_code,
        );
        for (selector, expected) in [
            ("tool.exit_code", JsonValue::Integer(exit_code)),
            ("tool.result.exit_code", JsonValue::Integer(exit_code)),
            ("tool.is_error", JsonValue::Bool(true)),
            ("tool.result.is_error", JsonValue::Bool(true)),
        ] {
            assert_selector_value(
                &registry,
                SelectorId::parse(selector).expect("selector"),
                &observation,
                expected,
                FactProvenance::Reported,
            );
        }
    }
}

#[test]
fn session_scope_is_copied_to_result_and_signal_when_known() {
    let detector = rule_detector(&["message.assistant_text"], "synthetic");
    let result = detector
        .evaluate(&message_with_session("synthetic", "session-result"))
        .unwrap();
    assert_eq!(result.session_id(), Some("session:synthetic"));
    let signal = result.signal().expect("signal").expect("match");
    assert_eq!(signal.session_id(), Some("session:synthetic"));
}

#[test]
fn result_visibility_does_not_claim_tool_execution() {
    let detector = rule_detector(&["tool.result"], "^synthetic result$");
    assert_eq!(
        detector.required_capabilities().collect::<Vec<_>>(),
        [CapabilityId::ToolCall]
    );
    for tool_execution in [
        CapabilityAvailability::Unsupported,
        CapabilityAvailability::Unknown,
    ] {
        let observation = observation_with_capability(
            &tool_with_result(ObservationStage::ToolResultReturned, "result-capability"),
            capabilities(CapabilityAvailability::Supported)
                .with_override(CapabilityId::ToolExecution, tool_execution),
        );
        assert_eq!(
            detector.evaluate(&observation).unwrap().evaluation_status(),
            EvaluationStatus::EvaluatedMatch
        );
    }
}
