//! Explicit Canonical Observation v2 selector registry.
//!
//! Names, backing, parsing and display are one table. Governed-facet constants
//! come from that table, so a resolver arm cannot name a selector the registry
//! does not.

use std::borrow::Cow;
use std::fmt;

use telltale_schema::observation::{
    BoundDimension, BoundedTarget, CanonicalObservationV2, CapabilityId, CorrelationOrigin,
    FactMetadata, FactProvenance, JsonValue, ObservationBody, ToolKind, ToolObservation,
    ToolOperation,
};

use super::tool_arguments::{
    argument_key_bytes, command_member_has_role, named_tool_kind, reads_by_role,
    tool_argument_urls, tool_written_paths,
};
use super::types::{DetectionError, metadata_for_path};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SelectorBacking {
    Direct,
    Typed,
    Derived,
    GovernedFacet,
    Compatibility,
}

/// One owner for the finite registry. `variant` selectors parse to a dedicated
/// [`SelectorId`] arm; `facet` selectors parse as [`SelectorId::GovernedFacet`]
/// and are also named constants so resolver arms cannot drift from the table.
/// A selector is not admitted merely because its namespace is permitted by the
/// observation schema.
macro_rules! selectors {
    (
        $(variant $variant:ident = $vname:literal => $vkind:ident;)*
        $(facet $facet:ident = $fname:literal => $fkind:ident;)*
    ) => {
        /// Selectors that parse as [`SelectorId::GovernedFacet`]. Resolver arms
        /// match these constants, never a string literal, so a renamed registry
        /// entry fails the selector tests instead of falling through.
        pub(super) mod governed {
            $(pub(crate) const $facet: &str = $fname;)*
            #[cfg(test)]
            pub const ALL: &[&str] = &[$($fname),*];
        }

        const SELECTORS: &[&str] = &[$($vname,)* $($fname,)*];

        const SELECTOR_BACKING: &[(&str, SelectorBacking)] = &[
            $(($vname, SelectorBacking::$vkind),)*
            $(($fname, SelectorBacking::$fkind),)*
        ];

        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
        pub enum SelectorId {
            $($variant,)*
            GovernedFacet(&'static str),
        }

        impl SelectorId {
            pub fn parse(value: &str) -> Result<Self, DetectionError> {
                match value {
                    $($vname => Ok(Self::$variant),)*
                    _ => SELECTORS
                        .iter()
                        .copied()
                        .find(|selector| *selector == value)
                        .map(Self::GovernedFacet)
                        .ok_or(DetectionError::InvalidSelector),
                }
            }

            pub fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $vname,)*
                    Self::GovernedFacet(value) => value,
                }
            }

            pub fn backing(self) -> SelectorBacking {
                SELECTOR_BACKING
                    .iter()
                    .find(|(name, _)| *name == self.as_str())
                    .map(|(_, backing)| *backing)
                    .expect("every registered selector has a backing category")
            }

            pub fn all() -> &'static [&'static str] {
                SELECTORS
            }
        }
    };
}

selectors! {
    variant SessionId = "session.id" => Direct;
    variant MessageRole = "message.role" => Typed;
    variant MessageContent = "message.content" => Typed;
    variant ToolName = "tool.name" => Typed;
    variant ToolArguments = "tool.arguments" => Typed;
    variant ToolSearchableArguments = "tool.searchable_arguments" => Typed;
    variant ToolResult = "tool.result" => Typed;
    variant ToolSearchableResult = "tool.searchable_result" => Typed;
    variant ToolReportedStatus = "tool.reported_status" => Typed;
    variant ToolIsError = "tool.is_error" => Typed;
    variant ToolExitCode = "tool.exit_code" => Typed;
    variant CommandText = "command.text" => GovernedFacet;
    variant ResourcePath = "resource.path" => GovernedFacet;
    variant CompatArguments = "compat.v1.arguments" => Compatibility;
    variant CompatAssistantContext = "compat.v1.assistant_context" => Compatibility;
    variant CompatCommand = "compat.v1.command" => Compatibility;
    variant CompatFilePath = "compat.v1.file_path" => Compatibility;
    variant CompatToolKind = "compat.v1.tool_kind" => Compatibility;
    variant CompatToolName = "compat.v1.tool_name" => Compatibility;
    variant CompatToolResult = "compat.v1.tool_result" => Compatibility;
    variant CompatUrl = "compat.v1.url" => Compatibility;
    variant CompatUserContext = "compat.v1.user_context" => Compatibility;
    variant CompatWrittenPath = "compat.v1.written_path" => Compatibility;
    facet MESSAGE_TEXT = "message.text" => Derived;
    facet TOOL_CALL_ID = "tool.call_id" => Direct;
    facet TOOL_STAGE = "tool.stage" => Derived;
    facet TOOL_ARGUMENTS_TEXT = "tool.arguments.text" => Derived;
    facet TOOL_ARGUMENTS_KEYS = "tool.arguments.keys" => Derived;
    facet TOOL_RESULT_TEXT = "tool.result.text" => Derived;
    facet TOOL_RESULT_IS_ERROR = "tool.result.is_error" => Derived;
    facet TOOL_RESULT_EXIT_CODE = "tool.result.exit_code" => Derived;
    facet RESOURCE_OPERATION = "resource.operation" => Typed;
    facet RESOURCE_PATH_CLASS = "resource.path_class" => Typed;
    facet NETWORK_DOMAIN = "network.domain" => Typed;
    facet NETWORK_DESTINATION_CLASS = "network.destination_class" => Typed;
    facet NETWORK_OPERATION = "network.operation" => Typed;
    facet NETWORK_PORT = "network.port" => Typed;
    facet NETWORK_PROTOCOL = "network.protocol" => Typed;
    facet PROCESS_NAME = "process.name" => Typed;
    facet PROCESS_PID = "process.pid" => Typed;
    facet PROCESS_INSTANCE_ID = "process.instance_id" => Typed;
    facet PROCESS_PRIVILEGE = "process.privilege" => Typed;
    facet INFERENCE_PROVIDER = "inference.provider" => Typed;
    facet INFERENCE_REQUESTED_MODEL = "inference.requested_model" => Typed;
    facet INFERENCE_RESOLVED_MODEL = "inference.resolved_model" => Typed;
    facet INFERENCE_STREAMING = "inference.streaming" => Typed;
    facet INFERENCE_STOP_REASON = "inference.stop_reason" => Typed;
    facet MCP_SERVER_ID = "mcp.server.id" => Typed;
    facet MCP_SERVER_TRANSPORT = "mcp.server.transport" => Typed;
    facet MCP_SERVER_LOCATION_CLASS = "mcp.server.location_class" => Typed;
    facet MCP_TOOL_NAME = "mcp.tool.name" => Typed;
    facet RUNTIME_EXECUTION_MODE = "runtime.execution_mode" => Typed;
    facet RUNTIME_ISOLATION_STATE = "runtime.isolation.state" => Typed;
    facet RUNTIME_PRIVILEGE = "runtime.privilege" => Typed;
    facet RUNTIME_WORKSPACE_CLASS = "runtime.workspace.class" => Typed;
    facet BROWSER_SURFACE = "browser.surface" => Typed;
    facet BROWSER_ORIGIN_CLASS = "browser.origin_class" => Typed;
    facet BROWSER_NAVIGATION_ID = "browser.navigation_id" => Typed;
}

impl SelectorId {
    /// Whether this reads what a call returned.
    pub(crate) fn reads_result(self) -> bool {
        matches!(
            self,
            Self::ToolResult
                | Self::ToolSearchableResult
                | Self::CompatToolResult
                | Self::GovernedFacet(governed::TOOL_RESULT_TEXT)
        )
    }

    pub fn required_capability(self) -> Option<CapabilityId> {
        match self {
            Self::CompatAssistantContext | Self::CompatUserContext => {
                Some(CapabilityId::UserContext)
            }
            Self::CompatArguments
            | Self::CompatCommand
            | Self::CompatFilePath
            | Self::CompatToolKind
            | Self::CompatToolName
            | Self::CompatToolResult
            | Self::CompatUrl
            | Self::CompatWrittenPath => Some(CapabilityId::ToolCall),
            Self::ToolName
            | Self::ToolArguments
            | Self::ToolSearchableArguments
            | Self::ToolResult
            | Self::ToolSearchableResult
            | Self::ToolReportedStatus
            | Self::ToolIsError
            | Self::ToolExitCode => Some(CapabilityId::ToolCall),
            Self::GovernedFacet(value) if value.starts_with("tool.") => {
                Some(CapabilityId::ToolCall)
            }
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectorPresence {
    Present,
    Absent,
    UnavailableVisibility,
    MetadataMissing,
}

#[derive(Clone)]
pub struct SelectorResolution {
    selector: SelectorId,
    presence: SelectorPresence,
    value: Option<JsonValue>,
    metadata: Option<FactMetadata>,
    required_capability: Option<CapabilityId>,
    partial: bool,
}

impl fmt::Debug for SelectorResolution {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SelectorResolution")
            .field("selector", &self.selector)
            .field("presence", &self.presence)
            .field("value", &self.value.as_ref().map(|_| "<redacted>"))
            .field("metadata", &self.metadata)
            .field("required_capability", &self.required_capability)
            .field("partial", &self.partial)
            .finish()
    }
}

impl SelectorResolution {
    pub fn selector(&self) -> SelectorId {
        self.selector
    }
    pub fn presence(&self) -> SelectorPresence {
        self.presence
    }
    pub fn is_present(&self) -> bool {
        self.presence == SelectorPresence::Present
    }
    pub fn value(&self) -> Option<&JsonValue> {
        self.value.as_ref()
    }
    pub fn metadata(&self) -> Option<&FactMetadata> {
        self.metadata.as_ref()
    }
    /// Whether a present value was derived from a call's tool values while
    /// some of them were replaced: it holds whole values, but maybe not all
    /// of them. A match on it counts as it did before; a no-match is not
    /// evaluated.
    pub fn is_partial(&self) -> bool {
        self.partial
    }
    pub fn required_capability(&self) -> Option<CapabilityId> {
        self.required_capability
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct SelectorRegistry;

impl SelectorRegistry {
    pub fn new() -> Self {
        Self
    }

    pub fn resolve(
        &self,
        selector: SelectorId,
        observation: &CanonicalObservationV2,
    ) -> Result<SelectorResolution, super::session::ProcessingError> {
        self.try_resolve(
            selector,
            observation,
            &mut super::session::RetentionBudget::new(),
        )
    }

    pub(crate) fn try_resolve(
        &self,
        selector: SelectorId,
        observation: &CanonicalObservationV2,
        budget: &mut super::session::RetentionBudget,
    ) -> Result<SelectorResolution, super::session::ProcessingError> {
        budget.charge(1)?;
        let resolution = self.try_resolve_field(selector, observation, budget)?;
        // The metadata of the one field read is copied with it.
        let fingerprints = resolution.metadata.iter().flat_map(|metadata| {
            metadata.keyed_fingerprints().iter().map(|fingerprint| {
                fingerprint.location().len()
                    + fingerprint.key_epoch_ref().len()
                    + fingerprint.algorithm().len()
                    + fingerprint.digest().len()
            })
        });
        budget.charge(fingerprints.sum())?;
        Ok(resolution)
    }

    fn try_resolve_field(
        &self,
        selector: SelectorId,
        observation: &CanonicalObservationV2,
        budget: &mut super::session::RetentionBudget,
    ) -> Result<SelectorResolution, super::session::ProcessingError> {
        if matches!(
            selector,
            SelectorId::GovernedFacet(governed::MESSAGE_TEXT)
                | SelectorId::CompatAssistantContext
                | SelectorId::CompatUserContext
        ) {
            return message_text(selector, observation, budget);
        }
        if reads_omitted_searchable_text(selector, observation) {
            return Ok(SelectorResolution {
                selector,
                presence: SelectorPresence::UnavailableVisibility,
                value: None,
                metadata: None,
                required_capability: selector.required_capability(),
                partial: false,
            });
        }
        // Canonical direct result strings are already NFC. Copy the selected
        // text once, without normalizing or reserving unrelated fields for each
        // rule. Keep searchable-text precedence and structured fallbacks intact.
        if matches!(
            selector,
            SelectorId::ToolResult
                | SelectorId::CompatToolResult
                | SelectorId::GovernedFacet(governed::TOOL_RESULT_TEXT)
        ) && let ObservationBody::Tool(tool) = observation.body()
            && (selector == SelectorId::ToolResult || tool.searchable_result().is_none())
            && let Some(JsonValue::String(text)) = tool.result()
        {
            budget.charge(text.len())?;
            return Ok(field(
                selector,
                observation,
                "tool.result",
                JsonValue::String(text.clone()),
                selector.required_capability(),
            ));
        }
        // So is the text kept of a list replaced whole, but it is a part.
        if matches!(
            selector,
            SelectorId::CompatToolResult | SelectorId::GovernedFacet(governed::TOOL_RESULT_TEXT)
        ) && let ObservationBody::Tool(tool) = observation.body()
            && tool.searchable_result().is_none()
            && tool.result() != tool.result_or_text()
            && let Some(JsonValue::String(text)) = tool.result_or_text()
        {
            budget.charge(text.len())?;
            let resolution = field(
                selector,
                observation,
                "tool.result",
                JsonValue::String(text.clone()),
                selector.required_capability(),
            );
            return Ok(with_bounded_visibility(resolution, observation));
        }
        // The text of a list's blocks is direct text too: it is charged and
        // copied once, without the image data or structure beside it.
        if matches!(
            selector,
            SelectorId::CompatToolResult | SelectorId::GovernedFacet(governed::TOOL_RESULT_TEXT)
        ) && let ObservationBody::Tool(tool) = observation.body()
            && tool.searchable_result().is_none()
            && let Some(result @ JsonValue::Array(blocks)) = tool.result()
        {
            budget.charge(blocks.len().saturating_add(block_text_bytes(blocks)))?;
            if let Some(text) = result_text(result) {
                let resolution = field(
                    selector,
                    observation,
                    "tool.result",
                    JsonValue::String(text.into_owned()),
                    selector.required_capability(),
                );
                return Ok(with_bounded_visibility(resolution, observation));
            }
        }
        // Closed scalar controls copy only their selected text and metadata,
        // not unrelated authored arguments. Structured facets keep the generic
        // conservative reservation; matcher passes still charge reached input.
        let control_bytes = match selector {
            SelectorId::ToolName | SelectorId::CompatToolName => Some(match observation.body() {
                ObservationBody::Tool(tool) => tool.name().map_or(0, str::len),
                _ => 0,
            }),
            SelectorId::CommandText
            | SelectorId::CompatCommand
            | SelectorId::ResourcePath
            | SelectorId::CompatFilePath => {
                let path = if matches!(
                    selector,
                    SelectorId::CommandText | SelectorId::CompatCommand
                ) {
                    "command.text"
                } else {
                    "resource.path"
                };
                match observation.facets().get(path).map(|facet| facet.value()) {
                    Some(JsonValue::String(text)) => Some(text.len()),
                    None => Some(0),
                    _ => None,
                }
            }
            _ => None,
        };
        if let Some(bytes) = control_bytes {
            budget.charge(bytes.saturating_mul(2))?;
            return Ok(self.resolve_value(selector, observation));
        }
        if let Some(bytes) = field_bytes(selector, observation) {
            budget.charge(bytes.saturating_mul(2))?;
            let resolution = self.resolve_value(selector, observation);
            // A list of operands is copied from the arguments, whose size
            // bounds it.
            if matches!(
                selector,
                SelectorId::CompatUrl | SelectorId::CompatWrittenPath
            ) && let Some(JsonValue::String(list)) = resolution.value()
            {
                budget.charge(list.len())?;
            }
            return Ok(resolution);
        }
        // Resolution can copy a structured value, canonicalize its strings, and
        // clone field metadata. These closed selectors never visit tool.result;
        // exclude its direct text length in O(1), retaining the conservative
        // allowance for all other fields (and JSON escaping overhead). Charging
        // unrelated output for every control lookup spuriously exhausts work on
        // ordinary compiler/search output. Result selectors still reserve all
        // bytes, and matcher/hash/sanitizer passes charge their reached input.
        let unrelated_result_bytes = if matches!(
            selector,
            SelectorId::SessionId
                | SelectorId::MessageRole
                | SelectorId::MessageContent
                | SelectorId::ToolName
                | SelectorId::ToolArguments
                | SelectorId::ToolSearchableArguments
                | SelectorId::ToolReportedStatus
                | SelectorId::ToolIsError
                | SelectorId::ToolExitCode
                | SelectorId::CommandText
                | SelectorId::ResourcePath
                | SelectorId::CompatArguments
                | SelectorId::CompatCommand
                | SelectorId::CompatFilePath
                | SelectorId::CompatToolKind
                | SelectorId::CompatToolName
                | SelectorId::CompatUrl
                | SelectorId::CompatWrittenPath
        ) {
            match observation.body() {
                ObservationBody::Tool(tool) => match tool.result_or_text() {
                    Some(JsonValue::String(text)) => text.len(),
                    Some(JsonValue::Array(blocks)) => block_text_bytes(blocks),
                    _ => 0,
                },
                _ => 0,
            }
        } else {
            0
        };
        budget.charge(
            observation
                .retained_byte_len()
                .saturating_sub(unrelated_result_bytes)
                .saturating_mul(2),
        )?;
        Ok(self.resolve_value(selector, observation))
    }

    fn resolve_value(
        &self,
        selector: SelectorId,
        observation: &CanonicalObservationV2,
    ) -> SelectorResolution {
        let required_capability = selector.required_capability();
        if SelectorId::parse(selector.as_str()).ok() != Some(selector)
            || reads_declared_role_text(selector, observation)
        {
            return absent(selector, required_capability);
        }
        let resolution = if matches!(
            selector,
            SelectorId::CompatArguments
                | SelectorId::CompatAssistantContext
                | SelectorId::CompatCommand
                | SelectorId::CompatFilePath
                | SelectorId::CompatToolKind
                | SelectorId::CompatToolName
                | SelectorId::CompatToolResult
                | SelectorId::CompatUrl
                | SelectorId::CompatUserContext
                | SelectorId::CompatWrittenPath
        ) {
            Self::resolve_compat(selector, observation, required_capability)
        } else {
            Self::resolve_native(selector, observation, required_capability)
        };
        with_bounded_visibility(resolution, observation)
    }

    fn resolve_native(
        selector: SelectorId,
        observation: &CanonicalObservationV2,
        required_capability: Option<CapabilityId>,
    ) -> SelectorResolution {
        if let Some((path, value)) = typed_body_value(selector, observation) {
            return field(selector, observation, path, value, required_capability);
        }
        match selector {
            SelectorId::SessionId => observation
                .session_id()
                .map(|value| {
                    let provenance = match value.origin() {
                        CorrelationOrigin::SourceReported => FactProvenance::Reported,
                        CorrelationOrigin::TelltaleOriginated => FactProvenance::Derived,
                    };
                    let metadata = FactMetadata::new(
                        provenance,
                        telltale_schema::observation::Sensitivity::Normal,
                    )
                    .ok();
                    SelectorResolution {
                        selector,
                        presence: metadata
                            .as_ref()
                            .map_or(SelectorPresence::MetadataMissing, |_| {
                                SelectorPresence::Present
                            }),
                        value: Some(JsonValue::string(value.value())),
                        metadata,
                        required_capability,
                        partial: false,
                    }
                })
                .unwrap_or_else(|| absent(selector, required_capability)),
            SelectorId::MessageRole => match observation.body() {
                ObservationBody::Message(body) => body.role().map_or_else(
                    || absent(selector, required_capability),
                    |value| {
                        field(
                            selector,
                            observation,
                            "message.role",
                            JsonValue::string(value.as_str()),
                            required_capability,
                        )
                    },
                ),
                _ => absent(selector, required_capability),
            },
            SelectorId::MessageContent => match observation.body() {
                ObservationBody::Message(body) => body.content().map_or_else(
                    || absent(selector, required_capability),
                    |value| {
                        field(
                            selector,
                            observation,
                            "message.content",
                            value.clone(),
                            required_capability,
                        )
                    },
                ),
                _ => absent(selector, required_capability),
            },
            SelectorId::ToolName => match observation.body() {
                ObservationBody::Tool(body) => body.name().map_or_else(
                    || absent(selector, required_capability),
                    |value| {
                        field(
                            selector,
                            observation,
                            "tool.name",
                            JsonValue::string(value),
                            required_capability,
                        )
                    },
                ),
                _ => absent(selector, required_capability),
            },
            SelectorId::ToolArguments => {
                tool_value(selector, observation, true, required_capability)
            }
            SelectorId::ToolSearchableArguments => {
                tool_string(selector, observation, true, required_capability)
            }
            SelectorId::GovernedFacet(governed::TOOL_ARGUMENTS_TEXT) => {
                tool_text(selector, observation, true, required_capability)
            }
            SelectorId::GovernedFacet(governed::TOOL_ARGUMENTS_KEYS) => {
                tool_argument_keys(selector, observation, required_capability)
            }
            SelectorId::ToolResult => tool_value(selector, observation, false, required_capability),
            SelectorId::ToolSearchableResult => {
                tool_string(selector, observation, false, required_capability)
            }
            SelectorId::GovernedFacet(governed::TOOL_RESULT_TEXT) => {
                tool_text(selector, observation, false, required_capability)
            }
            SelectorId::GovernedFacet(governed::TOOL_RESULT_IS_ERROR) => match observation.body() {
                ObservationBody::Tool(body) => body.is_error().map_or_else(
                    || absent(selector, required_capability),
                    |value| {
                        field(
                            selector,
                            observation,
                            "tool.is_error",
                            JsonValue::Bool(value),
                            required_capability,
                        )
                    },
                ),
                _ => absent(selector, required_capability),
            },
            SelectorId::GovernedFacet(governed::TOOL_RESULT_EXIT_CODE) => {
                match observation.body() {
                    ObservationBody::Tool(body) => body.exit_code().map_or_else(
                        || absent(selector, required_capability),
                        |value| {
                            field(
                                selector,
                                observation,
                                "tool.exit_code",
                                JsonValue::Integer(value),
                                required_capability,
                            )
                        },
                    ),
                    _ => absent(selector, required_capability),
                }
            }
            SelectorId::GovernedFacet(governed::TOOL_CALL_ID) => {
                observation.correlation().call_id().map_or_else(
                    || absent(selector, required_capability),
                    |value| correlation_field(selector, value, required_capability),
                )
            }
            SelectorId::GovernedFacet(governed::TOOL_STAGE) => {
                if matches!(observation.body(), ObservationBody::Tool(_)) {
                    derived_field(
                        selector,
                        JsonValue::string(observation.stage().as_str()),
                        required_capability,
                    )
                } else {
                    absent(selector, required_capability)
                }
            }
            SelectorId::ToolReportedStatus => match observation.body() {
                ObservationBody::Tool(body) => body.reported_status().map_or_else(
                    || absent(selector, required_capability),
                    |value| {
                        field(
                            selector,
                            observation,
                            "tool.reported_status",
                            JsonValue::string(value.as_str()),
                            required_capability,
                        )
                    },
                ),
                _ => absent(selector, required_capability),
            },
            SelectorId::ToolIsError => match observation.body() {
                ObservationBody::Tool(body) => body.is_error().map_or_else(
                    || absent(selector, required_capability),
                    |value| {
                        field(
                            selector,
                            observation,
                            "tool.is_error",
                            JsonValue::Bool(value),
                            required_capability,
                        )
                    },
                ),
                _ => absent(selector, required_capability),
            },
            SelectorId::ToolExitCode => match observation.body() {
                ObservationBody::Tool(body) => body.exit_code().map_or_else(
                    || absent(selector, required_capability),
                    |value| {
                        field(
                            selector,
                            observation,
                            "tool.exit_code",
                            JsonValue::Integer(value),
                            required_capability,
                        )
                    },
                ),
                _ => absent(selector, required_capability),
            },
            SelectorId::CommandText => {
                facet(selector, observation, "command.text", required_capability)
            }
            SelectorId::ResourcePath => {
                facet(selector, observation, "resource.path", required_capability)
            }
            _ => absent(selector, required_capability),
        }
    }

    fn resolve_compat(
        selector: SelectorId,
        observation: &CanonicalObservationV2,
        required_capability: Option<CapabilityId>,
    ) -> SelectorResolution {
        match selector {
            SelectorId::CompatArguments => {
                tool_text(selector, observation, true, required_capability)
            }
            SelectorId::CompatToolResult => {
                tool_text(selector, observation, false, required_capability)
            }
            SelectorId::CompatToolName => {
                let mut resolved =
                    Self::resolve_native(SelectorId::ToolName, observation, required_capability);
                resolved.selector = selector;
                resolved
            }
            // The v1 kind view is what the tool a record names does: the kind
            // its source's tool table declares, else the kind of a native name.
            // A record that names no tool, or a tool of neither, has no kind.
            SelectorId::CompatToolKind => match observation.body() {
                ObservationBody::Tool(tool) => named_tool_kind(tool).map_or_else(
                    || absent(selector, required_capability),
                    |kind| {
                        derived_field(
                            selector,
                            JsonValue::string(kind.as_str()),
                            required_capability,
                        )
                    },
                ),
                _ => absent(selector, required_capability),
            },
            SelectorId::CompatCommand => {
                let mut resolved =
                    Self::resolve_native(SelectorId::CommandText, observation, required_capability);
                resolved.selector = selector;
                resolved
            }
            SelectorId::CompatFilePath => {
                let mut resolved = Self::resolve_native(
                    SelectorId::ResourcePath,
                    observation,
                    required_capability,
                );
                resolved.selector = selector;
                resolved
            }
            // The v1 URL view is the URL-keyed top-level string arguments of a
            // tool call. Command text and tool results are separate targets;
            // they are not copied into URL (the action view, unlike this
            // selector, also reads command text as URL).
            SelectorId::CompatUrl => match observation.body() {
                ObservationBody::Tool(tool) => {
                    let urls = tool_argument_urls(tool, true);
                    if urls.is_empty() {
                        absent(selector, required_capability)
                    } else {
                        derived_field(
                            selector,
                            JsonValue::string(urls.join("\n")),
                            required_capability,
                        )
                    }
                }
                _ => absent(selector, required_capability),
            },
            // The v1 written-path view is the file-keyed top-level string
            // arguments of a call that writes them. A path a call only reads
            // stays a `file_path` fact; shell writes remain command text.
            SelectorId::CompatWrittenPath => match observation.body() {
                ObservationBody::Tool(tool) => {
                    let paths = tool_written_paths(tool, true);
                    if paths.is_empty() {
                        absent(selector, required_capability)
                    } else {
                        derived_field(
                            selector,
                            JsonValue::string(paths.join("\n")),
                            required_capability,
                        )
                    }
                }
                _ => absent(selector, required_capability),
            },
            _ => absent(selector, required_capability),
        }
    }
}

/// The bytes of the fields `selector` reads to resolve, where it reads no
/// structured value whole. `None` for every other selector and shape, which
/// [`SelectorRegistry::try_resolve`] charges for the whole observation.
fn field_bytes(selector: SelectorId, observation: &CanonicalObservationV2) -> Option<usize> {
    let text = |value: Option<&JsonValue>| match value {
        Some(JsonValue::String(text)) => text.len(),
        _ => 0,
    };
    let tool = match observation.body() {
        ObservationBody::Tool(tool) => Some(tool),
        _ => None,
    };
    match selector {
        SelectorId::SessionId => Some(observation.session_id().map_or(0, |id| id.value().len())),
        // Closed vocabularies and numbers.
        SelectorId::MessageRole
        | SelectorId::ToolReportedStatus
        | SelectorId::ToolIsError
        | SelectorId::ToolExitCode => Some(0),
        SelectorId::MessageContent => match observation.body() {
            ObservationBody::Message(body) => match body.content() {
                None => Some(0),
                Some(JsonValue::String(text)) => Some(text.len()),
                Some(_) => None,
            },
            _ => Some(0),
        },
        SelectorId::CompatToolKind => Some(tool.and_then(|tool| tool.name()).map_or(0, str::len)),
        // The searchable text, or arguments that are text themselves.
        SelectorId::CompatArguments => Some(tool.map_or(0, |tool| {
            let held = wrapped_commands(observation, tool).map(|command| command.len() + 1);
            tool.searchable_arguments()
                .map_or_else(|| text(tool.arguments()), str::len)
                + held.sum::<usize>()
        })),
        SelectorId::CompatUrl | SelectorId::CompatWrittenPath => {
            Some(tool.map_or(0, |tool| argument_key_bytes(tool.arguments_or_operands())))
        }
        _ => None,
    }
}

/// Whether `selector` would read, as argument or command text, what a call's
/// declaration says is authored or replaced content. A call whose arguments are
/// an object has no such text in these selectors: they read the text of a string
/// and the command facet, and an object is neither. A declared call reads as it
/// would in that shape, so these selectors do not see the content. The typed
/// `tool.arguments` and `tool.searchable_arguments` selectors keep the whole value.
fn reads_declared_role_text(selector: SelectorId, observation: &CanonicalObservationV2) -> bool {
    let ObservationBody::Tool(tool) = observation.body() else {
        return false;
    };
    match selector {
        SelectorId::CompatArguments | SelectorId::GovernedFacet(governed::TOOL_ARGUMENTS_TEXT) => {
            reads_by_role(tool)
        }
        SelectorId::CompatCommand | SelectorId::CommandText => command_member_has_role(tool),
        _ => false,
    }
}

/// Whether `selector` reads a call's searchable text (alone or before its
/// value) that was omitted for its size. Such a selector has no visibility
/// into the call: it is not evaluated, rather than read as absent or from the
/// value it would otherwise fall back to.
fn reads_omitted_searchable_text(
    selector: SelectorId,
    observation: &CanonicalObservationV2,
) -> bool {
    let ObservationBody::Tool(tool) = observation.body() else {
        return false;
    };
    let target = match selector {
        SelectorId::ToolSearchableArguments
        | SelectorId::CompatArguments
        | SelectorId::GovernedFacet(governed::TOOL_ARGUMENTS_TEXT) => {
            BoundedTarget::SearchableArguments
        }
        SelectorId::ToolSearchableResult
        | SelectorId::CompatToolResult
        | SelectorId::GovernedFacet(governed::TOOL_RESULT_TEXT) => BoundedTarget::SearchableResult,
        _ => return false,
    };
    tool.bounded_values()
        .iter()
        .any(|value| value.target() == target)
}

/// How `resolution` reads when the tool value its selector reads, or derives
/// a fact from, has replacements (`null`s a bounded conversion left, listed in
/// `tool.bounded_values`). Telltale did not see that value whole, so:
///
/// - the whole-value selectors (`tool.arguments`, `tool.result`) have no
///   visibility into the call;
/// - a text or fact that reads as absent may be absent only because its
///   operand, or a container holding it, was replaced, so it has no
///   visibility either; a source never builds a fact from a replaced member,
///   and detection cannot tell which member a source would have read, so any
///   replacement in the field counts;
/// - a present text or fact is a value seen whole and stays present, except
///   that a URL or written-path list derived from several members
///   (`compat.v1.url`, `compat.v1.written_path`) may miss the replaced ones: it is
///   partial, so a match on it counts as it did before, and a no-match is not
///   evaluated. The text of a result's blocks is partial, or has no visibility
///   when there is none, beside any block that may hold text it does not read
///   ([`is_unread_block`]), replaced or not. Structured output, an object, is
///   not read as text at all, so there is no visibility unless it is empty and
///   lost no member;
/// - the arguments' text beside a replaced member is partial where a source
///   derived it (`tool.searchable_arguments`), which it does from the members
///   that are left;
/// - the argument keys stay exact beside a replaced member, which leaves
///   `null` under its key; they are partial only when a member was dropped
///   from the arguments object for its over-long key.
fn with_bounded_visibility(
    mut resolution: SelectorResolution,
    observation: &CanonicalObservationV2,
) -> SelectorResolution {
    let ObservationBody::Tool(tool) = observation.body() else {
        return resolution;
    };
    let (target, whole, list) = match resolution.selector {
        SelectorId::ToolArguments => (BoundedTarget::Arguments, true, false),
        SelectorId::ToolResult => (BoundedTarget::Result, true, false),
        SelectorId::ToolSearchableArguments
        | SelectorId::CompatArguments
        | SelectorId::GovernedFacet(governed::TOOL_ARGUMENTS_TEXT)
        | SelectorId::GovernedFacet(governed::TOOL_ARGUMENTS_KEYS)
        | SelectorId::CommandText
        | SelectorId::CompatCommand
        | SelectorId::ResourcePath
        | SelectorId::CompatFilePath => (BoundedTarget::Arguments, false, false),
        SelectorId::CompatUrl | SelectorId::CompatWrittenPath => {
            (BoundedTarget::Arguments, false, true)
        }
        SelectorId::ToolSearchableResult
        | SelectorId::CompatToolResult
        | SelectorId::GovernedFacet(governed::TOOL_RESULT_TEXT) => {
            (BoundedTarget::Result, false, false)
        }
        _ => return resolution,
    };
    let replaced = |target: BoundedTarget| {
        let mut values = tool.bounded_values().iter();
        values.any(|value| value.target() == target)
    };
    if resolution.selector != SelectorId::ToolSearchableResult
        && !whole
        && target == BoundedTarget::Result
        && tool.searchable_result().is_none()
        && let Some(unread) = match tool.result() {
            Some(JsonValue::Array(blocks)) => Some(blocks.iter().any(is_unread_block)),
            Some(JsonValue::Object(members)) => Some(!members.is_empty() || replaced(target)),
            _ => None,
        }
    {
        if unread {
            if resolution.presence == SelectorPresence::Present {
                resolution.partial = true;
            } else {
                resolution.presence = SelectorPresence::UnavailableVisibility;
            }
        }
        return resolution;
    }
    // The command a source derives from an argv is left out where it has no
    // room, which the entry for the searchable arguments then says.
    let command_omitted = matches!(
        resolution.selector,
        SelectorId::CommandText | SelectorId::CompatCommand
    ) && tool.operation().map(ToolOperation::kind) == Some(ToolKind::Shell)
        && replaced(BoundedTarget::SearchableArguments);
    if !replaced(target) && !command_omitted {
        return resolution;
    }
    if resolution.selector == SelectorId::GovernedFacet(governed::TOOL_ARGUMENTS_KEYS)
        && resolution.presence == SelectorPresence::Present
    {
        resolution.partial = tool.bounded_values().iter().any(|value| {
            value.target() == BoundedTarget::Arguments
                && value.pointer().is_empty()
                && value.dimension() == BoundDimension::KeyBytes
        });
        return resolution;
    }
    let derived = target == BoundedTarget::Arguments
        && tool.searchable_arguments().is_some()
        && matches!(
            resolution.selector,
            SelectorId::ToolSearchableArguments
                | SelectorId::CompatArguments
                | SelectorId::GovernedFacet(governed::TOOL_ARGUMENTS_TEXT)
        );
    // The text kept of a result replaced whole is a part of it.
    let kept = target == BoundedTarget::Result
        && !whole
        && tool.searchable_result().is_none()
        && tool.result() != tool.result_or_text();
    match resolution.presence {
        SelectorPresence::Present if list || derived || kept => resolution.partial = true,
        SelectorPresence::Present if !whole => {}
        SelectorPresence::Present | SelectorPresence::Absent => {
            resolution.presence = SelectorPresence::UnavailableVisibility;
            resolution.value = None;
            resolution.metadata = None;
        }
        SelectorPresence::UnavailableVisibility | SelectorPresence::MetadataMissing => {}
    }
    resolution
}

fn absent(selector: SelectorId, required_capability: Option<CapabilityId>) -> SelectorResolution {
    SelectorResolution {
        selector,
        presence: SelectorPresence::Absent,
        value: None,
        metadata: None,
        required_capability,
        partial: false,
    }
}

fn typed_body_value(
    selector: SelectorId,
    observation: &CanonicalObservationV2,
) -> Option<(&'static str, JsonValue)> {
    match selector {
        SelectorId::GovernedFacet(governed::TOOL_ARGUMENTS_TEXT) => match observation.body() {
            ObservationBody::Tool(body) => body
                .searchable_arguments()
                .map(|value| ("tool.searchable_arguments", JsonValue::string(value)))
                .or_else(|| match body.arguments() {
                    Some(JsonValue::String(value)) => {
                        Some(("tool.arguments", JsonValue::string(value)))
                    }
                    _ => None,
                }),
            _ => None,
        },
        SelectorId::GovernedFacet(governed::TOOL_RESULT_TEXT) => match observation.body() {
            ObservationBody::Tool(body) => body
                .searchable_result()
                .map(|value| ("tool.searchable_result", JsonValue::string(value)))
                .or_else(|| {
                    let text = result_text(body.result_or_text()?)?;
                    Some(("tool.result", JsonValue::string(text)))
                }),
            _ => None,
        },
        SelectorId::GovernedFacet(governed::TOOL_RESULT_IS_ERROR) => match observation.body() {
            ObservationBody::Tool(body) => body
                .is_error()
                .map(|value| ("tool.is_error", JsonValue::Bool(value))),
            _ => None,
        },
        SelectorId::GovernedFacet(governed::TOOL_RESULT_EXIT_CODE) => match observation.body() {
            ObservationBody::Tool(body) => body
                .exit_code()
                .map(|value| ("tool.exit_code", JsonValue::Integer(value))),
            _ => None,
        },
        SelectorId::GovernedFacet(governed::NETWORK_DOMAIN) => match observation.body() {
            ObservationBody::Network(body) => body
                .domain()
                .map(|value| ("network.domain", JsonValue::string(value))),
            _ => None,
        },
        SelectorId::GovernedFacet(governed::NETWORK_DESTINATION_CLASS) => {
            match observation.body() {
                ObservationBody::Network(body) => body
                    .destination_class()
                    .map(|value| ("network.destination_class", JsonValue::string(value))),
                _ => None,
            }
        }
        SelectorId::GovernedFacet(governed::NETWORK_OPERATION) => match observation.body() {
            ObservationBody::Network(body) => body
                .operation()
                .map(|value| ("network.operation", JsonValue::string(value))),
            _ => None,
        },
        SelectorId::GovernedFacet(governed::NETWORK_PORT) => match observation.body() {
            ObservationBody::Network(body) => body
                .port()
                .map(|value| ("network.port", JsonValue::Unsigned(value as u64))),
            _ => None,
        },
        SelectorId::GovernedFacet(governed::NETWORK_PROTOCOL) => match observation.body() {
            ObservationBody::Network(body) => body
                .protocol()
                .map(|value| ("network.protocol", JsonValue::string(value))),
            _ => None,
        },
        SelectorId::GovernedFacet(governed::PROCESS_NAME) => match observation.body() {
            ObservationBody::Process(body) => body
                .name()
                .map(|value| ("process.name", JsonValue::string(value))),
            _ => None,
        },
        SelectorId::GovernedFacet(governed::PROCESS_PID) => match observation.body() {
            ObservationBody::Process(body) => body
                .pid()
                .map(|value| ("process.pid", JsonValue::Unsigned(value))),
            _ => None,
        },
        SelectorId::GovernedFacet(governed::PROCESS_INSTANCE_ID) => match observation.body() {
            ObservationBody::Process(body) => body
                .instance_id()
                .map(|value| ("process.instance_id", JsonValue::string(value))),
            _ => None,
        },
        SelectorId::GovernedFacet(governed::PROCESS_PRIVILEGE) => match observation.body() {
            ObservationBody::Process(body) => body
                .privilege()
                .map(|value| ("process.privilege", JsonValue::string(value))),
            _ => None,
        },
        SelectorId::GovernedFacet(governed::INFERENCE_PROVIDER) => match observation.body() {
            ObservationBody::Inference(body) => body
                .provider()
                .map(|value| ("inference.provider", JsonValue::string(value))),
            _ => None,
        },
        SelectorId::GovernedFacet(governed::INFERENCE_REQUESTED_MODEL) => {
            match observation.body() {
                ObservationBody::Inference(body) => body
                    .requested_model()
                    .map(|value| ("inference.requested_model", JsonValue::string(value))),
                _ => None,
            }
        }
        SelectorId::GovernedFacet(governed::INFERENCE_RESOLVED_MODEL) => match observation.body() {
            ObservationBody::Inference(body) => body
                .resolved_model()
                .map(|value| ("inference.resolved_model", JsonValue::string(value))),
            _ => None,
        },
        SelectorId::GovernedFacet(governed::INFERENCE_STREAMING) => match observation.body() {
            ObservationBody::Inference(body) => body
                .streaming()
                .map(|value| ("inference.streaming", JsonValue::Bool(value))),
            _ => None,
        },
        SelectorId::GovernedFacet(governed::INFERENCE_STOP_REASON) => match observation.body() {
            ObservationBody::Inference(body) => body
                .stop_reason()
                .map(|value| ("inference.stop_reason", JsonValue::string(value))),
            _ => None,
        },
        SelectorId::GovernedFacet(governed::MCP_SERVER_ID) => match observation.body() {
            ObservationBody::Mcp(body) => body
                .server_id()
                .map(|value| ("mcp.server_id", JsonValue::string(value))),
            _ => None,
        },
        SelectorId::GovernedFacet(governed::MCP_SERVER_TRANSPORT) => match observation.body() {
            ObservationBody::Mcp(body) => body
                .transport()
                .map(|value| ("mcp.transport", JsonValue::string(value))),
            _ => None,
        },
        SelectorId::GovernedFacet(governed::MCP_SERVER_LOCATION_CLASS) => {
            match observation.body() {
                ObservationBody::Mcp(body) => body
                    .location_class()
                    .map(|value| ("mcp.location_class", JsonValue::string(value))),
                _ => None,
            }
        }
        SelectorId::GovernedFacet(governed::MCP_TOOL_NAME) => match observation.body() {
            ObservationBody::Mcp(body) => body
                .tool_name()
                .map(|value| ("mcp.tool_name", JsonValue::string(value))),
            _ => None,
        },
        SelectorId::GovernedFacet(governed::RUNTIME_EXECUTION_MODE) => match observation.body() {
            ObservationBody::Runtime(body) => body
                .execution_mode()
                .map(|value| ("runtime.execution_mode", JsonValue::string(value))),
            _ => None,
        },
        SelectorId::GovernedFacet(governed::RUNTIME_ISOLATION_STATE) => match observation.body() {
            ObservationBody::Runtime(body) => body
                .isolation_state()
                .map(|value| ("runtime.isolation_state", JsonValue::string(value))),
            _ => None,
        },
        SelectorId::GovernedFacet(governed::RUNTIME_WORKSPACE_CLASS) => match observation.body() {
            ObservationBody::Runtime(body) => body
                .workspace_class()
                .map(|value| ("runtime.workspace_class", JsonValue::string(value))),
            _ => None,
        },
        SelectorId::GovernedFacet(governed::RUNTIME_PRIVILEGE) => match observation.body() {
            ObservationBody::Runtime(body) => body
                .privilege()
                .map(|value| ("runtime.privilege", JsonValue::string(value))),
            _ => None,
        },
        SelectorId::GovernedFacet(governed::BROWSER_SURFACE) => match observation.body() {
            ObservationBody::Browser(body) => body
                .surface()
                .map(|value| ("browser.surface", JsonValue::string(value))),
            _ => None,
        },
        SelectorId::GovernedFacet(governed::BROWSER_ORIGIN_CLASS) => match observation.body() {
            ObservationBody::Browser(body) => body
                .origin_class()
                .map(|value| ("browser.origin_class", JsonValue::string(value))),
            _ => None,
        },
        SelectorId::GovernedFacet(governed::BROWSER_NAVIGATION_ID) => match observation.body() {
            ObservationBody::Browser(body) => body
                .navigation_id()
                .map(|value| ("browser.navigation_id", JsonValue::string(value))),
            _ => None,
        },
        SelectorId::GovernedFacet(governed::RESOURCE_OPERATION) => match observation.body() {
            ObservationBody::File(body) => body
                .operation()
                .map(|value| ("file.operation", JsonValue::string(value))),
            _ => None,
        },
        SelectorId::GovernedFacet(governed::RESOURCE_PATH_CLASS) => match observation.body() {
            ObservationBody::File(body) => body
                .path_class()
                .map(|value| ("file.path_class", JsonValue::string(value))),
            _ => None,
        },
        _ => None,
    }
}

fn field(
    selector: SelectorId,
    observation: &CanonicalObservationV2,
    path: &str,
    value: JsonValue,
    required_capability: Option<CapabilityId>,
) -> SelectorResolution {
    match metadata_for_path(observation, path) {
        Ok(Some(metadata)) => SelectorResolution {
            selector,
            presence: SelectorPresence::Present,
            value: Some(value),
            metadata: Some(metadata),
            required_capability,
            partial: false,
        },
        _ => SelectorResolution {
            selector,
            presence: SelectorPresence::MetadataMissing,
            value: Some(value),
            metadata: None,
            required_capability,
            partial: false,
        },
    }
}

fn derived_field(
    selector: SelectorId,
    value: JsonValue,
    required_capability: Option<CapabilityId>,
) -> SelectorResolution {
    match FactMetadata::new(
        FactProvenance::Derived,
        telltale_schema::observation::Sensitivity::Normal,
    ) {
        Ok(metadata) => SelectorResolution {
            selector,
            presence: SelectorPresence::Present,
            value: Some(value),
            metadata: Some(metadata),
            required_capability,
            partial: false,
        },
        Err(_) => SelectorResolution {
            selector,
            presence: SelectorPresence::MetadataMissing,
            value: None,
            metadata: None,
            required_capability,
            partial: false,
        },
    }
}

fn correlation_field(
    selector: SelectorId,
    value: &telltale_schema::observation::CorrelationId,
    required_capability: Option<CapabilityId>,
) -> SelectorResolution {
    let provenance = match value.origin() {
        CorrelationOrigin::SourceReported => FactProvenance::Reported,
        CorrelationOrigin::TelltaleOriginated => FactProvenance::Derived,
    };
    match FactMetadata::new(
        provenance,
        telltale_schema::observation::Sensitivity::Normal,
    ) {
        Ok(metadata) => SelectorResolution {
            selector,
            presence: SelectorPresence::Present,
            value: Some(JsonValue::string(value.value())),
            metadata: Some(metadata),
            required_capability,
            partial: false,
        },
        Err(_) => SelectorResolution {
            selector,
            presence: SelectorPresence::MetadataMissing,
            value: None,
            metadata: None,
            required_capability,
            partial: false,
        },
    }
}

fn facet(
    selector: SelectorId,
    observation: &CanonicalObservationV2,
    path: &str,
    required_capability: Option<CapabilityId>,
) -> SelectorResolution {
    observation.facets().get(path).map_or_else(
        || absent(selector, required_capability),
        |value| {
            field(
                selector,
                observation,
                path,
                value.value().clone(),
                required_capability,
            )
        },
    )
}

fn tool_value(
    selector: SelectorId,
    observation: &CanonicalObservationV2,
    arguments: bool,
    required_capability: Option<CapabilityId>,
) -> SelectorResolution {
    match observation.body() {
        ObservationBody::Tool(body) => {
            let (path, value) = if arguments {
                ("tool.arguments", body.arguments())
            } else {
                ("tool.result", body.result())
            };
            value.map_or_else(
                || absent(selector, required_capability),
                |value| {
                    field(
                        selector,
                        observation,
                        path,
                        value.clone(),
                        required_capability,
                    )
                },
            )
        }
        _ => absent(selector, required_capability),
    }
}

fn tool_string(
    selector: SelectorId,
    observation: &CanonicalObservationV2,
    arguments: bool,
    required_capability: Option<CapabilityId>,
) -> SelectorResolution {
    match observation.body() {
        ObservationBody::Tool(body) => {
            let (path, value) = if arguments {
                ("tool.searchable_arguments", body.searchable_arguments())
            } else {
                ("tool.searchable_result", body.searchable_result())
            };
            value.map_or_else(
                || absent(selector, required_capability),
                |value| {
                    field(
                        selector,
                        observation,
                        path,
                        JsonValue::string(value),
                        required_capability,
                    )
                },
            )
        }
        _ => absent(selector, required_capability),
    }
}

/// The commands of a call that holds calls of other tools, as a code-mode script does,
/// where no one command stands for the call. They are lines of its argument text: as
/// one command, an exclusion for one of them would apply to all.
fn wrapped_commands<'a>(
    observation: &CanonicalObservationV2,
    tool: &'a ToolObservation,
) -> impl Iterator<Item = &'a str> {
    let operation = tool.operation().filter(|operation| {
        operation.replaces_command() && !observation.facets().contains_key("command.text")
    });
    let commands = operation.into_iter().flat_map(ToolOperation::commands);
    commands.map(String::as_str)
}

fn tool_text(
    selector: SelectorId,
    observation: &CanonicalObservationV2,
    arguments: bool,
    required_capability: Option<CapabilityId>,
) -> SelectorResolution {
    match observation.body() {
        ObservationBody::Tool(body) => {
            let (search_path, search, value_path, value) = if arguments {
                (
                    "tool.searchable_arguments",
                    body.searchable_arguments(),
                    "tool.arguments",
                    body.arguments(),
                )
            } else {
                (
                    "tool.searchable_result",
                    body.searchable_result(),
                    "tool.result",
                    body.result_or_text(),
                )
            };
            let mut held = wrapped_commands(observation, body).peekable();
            if arguments && held.peek().is_some() {
                let own = search.or(match value {
                    Some(JsonValue::String(value)) => Some(value),
                    _ => None,
                });
                let lines: Vec<_> = own.into_iter().chain(held).collect();
                let text = JsonValue::string(lines.join("\n"));
                return derived_field(selector, text, required_capability);
            }
            if let Some(value) = search {
                return field(
                    selector,
                    observation,
                    search_path,
                    JsonValue::string(value),
                    required_capability,
                );
            }
            let text = match value {
                Some(JsonValue::String(value)) => Some(Cow::Borrowed(value.as_str())),
                Some(value) if !arguments => result_text(value),
                _ => None,
            };
            match text {
                Some(text) => field(
                    selector,
                    observation,
                    value_path,
                    JsonValue::string(text),
                    required_capability,
                ),
                None => absent(selector, required_capability),
            }
        }
        _ => absent(selector, required_capability),
    }
}

/// The text of a tool result: a string, or the text blocks of a list of
/// content blocks in order, joined by newlines as sources join a list of text
/// alone. Other blocks are not read, so image or file data never is; an
/// embedded resource is read for its `text`, never its `blob`. A list with no
/// text block has no text.
///
/// All of a list's text together is within the direct text budget, so this
/// copies no more than that.
pub(crate) fn result_text(result: &JsonValue) -> Option<Cow<'_, str>> {
    let blocks = match result {
        JsonValue::String(text) => return Some(Cow::Borrowed(text)),
        JsonValue::Array(blocks) => blocks,
        _ => return None,
    };
    let texts = blocks
        .iter()
        .filter_map(JsonValue::content_block_text)
        .collect::<Vec<_>>();
    (!texts.is_empty()).then(|| Cow::Owned(texts.join("\n")))
}

fn block_text_bytes(blocks: &[JsonValue]) -> usize {
    let texts = blocks.iter().filter_map(JsonValue::content_block_text);
    texts.map(str::len).sum()
}

/// Members that hold a block's text, or text about what it shows.
const BLOCK_TEXT_KEYS: [&str; 6] = [
    "text",
    "caption",
    "alt",
    "description",
    "title",
    "transcript",
];

/// Whether a block of a list may hold text [`result_text`] does not read. That
/// is any block it finds no text in, whether of another kind, malformed or
/// replaced for its size, except the kinds known to hold none: image and audio
/// data, a resource's `blob`, a file that is image, audio or video data or only
/// named, and a reference to a tool or a resource. One of those that also has
/// a member for text counts, unless it is empty. Of a block with text, so does
/// text in the place where another kind of block holds it, or about a linked
/// resource beside its name. What else it holds, or lost there to a bound, is
/// no text.
fn is_unread_block(block: &JsonValue) -> bool {
    let JsonValue::Object(members) = block else {
        return true;
    };
    let string = |key: &str| match members.get(key) {
        Some(JsonValue::String(value)) => Some(value.as_str()),
        _ => None,
    };
    let described = |keys: &[&str]| {
        keys.iter()
            .any(|key| members.contains_key(*key) && string(key) != Some(""))
    };
    if block.content_block_text().is_some() {
        let resource = match members.get("resource") {
            Some(JsonValue::Object(resource)) => resource.contains_key("text"),
            _ => false,
        };
        return match string("type") {
            Some("resource") => described(&["text"]),
            Some("resource_link") => described(&BLOCK_TEXT_KEYS),
            _ => resource,
        };
    }
    let known = match string("type") {
        Some(
            "image" | "input_image" | "audio" | "input_audio" | "tool_reference" | "resource_link",
        ) => true,
        Some("file") => is_file_without_text(string("uri"), string("mime")),
        Some("resource") => matches!(
            members.get("resource"),
            Some(JsonValue::Object(resource))
                if resource.contains_key("blob") && !resource.contains_key("text")
        ),
        _ => false,
    };
    !known || described(&BLOCK_TEXT_KEYS)
}

/// Whether a file block names a file outside the result, or holds image, audio
/// or video data. Data too long to keep leaves only its reported type.
fn is_file_without_text(uri: Option<&str>, mime: Option<&str>) -> bool {
    let is_media = |mime: &str| {
        ["image/", "audio/", "video/"]
            .iter()
            .any(|kind| mime.starts_with(kind))
    };
    match uri {
        Some(uri) => uri.strip_prefix("data:").is_none_or(is_media),
        None => mime.is_some_and(is_media),
    }
}

/// Borrow the direct Rule v1 output view. No payload normalization, metadata
/// cloning, or text copy is needed; canonical input is already validated.
/// Other shapes keep the ordinary resolver, including searchable precedence.
pub(crate) fn borrow_tool_result_text<'a>(
    observation: &'a CanonicalObservationV2,
    budget: &mut super::session::RetentionBudget,
) -> Result<Option<(&'a str, SelectorPresence)>, super::session::ProcessingError> {
    budget.charge(1)?;
    let ObservationBody::Tool(tool) = observation.body() else {
        return Ok(None);
    };
    if tool.searchable_result().is_some()
        || reads_omitted_searchable_text(SelectorId::CompatToolResult, observation)
    {
        return Ok(None);
    }
    let Some(JsonValue::String(text)) = tool.result() else {
        return Ok(None);
    };
    // Conservatively bound key comparisons in the small metadata map before
    // lookup. Fingerprint values are neither traversed nor cloned on this path.
    budget.charge(
        "tool.result"
            .len()
            .saturating_mul(observation.fact_metadata().len()),
    )?;
    let presence = if observation.fact_metadata().contains_key("tool.result") {
        SelectorPresence::Present
    } else {
        SelectorPresence::MetadataMissing
    };
    Ok(Some((text, presence)))
}

fn tool_argument_keys(
    selector: SelectorId,
    observation: &CanonicalObservationV2,
    required_capability: Option<CapabilityId>,
) -> SelectorResolution {
    match observation.body() {
        ObservationBody::Tool(body) => match body.arguments() {
            Some(JsonValue::Object(values)) => derived_field(
                selector,
                JsonValue::Array(values.keys().map(JsonValue::string).collect()),
                required_capability,
            ),
            _ => absent(selector, required_capability),
        },
        _ => absent(selector, required_capability),
    }
}

fn message_text(
    selector: SelectorId,
    observation: &CanonicalObservationV2,
    budget: &mut super::session::RetentionBudget,
) -> Result<SelectorResolution, super::session::ProcessingError> {
    use telltale_schema::observation::{ContentPartKind, MessageRole};
    let required_capability = selector.required_capability();
    let ObservationBody::Message(body) = observation.body() else {
        return Ok(absent(selector, required_capability));
    };
    if (selector == SelectorId::CompatAssistantContext
        && body.role() != Some(MessageRole::Assistant))
        || (selector == SelectorId::CompatUserContext && body.role() != Some(MessageRole::User))
    {
        return Ok(absent(selector, required_capability));
    }
    if let Some(JsonValue::String(text)) = body.content() {
        budget.charge(text.len())?;
        return Ok(field(
            selector,
            observation,
            "message.content",
            JsonValue::String(text.clone()),
            required_capability,
        ));
    }
    let mut len = 0usize;
    let mut count = 0;
    for part in body.content_parts() {
        budget.charge(1)?;
        if let (ContentPartKind::Text, JsonValue::String(text)) = (part.kind(), part.value()) {
            len += text.len() + usize::from(count != 0);
            count += 1;
        }
    }
    if count == 0 {
        return Ok(absent(selector, required_capability));
    }
    budget.charge(len)?;
    let mut text = String::with_capacity(len);
    let mut first = true;
    for part in body.content_parts() {
        budget.charge(1)?;
        if let (ContentPartKind::Text, JsonValue::String(value)) = (part.kind(), part.value()) {
            if !first {
                text.push('\n');
            }
            text.push_str(value);
            first = false;
        }
    }
    let metadata = observation
        .fact_metadata()
        .get("message.content_parts")
        .map(|metadata| {
            let derived = FactMetadata::new(FactProvenance::Derived, metadata.sensitivity())?;
            Ok(match metadata.fidelity_override() {
                Some(fidelity) => derived.with_fidelity_override(fidelity),
                None => derived,
            })
        })
        .transpose()
        .map_err(|_: telltale_schema::observation::ObservationError| {
            super::session::ProcessingError::InvalidSource
        })?;
    Ok(SelectorResolution {
        selector,
        presence: if metadata.is_some() {
            SelectorPresence::Present
        } else {
            SelectorPresence::MetadataMissing
        },
        value: Some(JsonValue::String(text)),
        metadata,
        required_capability,
        partial: false,
    })
}
