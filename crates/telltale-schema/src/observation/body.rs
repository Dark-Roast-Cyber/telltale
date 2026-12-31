//! Closed, typed observation bodies, one per observation family, with their
//! minimum required facts.

pub(super) mod rewrite;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use super::block_text::SHARED_BYTES;
use super::value::{ArgumentText, BoundedTarget, BoundedValue, non_empty};
use super::{
    BOUNDED_VALUES_FIELD, ContentPartKind, JsonValue, LocalReference, OTHER_REGISTRY_VERSION,
    ObservationError, ObservationFamily, ObservationStage, ValidationCode, VersionedReference,
};

#[derive(Debug, Clone, PartialEq)]
pub enum ObservationBody {
    Message(MessageObservation),
    Inference(InferenceObservation),
    Tool(ToolObservation),
    ToolDefinition(ToolDefinitionObservation),
    Mcp(McpObservation),
    Process(ProcessObservation),
    File(FileObservation),
    Network(NetworkObservation),
    Browser(BrowserObservation),
    Runtime(RuntimeObservation),
    Session(SessionObservation),
    Other(OtherObservation),
}

impl ObservationBody {
    pub fn kind(&self) -> ObservationFamily {
        match self {
            Self::Message(_) => ObservationFamily::Message,
            Self::Inference(_) => ObservationFamily::Inference,
            Self::Tool(_) => ObservationFamily::Tool,
            Self::ToolDefinition(_) => ObservationFamily::ToolDefinition,
            Self::Mcp(_) => ObservationFamily::Mcp,
            Self::Process(_) => ObservationFamily::Process,
            Self::File(_) => ObservationFamily::File,
            Self::Network(_) => ObservationFamily::Network,
            Self::Browser(_) => ObservationFamily::Browser,
            Self::Runtime(_) => ObservationFamily::Runtime,
            Self::Session(_) => ObservationFamily::Session,
            Self::Other(_) => ObservationFamily::Other,
        }
    }

    pub(crate) fn semantic_fields(&self) -> Vec<(String, JsonValue)> {
        match self {
            Self::Message(body) => body.semantic_fields(),
            Self::Inference(body) => body.semantic_fields(),
            Self::Tool(body) => body.semantic_fields(),
            Self::ToolDefinition(body) => body.semantic_fields(),
            Self::Mcp(body) => body.semantic_fields(),
            Self::Process(body) => body.semantic_fields(),
            Self::File(body) => body.semantic_fields(),
            Self::Network(body) => body.semantic_fields(),
            Self::Browser(body) => body.semantic_fields(),
            Self::Runtime(body) => body.semantic_fields(),
            Self::Session(body) => body.semantic_fields(),
            Self::Other(body) => body.semantic_fields(),
        }
    }

    pub(crate) fn canonicalize(self) -> Result<Self, super::ObservationError> {
        match self {
            Self::Message(mut body) => {
                body.content = body.content.map(JsonValue::canonicalize).transpose()?;
                body.content_parts = body
                    .content_parts
                    .into_iter()
                    .map(ContentPart::canonicalize)
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(Self::Message(body))
            }
            Self::Tool(mut body) => {
                body.arguments = body.arguments.map(JsonValue::canonicalize).transpose()?;
                body.result = body.result.map(JsonValue::canonicalize).transpose()?;
                body.operands = body
                    .operands
                    .map(|operands| operands.canonicalize().map(Box::new))
                    .transpose()?;
                body.result_text = body
                    .result_text
                    .map(|text| text.canonicalize().map(Box::new))
                    .transpose()?;
                if let Some(operation) = body.operation.take() {
                    let available = body
                        .arguments_or_operands()
                        .map(JsonValue::encoded_byte_len)
                        .transpose()?
                        .unwrap_or(0);
                    body.operation = Some(operation.canonicalize(available));
                }
                Ok(Self::Tool(body))
            }
            body => Ok(body),
        }
    }

    pub(crate) fn validate_minimum(&self, stage: ObservationStage) -> Result<(), ObservationError> {
        match self {
            Self::Message(body) if body.role.is_some() => Ok(()),
            Self::Inference(body)
                if body.provider.is_some()
                    || body.requested_model.is_some()
                    || body.resolved_model.is_some() =>
            {
                Ok(())
            }
            Self::Tool(body) => {
                if body.name.is_none()
                    && body.arguments.is_none()
                    && body.result.is_none()
                    && body.reported_status.is_none()
                {
                    return Err(ObservationError::new(ValidationCode::FamilyMinimum));
                }
                if stage == ObservationStage::ToolExecutionCompleted
                    && body.reported_status.is_none()
                    && body.result.is_none()
                    && body.exit_code.is_none()
                    && body.is_error.is_none()
                {
                    return Err(ObservationError::new(ValidationCode::FamilyMinimum));
                }
                if stage == ObservationStage::ToolResultReturned
                    && body.result.is_none()
                    && body.reported_status.is_none()
                    && body.is_error.is_none()
                {
                    return Err(ObservationError::new(ValidationCode::FamilyMinimum));
                }
                super::value::validate_bounded_values(
                    &body.bounded_values,
                    body.arguments.as_ref(),
                    body.result.as_ref(),
                    [
                        body.searchable_arguments.is_some(),
                        body.searchable_result.is_some(),
                    ],
                )
            }
            Self::ToolDefinition(body)
                if body.change.is_some()
                    && (body.identity.is_some()
                        || body.name.is_some()
                        || body.definition_ref.is_some()
                        || body.description_hash.is_some()
                        || body.schema_hash.is_some()) =>
            {
                Ok(())
            }
            Self::Mcp(body) if body.change.is_some() => Ok(()),
            Self::Process(body) if body.operation.is_some() || body.state.is_some() => Ok(()),
            Self::File(body) if body.operation.is_some() || body.state.is_some() => Ok(()),
            Self::Network(body) if body.operation.is_some() || body.state.is_some() => Ok(()),
            Self::Browser(body) if body.state_marker.is_some() => Ok(()),
            Self::Runtime(body) if body.state_marker.is_some() => Ok(()),
            Self::Session(body)
                if body.lifecycle.is_some()
                    && matches!(
                        (stage, body.lifecycle),
                        (
                            ObservationStage::SessionOpened,
                            Some(super::SessionLifecycle::Opened)
                        ) | (
                            ObservationStage::SessionUpdated,
                            Some(super::SessionLifecycle::Updated)
                        ) | (
                            ObservationStage::SessionClosed,
                            Some(super::SessionLifecycle::Closed)
                        )
                    ) =>
            {
                Ok(())
            }
            Self::Other(body)
                if body.registry_version == Some(OTHER_REGISTRY_VERSION.to_owned())
                    && body.registered_kind.is_some()
                    && body.classification.is_some()
                    && (body.summary.is_some() || body.local_reference.is_some()) =>
            {
                Ok(())
            }
            _ => Err(ObservationError::new(ValidationCode::FamilyMinimum)),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct MessageObservation {
    role: Option<super::MessageRole>,
    content: Option<JsonValue>,
    content_parts: Vec<ContentPart>,
    harness_output: bool,
}

impl MessageObservation {
    pub fn new(role: super::MessageRole) -> Self {
        Self {
            role: Some(role),
            content: None,
            content_parts: Vec::new(),
            harness_output: false,
        }
    }

    /// Marks a user message in which the harness stored what a command or tool
    /// printed. Only its source knows the forms. Detection reads the text as before;
    /// what shows a session takes it for a tool result.
    #[doc(hidden)]
    pub fn holding_harness_output(mut self, holds: bool) -> Self {
        self.harness_output = holds;
        self
    }

    /// See [`Self::holding_harness_output`].
    #[doc(hidden)]
    pub fn is_harness_output(&self) -> bool {
        self.harness_output
    }

    pub fn with_content(mut self, content: JsonValue) -> Self {
        self.content = Some(content);
        self
    }

    pub fn with_content_part(mut self, part: ContentPart) -> Self {
        self.content_parts.push(part);
        self
    }

    pub fn role(&self) -> Option<super::MessageRole> {
        self.role
    }

    pub fn content(&self) -> Option<&JsonValue> {
        self.content.as_ref()
    }

    pub fn content_parts(&self) -> &[ContentPart] {
        &self.content_parts
    }

    fn semantic_fields(&self) -> Vec<(String, JsonValue)> {
        let mut fields = Vec::new();
        fields.push((
            "message.role".to_owned(),
            JsonValue::string(self.role.map_or("other", super::MessageRole::as_str)),
        ));
        if let Some(content) = &self.content {
            fields.push(("message.content".to_owned(), content.clone()));
        }
        if !self.content_parts.is_empty() {
            let parts = self
                .content_parts
                .iter()
                .map(ContentPart::as_json)
                .collect();
            fields.push(("message.content_parts".to_owned(), JsonValue::Array(parts)));
        }
        fields
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ContentPart {
    kind: ContentPartKind,
    value: JsonValue,
}

impl ContentPart {
    /// Only a direct string in a Text part receives the message-text allowance.
    pub fn try_from_source_value(
        kind: ContentPartKind,
        value: &serde_json::Value,
    ) -> Result<Self, ObservationError> {
        let value = if kind == ContentPartKind::Text {
            JsonValue::try_from_source_message_content(value)?
        } else {
            JsonValue::try_from_source_value(value)?
        };
        Ok(Self::new(kind, value))
    }

    pub(crate) fn bounded_json_bytes(&self) -> Result<usize, ObservationError> {
        let bytes = match (self.kind, &self.value) {
            (ContentPartKind::Text, JsonValue::String(text)) => {
                super::value::bounded_message_text_bytes(text)?
            }
            _ => super::value::bounded_json_bytes(&self.value, 3)?,
        };
        // The semantic array contains {"kind":...,"value":...} wrappers.
        Ok(18 + super::value::escaped_string_bytes(self.kind.as_str()) + bytes)
    }

    pub fn new(kind: ContentPartKind, value: JsonValue) -> Self {
        Self { kind, value }
    }

    pub fn kind(&self) -> ContentPartKind {
        self.kind
    }

    pub fn value(&self) -> &JsonValue {
        &self.value
    }

    fn canonicalize(self) -> Result<Self, super::ObservationError> {
        Ok(Self {
            kind: self.kind,
            value: self.value.canonicalize()?,
        })
    }

    fn as_json(&self) -> JsonValue {
        let mut object = BTreeMap::new();
        object.insert("kind".to_owned(), JsonValue::string(self.kind.as_str()));
        object.insert("value".to_owned(), self.value.clone());
        JsonValue::Object(object)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct InferenceObservation {
    provider: Option<String>,
    requested_model: Option<String>,
    resolved_model: Option<String>,
    streaming: Option<bool>,
    stop_reason: Option<String>,
    metrics: InferenceMetrics,
}

impl InferenceObservation {
    pub fn new() -> Self {
        Self {
            provider: None,
            requested_model: None,
            resolved_model: None,
            streaming: None,
            stop_reason: None,
            metrics: InferenceMetrics::default(),
        }
    }

    pub fn with_provider(mut self, value: impl AsRef<str>) -> Result<Self, ObservationError> {
        self.provider = Some(non_empty(value.as_ref(), ValidationCode::InvalidBody)?);
        Ok(self)
    }

    pub fn with_requested_model(
        mut self,
        value: impl AsRef<str>,
    ) -> Result<Self, ObservationError> {
        self.requested_model = Some(non_empty(value.as_ref(), ValidationCode::InvalidBody)?);
        Ok(self)
    }

    pub fn with_resolved_model(mut self, value: impl AsRef<str>) -> Result<Self, ObservationError> {
        self.resolved_model = Some(non_empty(value.as_ref(), ValidationCode::InvalidBody)?);
        Ok(self)
    }

    pub fn with_streaming(mut self, value: bool) -> Self {
        self.streaming = Some(value);
        self
    }

    pub fn with_stop_reason(mut self, value: impl AsRef<str>) -> Result<Self, ObservationError> {
        self.stop_reason = Some(non_empty(value.as_ref(), ValidationCode::InvalidBody)?);
        Ok(self)
    }

    pub fn with_metrics(mut self, metrics: InferenceMetrics) -> Self {
        self.metrics = metrics;
        self
    }

    pub fn provider(&self) -> Option<&str> {
        self.provider.as_deref()
    }
    pub fn requested_model(&self) -> Option<&str> {
        self.requested_model.as_deref()
    }
    pub fn resolved_model(&self) -> Option<&str> {
        self.resolved_model.as_deref()
    }
    pub fn streaming(&self) -> Option<bool> {
        self.streaming
    }
    pub fn stop_reason(&self) -> Option<&str> {
        self.stop_reason.as_deref()
    }
    pub fn metrics(&self) -> &InferenceMetrics {
        &self.metrics
    }

    fn semantic_fields(&self) -> Vec<(String, JsonValue)> {
        let mut fields = Vec::new();
        push_string(&mut fields, "inference.provider", &self.provider);
        push_string(
            &mut fields,
            "inference.requested_model",
            &self.requested_model,
        );
        push_string(
            &mut fields,
            "inference.resolved_model",
            &self.resolved_model,
        );
        if let Some(value) = self.streaming {
            fields.push(("inference.streaming".to_owned(), JsonValue::Bool(value)));
        }
        push_string(&mut fields, "inference.stop_reason", &self.stop_reason);
        if let Some(metrics) = self.metrics.as_json() {
            fields.push(("inference.metrics".to_owned(), metrics));
        }
        fields
    }
}

impl Default for InferenceObservation {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InferenceMetrics {
    input_tokens: Option<u64>,
    output_tokens: Option<u64>,
    reasoning_tokens: Option<u64>,
    duration_ms: Option<u64>,
    time_to_first_token_ms: Option<u64>,
}

impl InferenceMetrics {
    pub fn with_input_tokens(mut self, value: u64) -> Self {
        self.input_tokens = Some(value);
        self
    }
    pub fn with_output_tokens(mut self, value: u64) -> Self {
        self.output_tokens = Some(value);
        self
    }
    pub fn with_reasoning_tokens(mut self, value: u64) -> Self {
        self.reasoning_tokens = Some(value);
        self
    }
    pub fn with_duration_ms(mut self, value: u64) -> Self {
        self.duration_ms = Some(value);
        self
    }
    pub fn with_time_to_first_token_ms(mut self, value: u64) -> Self {
        self.time_to_first_token_ms = Some(value);
        self
    }

    fn as_json(&self) -> Option<JsonValue> {
        let mut fields = BTreeMap::new();
        for (key, value) in [
            ("input_tokens", self.input_tokens),
            ("output_tokens", self.output_tokens),
            ("reasoning_tokens", self.reasoning_tokens),
            ("duration_ms", self.duration_ms),
            ("time_to_first_token_ms", self.time_to_first_token_ms),
        ] {
            if let Some(value) = value {
                fields.insert(key.to_owned(), JsonValue::Unsigned(value));
            }
        }
        (!fields.is_empty()).then_some(JsonValue::Object(fields))
    }
}

#[derive(Clone, PartialEq)]
pub struct ToolObservation {
    name: Option<String>,
    arguments: Option<JsonValue>,
    searchable_arguments: Option<String>,
    result: Option<JsonValue>,
    searchable_result: Option<String>,
    reported_status: Option<super::ToolStatus>,
    is_error: Option<bool>,
    exit_code: Option<i64>,
    operation: Option<ToolOperation>,
    argument_text: Box<ArgumentText>,
    bounded_values: Vec<BoundedValue>,
    operands: Option<Box<JsonValue>>,
    result_text: Option<Box<JsonValue>>,
    withholds_result: bool,
    /// Whether the text kept is that of [`Self::with_result_ends_of`].
    keeps_ends: bool,
}

/// Holds a result only as it may be shown ([`ToolObservation::shown_result`]).
impl std::fmt::Debug for ToolObservation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let searchable = self.searchable_result.as_ref();
        f.debug_struct("ToolObservation")
            .field("name", &self.name)
            .field("arguments", &self.arguments_or_operands())
            .field("searchable_arguments", &self.searchable_arguments)
            .field("result", &self.shown_result())
            .field(
                "searchable_result",
                &searchable.filter(|_| !self.withholds_result),
            )
            .field("reported_status", &self.reported_status)
            .field("is_error", &self.is_error)
            .field("exit_code", &self.exit_code)
            .field("operation", &self.operation)
            .field("bounded_values", &self.bounded_values)
            .finish_non_exhaustive()
    }
}

impl ToolObservation {
    pub fn new() -> Self {
        Self {
            name: None,
            arguments: None,
            searchable_arguments: None,
            result: None,
            searchable_result: None,
            reported_status: None,
            is_error: None,
            exit_code: None,
            operation: None,
            argument_text: Box::default(),
            bounded_values: Vec::new(),
            operands: None,
            result_text: None,
            withholds_result: false,
            keeps_ends: false,
        }
    }

    pub fn with_name(mut self, value: impl AsRef<str>) -> Result<Self, ObservationError> {
        self.name = Some(non_empty(value.as_ref(), ValidationCode::InvalidBody)?);
        Ok(self)
    }
    pub fn with_arguments(mut self, value: JsonValue) -> Self {
        self.arguments = Some(value);
        self.operands = None;
        self
    }
    pub fn with_searchable_arguments(
        mut self,
        value: impl AsRef<str>,
    ) -> Result<Self, ObservationError> {
        let value = super::value::normalizable_arguments(value.as_ref());
        self.searchable_arguments = Some(non_empty(&value, ValidationCode::InvalidBody)?);
        Ok(self)
    }
    /// Sets the result as it is. Where a bounded conversion left out text of its content
    /// blocks, call [`Self::with_result_text_of`] after this: without it
    /// [`Self::withholds_result`] is `false`, and what is left is shown although a name
    /// that was left out may tell a value in it.
    pub fn with_result(mut self, value: JsonValue) -> Self {
        self.result = Some(value);
        self.result_text = None;
        self.withholds_result = false;
        self.keeps_ends = false;
        self
    }
    pub fn with_searchable_result(
        mut self,
        value: impl AsRef<str>,
    ) -> Result<Self, ObservationError> {
        self.searchable_result = Some(non_empty(value.as_ref(), ValidationCode::InvalidBody)?);
        Ok(self)
    }
    /// [`Self::with_searchable_arguments`], except that a text over the bound
    /// of a semantic string is omitted and recorded by one
    /// [`BoundedTarget::SearchableArguments`] entry; the arguments are kept.
    pub fn with_bounded_searchable_arguments(
        self,
        value: impl AsRef<str>,
    ) -> Result<Self, ObservationError> {
        self.with_bounded_searchable(BoundedTarget::SearchableArguments, value.as_ref())
    }
    /// No searchable text of the `target` that names it, recorded by one entry:
    /// for a text of `bytes` that the observation has no room for.
    #[doc(hidden)]
    pub fn with_omitted_searchable(mut self, target: BoundedTarget, bytes: usize) -> Self {
        match target {
            BoundedTarget::SearchableResult => self.searchable_result = None,
            _ => self.searchable_arguments = None,
        }
        let entry = BoundedValue::new(target, "", super::BoundDimension::EncodedBytes, bytes);
        self.with_bounded_values([entry])
    }
    /// [`Self::with_searchable_result`], except that a text over the bound of
    /// a semantic string is omitted and recorded by one
    /// [`BoundedTarget::SearchableResult`] entry; the result is kept.
    pub fn with_bounded_searchable_result(
        self,
        value: impl AsRef<str>,
    ) -> Result<Self, ObservationError> {
        self.with_bounded_searchable(BoundedTarget::SearchableResult, value.as_ref())
    }
    fn with_bounded_searchable(
        mut self,
        target: BoundedTarget,
        value: &str,
    ) -> Result<Self, ObservationError> {
        let text = non_empty(value, ValidationCode::InvalidBody)?;
        // The bound validation applies to the field, decided on the text as
        // stored.
        let bytes = text.len();
        let text = JsonValue::String(text);
        if let Err(error) = super::bounded_semantic_value_bytes(&text) {
            let dimension = error.bound_dimension().ok_or(error)?;
            return Ok(self.with_bounded_values([BoundedValue::new(target, "", dimension, bytes)]));
        }
        let JsonValue::String(text) = text else {
            unreachable!("a string stays a string")
        };
        match target {
            BoundedTarget::SearchableArguments => self.searchable_arguments = Some(text),
            _ => self.searchable_result = Some(text),
        }
        Ok(self)
    }
    pub fn with_reported_status(mut self, value: super::ToolStatus) -> Self {
        self.reported_status = Some(value);
        self
    }
    pub fn with_is_error(mut self, value: bool) -> Self {
        self.is_error = Some(value);
        self
    }
    pub fn with_exit_code(mut self, value: i64) -> Self {
        self.exit_code = Some(value);
        self
    }
    /// The operation the source's own tool table declares for this call.
    pub fn with_operation(mut self, value: ToolOperation) -> Self {
        self.operation = Some(value);
        self
    }

    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }
    pub fn arguments(&self) -> Option<&JsonValue> {
        self.arguments.as_ref()
    }
    pub fn searchable_arguments(&self) -> Option<&str> {
        self.searchable_arguments.as_deref()
    }
    pub fn result(&self) -> Option<&JsonValue> {
        self.result.as_ref()
    }
    pub fn searchable_result(&self) -> Option<&str> {
        self.searchable_result.as_deref()
    }
    pub fn reported_status(&self) -> Option<super::ToolStatus> {
        self.reported_status
    }
    pub fn is_error(&self) -> Option<bool> {
        self.is_error
    }
    pub fn exit_code(&self) -> Option<i64> {
        self.exit_code
    }
    pub fn operation(&self) -> Option<&ToolOperation> {
        self.operation.as_ref()
    }
    /// The argument text the source's own tool table declares for this call.
    /// Validation admits declared authored text up to the direct-text budget;
    /// it is not reported by the harness and is no semantic field.
    pub fn with_argument_text(mut self, value: ArgumentText) -> Self {
        self.argument_text = Box::new(value);
        self
    }
    pub fn argument_text(&self) -> &ArgumentText {
        &self.argument_text
    }
    /// Record values a bounded conversion of this call's arguments or result
    /// replaced by `null` (`JsonValue::try_from_source_*_bounded`). The list
    /// stays sorted and unique; validation checks that each entry names a
    /// replacement present in the field. Set the field first: when the two
    /// fields' entries together exceed the cap, the field with more entries
    /// (ties: the arguments) is replaced whole and recorded by one entry. The
    /// call keeps the operands of such arguments
    /// ([`Self::arguments_or_operands`]).
    pub fn with_bounded_values(mut self, values: impl IntoIterator<Item = BoundedValue>) -> Self {
        self.bounded_values.extend(values);
        super::value::cap_tool_values(
            &mut self.arguments,
            &mut self.result,
            &mut self.bounded_values,
            &self.argument_text,
            &mut self.operands,
        );
        self
    }
    /// When a bounded conversion of `source` replaced the arguments whole, keep
    /// the operands `source` holds within the ordinary bounds, so what else a
    /// call carries cannot hide what it does. `source` is the arguments as the
    /// harness sent them: an object, or the text of an encoded one. Set the
    /// declaration and the replacements first; other arguments keep nothing.
    pub fn with_operands_of(mut self, source: &serde_json::Value) -> Self {
        let whole = self.arguments == Some(JsonValue::Null)
            && self
                .bounded_values
                .iter()
                .any(|entry| entry.target() == BoundedTarget::Arguments);
        if whole {
            self.operands = super::value::operands_of(
                &self.argument_text,
                source,
                super::SEMANTIC_MAX_TOTAL_BYTES,
            );
        }
        self
    }
    /// When a bounded conversion of `source` replaced the result whole, keep
    /// text of its content blocks ([`JsonValue::content_block_text`]), so the
    /// number of blocks beside it cannot hide it. Each text is kept whole, in
    /// order, within the direct text bound and the part of `room` encoded bytes
    /// the values leave. Half of that goes to texts from the start of the
    /// list and the rest to texts from its end, so neither end can crowd out
    /// the other; what is then left goes to the ones between. Of a list with
    /// more than 1 MiB of text the start has all that it fills.
    ///
    /// This also decides [`Self::withholds_result`] of any list that lost a text. It changes
    /// nothing that the rules read. Set the arguments and the replacements first.
    pub fn with_result_text_of(
        self,
        source: &serde_json::Value,
        room: usize,
    ) -> Result<Self, ObservationError> {
        self.keep_text(source, room, super::block_text::reads_alike)
    }
    /// [`Self::with_result_text_of`] for a `source` that does not tell what the tool
    /// returned, such as a part of it. The rules read the same, and it is withheld from
    /// display ([`Self::withholds_result`]) whatever is kept.
    pub fn with_withheld_result_text_of(
        self,
        source: &serde_json::Value,
        room: usize,
    ) -> Result<Self, ObservationError> {
        self.keep_text(source, room, |_, _| false)
    }
    /// `may_show` says of the blocks and the indexes of those kept whether these may be
    /// shown.
    fn keep_text(
        mut self,
        source: &serde_json::Value,
        room: usize,
        may_show: fn(&[serde_json::Value], &BTreeSet<usize>) -> bool,
    ) -> Result<Self, ObservationError> {
        let whole = self.result == Some(JsonValue::Null)
            && self
                .bounded_values
                .iter()
                .any(|entry| entry.target() == BoundedTarget::Result);
        self.result_text = None;
        self.withholds_result = false;
        self.keeps_ends = false;
        if whole {
            let room = self.room_beside_values(room)?;
            if let Some(blocks) = source.as_array()
                && let Some((kept, text)) = super::block_text::kept_text(blocks, room, SHARED_BYTES)
            {
                self.withholds_result = !may_show(blocks, &kept);
                self.result_text = Some(Box::new(text));
            }
        } else if let (Some(JsonValue::Array(converted)), Some(blocks)) =
            (&self.result, source.as_array())
        {
            let kept = super::block_text::held(converted);
            self.withholds_result = !may_show(blocks, &kept);
        }
        Ok(self)
    }
    /// What the values leave of `room`. A result that is a `null` takes room as well.
    fn room_beside_values(&self, mut room: usize) -> Result<usize, ObservationError> {
        let values = [self.arguments.as_ref(), self.operands(), self.result()];
        for held in values.into_iter().flatten() {
            room = room.saturating_sub(held.encoded_byte_len()?);
        }
        Ok(room)
    }
    /// Whether rules can read anything of the result.
    pub fn has_result_text(&self) -> bool {
        match self.result_or_text() {
            Some(JsonValue::Array(blocks)) => !super::block_text::held(blocks).is_empty(),
            result => !matches!(result, None | Some(JsonValue::Null)),
        }
    }
    /// For a call without [`Self::has_result_text`], as its text is over the direct text
    /// bound: keep of its `lines`, given as content blocks, those from both ends that have
    /// room. They are for the rules alone ([`Self::withholds_result`]).
    pub fn with_result_ends_of(
        mut self,
        lines: &[serde_json::Value],
        room: usize,
    ) -> Result<Self, ObservationError> {
        let room = self.room_beside_values(room)?;
        if let Some((_, text)) = super::block_text::kept_text(lines, room, usize::MAX) {
            self.result_text = Some(Box::new(text));
            self.withholds_result = true;
            self.keeps_ends = true;
        }
        Ok(self)
    }
    /// The encoded size of what [`Self::with_result_ends_of`] kept.
    pub(crate) fn result_ends_bytes(&self) -> usize {
        let ends = self.result_text().filter(|_| self.keeps_ends);
        ends.map_or(0, |ends| ends.encoded_byte_len().unwrap_or_default())
    }
    pub(crate) fn drop_result_ends(&mut self) {
        if std::mem::take(&mut self.keeps_ends) {
            self.result_text = None;
            self.withholds_result = false;
        }
    }
    /// The text kept of a result that was replaced whole.
    pub(crate) fn result_text(&self) -> Option<&JsonValue> {
        self.result_text.as_deref()
    }
    /// The result, or, of a list of content blocks replaced whole, the text the
    /// call keeps of it, one string. Rules read what a call returned from this;
    /// [`Self::result`] is the value reported, which is then `null`. To show it, take
    /// [`Self::shown_result`].
    pub fn result_or_text(&self) -> Option<&JsonValue> {
        self.result_text.as_deref().or(self.result.as_ref())
    }
    /// The result as it may be shown, once it is redacted: [`Self::result_or_text`], or
    /// the marker `[redacted]` where [`Self::withholds_result`].
    pub fn shown_result(&self) -> Option<&JsonValue> {
        static WITHHELD: LazyLock<JsonValue> =
            LazyLock::new(|| JsonValue::string(crate::event::WITHHELD));
        if self.withholds_result {
            Some(&WITHHELD)
        } else {
            self.result_or_text()
        }
    }
    /// Whether text of the result's content blocks was left out, and it is not certain
    /// that redaction hides without it all that it hides with it. What is kept is then
    /// for rules alone: show nothing of it, redacted or not, and no digest of it.
    /// [`Self::with_result_text_of`] finds that out, or
    /// [`Self::with_withheld_result_text_of`] says so.
    pub fn withholds_result(&self) -> bool {
        self.withholds_result
    }
    /// The operands kept of arguments that were replaced whole.
    pub(crate) fn operands(&self) -> Option<&JsonValue> {
        self.operands.as_deref()
    }
    /// The arguments, or, of arguments replaced whole, the operands the call
    /// keeps: an object of the members that name its command, its paths and
    /// URLs, and its declared text, each as sent. Read what a call does from
    /// this; [`Self::arguments`] is the value reported, which is then `null`.
    pub fn arguments_or_operands(&self) -> Option<&JsonValue> {
        self.operands.as_deref().or(self.arguments.as_ref())
    }
    pub fn bounded_values(&self) -> &[BoundedValue] {
        &self.bounded_values
    }
    /// Fit the arguments and result together into the room a bounded
    /// conversion leaves for them in the observation aggregate: a fixed
    /// allowance, for a call whose room is not known. See
    /// [`Self::with_values_fitted_to`].
    pub fn with_fitted_values(self) -> Result<Self, ObservationError> {
        self.with_values_fitted_to(super::value::BOUNDED_AGGREGATE_BYTES)
    }
    /// Fit the arguments and result together into `room` encoded bytes,
    /// replacing top-level values by `null` and recording each replacement as
    /// the bounded conversions do. Values the declaration does not name go
    /// first, the largest of them before the others; then authored text, the
    /// command and the operands it names. For a call whose observation failed
    /// its aggregate bound although each value was admitted
    /// ([`ObservationError::tool_value_room`]); values that already fit are
    /// kept as they are.
    pub fn with_values_fitted_to(mut self, room: usize) -> Result<Self, ObservationError> {
        super::value::fit_tool_values(
            &mut self.arguments,
            &mut self.result,
            &mut self.bounded_values,
            &self.argument_text,
            &mut self.operands,
            Some(room),
        )?;
        Ok(self)
    }
    /// Replace the arguments and the result whole by `null`, each recorded by
    /// one entry for its root: for a call whose observation fails its bounds
    /// even with its values fitted. No operand is kept.
    pub fn with_replaced_values(mut self) -> Result<Self, ObservationError> {
        super::value::fit_tool_values(
            &mut self.arguments,
            &mut self.result,
            &mut self.bounded_values,
            &self.argument_text,
            &mut self.operands,
            None,
        )?;
        Ok(self)
    }
    /// Whether a replacement covers the top-level member `key` of `target`,
    /// so nothing derived from that member (a command or path facet) may be
    /// built from the source value. An operand kept of arguments replaced whole
    /// is not covered.
    pub fn bounded_member(&self, target: BoundedTarget, key: &str) -> bool {
        if target == BoundedTarget::Arguments
            && let Some(JsonValue::Object(operands)) = self.operands()
            && operands.contains_key(key)
        {
            return false;
        }
        let root = match target {
            BoundedTarget::Arguments => self.arguments.as_ref(),
            BoundedTarget::Result => self.result.as_ref(),
            // A searchable text is no value with members.
            BoundedTarget::SearchableArguments | BoundedTarget::SearchableResult => return false,
        };
        let mut member = String::new();
        super::value::push_segment(&mut member, key);
        self.bounded_values
            .iter()
            .filter(|entry| entry.target() == target)
            .any(|entry| {
                (entry.pointer().is_empty() && matches!(root, Some(JsonValue::Null)))
                    || entry
                        .pointer()
                        .strip_prefix(member.as_str())
                        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
            })
    }

    /// The declared operation is derived from the source's tool table, not
    /// reported by the harness, so it is no semantic field: it takes no part in
    /// the observation's identity, its fact metadata or its retained bytes
    /// (see [`ToolOperation::canonicalize`] for the bound that makes the last
    /// safe).
    fn semantic_fields(&self) -> Vec<(String, JsonValue)> {
        let mut fields = Vec::new();
        push_string(&mut fields, "tool.name", &self.name);
        push_option(&mut fields, "tool.arguments", &self.arguments);
        push_string(
            &mut fields,
            "tool.searchable_arguments",
            &self.searchable_arguments,
        );
        push_option(&mut fields, "tool.result", &self.result);
        push_string(
            &mut fields,
            "tool.searchable_result",
            &self.searchable_result,
        );
        if let Some(value) = self.reported_status {
            fields.push((
                "tool.reported_status".to_owned(),
                JsonValue::string(value.as_str()),
            ));
        }
        if let Some(value) = self.is_error {
            fields.push(("tool.is_error".to_owned(), JsonValue::Bool(value)));
        }
        if let Some(value) = self.exit_code {
            fields.push(("tool.exit_code".to_owned(), JsonValue::Integer(value)));
        }
        // Absent unless a value was replaced, so an in-bound call keeps its
        // identity and fingerprint.
        if !self.bounded_values.is_empty() {
            fields.push((
                BOUNDED_VALUES_FIELD.to_owned(),
                JsonValue::Array(
                    self.bounded_values
                        .iter()
                        .map(BoundedValue::to_json)
                        .collect(),
                ),
            ));
        }
        fields
    }
}

impl Default for ToolObservation {
    fn default() -> Self {
        Self::new()
    }
}

/// What a tool does, in the shared vocabulary of decision O7. MCP calls keep
/// their own tool type and are not a kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolKind {
    Shell,
    FileRead,
    FileWrite,
    Web,
    Delegate,
    Other,
}

impl ToolKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Shell => "shell",
            Self::FileRead => "file_read",
            Self::FileWrite => "file_write",
            Self::Web => "web",
            Self::Delegate => "delegate",
            Self::Other => "other",
        }
    }
}

/// What a source's own tool table says one tool call does: its kind and the
/// operands the call names. A call can carry several operands, such as a patch
/// that writes many files. Operands are text copied from the call's arguments,
/// never fresh observations of process, file or network activity.
///
/// A declaration also says how some arguments are read: the keys whose text is
/// content the call authors, the keys whose text is replaced text, and whether
/// the argument text of a call with no argument object is authored content.
/// These roles, like the operands, are internal to detection: outside
/// observation identity, retained bytes and Event 3.0. They are outside replay
/// identity too, except for a call that holds other calls ([`Self::replaces_command`])
/// and whose arguments give detection no text without the declaration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolOperation {
    kind: ToolKind,
    commands: Vec<String>,
    written_paths: Vec<String>,
    read_paths: Vec<String>,
    urls: Vec<String>,
    authored_contents: Vec<String>,
    authored_keys: Vec<String>,
    replaced_keys: Vec<String>,
    authored_text: bool,
    replaces_command: bool,
}

impl ToolOperation {
    pub fn new(kind: ToolKind) -> Self {
        Self {
            kind,
            commands: Vec::new(),
            written_paths: Vec::new(),
            read_paths: Vec::new(),
            urls: Vec::new(),
            authored_contents: Vec::new(),
            authored_keys: Vec::new(),
            replaced_keys: Vec::new(),
            authored_text: false,
            replaces_command: false,
        }
    }

    /// Operands add in call order; an empty or repeated operand adds nothing.
    pub fn with_command(mut self, value: impl Into<String>) -> Self {
        push_operand(&mut self.commands, value.into());
        self
    }
    pub fn with_written_path(mut self, value: impl Into<String>) -> Self {
        push_operand(&mut self.written_paths, value.into());
        self
    }
    pub fn with_read_path(mut self, value: impl Into<String>) -> Self {
        push_operand(&mut self.read_paths, value.into());
        self
    }
    pub fn with_url(mut self, value: impl Into<String>) -> Self {
        push_operand(&mut self.urls, value.into());
        self
    }
    /// Pre-extracted authored text (for example patch content lines extracted
    /// from a script-tool call).
    pub fn with_authored_content(mut self, value: impl Into<String>) -> Self {
        push_operand(&mut self.authored_contents, value.into());
        self
    }
    /// An argument key whose text is content the call authors.
    pub fn with_authored_key(mut self, value: impl Into<String>) -> Self {
        push_operand(&mut self.authored_keys, value.into());
        self
    }
    /// An argument key whose text is replaced text, never an action fact.
    pub fn with_replaced_key(mut self, value: impl Into<String>) -> Self {
        push_operand(&mut self.replaced_keys, value.into());
        self
    }
    /// The argument text of a call with no argument object is authored content.
    pub fn with_authored_text(mut self) -> Self {
        self.authored_text = true;
        self
    }
    /// Declared [`Self::commands`] replace the raw argument text as the shell
    /// command surface (for example a script wrapper whose literal sub-calls
    /// were extracted by the owning source).
    pub fn with_replaces_command(mut self) -> Self {
        self.replaces_command = true;
        self
    }

    pub fn kind(&self) -> ToolKind {
        self.kind
    }
    pub fn commands(&self) -> &[String] {
        &self.commands
    }
    pub fn written_paths(&self) -> &[String] {
        &self.written_paths
    }
    pub fn read_paths(&self) -> &[String] {
        &self.read_paths
    }
    pub fn urls(&self) -> &[String] {
        &self.urls
    }
    pub fn authored_contents(&self) -> &[String] {
        &self.authored_contents
    }
    pub fn authored_keys(&self) -> &[String] {
        &self.authored_keys
    }
    pub fn replaced_keys(&self) -> &[String] {
        &self.replaced_keys
    }
    pub fn authored_text(&self) -> bool {
        self.authored_text
    }
    pub fn replaces_command(&self) -> bool {
        self.replaces_command
    }
    /// Whether the declaration says how any argument is read.
    pub fn has_roles(&self) -> bool {
        !self.authored_keys.is_empty() || !self.replaced_keys.is_empty() || self.authored_text
    }

    /// Operands in the arguments' own normal form, with repeats removed. The
    /// operands are copies of text the arguments already hold and the
    /// observation's retained bytes count only once, so their total never
    /// exceeds `argument_bytes`, the encoded size of those arguments: past
    /// that, the call keeps its kind and drops its operands.
    pub(crate) fn canonicalize(mut self, argument_bytes: usize) -> Self {
        for operands in [
            &mut self.commands,
            &mut self.written_paths,
            &mut self.read_paths,
            &mut self.urls,
            &mut self.authored_contents,
        ] {
            let mut normal = Vec::with_capacity(operands.len());
            for operand in operands.drain(..) {
                push_operand(&mut normal, super::value::nfc(&operand));
            }
            *operands = normal;
        }
        if self.operand_bytes() > argument_bytes {
            self.commands.clear();
            self.written_paths.clear();
            self.read_paths.clear();
            self.urls.clear();
            self.authored_contents.clear();
            self.replaces_command = false;
        }
        self
    }

    fn operand_bytes(&self) -> usize {
        [
            &self.commands,
            &self.written_paths,
            &self.read_paths,
            &self.urls,
            &self.authored_contents,
        ]
        .into_iter()
        .flatten()
        .map(String::len)
        .sum()
    }
}

fn push_operand(operands: &mut Vec<String>, value: String) {
    if !value.is_empty() && !operands.contains(&value) {
        operands.push(value);
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ToolDefinitionObservation {
    identity: Option<String>,
    name: Option<String>,
    definition_ref: Option<LocalReference>,
    server_ref: Option<String>,
    description_hash: Option<String>,
    schema_hash: Option<String>,
    change: Option<String>,
    classifications: Vec<String>,
}

impl ToolDefinitionObservation {
    pub fn new(change: impl AsRef<str>) -> Result<Self, ObservationError> {
        Ok(Self {
            identity: None,
            name: None,
            definition_ref: None,
            server_ref: None,
            description_hash: None,
            schema_hash: None,
            change: Some(non_empty(change.as_ref(), ValidationCode::InvalidBody)?),
            classifications: Vec::new(),
        })
    }
    pub fn with_identity(mut self, value: impl AsRef<str>) -> Result<Self, ObservationError> {
        self.identity = Some(non_empty(value.as_ref(), ValidationCode::InvalidBody)?);
        Ok(self)
    }
    pub fn with_name(mut self, value: impl AsRef<str>) -> Result<Self, ObservationError> {
        self.name = Some(non_empty(value.as_ref(), ValidationCode::InvalidBody)?);
        Ok(self)
    }
    pub fn with_definition_ref(mut self, value: LocalReference) -> Self {
        self.definition_ref = Some(value);
        self
    }
    pub fn with_server_ref(mut self, value: impl AsRef<str>) -> Result<Self, ObservationError> {
        self.server_ref = Some(non_empty(value.as_ref(), ValidationCode::InvalidBody)?);
        Ok(self)
    }
    pub fn with_description_hash(
        mut self,
        value: impl AsRef<str>,
    ) -> Result<Self, ObservationError> {
        self.description_hash = Some(non_empty(value.as_ref(), ValidationCode::InvalidBody)?);
        Ok(self)
    }
    pub fn with_schema_hash(mut self, value: impl AsRef<str>) -> Result<Self, ObservationError> {
        self.schema_hash = Some(non_empty(value.as_ref(), ValidationCode::InvalidBody)?);
        Ok(self)
    }
    pub fn with_classification(mut self, value: impl AsRef<str>) -> Result<Self, ObservationError> {
        self.classifications
            .push(non_empty(value.as_ref(), ValidationCode::InvalidBody)?);
        Ok(self)
    }

    pub fn identity(&self) -> Option<&str> {
        self.identity.as_deref()
    }
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }
    pub fn definition_ref(&self) -> Option<&LocalReference> {
        self.definition_ref.as_ref()
    }
    pub fn server_ref(&self) -> Option<&str> {
        self.server_ref.as_deref()
    }
    pub fn description_hash(&self) -> Option<&str> {
        self.description_hash.as_deref()
    }
    pub fn schema_hash(&self) -> Option<&str> {
        self.schema_hash.as_deref()
    }
    pub fn change(&self) -> Option<&str> {
        self.change.as_deref()
    }
    pub fn classifications(&self) -> &[String] {
        &self.classifications
    }

    fn semantic_fields(&self) -> Vec<(String, JsonValue)> {
        let mut fields = Vec::new();
        push_string(&mut fields, "tool_definition.identity", &self.identity);
        push_string(&mut fields, "tool_definition.name", &self.name);
        if self.definition_ref.is_some() {
            fields.push(("tool_definition.definition_ref".to_owned(), JsonValue::Null));
        }
        push_string(&mut fields, "tool_definition.server_ref", &self.server_ref);
        push_string(
            &mut fields,
            "tool_definition.description_hash",
            &self.description_hash,
        );
        push_string(
            &mut fields,
            "tool_definition.schema_hash",
            &self.schema_hash,
        );
        push_string(&mut fields, "tool_definition.change", &self.change);
        if !self.classifications.is_empty() {
            fields.push((
                "tool_definition.classifications".to_owned(),
                JsonValue::Array(self.classifications.iter().map(JsonValue::string).collect()),
            ));
        }
        fields
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct McpObservation {
    server_id: Option<String>,
    tool_name: Option<String>,
    transport: Option<String>,
    location_class: Option<String>,
    change: Option<String>,
    inventory_fingerprint: Option<String>,
}

impl McpObservation {
    pub fn new(change: impl AsRef<str>) -> Result<Self, ObservationError> {
        Ok(Self {
            server_id: None,
            tool_name: None,
            transport: None,
            location_class: None,
            change: Some(non_empty(change.as_ref(), ValidationCode::InvalidBody)?),
            inventory_fingerprint: None,
        })
    }
    pub fn with_server_id(mut self, value: impl AsRef<str>) -> Result<Self, ObservationError> {
        self.server_id = Some(non_empty(value.as_ref(), ValidationCode::InvalidBody)?);
        Ok(self)
    }
    pub fn with_tool_name(mut self, value: impl AsRef<str>) -> Result<Self, ObservationError> {
        self.tool_name = Some(non_empty(value.as_ref(), ValidationCode::InvalidBody)?);
        Ok(self)
    }
    pub fn with_transport(mut self, value: impl AsRef<str>) -> Result<Self, ObservationError> {
        self.transport = Some(non_empty(value.as_ref(), ValidationCode::InvalidBody)?);
        Ok(self)
    }
    pub fn with_location_class(mut self, value: impl AsRef<str>) -> Result<Self, ObservationError> {
        self.location_class = Some(non_empty(value.as_ref(), ValidationCode::InvalidBody)?);
        Ok(self)
    }
    pub fn with_inventory_fingerprint(
        mut self,
        value: impl AsRef<str>,
    ) -> Result<Self, ObservationError> {
        self.inventory_fingerprint = Some(non_empty(value.as_ref(), ValidationCode::InvalidBody)?);
        Ok(self)
    }
    pub fn server_id(&self) -> Option<&str> {
        self.server_id.as_deref()
    }
    pub fn tool_name(&self) -> Option<&str> {
        self.tool_name.as_deref()
    }
    pub fn transport(&self) -> Option<&str> {
        self.transport.as_deref()
    }
    pub fn location_class(&self) -> Option<&str> {
        self.location_class.as_deref()
    }
    pub fn change(&self) -> Option<&str> {
        self.change.as_deref()
    }
    pub fn inventory_fingerprint(&self) -> Option<&str> {
        self.inventory_fingerprint.as_deref()
    }
    fn semantic_fields(&self) -> Vec<(String, JsonValue)> {
        let mut fields = Vec::new();
        push_string(&mut fields, "mcp.server_id", &self.server_id);
        push_string(&mut fields, "mcp.tool_name", &self.tool_name);
        push_string(&mut fields, "mcp.transport", &self.transport);
        push_string(&mut fields, "mcp.location_class", &self.location_class);
        push_string(&mut fields, "mcp.change", &self.change);
        push_string(
            &mut fields,
            "mcp.inventory_fingerprint",
            &self.inventory_fingerprint,
        );
        fields
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ProcessObservation {
    operation: Option<String>,
    state: Option<String>,
    name: Option<String>,
    pid: Option<u64>,
    instance_id: Option<String>,
    parent_instance_id: Option<String>,
    privilege: Option<String>,
}
impl ProcessObservation {
    pub fn new() -> Self {
        Self {
            operation: None,
            state: None,
            name: None,
            pid: None,
            instance_id: None,
            parent_instance_id: None,
            privilege: None,
        }
    }
    pub fn with_operation(mut self, value: impl AsRef<str>) -> Result<Self, ObservationError> {
        self.operation = Some(non_empty(value.as_ref(), ValidationCode::InvalidBody)?);
        Ok(self)
    }
    pub fn with_state(mut self, value: impl AsRef<str>) -> Result<Self, ObservationError> {
        self.state = Some(non_empty(value.as_ref(), ValidationCode::InvalidBody)?);
        Ok(self)
    }
    pub fn with_name(mut self, value: impl AsRef<str>) -> Result<Self, ObservationError> {
        self.name = Some(non_empty(value.as_ref(), ValidationCode::InvalidBody)?);
        Ok(self)
    }
    pub fn with_pid(mut self, value: u64) -> Self {
        self.pid = Some(value);
        self
    }
    pub fn with_instance_id(mut self, value: impl AsRef<str>) -> Result<Self, ObservationError> {
        self.instance_id = Some(non_empty(value.as_ref(), ValidationCode::InvalidBody)?);
        Ok(self)
    }
    pub fn with_parent_instance_id(
        mut self,
        value: impl AsRef<str>,
    ) -> Result<Self, ObservationError> {
        self.parent_instance_id = Some(non_empty(value.as_ref(), ValidationCode::InvalidBody)?);
        Ok(self)
    }
    pub fn with_privilege(mut self, value: impl AsRef<str>) -> Result<Self, ObservationError> {
        self.privilege = Some(non_empty(value.as_ref(), ValidationCode::InvalidBody)?);
        Ok(self)
    }
    fn semantic_fields(&self) -> Vec<(String, JsonValue)> {
        let mut f = Vec::new();
        push_string(&mut f, "process.operation", &self.operation);
        push_string(&mut f, "process.state", &self.state);
        push_string(&mut f, "process.name", &self.name);
        if let Some(v) = self.pid {
            f.push(("process.pid".to_owned(), JsonValue::Unsigned(v)));
        }
        push_string(&mut f, "process.instance_id", &self.instance_id);
        push_string(
            &mut f,
            "process.parent_instance_id",
            &self.parent_instance_id,
        );
        push_string(&mut f, "process.privilege", &self.privilege);
        f
    }
    pub fn operation(&self) -> Option<&str> {
        self.operation.as_deref()
    }
    pub fn state(&self) -> Option<&str> {
        self.state.as_deref()
    }
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }
    pub fn pid(&self) -> Option<u64> {
        self.pid
    }
    pub fn instance_id(&self) -> Option<&str> {
        self.instance_id.as_deref()
    }
    pub fn parent_instance_id(&self) -> Option<&str> {
        self.parent_instance_id.as_deref()
    }
    pub fn privilege(&self) -> Option<&str> {
        self.privilege.as_deref()
    }
}
impl Default for ProcessObservation {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct FileObservation {
    operation: Option<String>,
    state: Option<String>,
    path_class: Option<String>,
    path_reference: Option<LocalReference>,
}
impl FileObservation {
    pub fn new() -> Self {
        Self {
            operation: None,
            state: None,
            path_class: None,
            path_reference: None,
        }
    }
    pub fn with_operation(mut self, value: impl AsRef<str>) -> Result<Self, ObservationError> {
        self.operation = Some(non_empty(value.as_ref(), ValidationCode::InvalidBody)?);
        Ok(self)
    }
    pub fn with_state(mut self, value: impl AsRef<str>) -> Result<Self, ObservationError> {
        self.state = Some(non_empty(value.as_ref(), ValidationCode::InvalidBody)?);
        Ok(self)
    }
    pub fn with_path_class(mut self, value: impl AsRef<str>) -> Result<Self, ObservationError> {
        self.path_class = Some(non_empty(value.as_ref(), ValidationCode::InvalidBody)?);
        Ok(self)
    }
    pub fn with_path_reference(mut self, value: LocalReference) -> Self {
        self.path_reference = Some(value);
        self
    }
    fn semantic_fields(&self) -> Vec<(String, JsonValue)> {
        let mut f = Vec::new();
        push_string(&mut f, "file.operation", &self.operation);
        push_string(&mut f, "file.state", &self.state);
        push_string(&mut f, "file.path_class", &self.path_class);
        if self.path_reference.is_some() {
            f.push(("file.path_reference".to_owned(), JsonValue::Null));
        }
        f
    }
    pub fn operation(&self) -> Option<&str> {
        self.operation.as_deref()
    }
    pub fn state(&self) -> Option<&str> {
        self.state.as_deref()
    }
    pub fn path_class(&self) -> Option<&str> {
        self.path_class.as_deref()
    }
    pub fn path_reference(&self) -> Option<&LocalReference> {
        self.path_reference.as_ref()
    }
}
impl Default for FileObservation {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct NetworkObservation {
    operation: Option<String>,
    state: Option<String>,
    destination_class: Option<String>,
    domain: Option<String>,
    protocol: Option<String>,
    port: Option<u16>,
}
impl NetworkObservation {
    pub fn new() -> Self {
        Self {
            operation: None,
            state: None,
            destination_class: None,
            domain: None,
            protocol: None,
            port: None,
        }
    }
    pub fn with_operation(mut self, value: impl AsRef<str>) -> Result<Self, ObservationError> {
        self.operation = Some(non_empty(value.as_ref(), ValidationCode::InvalidBody)?);
        Ok(self)
    }
    pub fn with_state(mut self, value: impl AsRef<str>) -> Result<Self, ObservationError> {
        self.state = Some(non_empty(value.as_ref(), ValidationCode::InvalidBody)?);
        Ok(self)
    }
    pub fn with_destination_class(
        mut self,
        value: impl AsRef<str>,
    ) -> Result<Self, ObservationError> {
        self.destination_class = Some(non_empty(value.as_ref(), ValidationCode::InvalidBody)?);
        Ok(self)
    }
    pub fn with_domain(mut self, value: impl AsRef<str>) -> Result<Self, ObservationError> {
        self.domain = Some(non_empty(value.as_ref(), ValidationCode::InvalidBody)?);
        Ok(self)
    }
    pub fn with_protocol(mut self, value: impl AsRef<str>) -> Result<Self, ObservationError> {
        self.protocol = Some(non_empty(value.as_ref(), ValidationCode::InvalidBody)?);
        Ok(self)
    }
    pub fn with_port(mut self, value: u16) -> Self {
        self.port = Some(value);
        self
    }
    fn semantic_fields(&self) -> Vec<(String, JsonValue)> {
        let mut f = Vec::new();
        push_string(&mut f, "network.operation", &self.operation);
        push_string(&mut f, "network.state", &self.state);
        push_string(&mut f, "network.destination_class", &self.destination_class);
        push_string(&mut f, "network.domain", &self.domain);
        push_string(&mut f, "network.protocol", &self.protocol);
        if let Some(v) = self.port {
            f.push(("network.port".to_owned(), JsonValue::Unsigned(v as u64)));
        }
        f
    }
    pub fn operation(&self) -> Option<&str> {
        self.operation.as_deref()
    }
    pub fn state(&self) -> Option<&str> {
        self.state.as_deref()
    }
    pub fn destination_class(&self) -> Option<&str> {
        self.destination_class.as_deref()
    }
    pub fn domain(&self) -> Option<&str> {
        self.domain.as_deref()
    }
    pub fn protocol(&self) -> Option<&str> {
        self.protocol.as_deref()
    }
    pub fn port(&self) -> Option<u16> {
        self.port
    }
}
impl Default for NetworkObservation {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct BrowserObservation {
    state_marker: Option<String>,
    surface: Option<String>,
    origin_class: Option<String>,
    page_reference: Option<LocalReference>,
    navigation_id: Option<String>,
}
impl BrowserObservation {
    pub fn new() -> Self {
        Self {
            state_marker: None,
            surface: None,
            origin_class: None,
            page_reference: None,
            navigation_id: None,
        }
    }
    pub fn with_state_marker(mut self, value: impl AsRef<str>) -> Result<Self, ObservationError> {
        self.state_marker = Some(non_empty(value.as_ref(), ValidationCode::InvalidBody)?);
        Ok(self)
    }
    pub fn with_surface(mut self, value: impl AsRef<str>) -> Result<Self, ObservationError> {
        self.surface = Some(non_empty(value.as_ref(), ValidationCode::InvalidBody)?);
        Ok(self)
    }
    pub fn with_origin_class(mut self, value: impl AsRef<str>) -> Result<Self, ObservationError> {
        self.origin_class = Some(non_empty(value.as_ref(), ValidationCode::InvalidBody)?);
        Ok(self)
    }
    pub fn with_page_reference(mut self, value: LocalReference) -> Self {
        self.page_reference = Some(value);
        self
    }
    pub fn with_navigation_id(mut self, value: impl AsRef<str>) -> Result<Self, ObservationError> {
        self.navigation_id = Some(non_empty(value.as_ref(), ValidationCode::InvalidBody)?);
        Ok(self)
    }
    fn semantic_fields(&self) -> Vec<(String, JsonValue)> {
        let mut f = Vec::new();
        push_string(&mut f, "browser.state_marker", &self.state_marker);
        push_string(&mut f, "browser.surface", &self.surface);
        push_string(&mut f, "browser.origin_class", &self.origin_class);
        if self.page_reference.is_some() {
            f.push(("browser.page_reference".to_owned(), JsonValue::Null));
        }
        push_string(&mut f, "browser.navigation_id", &self.navigation_id);
        f
    }
    pub fn state_marker(&self) -> Option<&str> {
        self.state_marker.as_deref()
    }
    pub fn surface(&self) -> Option<&str> {
        self.surface.as_deref()
    }
    pub fn origin_class(&self) -> Option<&str> {
        self.origin_class.as_deref()
    }
    pub fn page_reference(&self) -> Option<&LocalReference> {
        self.page_reference.as_ref()
    }
    pub fn navigation_id(&self) -> Option<&str> {
        self.navigation_id.as_deref()
    }
}
impl Default for BrowserObservation {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct RuntimeObservation {
    state_marker: Option<String>,
    execution_mode: Option<String>,
    isolation_state: Option<String>,
    workspace_class: Option<String>,
    privilege: Option<String>,
    state_ref: Option<VersionedReference>,
}
impl RuntimeObservation {
    pub fn new() -> Self {
        Self {
            state_marker: None,
            execution_mode: None,
            isolation_state: None,
            workspace_class: None,
            privilege: None,
            state_ref: None,
        }
    }
    pub fn with_state_marker(mut self, value: impl AsRef<str>) -> Result<Self, ObservationError> {
        self.state_marker = Some(non_empty(value.as_ref(), ValidationCode::InvalidBody)?);
        Ok(self)
    }
    pub fn with_execution_mode(mut self, value: impl AsRef<str>) -> Result<Self, ObservationError> {
        self.execution_mode = Some(non_empty(value.as_ref(), ValidationCode::InvalidBody)?);
        Ok(self)
    }
    pub fn with_isolation_state(
        mut self,
        value: impl AsRef<str>,
    ) -> Result<Self, ObservationError> {
        self.isolation_state = Some(non_empty(value.as_ref(), ValidationCode::InvalidBody)?);
        Ok(self)
    }
    pub fn with_workspace_class(
        mut self,
        value: impl AsRef<str>,
    ) -> Result<Self, ObservationError> {
        self.workspace_class = Some(non_empty(value.as_ref(), ValidationCode::InvalidBody)?);
        Ok(self)
    }
    pub fn with_privilege(mut self, value: impl AsRef<str>) -> Result<Self, ObservationError> {
        self.privilege = Some(non_empty(value.as_ref(), ValidationCode::InvalidBody)?);
        Ok(self)
    }
    pub fn with_state_ref(mut self, value: VersionedReference) -> Self {
        self.state_ref = Some(value);
        self
    }
    fn semantic_fields(&self) -> Vec<(String, JsonValue)> {
        let mut f = Vec::new();
        push_string(&mut f, "runtime.state_marker", &self.state_marker);
        push_string(&mut f, "runtime.execution_mode", &self.execution_mode);
        push_string(&mut f, "runtime.isolation_state", &self.isolation_state);
        push_string(&mut f, "runtime.workspace_class", &self.workspace_class);
        push_string(&mut f, "runtime.privilege", &self.privilege);
        if self.state_ref.is_some() {
            f.push(("runtime.state_ref".to_owned(), JsonValue::Null));
        }
        f
    }
    pub fn state_marker(&self) -> Option<&str> {
        self.state_marker.as_deref()
    }
    pub fn execution_mode(&self) -> Option<&str> {
        self.execution_mode.as_deref()
    }
    pub fn isolation_state(&self) -> Option<&str> {
        self.isolation_state.as_deref()
    }
    pub fn workspace_class(&self) -> Option<&str> {
        self.workspace_class.as_deref()
    }
    pub fn privilege(&self) -> Option<&str> {
        self.privilege.as_deref()
    }
    pub fn state_ref(&self) -> Option<&VersionedReference> {
        self.state_ref.as_ref()
    }
}
impl Default for RuntimeObservation {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct SessionObservation {
    lifecycle: Option<super::SessionLifecycle>,
    context_refs: Vec<VersionedReference>,
}
impl SessionObservation {
    pub fn new(lifecycle: super::SessionLifecycle) -> Self {
        Self {
            lifecycle: Some(lifecycle),
            context_refs: Vec::new(),
        }
    }
    pub fn with_context_ref(mut self, value: VersionedReference) -> Self {
        self.context_refs.push(value);
        self
    }
    fn semantic_fields(&self) -> Vec<(String, JsonValue)> {
        let mut fields = vec![(
            "session.lifecycle".to_owned(),
            JsonValue::string(
                self.lifecycle
                    .map_or("opened", super::SessionLifecycle::as_str),
            ),
        )];
        if !self.context_refs.is_empty() {
            fields.push((
                "session.context_refs".to_owned(),
                JsonValue::Array(
                    self.context_refs
                        .iter()
                        .map(|value| JsonValue::string(value.id()))
                        .collect(),
                ),
            ));
        }
        fields
    }
    pub fn lifecycle(&self) -> Option<super::SessionLifecycle> {
        self.lifecycle
    }
    pub fn context_refs(&self) -> &[VersionedReference] {
        &self.context_refs
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct OtherObservation {
    registered_kind: Option<String>,
    registry_version: Option<String>,
    classification: Option<String>,
    summary: Option<String>,
    local_reference: Option<LocalReference>,
}
impl OtherObservation {
    pub fn new(
        kind: impl AsRef<str>,
        classification: impl AsRef<str>,
    ) -> Result<Self, ObservationError> {
        let kind = non_empty(kind.as_ref(), ValidationCode::UnsupportedOther)?;
        let classification = non_empty(classification.as_ref(), ValidationCode::UnsupportedOther)?;
        if !super::other_classification_allowed(&kind, &classification) {
            return Err(ObservationError::new(ValidationCode::UnsupportedOther));
        }
        Ok(Self {
            registered_kind: Some(kind),
            registry_version: Some(OTHER_REGISTRY_VERSION.to_owned()),
            classification: Some(classification),
            summary: None,
            local_reference: None,
        })
    }
    pub fn with_summary(mut self, value: impl AsRef<str>) -> Result<Self, ObservationError> {
        self.summary = Some(non_empty(value.as_ref(), ValidationCode::InvalidBody)?);
        Ok(self)
    }
    pub fn with_local_reference(mut self, value: LocalReference) -> Self {
        self.local_reference = Some(value);
        self
    }
    fn semantic_fields(&self) -> Vec<(String, JsonValue)> {
        let mut fields = Vec::new();
        push_string(&mut fields, "other.registered_kind", &self.registered_kind);
        push_string(
            &mut fields,
            "other.registry_version",
            &self.registry_version,
        );
        push_string(&mut fields, "other.classification", &self.classification);
        push_string(&mut fields, "other.summary", &self.summary);
        if self.local_reference.is_some() {
            fields.push(("other.local_reference".to_owned(), JsonValue::Null));
        }
        fields
    }
    pub fn registered_kind(&self) -> Option<&str> {
        self.registered_kind.as_deref()
    }
    pub fn registry_version(&self) -> Option<&str> {
        self.registry_version.as_deref()
    }
    pub fn classification(&self) -> Option<&str> {
        self.classification.as_deref()
    }
    pub fn summary(&self) -> Option<&str> {
        self.summary.as_deref()
    }
    pub fn local_reference(&self) -> Option<&LocalReference> {
        self.local_reference.as_ref()
    }
}

fn push_string(fields: &mut Vec<(String, JsonValue)>, path: &str, value: &Option<String>) {
    if let Some(value) = value {
        fields.push((path.to_owned(), JsonValue::string(value)));
    }
}
fn push_option(fields: &mut Vec<(String, JsonValue)>, path: &str, value: &Option<JsonValue>) {
    if let Some(value) = value {
        fields.push((path.to_owned(), value.clone()));
    }
}
