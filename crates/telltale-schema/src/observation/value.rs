//! Bounded structured values and text for observations, and the limits they are
//! validated against.

use std::borrow::Cow;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use unicode_normalization::UnicodeNormalization;

use super::{BoundDimension, ObservationError, Sensitivity, ValidationCode};

pub const LOCAL_MAX_ENTRIES: usize = 16;
pub const LOCAL_MAX_KEY_BYTES: usize = 64;
pub const LOCAL_MAX_TOTAL_BYTES: usize = 65_536;
pub const LOCAL_MAX_VALUE_BYTES: usize = 16_384;
pub const LOCAL_MAX_DEPTH: usize = 6;
pub const LOCAL_MAX_STRING_BYTES: usize = 4_096;
pub const LOCAL_MAX_ARRAY_ITEMS: usize = 64;
pub const LOCAL_MAX_OBJECT_MEMBERS: usize = 32;
pub const LOCAL_MAX_SEARCHABLE_BYTES: usize = 1_024;
/// Text of one message. A message has no replaceable parts, so one over its
/// bounds is left out whole, from detection and transcripts alike; the bound is
/// what the session-text redactor reads of one record.
pub const MESSAGE_MAX_TEXT_BYTES: usize = 262_144;
/// Encoded semantic bytes of one message observation.
pub const MESSAGE_MAX_TOTAL_BYTES: usize = MESSAGE_MAX_TEXT_BYTES;
/// Direct text of a tool result: a result that is one string, or all the text
/// of a result's content blocks together ([`JsonValue::content_block_text`]).
/// Other nested result strings and ordinary arguments keep their structured
/// bounds; only argument fields a source declares as authored text
/// ([`ArgumentText`]) get this budget as well.
pub const TOOL_RESULT_MAX_TEXT_BYTES: usize = 65_536;
pub const TOOL_PATCH_MAX_TEXT_BYTES: usize = TOOL_RESULT_MAX_TEXT_BYTES;
/// Encoded semantic bytes of one observation that is no message.
pub const SEMANTIC_MAX_TOTAL_BYTES: usize = 65_536;

#[derive(Debug, Clone, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Integer(i64),
    Unsigned(u64),
    Number(f64),
    String(String),
    Array(Vec<Self>),
    Object(BTreeMap<String, Self>),
}

impl JsonValue {
    /// Encoded semantic value size, borrowing strings/containers without cloning.
    /// Unlike ordinary bound validation, finite floats use canonical JSON spelling.
    pub fn encoded_byte_len(&self) -> Result<usize, ObservationError> {
        match self {
            Self::Integer(number) => Ok(encoded_number_len(number)),
            Self::Unsigned(number) => Ok(encoded_number_len(number)),
            Self::Number(number) => serde_json::Number::from_f64(*number)
                .map(|number| encoded_number_len(&number))
                .ok_or_else(|| ObservationError::new(ValidationCode::NonFiniteNumber)),
            Self::String(text) => Ok(escaped_string_bytes(text)),
            Self::Array(values) => {
                values
                    .iter()
                    .enumerate()
                    .try_fold(2usize, |total, (index, value)| {
                        total
                            .checked_add(value.encoded_byte_len()? + usize::from(index != 0))
                            .ok_or_else(|| ObservationError::bound(BoundDimension::EncodedBytes))
                    })
            }
            Self::Object(values) => {
                values
                    .iter()
                    .enumerate()
                    .try_fold(2usize, |total, (index, (key, value))| {
                        total
                            .checked_add(
                                escaped_string_bytes(key)
                                    + 1
                                    + value.encoded_byte_len()?
                                    + usize::from(index != 0),
                            )
                            .ok_or_else(|| ObservationError::bound(BoundDimension::EncodedBytes))
                    })
            }
            _ => bounded_json_bytes(self, 1),
        }
    }

    /// Convert direct message content; nested values retain ordinary JSON bounds.
    pub fn try_from_source_message_content(
        value: &serde_json::Value,
    ) -> Result<Self, ObservationError> {
        if let serde_json::Value::String(text) = value {
            Self::try_from_source_message_text(text)
        } else {
            Self::try_from_source_value(value)
        }
    }

    pub fn try_from_source_value(value: &serde_json::Value) -> Result<Self, ObservationError> {
        let converted = Self::convert_source_value(value, 1, TextSlot::Structured)?;
        if bounded_json_bytes(&converted, 1)? > LOCAL_MAX_VALUE_BYTES {
            return Err(ObservationError::bound(BoundDimension::EncodedBytes));
        }
        Ok(converted)
    }

    /// The text of a content block in a tool result's list: the `text` of a
    /// text block, or of an embedded resource, or the name of a linked one. Any
    /// other value has none, so image data and a resource's `blob` are never
    /// text.
    pub fn content_block_text(&self) -> Option<&str> {
        let mut value = self;
        for key in block_text_path(block_kind(self))? {
            let Self::Object(members) = value else {
                return None;
            };
            value = members.get(*key)?;
        }
        match value {
            Self::String(text) => Some(text),
            _ => None,
        }
    }

    /// This content block without its [`Self::content_block_text`].
    pub fn without_content_block_text(&self) -> Self {
        fn remove(value: &mut JsonValue, path: &[&str]) {
            if let (JsonValue::Object(members), [key, rest @ ..]) = (value, path) {
                match members.get_mut(*key) {
                    Some(value) if !rest.is_empty() => remove(value, rest),
                    _ => _ = members.remove(*key),
                }
            }
        }
        let mut block = self.clone();
        remove(&mut block, block_text_path(block_kind(self)).unwrap_or(&[]));
        block
    }

    /// [`Self::content_block_text`] of a block as its source reports it.
    pub fn source_content_block_text(block: &serde_json::Value) -> Option<&str> {
        let path = block_text_path(source_block_kind(block))?;
        let mut value = block;
        for key in path {
            value = value.as_object()?.get(*key)?;
        }
        value.as_str()
    }

    /// Preserve direct output text in full, in one string or in the text of a
    /// list's content blocks; other structured results retain ordinary JSON
    /// bounds. Observation construction also checks the encoded aggregate.
    pub fn try_from_source_tool_result(
        value: &serde_json::Value,
    ) -> Result<Self, ObservationError> {
        if let serde_json::Value::String(text) = value {
            Self::try_from_source_tool_text(text)
        } else {
            let converted = Self::convert_source_value(value, 1, TextSlot::Result)?;
            bounded_tool_result_bytes(&converted)?;
            // As for one string, the bound holds for the source text too,
            // which can be longer than the normalized text.
            let blocks = value.as_array().into_iter().flatten();
            if blocks.map(source_block_text_bytes).sum::<usize>() > TOOL_RESULT_MAX_TEXT_BYTES {
                return Err(ObservationError::bound(BoundDimension::EncodedBytes));
            }
            Ok(converted)
        }
    }

    /// The argument fields `text` declares as authored text (patches, commands,
    /// file bodies, prompts, messages) rather than scalar controls get the
    /// direct-text budget. Validate the ordinary skeleton before admitting text.
    pub fn try_from_source_tool_arguments(
        text: &ArgumentText,
        value: &serde_json::Value,
    ) -> Result<Self, ObservationError> {
        let value = &*normalizable(value);
        let authored = match value {
            serde_json::Value::Object(members) => authored_text_fields(
                text,
                members
                    .iter()
                    .map(|(key, item)| (key.as_str(), item.is_string())),
            )?
            .map(|fields| (members, fields)),
            _ => None,
        };
        if let Some((members, fields)) = authored {
            if members.len() > LOCAL_MAX_OBJECT_MEMBERS {
                return Err(ObservationError::bound(BoundDimension::ObjectMembers));
            }
            if members.keys().any(|key| key.len() > LOCAL_MAX_KEY_BYTES) {
                return Err(ObservationError::bound(BoundDimension::KeyBytes));
            }
            // Convert each other member with ordinary depth admission before
            // copying it. Never clone an unchecked source tree into a skeleton.
            let skeleton = members
                .iter()
                .map(|(key, value)| {
                    Ok((
                        key.clone(),
                        if fields.contains(&key.as_str()) {
                            Self::Null
                        } else {
                            Self::convert_source_value(value, 2, TextSlot::Structured)?
                        },
                    ))
                })
                .collect::<Result<Vec<_>, ObservationError>>()?;
            let skeleton = Self::object(skeleton)?;
            if bounded_json_bytes(&skeleton, 1)? > LOCAL_MAX_VALUE_BYTES {
                return Err(ObservationError::bound(BoundDimension::EncodedBytes));
            }
            let Self::Object(mut converted) = skeleton else {
                unreachable!()
            };
            for field in fields {
                let text = members[field].as_str().expect("selected text field");
                converted.insert(nfc(field), Self::try_from_source_tool_text(text)?);
            }
            return Ok(Self::Object(converted));
        }
        if let serde_json::Value::String(whole) = value
            && text.whole
        {
            return Self::try_from_source_tool_text(whole);
        }
        Self::try_from_source_value(value)
    }

    /// [`Self::try_from_source_value`] for a tool field that failed it on a
    /// bound: each over-bound value is replaced by `null` and recorded, never
    /// truncated (see [`BoundedValue`]). Errors that are no bound still fail.
    /// Run it only after the strict conversion failed, so an in-bound value
    /// always takes the strict path.
    pub fn try_from_source_value_bounded(
        target: BoundedTarget,
        value: &serde_json::Value,
    ) -> Result<(Self, Vec<BoundedValue>), ObservationError> {
        let mut bounder = Bounder::new(target);
        let mut converted = bounder.convert(value, 1, &mut String::new(), TextSlot::Structured)?;
        bounder.fit(
            &mut converted,
            LOCAL_MAX_VALUE_BYTES,
            &ArgumentText::new(),
            &[],
            true,
        )?;
        Ok(bounder.finish(converted, value))
    }

    /// [`Self::try_from_source_tool_result`], bounded as
    /// [`Self::try_from_source_value_bounded`] is.
    pub fn try_from_source_tool_result_bounded(
        value: &serde_json::Value,
    ) -> Result<(Self, Vec<BoundedValue>), ObservationError> {
        let mut bounder = Bounder::new(BoundedTarget::Result);
        let serde_json::Value::String(text) = value else {
            bounder.slot = TextSlot::Result;
            let mut converted = bounder.convert(value, 1, &mut String::new(), bounder.slot)?;
            bounder.fit(
                &mut converted,
                LOCAL_MAX_VALUE_BYTES,
                &ArgumentText::new(),
                &[],
                true,
            )?;
            bounder.fit_block_text(&mut converted, value);
            return Ok(bounder.finish(converted, value));
        };
        let converted = bounder.text(text)?;
        Ok(bounder.finish(converted, value))
    }

    /// [`Self::try_from_source_tool_arguments`], bounded as
    /// [`Self::try_from_source_value_bounded`] is. Declared authored text keeps
    /// its own budget; over-long text is replaced, not shortened.
    pub fn try_from_source_tool_arguments_bounded(
        text: &ArgumentText,
        value: &serde_json::Value,
    ) -> Result<(Self, Vec<BoundedValue>), ObservationError> {
        let value = &*normalizable(value);
        let authored = match value {
            serde_json::Value::Object(members) => authored_text_fields(
                text,
                members
                    .iter()
                    .map(|(key, item)| (key.as_str(), item.is_string())),
            )?
            .map(|fields| (members, fields)),
            _ => None,
        };
        let mut bounder = Bounder::new(BoundedTarget::Arguments);
        if let Some((members, fields)) = authored {
            if members.len() > LOCAL_MAX_OBJECT_MEMBERS {
                let root = bounder.replace("", BoundDimension::ObjectMembers, source_bytes(value));
                return Ok(bounder.finish(root, value));
            }
            let mut converted = Vec::with_capacity(members.len());
            let mut dropped = 0usize;
            for (key, item) in members {
                if key.len() > LOCAL_MAX_KEY_BYTES || nfc(key).len() > LOCAL_MAX_KEY_BYTES {
                    dropped = dropped.saturating_add(member_source_bytes(key, item));
                    continue;
                }
                let mut pointer = String::new();
                push_segment(&mut pointer, &nfc(key));
                let item = match item.as_str().filter(|_| fields.contains(&key.as_str())) {
                    Some(source) => match Self::try_from_source_tool_text(source) {
                        Ok(text) => text,
                        Err(error) if error.bound_dimension().is_some() => {
                            bounder.replace(&pointer, BoundDimension::StringBytes, source.len())
                        }
                        Err(error) => return Err(error),
                    },
                    None => bounder.member(item, &mut pointer, TextSlot::Structured)?,
                };
                converted.push((key.clone(), item));
            }
            bounder.dropped("", dropped);
            let mut converted = Self::object(converted)?;
            // The converted keys are normalized.
            let fields = fields.into_iter().map(nfc).collect::<Vec<_>>();
            let fields = fields.iter().map(String::as_str).collect::<Vec<_>>();
            bounder.fit(&mut converted, LOCAL_MAX_VALUE_BYTES, text, &fields, true)?;
            bounder.fit(
                &mut converted,
                SEMANTIC_MAX_TOTAL_BYTES,
                text,
                &fields,
                false,
            )?;
            return Ok(bounder.finish(converted, value));
        }
        if let serde_json::Value::String(whole) = value
            && text.whole
        {
            let converted = bounder.text(whole)?;
            return Ok(bounder.finish(converted, value));
        }
        Self::try_from_source_value_bounded(BoundedTarget::Arguments, value)
    }

    pub fn try_from_source_message_text(text: &str) -> Result<Self, ObservationError> {
        Self::direct_text(text, MESSAGE_MAX_TEXT_BYTES)
    }

    /// Direct text of a tool value.
    fn try_from_source_tool_text(text: &str) -> Result<Self, ObservationError> {
        Self::direct_text(text, TOOL_RESULT_MAX_TEXT_BYTES)
    }

    fn direct_text(text: &str, limit: usize) -> Result<Self, ObservationError> {
        bounded_text_bytes(text, limit)?;
        let text = nfc(text);
        bounded_text_bytes(&text, limit)?;
        Ok(Self::String(text))
    }

    fn convert_source_value(
        value: &serde_json::Value,
        depth: usize,
        slot: TextSlot,
    ) -> Result<Self, ObservationError> {
        if depth > LOCAL_MAX_DEPTH {
            return Err(ObservationError::bound(BoundDimension::Depth));
        }
        match value {
            serde_json::Value::Null => Ok(Self::Null),
            serde_json::Value::Bool(value) => Ok(Self::Bool(*value)),
            serde_json::Value::Number(value) => {
                if let Some(value) = value.as_i64() {
                    Ok(Self::Integer(value))
                } else if let Some(value) = value.as_u64() {
                    Ok(Self::Unsigned(value))
                } else {
                    let value = value
                        .as_f64()
                        .ok_or_else(|| ObservationError::new(ValidationCode::NonFiniteNumber))?;
                    Self::number(value)
                }
            }
            serde_json::Value::String(value) => {
                if value.len() > slot.string_limit() {
                    return Err(ObservationError::bound(BoundDimension::StringBytes));
                }
                Ok(Self::string(value))
            }
            serde_json::Value::Array(values) => {
                if values.len() > LOCAL_MAX_ARRAY_ITEMS {
                    return Err(ObservationError::bound(BoundDimension::ArrayItems));
                }
                values
                    .iter()
                    .map(|value| {
                        let slot = slot.item(source_block_kind(value));
                        Self::convert_source_value(value, depth + 1, slot)
                    })
                    .collect::<Result<Vec<_>, _>>()
                    .map(Self::Array)
            }
            serde_json::Value::Object(values) => {
                if values.len() > LOCAL_MAX_OBJECT_MEMBERS {
                    return Err(ObservationError::bound(BoundDimension::ObjectMembers));
                }
                if values.keys().any(|key| key.len() > LOCAL_MAX_KEY_BYTES) {
                    return Err(ObservationError::bound(BoundDimension::KeyBytes));
                }
                values
                    .iter()
                    .map(|(key, value)| {
                        let slot = slot.member(key);
                        let value = Self::convert_source_value(value, depth + 1, slot)?;
                        Ok((key.clone(), value))
                    })
                    .collect::<Result<Vec<_>, ObservationError>>()
                    .and_then(Self::object)
            }
        }
    }

    pub fn number(value: f64) -> Result<Self, ObservationError> {
        if value.is_finite() {
            Ok(Self::Number(value))
        } else {
            Err(ObservationError::new(ValidationCode::NonFiniteNumber))
        }
    }

    pub fn string(value: impl AsRef<str>) -> Self {
        Self::String(nfc(value.as_ref()))
    }

    pub fn array(values: Vec<Self>) -> Self {
        Self::Array(values)
    }

    pub fn object(
        values: impl IntoIterator<Item = (String, Self)>,
    ) -> Result<Self, ObservationError> {
        let mut object = BTreeMap::new();
        for (key, value) in values {
            let key = nfc(&key);
            if object.insert(key, value).is_some() {
                return Err(ObservationError::new(ValidationCode::DuplicateObjectKey));
            }
        }
        Ok(Self::Object(object))
    }

    pub fn canonicalize(self) -> Result<Self, ObservationError> {
        match self {
            Self::Null | Self::Bool(_) | Self::Integer(_) | Self::Unsigned(_) => Ok(self),
            Self::Number(value) if value.is_finite() => Ok(Self::Number(value)),
            Self::Number(_) => Err(ObservationError::new(ValidationCode::NonFiniteNumber)),
            Self::String(value) => Ok(Self::String(nfc(&value))),
            Self::Array(values) => values
                .into_iter()
                .map(Self::canonicalize)
                .collect::<Result<Vec<_>, _>>()
                .map(Self::Array),
            Self::Object(values) => {
                let mut object = BTreeMap::new();
                for (key, value) in values {
                    let key = nfc(&key);
                    if object.contains_key(&key) {
                        return Err(ObservationError::new(ValidationCode::DuplicateObjectKey));
                    }
                    object.insert(key, value.canonicalize()?);
                }
                Ok(Self::Object(object))
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalReference {
    handle: String,
    retention_class: String,
}

impl LocalReference {
    pub fn new(
        handle: impl AsRef<str>,
        retention_class: impl AsRef<str>,
    ) -> Result<Self, ObservationError> {
        let handle = opaque_text(handle.as_ref(), ValidationCode::InvalidReference)?;
        let retention_class =
            non_empty(retention_class.as_ref(), ValidationCode::InvalidReference)?;
        if matches!(
            retention_class.as_str(),
            "external" | "exportable" | "telemetry"
        ) {
            return Err(ObservationError::new(ValidationCode::ExportableReference));
        }
        Ok(Self {
            handle,
            retention_class,
        })
    }

    pub fn handle(&self) -> &str {
        &self.handle
    }

    pub fn retention_class(&self) -> &str {
        &self.retention_class
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct SemanticFacet {
    value: JsonValue,
}

impl SemanticFacet {
    pub fn new(value: JsonValue) -> Self {
        Self { value }
    }

    pub(crate) fn canonicalize(self) -> Result<Self, ObservationError> {
        Ok(Self {
            value: self.value.canonicalize()?,
        })
    }

    pub fn value(&self) -> &JsonValue {
        &self.value
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct LocalValue {
    value: JsonValue,
    searchable: Option<String>,
    provenance: super::FactProvenance,
    sensitivity: Sensitivity,
    raw_ref: Option<LocalReference>,
    keyed_fingerprint: Option<super::KeyedFingerprint>,
}

impl LocalValue {
    pub fn new(
        value: JsonValue,
        searchable: Option<impl AsRef<str>>,
        provenance: super::FactProvenance,
        sensitivity: Sensitivity,
    ) -> Result<Self, ObservationError> {
        if sensitivity == Sensitivity::Prohibited {
            return Err(ObservationError::new(ValidationCode::ProhibitedSensitivity));
        }
        let value = value.canonicalize()?;
        let searchable = searchable.map(|text| nfc(text.as_ref()));
        if searchable
            .as_ref()
            .is_some_and(|text| text.len() > LOCAL_MAX_SEARCHABLE_BYTES)
        {
            return Err(ObservationError::new(ValidationCode::UnboundedValue));
        }
        let local = Self {
            value,
            searchable,
            provenance,
            sensitivity,
            raw_ref: None,
            keyed_fingerprint: None,
        };
        local.validate_bounds()?;
        Ok(local)
    }

    pub fn with_raw_ref(mut self, raw_ref: LocalReference) -> Result<Self, ObservationError> {
        if self.sensitivity == Sensitivity::Normal {
            return Err(ObservationError::new(ValidationCode::ReferenceSensitivity));
        }
        self.raw_ref = Some(raw_ref);
        Ok(self)
    }

    pub fn with_keyed_fingerprint(
        mut self,
        fingerprint: super::KeyedFingerprint,
    ) -> Result<Self, ObservationError> {
        if self.sensitivity == Sensitivity::Normal {
            return Err(ObservationError::new(
                ValidationCode::FingerprintSensitivity,
            ));
        }
        self.keyed_fingerprint = Some(fingerprint);
        Ok(self)
    }

    pub fn value(&self) -> &JsonValue {
        &self.value
    }

    pub fn searchable(&self) -> Option<&str> {
        self.searchable.as_deref()
    }

    pub fn provenance(&self) -> super::FactProvenance {
        self.provenance
    }

    pub fn sensitivity(&self) -> Sensitivity {
        self.sensitivity
    }

    pub fn raw_ref(&self) -> Option<&LocalReference> {
        self.raw_ref.as_ref()
    }

    pub fn keyed_fingerprint(&self) -> Option<&super::KeyedFingerprint> {
        self.keyed_fingerprint.as_ref()
    }

    pub(crate) fn validate_bounds(&self) -> Result<usize, ObservationError> {
        let bytes = bounded_json_bytes(&self.value, 1)?;
        if bytes > LOCAL_MAX_VALUE_BYTES {
            return Err(ObservationError::new(ValidationCode::UnboundedValue));
        }
        if self
            .searchable
            .as_ref()
            .is_some_and(|text| text.len() > LOCAL_MAX_SEARCHABLE_BYTES)
        {
            return Err(ObservationError::new(ValidationCode::UnboundedValue));
        }
        if self.raw_ref.is_some() && self.sensitivity == Sensitivity::Normal {
            return Err(ObservationError::new(ValidationCode::ReferenceSensitivity));
        }
        if self.sensitivity == Sensitivity::Normal && self.keyed_fingerprint.is_some() {
            return Err(ObservationError::new(
                ValidationCode::FingerprintSensitivity,
            ));
        }
        Ok(bytes + self.searchable.as_ref().map_or(0, String::len))
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct LocalEvidence {
    structured_values: BTreeMap<String, LocalValue>,
    raw_ref: Option<LocalReference>,
}

impl LocalEvidence {
    pub fn new() -> Self {
        Self {
            structured_values: BTreeMap::new(),
            raw_ref: None,
        }
    }

    pub fn insert(
        mut self,
        key: impl AsRef<str>,
        value: LocalValue,
    ) -> Result<Self, ObservationError> {
        let key = nfc(key.as_ref());
        validate_local_key(&key)?;
        if self.structured_values.len() >= LOCAL_MAX_ENTRIES
            && !self.structured_values.contains_key(&key)
        {
            return Err(ObservationError::new(ValidationCode::UnboundedValue));
        }
        self.structured_values.insert(key, value);
        self.validate_bounds()?;
        Ok(self)
    }

    pub fn with_raw_ref(mut self, raw_ref: LocalReference) -> Self {
        self.raw_ref = Some(raw_ref);
        self
    }

    pub fn structured_values(&self) -> &BTreeMap<String, LocalValue> {
        &self.structured_values
    }

    pub fn raw_ref(&self) -> Option<&LocalReference> {
        self.raw_ref.as_ref()
    }

    pub(crate) fn validate_bounds(&self) -> Result<(), ObservationError> {
        if self.structured_values.len() > LOCAL_MAX_ENTRIES {
            return Err(ObservationError::new(ValidationCode::UnboundedValue));
        }
        let mut total = 0usize;
        for (key, value) in &self.structured_values {
            if key.len() > LOCAL_MAX_KEY_BYTES {
                return Err(ObservationError::new(ValidationCode::UnboundedValue));
            }
            validate_local_key(key)?;
            total = total
                .checked_add(value.validate_bounds()?)
                .ok_or_else(|| ObservationError::new(ValidationCode::UnboundedValue))?;
        }
        if total > LOCAL_MAX_TOTAL_BYTES {
            return Err(ObservationError::new(ValidationCode::UnboundedValue));
        }
        Ok(())
    }
}

impl Default for LocalEvidence {
    fn default() -> Self {
        Self::new()
    }
}

pub(crate) fn nfc(value: &str) -> String {
    // ASCII text is in NFC already: no ASCII character decomposes, composes
    // with another, or has a combining class to reorder by.
    if value.is_ascii() {
        return value.to_owned();
    }
    value.nfc().collect()
}

/// The text of an encoded object, written so that [`nfc`] changes what it
/// encodes and never its encoding: a combining mark after an escape sequence
/// would join the last letter of that, so it becomes an escape sequence itself.
/// Every other text is unchanged.
pub(crate) fn normalizable_arguments(text: &str) -> Cow<'_, str> {
    let encodes_object = || {
        text.trim_start().starts_with('{')
            && serde_json::from_str::<serde::de::IgnoredAny>(text).is_ok()
    };
    if unicode_normalization::is_nfc(text) || !text.contains('\\') || !encodes_object() {
        return Cow::Borrowed(text);
    }
    let mut written = String::with_capacity(text.len());
    let mut characters = text.chars();
    let mut after_escape = false;
    while let Some(character) = characters.next() {
        if character == '\\' {
            written.push(character);
            let kind = characters.next();
            let digits = if kind == Some('u') { 4 } else { 0 };
            written.extend(kind.into_iter().chain(characters.by_ref().take(digits)));
            after_escape = true;
        } else if after_escape
            && unicode_normalization::char::canonical_combining_class(character) != 0
        {
            for unit in character.encode_utf16(&mut [0; 2]) {
                written.push_str(&format!("\\u{unit:04x}"));
            }
        } else {
            written.push(character);
            after_escape = false;
        }
    }
    Cow::Owned(written)
}

/// [`normalizable_arguments`] of a call's arguments that are one string.
fn normalizable(value: &serde_json::Value) -> Cow<'_, serde_json::Value> {
    if let serde_json::Value::String(text) = value
        && let Cow::Owned(text) = normalizable_arguments(text)
    {
        return Cow::Owned(serde_json::Value::String(text));
    }
    Cow::Borrowed(value)
}

pub(crate) fn non_empty(value: &str, code: ValidationCode) -> Result<String, ObservationError> {
    let value = nfc(value);
    if value.is_empty() || value.contains('\n') || value.contains('\r') {
        return Err(ObservationError::new(code));
    }
    Ok(value)
}

pub(crate) fn opaque_text(value: &str, code: ValidationCode) -> Result<String, ObservationError> {
    let value = non_empty(value, code)?;
    if value.contains('/') || value.contains('\\') || value.contains("..") {
        return Err(ObservationError::new(ValidationCode::PathDerivedId));
    }
    Ok(value)
}

pub(crate) fn validate_local_key(key: &str) -> Result<(), ObservationError> {
    let registered = matches!(
        key,
        "tool.arguments"
            | "tool.result"
            | "tool.definition"
            | "tool.raw_result"
            | "message.content"
            | "message.content_parts"
            | "message.raw_content"
            | "inference.request"
            | "inference.response"
            | "inference.raw_response"
            | "tool_definition.definition"
            | "tool_definition.schema"
            | "mcp.instruction"
            | "mcp.inventory"
            | "browser.page"
            | "browser.navigation"
    );
    if key.len() > LOCAL_MAX_KEY_BYTES || !registered {
        return Err(ObservationError::new(ValidationCode::InvalidLocalKey));
    }
    Ok(())
}

/// Where a value being converted or measured may hold direct text instead of
/// structured strings. Conversion, bounded conversion and validation all ask
/// here, so they agree on which strings get which bound.
#[derive(Clone, Copy)]
enum TextSlot {
    /// Nowhere: every string is structured.
    Structured,
    /// In the content blocks of this value, a tool result, when it is a list.
    Result,
    /// At this path below the value; the value itself when it is empty.
    At(&'static [&'static str]),
}

impl TextSlot {
    fn item(self, kind: Option<&str>) -> Self {
        match self {
            Self::Result => block_text_path(kind).map_or(Self::Structured, Self::At),
            _ => Self::Structured,
        }
    }
    fn member(self, key: &str) -> Self {
        match self {
            Self::At([first, rest @ ..]) if *first == key => Self::At(rest),
            _ => Self::Structured,
        }
    }
    fn string_limit(self) -> usize {
        match self {
            Self::At([]) => TOOL_RESULT_MAX_TEXT_BYTES,
            _ => LOCAL_MAX_STRING_BYTES,
        }
    }
}

fn source_block_text_bytes(block: &serde_json::Value) -> usize {
    JsonValue::source_content_block_text(block).map_or(0, str::len)
}

/// Where a content block of this `type` holds its text.
fn block_text_path(kind: Option<&str>) -> Option<&'static [&'static str]> {
    match kind? {
        "text" | "input_text" | "output_text" => Some(&["text"]),
        "resource" => Some(&["resource", "text"]),
        "resource_link" => Some(&["name"]),
        _ => None,
    }
}

/// The pointer to a converted text block's text in its list, and the text.
fn block_text_place(blocks: &mut [JsonValue], index: usize) -> Option<(String, &mut JsonValue)> {
    let mut pointer = format!("/{index}");
    let mut text = blocks.get_mut(index)?;
    for key in block_text_path(block_kind(text))? {
        push_segment(&mut pointer, key);
        let JsonValue::Object(members) = text else {
            return None;
        };
        text = members.get_mut(*key)?;
    }
    Some((pointer, text))
}

/// Replace the text of a converted result's block.
pub(super) fn withhold_block_text(blocks: &mut [JsonValue], index: usize) -> Option<BoundedValue> {
    let (pointer, text) = block_text_place(blocks, index)?;
    let JsonValue::String(withheld) = std::mem::replace(text, JsonValue::Null) else {
        return None;
    };
    Some(BoundedValue::new(
        BoundedTarget::Result,
        &pointer,
        BoundDimension::EncodedBytes,
        withheld.len(),
    ))
}

fn block_kind(block: &JsonValue) -> Option<&str> {
    match block {
        JsonValue::Object(members) => match members.get("type") {
            Some(JsonValue::String(kind)) => Some(kind),
            _ => None,
        },
        _ => None,
    }
}

fn source_block_kind(block: &serde_json::Value) -> Option<&str> {
    block.get("type").and_then(serde_json::Value::as_str)
}

pub(crate) fn bounded_json_bytes(
    value: &JsonValue,
    depth: usize,
) -> Result<usize, ObservationError> {
    skeleton_bytes(value, depth, TextSlot::Structured, &mut 0)
}

/// Checks a tool result against its bounds: one string is direct text, the
/// text of a list's content blocks shares that budget, and what is left keeps
/// the structured bounds.
pub(crate) fn bounded_tool_result_bytes(value: &JsonValue) -> Result<usize, ObservationError> {
    if let JsonValue::String(text) = value {
        return bounded_tool_text_bytes(text);
    }
    let mut text = 0;
    let bytes = skeleton_bytes(value, 1, TextSlot::Result, &mut text)?;
    if bytes > LOCAL_MAX_VALUE_BYTES || text > TOOL_RESULT_MAX_TEXT_BYTES {
        return Err(ObservationError::bound(BoundDimension::EncodedBytes));
    }
    Ok(bytes.saturating_add(text))
}

/// The encoded size of a value within the structured bounds, counting direct
/// text in `slot` as `null` and adding its own length to `text`.
fn skeleton_bytes(
    value: &JsonValue,
    depth: usize,
    slot: TextSlot,
    text: &mut usize,
) -> Result<usize, ObservationError> {
    if depth > LOCAL_MAX_DEPTH {
        return Err(ObservationError::bound(BoundDimension::Depth));
    }
    match value {
        JsonValue::Null => Ok(4),
        JsonValue::Bool(true) => Ok(4),
        JsonValue::Bool(false) => Ok(5),
        JsonValue::Integer(number) => Ok(number.to_string().len()),
        JsonValue::Unsigned(number) => Ok(number.to_string().len()),
        JsonValue::Number(number) if number.is_finite() => Ok(number.to_string().len()),
        JsonValue::Number(_) => Err(ObservationError::new(ValidationCode::NonFiniteNumber)),
        JsonValue::String(string) => {
            if string.len() > slot.string_limit() {
                return Err(ObservationError::bound(BoundDimension::StringBytes));
            }
            if matches!(slot, TextSlot::At([])) {
                *text = text.saturating_add(string.len());
                return Ok(4);
            }
            Ok(escaped_string_bytes(string))
        }
        JsonValue::Array(items) => {
            if items.len() > LOCAL_MAX_ARRAY_ITEMS {
                return Err(ObservationError::bound(BoundDimension::ArrayItems));
            }
            let mut total = 2usize;
            for (index, item) in items.iter().enumerate() {
                let bytes = skeleton_bytes(item, depth + 1, slot.item(block_kind(item)), text)?;
                total = total
                    .checked_add(bytes + usize::from(index != 0))
                    .ok_or_else(|| ObservationError::bound(BoundDimension::EncodedBytes))?;
            }
            Ok(total)
        }
        JsonValue::Object(members) => {
            if members.len() > LOCAL_MAX_OBJECT_MEMBERS {
                return Err(ObservationError::bound(BoundDimension::ObjectMembers));
            }
            let mut total = 2usize;
            for (index, (key, item)) in members.iter().enumerate() {
                if key.len() > LOCAL_MAX_KEY_BYTES {
                    return Err(ObservationError::bound(BoundDimension::KeyBytes));
                }
                let item_bytes = skeleton_bytes(item, depth + 1, slot.member(key), text)?;
                total = total
                    .checked_add(
                        escaped_string_bytes(key) + 1 + item_bytes + usize::from(index != 0),
                    )
                    .ok_or_else(|| ObservationError::bound(BoundDimension::EncodedBytes))?;
            }
            Ok(total)
        }
    }
}

pub(crate) fn bounded_message_text_bytes(text: &str) -> Result<usize, ObservationError> {
    bounded_text_bytes(text, MESSAGE_MAX_TEXT_BYTES)
}

pub(crate) fn bounded_tool_text_bytes(text: &str) -> Result<usize, ObservationError> {
    bounded_text_bytes(text, TOOL_RESULT_MAX_TEXT_BYTES)
}

fn bounded_text_bytes(text: &str, limit: usize) -> Result<usize, ObservationError> {
    if text.len() > limit {
        return Err(ObservationError::bound(BoundDimension::StringBytes));
    }
    Ok(escaped_string_bytes(text))
}

pub(crate) fn bounded_tool_arguments_bytes(
    declared: &ArgumentText,
    value: &JsonValue,
) -> Result<usize, ObservationError> {
    let authored = match value {
        JsonValue::Object(members) => authored_text_fields(
            declared,
            members
                .iter()
                .map(|(key, item)| (key.as_str(), matches!(item, JsonValue::String(_)))),
        )?
        .map(|fields| (members, fields)),
        _ => None,
    };
    if let Some((members, fields)) = authored {
        if members.len() > LOCAL_MAX_OBJECT_MEMBERS {
            return Err(ObservationError::bound(BoundDimension::ObjectMembers));
        }
        // Count a borrowed skeleton, with each text field replaced by null.
        // Builder validation must not clone an unchecked nested value first.
        let mut bytes = 2usize;
        let mut text_bytes = 0usize;
        for (index, (key, item)) in members.iter().enumerate() {
            let (skeleton, text) =
                argument_member_bytes(key, item, fields.contains(&key.as_str()))?;
            text_bytes = text_bytes
                .checked_add(text)
                .ok_or_else(|| ObservationError::bound(BoundDimension::EncodedBytes))?;
            bytes = bytes
                .checked_add(skeleton + usize::from(index != 0))
                .ok_or_else(|| ObservationError::bound(BoundDimension::EncodedBytes))?;
        }
        if bytes > LOCAL_MAX_VALUE_BYTES {
            return Err(ObservationError::bound(BoundDimension::EncodedBytes));
        }
        return (bytes - 4 * fields.len())
            .checked_add(text_bytes)
            .ok_or_else(|| ObservationError::bound(BoundDimension::EncodedBytes));
    }
    if let JsonValue::String(text) = value
        && declared.whole
    {
        return bounded_tool_text_bytes(text);
    }
    let bytes = bounded_json_bytes(value, 1)?;
    if bytes > LOCAL_MAX_VALUE_BYTES {
        return Err(ObservationError::bound(BoundDimension::EncodedBytes));
    }
    Ok(bytes)
}

/// The encoded bytes of one member of a call's arguments: without its value
/// where that is authored text, and those of the text.
fn argument_member_bytes(
    key: &str,
    value: &JsonValue,
    is_text_key: bool,
) -> Result<(usize, usize), ObservationError> {
    if key.len() > LOCAL_MAX_KEY_BYTES {
        return Err(ObservationError::bound(BoundDimension::KeyBytes));
    }
    let (value, text) = match value {
        JsonValue::String(text) if is_text_key => (4, bounded_tool_text_bytes(text)?),
        _ => (bounded_json_bytes(value, 2)?, 0),
    };
    Ok((escaped_string_bytes(key) + 1 + value, text))
}

/// Argument keys that hold a call's command, in the order adapters read them.
const COMMAND_KEYS: [&str; 2] = ["command", "cmd"];

/// The place of `key` among the keys that name a command, those adapters read
/// first; `None` for every other key.
fn command_key_place(key: &str) -> Option<usize> {
    super::argument_keys::is_command_argument_key(key).then(|| {
        COMMAND_KEYS
            .iter()
            .position(|known| *known == key)
            .unwrap_or(COMMAND_KEYS.len())
    })
}

/// The command a tool's arguments carry as authored text: its declared
/// `command` or `cmd` member, or, when the whole arguments may be one authored
/// string, either member of the object the string encodes (an argv array joined
/// by spaces, as adapters join it). A string that encodes none is the command
/// itself where one of the members is declared. An encoded
/// object is decoded only past the structured string bound, where the command
/// needs the direct-text budget; the text is already bounded. A string equal to
/// `facet`, the command an adapter reported, is that command, even when it has
/// the form of an encoded object.
pub(crate) fn authored_command<'a>(
    declared: &ArgumentText,
    arguments: &'a JsonValue,
    facet: &JsonValue,
) -> Option<Cow<'a, str>> {
    let is_declared = |key: &&&str| declared.is_text_key(key);
    match arguments {
        JsonValue::String(text) if declared.whole => {
            if arguments != facet
                && text.len() > LOCAL_MAX_STRING_BYTES
                && text.trim_start().starts_with('{')
                && let Ok(members) =
                    serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(text)
            {
                // Compared with a facet, which holds normalized text.
                let commands = COMMAND_KEYS
                    .iter()
                    .filter_map(|key| match members.get(*key)? {
                        serde_json::Value::String(command) => Some(nfc(command)),
                        serde_json::Value::Array(argv) => Some(nfc(&argv
                            .iter()
                            .filter_map(serde_json::Value::as_str)
                            .collect::<Vec<_>>()
                            .join(" "))),
                        _ => None,
                    });
                return reported_or_first(commands.map(Cow::Owned), facet);
            }
            COMMAND_KEYS
                .iter()
                .any(|key| is_declared(&key))
                .then_some(Cow::Borrowed(text.as_str()))
        }
        JsonValue::Object(members) => {
            let commands = COMMAND_KEYS
                .iter()
                .filter(is_declared)
                .filter_map(|key| match members.get(*key) {
                    Some(JsonValue::String(text)) => Some(Cow::Borrowed(text.as_str())),
                    _ => None,
                });
            reported_or_first(commands, facet)
        }
        _ => None,
    }
}

/// An argv as one line of POSIX shell: safe words unchanged, the empty word as
/// `''`, and any other word single-quoted with each embedded quote written as
/// `'\''`. `None` for a value that is no argv.
#[doc(hidden)]
pub fn shell_quoted_argv(argv: &JsonValue) -> Option<String> {
    let JsonValue::Array(words) = argv else {
        return None;
    };
    let quoted = |word: &JsonValue| match word {
        JsonValue::String(word) if word.is_empty() => Some("''".to_owned()),
        JsonValue::String(word)
            if word
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_@%+=:,./-".contains(&byte)) =>
        {
            Some(word.clone())
        }
        JsonValue::String(word) => Some(format!("'{}'", word.replace('\'', r"'\''"))),
        _ => None,
    };
    let words = words.iter().map(quoted).collect::<Option<Vec<_>>>()?;
    (!words.is_empty()).then(|| words.join(" "))
}

/// Whether `command` is the argv of a tool's arguments, shell-quoted: the
/// arguments themselves or their `command` member. Quoting can make it several
/// times as long as the argv, whose own bounds already hold.
pub(crate) fn is_quoted_argv(arguments: &JsonValue, command: &str) -> bool {
    let argv = match arguments {
        JsonValue::Object(members) => members.get("command"),
        arguments => Some(arguments),
    };
    argv.and_then(shell_quoted_argv)
        .is_some_and(|quoted| nfc(&quoted) == command)
}

/// Whether `text` is the JSON text of a tool's arguments, but for members a
/// bounded conversion replaced, which it lacks: their text again, within the
/// bounds they already hold.
pub(crate) fn is_arguments_text(tool: &super::ToolObservation, text: &str) -> bool {
    let Some(JsonValue::Object(held)) = tool.arguments_or_operands() else {
        return false;
    };
    let declared = tool.argument_text().lenient();
    let Some(JsonValue::Object(read)) = serde_json::from_str(text)
        .ok()
        .and_then(|value| JsonValue::try_from_source_tool_arguments(&declared, &value).ok())
    else {
        return false;
    };
    read.iter().all(|(key, value)| held.get(key) == Some(value))
        && held
            .keys()
            .all(|key| read.contains_key(key) || tool.bounded_member(BoundedTarget::Arguments, key))
}

/// Of a call's `commands`, the one the adapter reported as `facet`, or else the
/// first.
fn reported_or_first<'a>(
    commands: impl Iterator<Item = Cow<'a, str>>,
    facet: &JsonValue,
) -> Option<Cow<'a, str>> {
    let mut first = None;
    for command in commands {
        if matches!(facet, JsonValue::String(reported) if command.as_ref() == reported) {
            return Some(command);
        }
        first.get_or_insert(command);
    }
    first
}

/// What a source's own tool table declares about the text in one call's
/// arguments: the keys whose string values are authored text (commands, file
/// bodies, patches, prompts, messages) and get the direct-text budget instead
/// of the structured string bound; whether the whole argument may be one
/// authored string; and which declared keys make the arguments invalid when
/// they hold anything but a string. Tool names and keys are harness data
/// and come from the source adapter, never from this crate. Like the declared
/// operation, the declaration is no semantic field: it changes which bound a
/// value is checked against, never the value.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ArgumentText {
    keys: Vec<String>,
    whole: bool,
    strict: Vec<String>,
    operands: Vec<String>,
    own: Vec<String>,
    every_key: bool,
    less_text: bool,
}

impl ArgumentText {
    /// No authored text: every argument keeps the structured bounds.
    pub fn new() -> Self {
        Self::default()
    }
    /// An argument key whose string value is authored text. Repeats add nothing.
    pub fn with_key(mut self, key: impl Into<String>) -> Self {
        let key = key.into();
        if !key.is_empty() && !self.keys.contains(&key) {
            self.keys.push(key);
        }
        self
    }
    /// Every key whose value is a string holds authored text: for a tool no
    /// table declares, whose keys say nothing of what they hold.
    pub fn with_every_key(mut self) -> Self {
        self.every_key = true;
        self
    }
    /// Whether [`Self::with_every_key`] was declared.
    pub fn every_key(&self) -> bool {
        self.every_key
    }
    /// The source had no room for text under every key of such a tool.
    #[doc(hidden)]
    pub fn with_less_text(mut self) -> Self {
        self.less_text = true;
        self
    }
    /// Whether [`Self::with_less_text`] was declared.
    #[doc(hidden)]
    pub fn less_text(&self) -> bool {
        self.less_text
    }
    /// Whether a string under `key` is authored text.
    fn is_text_key(&self, key: &str) -> bool {
        self.every_key || self.keys.iter().any(|declared| declared == key)
    }
    /// The whole argument may be one authored string. An object argument keeps
    /// the declared keys.
    pub fn with_whole(mut self) -> Self {
        self.whole = true;
        self
    }
    /// Every key declared so far is invalid with a value that is not a string.
    pub fn with_strict(mut self) -> Self {
        self.strict.clone_from(&self.keys);
        self
    }
    /// [`Self::with_key`], and only this key is invalid with a value that is
    /// not a string.
    pub fn with_strict_key(self, key: impl Into<String>) -> Self {
        let key = key.into();
        let mut declared = self.with_key(key.clone());
        if !key.is_empty() && !declared.strict.contains(&key) {
            declared.strict.push(key);
        }
        declared
    }
    /// An argument key that names what the call acts on, such as a path or a
    /// URL. It keeps the structured bounds; when a call's values have to be
    /// replaced for the observation to fit, this one goes last.
    pub fn with_operand_key(mut self, key: impl Into<String>) -> Self {
        let key = key.into();
        if !key.is_empty() && !self.operands.contains(&key) {
            self.operands.push(key);
        }
        self
    }
    pub fn keys(&self) -> &[String] {
        &self.keys
    }
    pub fn whole(&self) -> bool {
        self.whole
    }
    /// Whether any declared key is strict.
    pub fn strict(&self) -> bool {
        !self.strict.is_empty()
    }
    /// The declared keys that must hold a string.
    pub fn strict_keys(&self) -> &[String] {
        &self.strict
    }
    /// An argument key the source's own tool table names: what this tool acts on
    /// (its command, path, URL or patch) or the text it takes. Of a call whose
    /// values do not all fit, those under such keys are kept before every other,
    /// text before a value that is none, and then the key declared first.
    pub fn with_own_operand_key(mut self, key: impl Into<String>) -> Self {
        let key = key.into();
        if !key.is_empty() && !self.own.contains(&key) {
            self.own.push(key);
        }
        self
    }
    /// What a value under `key` is worth when a call's values do not all fit.
    fn worth(&self, key: &str, is_text: bool) -> Worth {
        use super::argument_keys::{
            is_file_argument_key, is_path_argument_key, is_url_argument_key,
        };
        let holds = |keys: &[String]| keys.iter().any(|declared| declared == key);
        let (tier, place) = if let Some(place) = self.own.iter().position(|own| own == key) {
            let tier = if is_text { Tier::Own } else { Tier::OwnOther };
            return (tier, Reverse(place));
        } else if let Some(place) = command_key_place(key) {
            (Tier::Command, place)
        } else if holds(&self.operands)
            || is_file_argument_key(key)
            || is_path_argument_key(key)
            || is_url_argument_key(key)
        {
            (Tier::Operand, 0)
        } else if holds(&self.keys) || self.every_key && is_text {
            (Tier::Text, 0)
        } else {
            return PLAIN;
        };
        (if is_text { tier } else { Tier::Other }, Reverse(place))
    }
    /// The keys that name what the call acts on.
    pub fn operand_keys(&self) -> &[String] {
        &self.operands
    }
    /// The declaration without strictness, for arguments in which a bounded
    /// conversion may have replaced a declared text field by `null`.
    pub(crate) fn lenient(&self) -> Self {
        Self {
            strict: Vec::new(),
            ..self.clone()
        }
    }
}

/// The members of a call's arguments that say what it does, as an object, for
/// a call whose arguments are replaced whole: those of its `keys` that name a
/// command, a path, a URL or authored text, the most valuable first
/// ([`ArgumentText::worth`]). `is_text` tells whether a key holds a string, and
/// `member` gives its value where it is held whole. Each is kept while they fit
/// `room` and the bounds of arguments together.
fn operands<'a>(
    declared: &ArgumentText,
    keys: impl Iterator<Item = &'a str>,
    is_text: impl Fn(&str) -> bool,
    member: impl Fn(&str) -> Option<JsonValue>,
    room: usize,
) -> Option<Box<JsonValue>> {
    let mut named: Vec<(Reverse<Worth>, &str)> = keys
        .map(|key| (Reverse(declared.worth(key, is_text(key))), key))
        .filter(|(worth, _)| worth.0 != PLAIN)
        .collect();
    named.sort_unstable();
    let declared = declared.lenient();
    let mut kept = BTreeMap::new();
    // What the members kept so far take, so that none is measured again.
    let (mut skeleton, mut text) = (2usize, 0usize);
    for (_, key) in named {
        if kept.len() == LOCAL_MAX_OBJECT_MEMBERS {
            break;
        }
        let Some(value) = member(key).filter(|value| !matches!(value, JsonValue::Null)) else {
            continue;
        };
        let key = nfc(key);
        let is_text = declared.is_text_key(&key);
        let Ok((own_skeleton, own_text)) = argument_member_bytes(&key, &value, is_text) else {
            continue;
        };
        let own_skeleton = own_skeleton + usize::from(!kept.is_empty());
        let bounded = skeleton.saturating_add(own_skeleton);
        let texts = text.saturating_add(own_text);
        let fits = bounded <= LOCAL_MAX_VALUE_BYTES && bounded.saturating_add(texts) <= room;
        if fits && !kept.contains_key(&key) {
            kept.insert(key, value);
            (skeleton, text) = (bounded, texts);
        }
    }
    (!kept.is_empty()).then(|| Box::new(JsonValue::Object(kept)))
}

/// [`operands`] of arguments as the harness sent them: an object, or the text of
/// an encoded one, whose members are decoded one by one so that no other member
/// decides whether an operand is read.
pub(crate) fn operands_of(
    declared: &ArgumentText,
    source: &serde_json::Value,
    room: usize,
) -> Option<Box<JsonValue>> {
    let convert = |key: &str, value: serde_json::Value| {
        let member = serde_json::Value::Object([(key.to_owned(), value)].into_iter().collect());
        match JsonValue::try_from_source_tool_arguments(declared, &member) {
            Ok(JsonValue::Object(members)) => members.into_values().next(),
            _ => None,
        }
    };
    match source {
        serde_json::Value::Object(members) => operands(
            declared,
            members.keys().map(String::as_str),
            |key| members.get(key).is_some_and(serde_json::Value::is_string),
            |key| convert(key, members.get(key)?.clone()),
            room,
        ),
        serde_json::Value::String(text) if text.trim_start().starts_with('{') => {
            let members: BTreeMap<String, Box<serde_json::value::RawValue>> =
                serde_json::from_str(text).ok()?;
            operands(
                declared,
                members.keys().map(String::as_str),
                |key| {
                    members
                        .get(key)
                        .is_some_and(|value| value.get().starts_with('"'))
                },
                |key| convert(key, serde_json::from_str(members.get(key)?.get()).ok()?),
                room,
            )
        }
        _ => None,
    }
}

/// [`operands`] of converted arguments that are about to be replaced whole. A
/// member that holds one of the recorded `entries` was not seen whole.
fn operands_left(
    declared: &ArgumentText,
    arguments: &JsonValue,
    entries: &[BoundedValue],
    room: usize,
) -> Option<Box<JsonValue>> {
    match arguments {
        JsonValue::Object(members) => operands(
            declared,
            members.keys().map(String::as_str),
            |key| matches!(members.get(key), Some(JsonValue::String(_))),
            |key| {
                let mut pointer = String::new();
                push_segment(&mut pointer, key);
                let whole = !entries.iter().any(|entry| {
                    entry.target == BoundedTarget::Arguments && within(&entry.pointer, &pointer)
                });
                members.get(key).filter(|_| whole).cloned()
            },
            room,
        ),
        JsonValue::String(text) => {
            operands_of(declared, &serde_json::Value::String(text.clone()), room)
        }
        _ => None,
    }
}

/// The declared authored-text fields present as strings in these arguments,
/// or `None` when none apply; `members` says which hold one. A non-string
/// field keeps ordinary conversion
/// unless the key is strict.
fn authored_text_fields<'a>(
    declared: &ArgumentText,
    members: impl Iterator<Item = (&'a str, bool)>,
) -> Result<Option<Vec<&'a str>>, ObservationError> {
    let mut present = Vec::new();
    for (key, is_text) in members {
        if is_text && declared.is_text_key(key) {
            present.push(key);
        } else if !is_text && declared.strict.iter().any(|strict| strict == key) {
            return Err(ObservationError::new(ValidationCode::InvalidBody));
        }
    }
    Ok((!present.is_empty()).then_some(present))
}

/// Most values one tool observation records as replaced. A conversion that
/// would need more in one top-level member replaces that member instead, and
/// one that would need more in all replaces the whole field.
pub const TOOL_MAX_BOUNDED_VALUES: usize = 16;

/// What a call's values get when they have to fit an observation whose room is
/// not known: the aggregate less an allowance for the tool name, facets and
/// the replacement list itself.
pub(crate) const BOUNDED_AGGREGATE_BYTES: usize = SEMANTIC_MAX_TOTAL_BYTES - 16_384;

/// The tool field a [`BoundedValue`] was replaced in, or the derived
/// searchable text it omitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BoundedTarget {
    /// `tool.arguments`.
    Arguments,
    /// `tool.result`.
    Result,
    /// `tool.searchable_arguments`, omitted whole while the arguments are kept.
    SearchableArguments,
    /// `tool.searchable_result`, omitted whole while the result is kept.
    SearchableResult,
}

impl BoundedTarget {
    /// The target's snake_case name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Arguments => "arguments",
            Self::Result => "result",
            Self::SearchableArguments => "searchable_arguments",
            Self::SearchableResult => "searchable_result",
        }
    }

    /// Whether this target is a derived searchable text rather than a tool
    /// value: its entry records the text omitted, and no value is replaced.
    pub fn is_searchable_text(self) -> bool {
        matches!(self, Self::SearchableArguments | Self::SearchableResult)
    }
}

/// One over-bound value a bounded tool conversion replaced by `null`, or one
/// derived searchable text over its bound that was omitted while the tool
/// values were kept. The side list on [`super::ToolObservation`] is the only
/// marker: a `null` or an object of this shape in source data is ordinary
/// data, and only the bounded converters create an entry. It holds
/// coordinates and sizes, never content: the pointer (RFC 6901, over keys
/// already admitted) names where the replaced value sat, or the object an
/// over-long key was dropped from; an omitted searchable text has the empty
/// pointer.
#[derive(Clone, PartialEq, Eq)]
pub struct BoundedValue {
    target: BoundedTarget,
    pointer: String,
    dimension: BoundDimension,
    bytes: u64,
}

impl BoundedValue {
    pub(super) fn new(
        target: BoundedTarget,
        pointer: &str,
        dimension: BoundDimension,
        bytes: usize,
    ) -> Self {
        Self {
            target,
            pointer: pointer.to_owned(),
            dimension,
            bytes: u64::try_from(bytes).unwrap_or(u64::MAX),
        }
    }
    pub fn target(&self) -> BoundedTarget {
        self.target
    }
    pub fn pointer(&self) -> &str {
        &self.pointer
    }
    pub fn dimension(&self) -> BoundDimension {
        self.dimension
    }
    /// The size of what was replaced. A conversion records the source size:
    /// a string's bytes, otherwise the encoded length of the replaced value
    /// or the dropped members. A value replaced after conversion, to fit the
    /// observation or to keep the cap, records its encoded length as
    /// converted.
    pub fn bytes(&self) -> u64 {
        self.bytes
    }
    pub(crate) fn to_json(&self) -> JsonValue {
        JsonValue::Object(BTreeMap::from([
            // Spelled as source conversion spells the number.
            (
                "bytes".to_owned(),
                i64::try_from(self.bytes)
                    .map(JsonValue::Integer)
                    .unwrap_or(JsonValue::Unsigned(self.bytes)),
            ),
            (
                "dimension".to_owned(),
                JsonValue::String(self.dimension.as_str().to_owned()),
            ),
            (
                "pointer".to_owned(),
                JsonValue::String(self.pointer.clone()),
            ),
            (
                "target".to_owned(),
                JsonValue::String(self.target.as_str().to_owned()),
            ),
        ]))
    }
}

/// Keys in a pointer are source content, so diagnostics show only its depth.
impl std::fmt::Debug for BoundedValue {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("BoundedValue")
            .field("target", &self.target)
            .field("segments", &self.pointer.matches('/').count())
            .field("dimension", &self.dimension)
            .field("bytes", &self.bytes)
            .finish()
    }
}

/// What a tool value is worth when a call's values do not all fit, least first.
/// A call must not be able to hide what it does behind what else it carries: the
/// operand its source's own table names is worth most, then the other keys that
/// name a command, a path or a URL, then its other authored text. A value that
/// is no text never takes the place of one that is, except under the source's
/// own key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Tier {
    Plain,
    /// A key named below, with a value that is no text.
    Other,
    Text,
    Operand,
    Command,
    OwnOther,
    Own,
}

/// A [`Tier`], and in it the value's place: the first is worth most.
type Worth = (Tier, Reverse<usize>);

const PLAIN: Worth = (Tier::Plain, Reverse(0));

/// The value to replace by `null` next, of the candidates' (worth, encoded
/// bytes), to save `over` bytes: the largest (the first of equals) of the
/// least valuable that hold enough together. A value is given up only when all
/// those worth less do not hold enough.
fn next_to_replace(candidates: &[(Worth, usize)], over: usize) -> Option<usize> {
    let worths = candidates
        .iter()
        .map(|(worth, _)| *worth)
        .collect::<BTreeSet<_>>();
    let last = worths.last().copied()?;
    worths.into_iter().find_map(|highest| {
        let among = || {
            candidates
                .iter()
                .enumerate()
                .filter(move |(_, (worth, _))| *worth <= highest)
        };
        let saved = among().fold(0usize, |saved, (_, (_, bytes))| {
            saved.saturating_add(bytes.saturating_sub("null".len()))
        });
        if saved < over && highest != last {
            return None;
        }
        among()
            .rev()
            .max_by_key(|(_, (_, bytes))| *bytes)
            .map(|(index, _)| index)
    })
}

/// Collects the replacements of one bounded conversion.
struct Bounder {
    target: BoundedTarget,
    /// Where the value holds direct text, which [`Self::fit`] does not count.
    slot: TextSlot,
    entries: Vec<BoundedValue>,
    /// How many entries were recorded before the top-level member that is being
    /// converted.
    before_member: usize,
}

impl Bounder {
    fn new(target: BoundedTarget) -> Self {
        Self {
            target,
            slot: TextSlot::Structured,
            entries: Vec::new(),
            before_member: 0,
        }
    }

    /// Whether the member being converted has more entries than the cap. A member
    /// whose name equals an earlier one can have taken over the entries of that.
    fn member_over_cap(&self) -> bool {
        self.entries.len().saturating_sub(self.before_member) > TOOL_MAX_BOUNDED_VALUES
    }

    /// [`Self::convert`] of the member or item `value` of the whole field. Past the
    /// cap it is replaced, so that it costs no other member its value.
    fn member(
        &mut self,
        value: &serde_json::Value,
        pointer: &mut String,
        slot: TextSlot,
    ) -> Result<JsonValue, ObservationError> {
        self.before_member = self.entries.len();
        let converted = self.convert(value, 2, pointer, slot)?;
        if !self.member_over_cap() {
            return Ok(converted);
        }
        let dimension = self.entries[self.before_member].dimension;
        Ok(self.replace(pointer, dimension, source_bytes(value)))
    }

    /// `value`, at `pointer`, of a container at `depth`.
    fn child(
        &mut self,
        value: &serde_json::Value,
        depth: usize,
        pointer: &mut String,
        slot: TextSlot,
    ) -> Result<JsonValue, ObservationError> {
        if depth == 1 {
            self.member(value, pointer, slot)
        } else {
            self.convert(value, depth + 1, pointer, slot)
        }
    }

    /// Replace the value at `pointer`; this covers anything recorded beneath it.
    fn replace(&mut self, pointer: &str, dimension: BoundDimension, bytes: usize) -> JsonValue {
        self.entries
            .retain(|entry| !within(&entry.pointer, pointer));
        self.entries
            .push(BoundedValue::new(self.target, pointer, dimension, bytes));
        JsonValue::Null
    }

    /// Record members with over-long keys dropped from the object at `pointer`.
    fn dropped(&mut self, pointer: &str, bytes: usize) {
        if bytes > 0 {
            self.entries.push(BoundedValue::new(
                self.target,
                pointer,
                BoundDimension::KeyBytes,
                bytes,
            ));
        }
    }

    /// The names of the members of `value` that say nothing about the call, and
    /// the bytes that dropping them saves. No member of a result does.
    fn plain_members(&self, value: &JsonValue, declared: &ArgumentText) -> (Vec<String>, usize) {
        let mut names = Vec::new();
        let mut bytes = 0usize;
        if let JsonValue::Object(members) = value {
            for (key, item) in members {
                let text = matches!(item, JsonValue::String(_));
                if self.target == BoundedTarget::Arguments && declared.worth(key, text) != PLAIN {
                    continue;
                }
                // A member is its name, a colon, its value and a comma.
                let item = item.encoded_byte_len().unwrap_or(0);
                bytes = bytes.saturating_add(escaped_string_bytes(key) + 2 + item);
                names.push(key.clone());
            }
        }
        (names, bytes)
    }

    /// Drop the members `names` and record that, with what was recorded of them.
    fn drop_members(&mut self, value: &mut JsonValue, names: &[String]) {
        let JsonValue::Object(members) = value else {
            return;
        };
        let mut dropped = 0usize;
        for name in names {
            let mut pointer = String::new();
            push_segment(&mut pointer, name);
            if let Some(item) = members.remove(name) {
                dropped = dropped
                    .saturating_add(escaped_string_bytes(name))
                    .saturating_add(item.encoded_byte_len().unwrap_or(0));
            }
            self.entries.retain(|entry| {
                let covered = within(&entry.pointer, &pointer);
                if covered {
                    dropped = dropped.saturating_add(usize::try_from(entry.bytes).unwrap_or(0));
                }
                !covered
            });
        }
        // The names dropped before for their length are of the same object.
        self.entries.retain(|entry| {
            let earlier = entry.pointer.is_empty() && entry.dimension == BoundDimension::KeyBytes;
            if earlier {
                dropped = dropped.saturating_add(usize::try_from(entry.bytes).unwrap_or(0));
            }
            !earlier
        });
        self.dropped("", dropped);
    }

    /// A whole field that is direct text: kept whole or replaced whole.
    fn text(&mut self, text: &str) -> Result<JsonValue, ObservationError> {
        match JsonValue::try_from_source_tool_text(text) {
            Ok(JsonValue::String(converted))
                if escaped_string_bytes(&converted) <= SEMANTIC_MAX_TOTAL_BYTES =>
            {
                Ok(JsonValue::String(converted))
            }
            Ok(_) => Ok(self.replace("", BoundDimension::EncodedBytes, escaped_string_bytes(text))),
            Err(error) if error.bound_dimension().is_some() => {
                Ok(self.replace("", BoundDimension::StringBytes, text.len()))
            }
            Err(error) => Err(error),
        }
    }

    /// Ordinary conversion, except that a value over a structural bound is
    /// replaced: an over-long string, an over-full array or object, or a
    /// container at the deepest level whose children would exceed the depth.
    fn convert(
        &mut self,
        value: &serde_json::Value,
        depth: usize,
        pointer: &mut String,
        slot: TextSlot,
    ) -> Result<JsonValue, ObservationError> {
        // Each entry is of another value here. Past the cap the member is
        // replaced, so nothing more of it is converted or recorded.
        if self.member_over_cap() {
            return Ok(JsonValue::Null);
        }
        match value {
            // The bound holds for the normalized text, which can be longer
            // than the source.
            serde_json::Value::String(text) => {
                let normalized = nfc(text);
                let limit = slot.string_limit();
                if text.len() > limit || normalized.len() > limit {
                    return Ok(self.replace(pointer, BoundDimension::StringBytes, text.len()));
                }
                Ok(JsonValue::String(normalized))
            }
            serde_json::Value::Array(items) => {
                if items.len() > LOCAL_MAX_ARRAY_ITEMS {
                    return Ok(self.replace(
                        pointer,
                        BoundDimension::ArrayItems,
                        source_bytes(value),
                    ));
                }
                if depth >= LOCAL_MAX_DEPTH && !items.is_empty() {
                    return Ok(self.replace(pointer, BoundDimension::Depth, source_bytes(value)));
                }
                let mut converted = Vec::with_capacity(items.len());
                for (index, item) in items.iter().enumerate() {
                    let length = pointer.len();
                    push_segment(pointer, &index.to_string());
                    let slot = slot.item(source_block_kind(item));
                    converted.push(self.child(item, depth, pointer, slot)?);
                    pointer.truncate(length);
                }
                Ok(JsonValue::Array(converted))
            }
            serde_json::Value::Object(members) => {
                if members.len() > LOCAL_MAX_OBJECT_MEMBERS {
                    return Ok(self.replace(
                        pointer,
                        BoundDimension::ObjectMembers,
                        source_bytes(value),
                    ));
                }
                if depth >= LOCAL_MAX_DEPTH && !members.is_empty() {
                    return Ok(self.replace(pointer, BoundDimension::Depth, source_bytes(value)));
                }
                let mut converted = Vec::with_capacity(members.len());
                let mut dropped = 0usize;
                for (source_key, item) in members {
                    let key = nfc(source_key);
                    if source_key.len() > LOCAL_MAX_KEY_BYTES || key.len() > LOCAL_MAX_KEY_BYTES {
                        dropped = dropped.saturating_add(member_source_bytes(source_key, item));
                        continue;
                    }
                    let length = pointer.len();
                    push_segment(pointer, &key);
                    let item = self.child(item, depth, pointer, slot.member(&key))?;
                    pointer.truncate(length);
                    converted.push((key, item));
                }
                self.dropped(pointer, dropped);
                JsonValue::object(converted)
            }
            _ => JsonValue::convert_source_value(value, depth, slot),
        }
    }

    /// Replace the largest text of a result's content blocks (ties in order)
    /// until all of it fits the direct text budget. Each text is kept whole or
    /// replaced whole.
    fn fit_block_text(&mut self, result: &mut JsonValue, source: &serde_json::Value) {
        let (JsonValue::Array(blocks), Some(source)) = (result, source.as_array()) else {
            return;
        };
        loop {
            let (mut total, mut source_total) = (0usize, 0usize);
            let mut largest = None::<(usize, usize)>;
            for (index, (block, source)) in blocks.iter().zip(source).enumerate() {
                let Some(text) = block.content_block_text() else {
                    continue;
                };
                let source = source_block_text_bytes(source);
                total = total.saturating_add(text.len());
                source_total = source_total.saturating_add(source);
                let bytes = text.len().max(source);
                if largest.is_none_or(|(most, _)| bytes > most) {
                    largest = Some((bytes, index));
                }
            }
            if total.max(source_total) <= TOOL_RESULT_MAX_TEXT_BYTES {
                return;
            }
            let (bytes, index) = largest.expect("text over its budget");
            let (pointer, text) = block_text_place(blocks, index).expect("a text block");
            *text = self.replace(&pointer, BoundDimension::EncodedBytes, bytes);
        }
    }

    /// Replace top-level members until the value fits `budget`, in the order of
    /// [`next_to_replace`] (ties in pointer order); with nothing left to
    /// replace, the whole value. Before a member that says what the call does
    /// is replaced, those that do not are dropped with their names, if that
    /// makes the room. The skeleton pass counts declared text as
    /// `null` and never replaces it; a result's block text is always counted so
    /// (see [`Self::fit_block_text`]).
    fn fit(
        &mut self,
        value: &mut JsonValue,
        budget: usize,
        declared: &ArgumentText,
        authored: &[&str],
        skeleton: bool,
    ) -> Result<(), ObservationError> {
        loop {
            let size = match value {
                JsonValue::Object(members) => {
                    let mut size = 2usize;
                    for (index, (key, item)) in members.iter().enumerate() {
                        size = size.saturating_add(
                            escaped_string_bytes(key)
                                + 1
                                + item_bytes(key, item, authored, skeleton)?
                                + usize::from(index != 0),
                        );
                    }
                    size
                }
                _ => skeleton_bytes(value, 1, self.slot, &mut 0)?,
            };
            if size <= budget {
                return Ok(());
            }
            let mut candidates = Vec::new();
            let mut segments = Vec::new();
            let mut consider = |worth: Worth, bytes: usize, segment: String| {
                candidates.push((worth, bytes));
                segments.push(segment);
            };
            match value {
                JsonValue::Object(members) => {
                    for (key, item) in members.iter() {
                        let text = matches!(item, JsonValue::String(_))
                            && authored.contains(&key.as_str());
                        if !matches!(item, JsonValue::Null) && !(skeleton && text) {
                            let bytes = item_bytes(key, item, authored, skeleton)?;
                            // The keys of a result say nothing about the call.
                            let worth = if self.target == BoundedTarget::Arguments {
                                declared.worth(key, matches!(item, JsonValue::String(_)))
                            } else {
                                PLAIN
                            };
                            consider(worth, bytes, key.clone());
                        }
                    }
                }
                JsonValue::Array(items) => {
                    for (index, item) in items.iter().enumerate() {
                        if !matches!(item, JsonValue::Null) {
                            let slot = self.slot.item(block_kind(item));
                            let bytes = skeleton_bytes(item, 2, slot, &mut 0)?;
                            consider(PLAIN, bytes, index.to_string());
                        }
                    }
                }
                _ => {}
            }
            let Some(next) = next_to_replace(&candidates, size - budget) else {
                *value = self.replace("", BoundDimension::EncodedBytes, size);
                return Ok(());
            };
            if candidates[next].0 != PLAIN {
                let (names, bytes) = self.plain_members(value, declared);
                if bytes >= size - budget {
                    self.drop_members(value, &names);
                    continue;
                }
            }
            let (bytes, segment) = (candidates[next].1, segments.swap_remove(next));
            let mut pointer = String::new();
            push_segment(&mut pointer, &segment);
            let placeholder = self.replace(&pointer, BoundDimension::EncodedBytes, bytes);
            match value {
                JsonValue::Object(members) => {
                    members.insert(segment, placeholder);
                }
                JsonValue::Array(items) => {
                    let index: usize = segment.parse().expect("array index segment");
                    items[index] = placeholder;
                }
                _ => unreachable!("only containers have members"),
            }
        }
    }

    /// The sorted, unique list; more than the cap replaces the whole field.
    fn finish(
        mut self,
        value: JsonValue,
        source: &serde_json::Value,
    ) -> (JsonValue, Vec<BoundedValue>) {
        self.entries
            .sort_by(|left, right| left.pointer.cmp(&right.pointer));
        self.entries
            .dedup_by(|left, right| left.pointer == right.pointer);
        if self.entries.len() > TOOL_MAX_BOUNDED_VALUES {
            let dimension = self.entries[0].dimension;
            return (
                JsonValue::Null,
                vec![BoundedValue::new(
                    self.target,
                    "",
                    dimension,
                    source_bytes(source),
                )],
            );
        }
        (value, self.entries)
    }
}

/// Fit a call's converted arguments and result together into `room` bytes:
/// replace top-level values of either field (a member, an item, or a field
/// that is no container) by `null`, in the order of [`next_to_replace`] (ties:
/// the arguments), until both fit, recording each replacement with the entries
/// the fields already carry. Arguments replaced whole leave their operands in
/// `kept`, which count toward the room. Without `room`, each field is replaced
/// whole instead and nothing is kept. The entries then keep the cap ([`cap_tool_values`]).
pub(crate) fn fit_tool_values(
    arguments: &mut Option<JsonValue>,
    result: &mut Option<JsonValue>,
    entries: &mut Vec<BoundedValue>,
    declared: &ArgumentText,
    kept: &mut Option<Box<JsonValue>>,
    room: Option<usize>,
) -> Result<(), ObservationError> {
    let Some(room) = room else {
        *kept = None;
        for (target, field) in [
            (BoundedTarget::Arguments, &mut *arguments),
            (BoundedTarget::Result, &mut *result),
        ] {
            // A `null` field holds nothing to replace, and one replaced
            // whole already has its entry.
            let Some(value) = field
                .as_mut()
                .filter(|value| !matches!(value, JsonValue::Null))
            else {
                continue;
            };
            let bytes = value.encoded_byte_len()?;
            entries.retain(|entry| entry.target != target);
            entries.push(BoundedValue::new(
                target,
                "",
                BoundDimension::EncodedBytes,
                bytes,
            ));
            *value = JsonValue::Null;
        }
        sort_entries(entries);
        return Ok(());
    };
    let fields = [
        (BoundedTarget::Arguments, arguments),
        (BoundedTarget::Result, result),
    ];
    let mut bounders = fields.each_ref().map(|(target, _)| Bounder {
        target: *target,
        slot: TextSlot::Structured,
        entries: entries
            .iter()
            .filter(|entry| entry.target == *target)
            .cloned()
            .collect(),
        before_member: 0,
    });
    loop {
        let held = match kept.as_ref() {
            Some(kept) => kept.encoded_byte_len()?,
            None => 0,
        };
        let mut size = held;
        let mut candidates = Vec::new();
        let mut places = Vec::new();
        for (index, (target, field)) in fields.iter().enumerate() {
            let Some(value) = field.as_ref() else {
                continue;
            };
            size = size.saturating_add(value.encoded_byte_len()?);
            let arguments = *target == BoundedTarget::Arguments;
            let mut consider = |worth: Worth, bytes: usize, segment: Option<String>| {
                candidates.push((worth, bytes));
                places.push((index, segment));
            };
            match value {
                JsonValue::Null => {}
                JsonValue::Object(members) => {
                    for (key, item) in members {
                        if !matches!(item, JsonValue::Null) {
                            let worth = if arguments {
                                declared.worth(key, matches!(item, JsonValue::String(_)))
                            } else {
                                PLAIN
                            };
                            consider(worth, item.encoded_byte_len()?, Some(key.clone()));
                        }
                    }
                }
                JsonValue::Array(items) => {
                    for (position, item) in items.iter().enumerate() {
                        if !matches!(item, JsonValue::Null) {
                            let bytes = item.encoded_byte_len()?;
                            consider(PLAIN, bytes, Some(position.to_string()));
                        }
                    }
                }
                other => {
                    let worth = if arguments && declared.whole {
                        (Tier::Text, Reverse(0))
                    } else {
                        PLAIN
                    };
                    consider(worth, other.encoded_byte_len()?, None);
                }
            }
        }
        if size <= room {
            break;
        }
        let Some(next) = next_to_replace(&candidates, size - room) else {
            // Only the operands are left to give up.
            *kept = kept.take().and_then(|kept| {
                operands_left(declared, &kept, &[], room - (size - held).min(room))
            });
            break;
        };
        if candidates[next].0 != PLAIN {
            let plain: Vec<_> = fields
                .iter()
                .zip(&bounders)
                .map(|((_, field), bounder)| {
                    field.as_ref().map_or_else(Default::default, |field| {
                        bounder.plain_members(field, declared)
                    })
                })
                .collect();
            // The names of a result are dropped only where those of the
            // arguments are not enough.
            let needed = (1..=plain.len()).find(|count| {
                let bytes = plain[..*count].iter().map(|(_, bytes)| bytes);
                bytes.sum::<usize>() >= size - room
            });
            if let Some(count) = needed {
                for (index, (names, _)) in plain[..count].iter().enumerate() {
                    if let Some(field) = fields[index].1.as_mut() {
                        bounders[index].drop_members(field, names);
                    }
                }
                continue;
            }
        }
        let (bytes, (index, segment)) = (candidates[next].1, places.swap_remove(next));
        let bounder = &mut bounders[index];
        let field = fields[index].1.as_mut().expect("a candidate's field");
        let Some(segment) = segment else {
            if bounder.target == BoundedTarget::Arguments {
                *kept = operands_left(declared, field, &[], room);
            }
            *field = bounder.replace("", BoundDimension::EncodedBytes, bytes);
            continue;
        };
        let mut pointer = String::new();
        push_segment(&mut pointer, &segment);
        let placeholder = bounder.replace(&pointer, BoundDimension::EncodedBytes, bytes);
        match field {
            JsonValue::Object(members) => {
                members.insert(segment, placeholder);
            }
            JsonValue::Array(items) => {
                let position: usize = segment.parse().expect("array index segment");
                items[position] = placeholder;
            }
            _ => unreachable!("only containers have members"),
        }
    }
    // An omitted searchable text's entry is no tool value's; it stays.
    entries.retain(|entry| entry.target.is_searchable_text());
    for bounder in bounders {
        entries.extend(bounder.entries);
    }
    let [(_, arguments), (_, result)] = fields;
    cap_tool_values(arguments, result, entries, declared, kept);
    Ok(())
}

/// Keep one observation's entries within [`TOOL_MAX_BOUNDED_VALUES`] where
/// the two fields' entries meet: while there are more, the field with more
/// entries (ties: the arguments) is replaced whole and recorded by one entry
/// for its root. Arguments replaced here leave their operands in `kept`.
/// Entries within the cap are only sorted.
pub(crate) fn cap_tool_values(
    arguments: &mut Option<JsonValue>,
    result: &mut Option<JsonValue>,
    entries: &mut Vec<BoundedValue>,
    declared: &ArgumentText,
    kept: &mut Option<Box<JsonValue>>,
) {
    sort_entries(entries);
    while entries.len() > TOOL_MAX_BOUNDED_VALUES {
        let count = |target| {
            entries
                .iter()
                .filter(|entry| entry.target == target)
                .count()
        };
        let (target, field) = if count(BoundedTarget::Result) > count(BoundedTarget::Arguments) {
            (BoundedTarget::Result, &mut *result)
        } else {
            (BoundedTarget::Arguments, &mut *arguments)
        };
        let dimension = entries
            .iter()
            .find(|entry| entry.target == target)
            .expect("the field with more entries has one")
            .dimension;
        let bytes = field
            .as_ref()
            .and_then(|value| value.encoded_byte_len().ok())
            .unwrap_or(0);
        if let Some(value) = field.as_mut() {
            if target == BoundedTarget::Arguments && !matches!(value, JsonValue::Null) {
                *kept = operands_left(declared, value, entries, SEMANTIC_MAX_TOTAL_BYTES);
            }
            *value = JsonValue::Null;
        }
        entries.retain(|entry| entry.target != target);
        entries.push(BoundedValue::new(target, "", dimension, bytes));
        sort_entries(entries);
    }
}

fn sort_entries(entries: &mut Vec<BoundedValue>) {
    entries
        .sort_by(|left, right| (left.target, &left.pointer).cmp(&(right.target, &right.pointer)));
    entries.dedup_by(|left, right| left.target == right.target && left.pointer == right.pointer);
}

fn item_bytes(
    key: &str,
    item: &JsonValue,
    authored: &[&str],
    skeleton: bool,
) -> Result<usize, ObservationError> {
    match item {
        JsonValue::String(text) if authored.contains(&key) => Ok(if skeleton {
            4
        } else {
            escaped_string_bytes(text)
        }),
        _ => bounded_json_bytes(item, 2),
    }
}

/// Whether `pointer` is `ancestor` or lies beneath it.
fn within(pointer: &str, ancestor: &str) -> bool {
    pointer
        .strip_prefix(ancestor)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

pub(crate) fn push_segment(pointer: &mut String, segment: &str) {
    pointer.push('/');
    for character in segment.chars() {
        match character {
            '~' => pointer.push_str("~0"),
            '/' => pointer.push_str("~1"),
            character => pointer.push(character),
        }
    }
}

fn pointer_segments(pointer: &str) -> Option<Vec<String>> {
    if pointer.is_empty() {
        return Some(Vec::new());
    }
    pointer
        .strip_prefix('/')?
        .split('/')
        .map(|escaped| {
            let mut segment = String::new();
            let mut characters = escaped.chars();
            while let Some(character) = characters.next() {
                match character {
                    '~' => match characters.next()? {
                        '0' => segment.push('~'),
                        '1' => segment.push('/'),
                        _ => return None,
                    },
                    character => segment.push(character),
                }
            }
            Some(segment)
        })
        .collect()
}

/// The source encoded length of a value, counted without allocating it.
fn source_bytes(value: &serde_json::Value) -> usize {
    struct Count(usize);
    impl std::io::Write for Count {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 = self.0.saturating_add(bytes.len());
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut count = Count(0);
    let _ = serde_json::to_writer(&mut count, value);
    count.0
}

fn member_source_bytes(key: &str, value: &serde_json::Value) -> usize {
    escaped_string_bytes(key)
        .saturating_add(1)
        .saturating_add(source_bytes(value))
}

/// Each entry names a replacement that is really there: a sorted, unique,
/// capped list whose pointers resolve to `null`, or to the object an
/// over-long key was dropped from. An omitted searchable text's entry has the
/// empty pointer and a string bound, and its field (`searchable`, arguments
/// then result) is absent.
pub(crate) fn validate_bounded_values(
    values: &[BoundedValue],
    arguments: Option<&JsonValue>,
    result: Option<&JsonValue>,
    searchable: [bool; 2],
) -> Result<(), ObservationError> {
    let invalid = || ObservationError::new(ValidationCode::InvalidBody);
    if values.len() > TOOL_MAX_BOUNDED_VALUES
        || values
            .windows(2)
            .any(|pair| (pair[0].target, &pair[0].pointer) >= (pair[1].target, &pair[1].pointer))
    {
        return Err(invalid());
    }
    for value in values {
        let root = match value.target {
            BoundedTarget::Arguments => arguments,
            BoundedTarget::Result => result,
            target => {
                let kept = searchable[usize::from(target == BoundedTarget::SearchableResult)];
                if kept
                    || !value.pointer.is_empty()
                    || !matches!(
                        value.dimension,
                        BoundDimension::StringBytes | BoundDimension::EncodedBytes
                    )
                {
                    return Err(invalid());
                }
                continue;
            }
        };
        let mut node = root.ok_or_else(invalid)?;
        let segments = pointer_segments(&value.pointer).ok_or_else(invalid)?;
        if segments.len() >= LOCAL_MAX_DEPTH {
            return Err(invalid());
        }
        for segment in &segments {
            if segment.len() > LOCAL_MAX_KEY_BYTES {
                return Err(invalid());
            }
            node = match node {
                JsonValue::Object(members) => members.get(segment.as_str()),
                JsonValue::Array(items) => segment
                    .parse::<usize>()
                    .ok()
                    .filter(|index| index.to_string() == *segment)
                    .and_then(|index| items.get(index)),
                _ => None,
            }
            .ok_or_else(invalid)?;
        }
        match (node, value.dimension) {
            (JsonValue::Null, _) | (JsonValue::Object(_), BoundDimension::KeyBytes) => {}
            _ => return Err(invalid()),
        }
    }
    Ok(())
}

/// The bytes of `value` as an encoded JSON string, quotes included. Escapes
/// only stand for single bytes: the short ones add one, `\u00xx` adds five.
pub(crate) fn escaped_string_bytes(value: &str) -> usize {
    let count = |is: fn(u8) -> bool| value.bytes().filter(|byte| is(*byte)).count();
    let escaped = count(|byte| byte < 0x20 || byte == b'"' || byte == b'\\');
    let long = count(|byte| byte < 0x20 && !matches!(byte, 0x08..=0x0a | 0x0c | 0x0d));
    2 + value.len() + escaped + 4 * long
}

fn encoded_number_len(number: &impl std::fmt::Display) -> usize {
    use std::fmt::Write;
    struct Count(usize);
    impl std::fmt::Write for Count {
        fn write_str(&mut self, text: &str) -> std::fmt::Result {
            self.0 += text.len();
            Ok(())
        }
    }
    let mut count = Count(0);
    write!(&mut count, "{number}").expect("counting cannot fail");
    count.0
}
