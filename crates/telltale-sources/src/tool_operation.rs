//! Declared tool operations: what a source's own tool table says a call does.
//!
//! Each source module keeps one table of the built-in tools of its harness: a
//! tool name, its kind in the shared vocabulary (decision O7) and where the
//! operands sit in the arguments. Tool names and argument keys therefore live
//! with the source that knows them. This module holds only the neutral reading
//! those tables share: top-level argument members, argv arrays and the
//! `*** Begin Patch` patch format.
//!
//! A declaration adds operands to what detection reads from the arguments by
//! shape, and a row may also say how a named argument is read: as content the
//! call authors, or as replaced text. Only the keys a row names get a role.
//! A patch key, and the argument text of a patch tool whose call carries no
//! object, are authored content only when the text is a patch (`is_patch`);
//! otherwise the key keeps its structural reading, so a command in a patch
//! key is still a command. A tool missing from a table is left undeclared, and
//! so is a call whose arguments hold no operand. A name an MCP server gives
//! its tools is never declared, unless the harness serves that tool itself and
//! its own table says so ([`ToolSpec::own_server`]).
//!
//! A row also declares which argument keys hold authored text (commands, file
//! bodies, patches, prompts, messages) and so keep the direct-text budget
//! instead of the structured string bound when the call is converted
//! ([`argument_text`]). A supported client's keys for a tool name hold wherever
//! that exact name is read: a hook journal reports some tools under another
//! harness's spelling. An experimental client's hold for that client only. That
//! no other key of a tool holds such text is for the client's own table alone to
//! say. All this changes the bound only; detection reads a key as content only
//! through `authored()`.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::Arc;

use telltale_schema::clients::ClientId;
use telltale_schema::observation::{
    ArgumentText, BoundDimension, BoundedTarget, BoundedValue, CanonicalFieldCategory,
    CanonicalObservationV2, JsonValue, LOCAL_MAX_STRING_BYTES, ObservationBody, ObservationError,
    ObservationStage, SEMANTIC_MAX_TOTAL_BYTES, ToolKind, ToolObservation, ToolOperation,
};

use crate::acquisition::{CanonicalError, Retention, ToolTableCounts};
use crate::sources::{
    antigravity, claude, claude_cowork, codex, copilot, cursor, openclaw, opencode, pi, qwen,
};

/// One built-in tool of one harness.
#[derive(Clone, Copy)]
pub(crate) struct ToolSpec {
    name: &'static str,
    kind: ToolKind,
    /// Argument keys holding the command: a string, or an argv array.
    commands: &'static [&'static str],
    /// Argument keys naming one file the call writes.
    written: &'static [&'static str],
    /// Argument keys naming files or directories the call reads or searches.
    read: &'static [&'static str],
    /// Argument keys holding destination URLs.
    urls: &'static [&'static str],
    /// A patch tool: the argument keys that hold its patch text. The whole
    /// argument string is a patch as well when the call carries no object.
    patch: Option<&'static [&'static str]>,
    /// Argument keys whose text is content the call authors.
    authored: &'static [&'static str],
    /// Argument keys whose text is replaced text, never an action fact.
    replaced: &'static [&'static str],
    /// The call may legitimately name no operand, such as a search with no
    /// root: an empty operand is then no drift.
    optional: bool,
    /// Argument keys whose string value is authored text with the direct-text
    /// budget. This is a bound, not a reading: a command key stays a command.
    text: &'static [&'static str],
    /// The whole argument may be one authored string.
    whole_text: bool,
    /// More `text` keys, read in session stores only. See
    /// [`ToolSpec::session_text`].
    session_text: &'static [&'static str],
    /// [`ToolSpec::whole_text`], in session stores only.
    session_whole_text: bool,
    /// A `text` key holding anything but a string makes the arguments invalid.
    strict_text: bool,
    /// A tool whose argument is a script that calls other tools: the source's
    /// own reading of the calls the script names. See [`ToolSpec::script`].
    script: Option<ScriptReader>,
    /// See [`ToolSpec::session_script`].
    session_script: Option<ScriptReader>,
    /// See [`ToolSpec::own_server`].
    own_server: bool,
}

/// Reads the calls a script tool's arguments name, or `None` to leave the
/// arguments to the row.
pub(crate) type ScriptReader = fn(Option<&JsonValue>) -> Option<ToolOperation>;

impl ToolSpec {
    pub(crate) const fn new(name: &'static str, kind: ToolKind) -> Self {
        Self {
            name,
            kind,
            commands: &[],
            written: &[],
            read: &[],
            urls: &[],
            patch: None,
            authored: &[],
            replaced: &[],
            optional: false,
            text: &[],
            whole_text: false,
            session_text: &[],
            session_whole_text: false,
            strict_text: false,
            script: None,
            session_script: None,
            own_server: false,
        }
    }

    /// The harness gives its model this built-in tool through an MCP server of its
    /// own, so the name is one MCP servers give their tools. Only a call of that
    /// harness is matched to the row: elsewhere the name can be anyone's.
    pub(crate) const fn own_server(mut self) -> Self {
        self.own_server = true;
        self
    }

    /// Whether a call named `name` is one of this row's tool.
    fn is_named(&self, name: &str) -> bool {
        self.name == name && (self.own_server || !mcp_shaped(name))
    }

    /// The tool runs a script that calls other tools. `reader` returns the
    /// operation those calls make, which stands in place of the row's own
    /// reading and of the script as command text. It is an argument role: a
    /// call the row may not be the tool of is not read with it.
    pub(crate) const fn script(mut self, reader: ScriptReader) -> Self {
        self.script = Some(reader);
        self
    }

    /// [`ToolSpec::script`] in a session store only: the harness asks its hooks for
    /// each call the script makes, so a hook journal holds those calls themselves.
    pub(crate) const fn session_script(mut self, reader: ScriptReader) -> Self {
        self.session_script = Some(reader);
        self
    }

    pub(crate) const fn text(mut self, keys: &'static [&'static str]) -> Self {
        self.text = keys;
        self
    }

    pub(crate) const fn whole_text(mut self) -> Self {
        self.whole_text = true;
        self
    }

    /// Keys whose value is authored text in a session store, while a hook
    /// journal keeps the structured bound. A call over a bound of its journal is
    /// projected and never gets less than `on_unevaluable`; a wider bound there
    /// would turn that stop into the call's own score.
    pub(crate) const fn session_text(mut self, keys: &'static [&'static str]) -> Self {
        self.session_text = keys;
        self
    }

    /// [`ToolSpec::whole_text`] in a session store only, as
    /// [`ToolSpec::session_text`].
    pub(crate) const fn session_whole_text(mut self) -> Self {
        self.session_whole_text = true;
        self
    }

    pub(crate) const fn strict_text(mut self) -> Self {
        self.strict_text = true;
        self
    }

    /// The authored-text declaration of this row: keys, whole, strict.
    #[cfg(test)]
    pub(crate) fn text_declaration(&self) -> (&'static [&'static str], bool, bool) {
        let keys = match (self.text, self.session_text) {
            (keys, []) | ([], keys) => keys,
            _ => panic!("{}: one row declares its text once", self.name),
        };
        let whole = self.whole_text || self.session_whole_text;
        (keys, whole, self.strict_text)
    }

    pub(crate) const fn optional(mut self) -> Self {
        self.optional = true;
        self
    }

    pub(crate) const fn commands(mut self, keys: &'static [&'static str]) -> Self {
        self.commands = keys;
        self
    }

    pub(crate) const fn written(mut self, keys: &'static [&'static str]) -> Self {
        self.written = keys;
        self
    }

    pub(crate) const fn read(mut self, keys: &'static [&'static str]) -> Self {
        self.read = keys;
        self
    }

    pub(crate) const fn urls(mut self, keys: &'static [&'static str]) -> Self {
        self.urls = keys;
        self
    }

    pub(crate) const fn patch(mut self, keys: &'static [&'static str]) -> Self {
        self.patch = Some(keys);
        self
    }

    pub(crate) const fn authored(mut self, keys: &'static [&'static str]) -> Self {
        self.authored = keys;
        self
    }

    pub(crate) const fn replaced(mut self, keys: &'static [&'static str]) -> Self {
        self.replaced = keys;
        self
    }

    pub(crate) fn name(&self) -> &'static str {
        self.name
    }

    pub(crate) fn command_keys(&self) -> &'static [&'static str] {
        self.commands
    }

    pub(crate) fn kind(&self) -> ToolKind {
        self.kind
    }

    /// The operand keys this row reads, by category.
    pub(crate) fn operand_keys(&self) -> [(&'static str, &'static [&'static str]); 7] {
        [
            ("command", self.commands),
            ("written", self.written),
            ("read", self.read),
            ("url", self.urls),
            ("patch", self.patch.unwrap_or(&[])),
            ("authored", self.authored),
            ("replaced", self.replaced),
        ]
    }

    /// Whether the row names an operand the declared call does not carry.
    fn drifted(&self, operation: &ToolOperation) -> bool {
        !self.optional
            && (!self.commands.is_empty() && operation.commands().is_empty()
                || (!self.written.is_empty() || self.patch.is_some())
                    && operation.written_paths().is_empty()
                || !self.read.is_empty() && operation.read_paths().is_empty()
                || !self.urls.is_empty() && operation.urls().is_empty())
    }

    /// The row read against a call's arguments. `roles` is false for a call the
    /// row may not be the tool of: it keeps the kind and operands, which only add
    /// readings, and gets no argument role, which replaces one.
    pub(crate) fn operation(
        &self,
        arguments: Option<&JsonValue>,
        roles: bool,
        journal: bool,
    ) -> ToolOperation {
        let script = self.script.or(self.session_script.filter(|_| !journal));
        if roles && let Some(operation) = script.and_then(|reader| reader(arguments)) {
            return operation;
        }
        let members = Members::of(arguments);
        // A shell tool that can do without a command runs no shell then.
        let shell_free = self.optional
            && self.kind == ToolKind::Shell
            && !self.commands.iter().any(|key| members.has(key));
        let kind = if shell_free {
            ToolKind::Other
        } else {
            self.kind
        };
        let mut operation = ToolOperation::new(kind);
        for key in self.commands {
            if let Some(command) = members.command(key) {
                operation = operation.with_command(command);
            }
        }
        for key in self.written {
            for path in members.strings(key) {
                operation = operation.with_written_path(path);
            }
        }
        for key in self.read {
            for path in members.strings(key) {
                operation = operation.with_read_path(path);
            }
        }
        for key in self.urls {
            for url in members.strings(key) {
                operation = operation.with_url(url);
            }
        }
        if let Some(keys) = self.patch {
            let texts = keys
                .iter()
                .filter_map(|key| members.text(key))
                .chain(members.raw().map(str::to_owned));
            for text in texts {
                for path in patch_targets(&text) {
                    operation = operation.with_written_path(path);
                }
            }
            // A patch is authored content; text that is none keeps its reading.
            for key in keys.iter().filter(|_| roles) {
                if members.text(key).is_some_and(|text| is_patch(&text)) {
                    operation = operation.with_authored_key(*key);
                }
            }
            if roles && members.raw().is_some_and(is_patch) {
                operation = operation.with_authored_text();
            }
        }
        if !roles {
            return operation;
        }
        for key in self.authored.iter().filter(|key| members.has(key)) {
            operation = operation.with_authored_key(*key);
        }
        for key in self.replaced.iter().filter(|key| members.has(key)) {
            operation = operation.with_replaced_key(*key);
        }
        operation
    }
}

/// Declare the operation a source's table gives a tool call: the tool's row,
/// read against the arguments already on the body. A tool with no row stays
/// undeclared.
pub(crate) fn declare(table: &[ToolSpec], body: ToolObservation) -> ToolObservation {
    declare_in(table, body, None)
}

/// [`declare`] for a call of a hook journal.
pub(crate) fn declare_hooked(table: &[ToolSpec], body: ToolObservation) -> ToolObservation {
    declare_as(table, body, None, true)
}

/// [`declare`] for a call whose record may name the namespace the tool belongs
/// to. A namespace an MCP server's tools carry is never declared, whatever the
/// tool is called. Under any other namespace the name may be a built-in tool or
/// another tool with its name, so the call gets the row's kind and operands and
/// no argument role.
pub(crate) fn declare_in(
    table: &[ToolSpec],
    body: ToolObservation,
    namespace: Option<&str>,
) -> ToolObservation {
    declare_as(table, body, namespace, false)
}

fn declare_as(
    table: &[ToolSpec],
    body: ToolObservation,
    namespace: Option<&str>,
    journal: bool,
) -> ToolObservation {
    if namespace.is_some_and(mcp_shaped) {
        return body;
    }
    let operation = body
        .name()
        .and_then(|name| table.iter().find(|spec| spec.is_named(name)))
        .map(|spec| spec.operation(body.arguments_or_operands(), namespace.is_none(), journal));
    match operation {
        Some(operation) => body.with_operation(operation),
        None => body,
    }
}

/// The authored text declared for a call named `name`: its row in `table`, and
/// the keys of every supported client's row of that exact name, as a hook journal
/// can report a tool under another harness's spelling. Another client's row only
/// adds keys: the name can be another tool's here, such as a plugin's. What makes
/// the arguments invalid is `table`'s own to say.
///
/// No key is known to be a control for no name, for one that `table` does not list
/// and for one MCP servers give their tools. Every string is text then, but under
/// [`ValueBounds::Listed`] and [`ValueBounds::Small`].
///
/// An experimental client's rows are read for that client alone: its opt-in, or its
/// being built in, changes no other client's calls.
///
/// A hook journal is read under [`ValueBounds::Strict`]. It gets no
/// [`ToolSpec::session_text`] and no text of an unlisted name, and there any
/// row's strict key is strict.
pub(crate) fn argument_text(
    table: &[ToolSpec],
    name: Option<&str>,
    bounds: ValueBounds,
) -> ArgumentText {
    let journal = bounds == ValueBounds::Strict;
    let mut declared = ArgumentText::new();
    let own = table.iter().map(|spec| (spec, true));
    let shared = crate::clients::supported_clients()
        .iter()
        .filter_map(|client| self::table(client.id))
        .flatten()
        .map(|spec| (spec, false));
    let mut strict = false;
    let rows = own
        .chain(shared)
        .filter(|(spec, own)| *own || !spec.own_server)
        .filter(|(spec, _)| name.is_some_and(|name| spec.is_named(name)));
    let mut listed = false;
    for (spec, own) in rows {
        listed |= own;
        strict |= journal && spec.strict_text;
        let session_text = if journal { &[] } else { spec.session_text };
        for key in spec.text.iter().chain(session_text) {
            declared = if own && spec.strict_text {
                declared.with_strict_key(*key)
            } else {
                declared.with_key(*key)
            };
        }
        if spec.whole_text || spec.session_whole_text && !journal {
            declared = declared.with_whole();
        }
        for key in [spec.written, spec.read, spec.urls].into_iter().flatten() {
            declared = declared.with_operand_key(*key);
        }
        // Nothing of a journal is replaced, so nothing there needs an order.
        if own && !journal {
            let patch = spec.patch.unwrap_or(&[]);
            let operands = [spec.commands, patch, spec.written, spec.read, spec.urls];
            // Then the text it takes: what it authors before what that replaces,
            // which a row without `authored` lists first (`old_string`, `new_string`).
            let text = spec.text.iter().chain(spec.session_text).rev();
            let operands = operands.into_iter().flatten().chain(spec.authored);
            for key in operands.chain(text) {
                declared = declared.with_own_operand_key(*key);
            }
        }
    }
    if !listed && !journal {
        return unlisted(declared, bounds);
    }
    if strict {
        declared = declared.with_strict();
    }
    declared
}

/// The declaration of a tool that its client's table does not list: every string
/// is text.
fn unlisted(declared: ArgumentText, bounds: ValueBounds) -> ArgumentText {
    match bounds {
        ValueBounds::Listed(_) | ValueBounds::Small => declared.with_less_text(),
        _ => declared.with_every_key().with_whole(),
    }
}

/// What a tool call's values over a canonical bound do.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum ValueBounds {
    /// Replace each over-bound value by `null` and record it on the body, so
    /// the call's name and admitted values are still evaluated.
    #[default]
    Replace,
    /// [`ValueBounds::Replace`], and omit a derived searchable text over its
    /// bound, recording it ([`with_searchable_text`]), so the values are
    /// kept. Only [`build_fitted`] asks for it, after the call's observation
    /// failed a value bound; the attempts after it omit such a text as well.
    OmitText,
    /// [`ValueBounds::OmitText`], then fit the arguments and result together
    /// into this many bytes, the room the rest of the observation leaves
    /// ([`ToolObservation::with_values_fitted_to`]).
    FitTo(usize),
    /// [`ValueBounds::FitTo`] with a fixed allowance, for an observation whose
    /// room is not known ([`ToolObservation::with_fitted_values`]).
    Fit,
    /// [`ValueBounds::OmitText`], or [`ValueBounds::FitTo`] a room, with the
    /// structured bounds for the text of a tool its client's table does not list:
    /// for a source with no room for that ([`Retention::Listed`]).
    Listed(Option<usize>),
    /// [`ValueBounds::FitTo`] with [`SMALL_VALUES_BYTES`], and without a text
    /// derived from arguments that are kept: for a source with no room for all
    /// its calls hold ([`Retention::Small`]).
    Small,
    /// [`ValueBounds::OmitText`], then replace the arguments and the result
    /// whole ([`ToolObservation::with_replaced_values`]): [`build_fitted`]'s
    /// last attempt.
    Whole,
    /// Fail the call, so its unit is quarantined.
    Strict,
}

/// Build a tool call's observation with `build`, converting its values under
/// `bounds`. When that fails on a value bound and `bounds` replaces values,
/// build it again with a derived searchable text over its bound omitted
/// ([`ValueBounds::OmitText`]), so the values themselves are kept. Should that
/// fail on a bound too, build it with the values fitted: each value may be
/// admitted on its own and still overflow the observation together with the
/// other value, the tool name or the facets. The failed attempt says how much
/// room they have ([`ValueBounds::FitTo`]); recording what was replaced takes
/// some of it, so this is measured up to [`FIT_ATTEMPTS`] times. Where the room
/// is not known, a fixed allowance is tried ([`ValueBounds::Fit`]). Should that
/// fail on a bound as well, a last attempt replaces both values whole
/// ([`ValueBounds::Whole`]). A call that builds takes exactly its first
/// attempt; one that no attempt builds keeps the first attempt's error.
/// `bound` names a value-bound failure in the adapter's error. A call that
/// replaces values keeps no more of them than `retention` says.
pub(crate) fn build_fitted<T, E>(
    bounds: ValueBounds,
    retention: Retention,
    bound: impl Fn(&E) -> Option<ValueBound>,
    mut build: impl FnMut(ValueBounds) -> Result<T, E>,
) -> Result<T, E> {
    if bounds == ValueBounds::Replace && retention != Retention::Full {
        return build_retained(retention, bound, build);
    }
    let error = match build(bounds) {
        Err(error) if bounds == ValueBounds::Replace && bound(&error).is_some() => error,
        outcome => return outcome,
    };
    let mut retry = ValueBounds::OmitText;
    let mut fits = 0;
    loop {
        let failed = match build(retry) {
            Err(failed) => bound(&failed),
            outcome => return outcome,
        };
        retry = match (failed, retry) {
            (None, _) | (_, ValueBounds::Whole) => return Err(error),
            (_, ValueBounds::Fit) => ValueBounds::Whole,
            (Some(ValueBound { room: Some(room) }), _) if fits < FIT_ATTEMPTS => {
                fits += 1;
                ValueBounds::FitTo(room)
            }
            _ => ValueBounds::Fit,
        };
    }
}

/// [`build_fitted`] for a source with no room for all its calls hold: from what
/// `retention` leaves a call down to its last attempt.
fn build_retained<T, E>(
    retention: Retention,
    bound: impl Fn(&E) -> Option<ValueBound>,
    mut build: impl FnMut(ValueBounds) -> Result<T, E>,
) -> Result<T, E> {
    let mut retry = match retention {
        Retention::Small => ValueBounds::Small,
        Retention::Full | Retention::Listed => ValueBounds::Listed(None),
    };
    let mut fits = 0;
    loop {
        let error = match build(retry) {
            Err(error) => error,
            outcome => return outcome,
        };
        retry = match (bound(&error), retry) {
            (None, _) | (_, ValueBounds::Whole) => return Err(error),
            (Some(ValueBound { room: Some(room) }), ValueBounds::Listed(_))
                if fits < FIT_ATTEMPTS =>
            {
                fits += 1;
                ValueBounds::Listed(Some(room))
            }
            (_, ValueBounds::Listed(_)) => ValueBounds::Small,
            _ => ValueBounds::Whole,
        };
    }
}

/// The encoded bytes of a call's arguments and result together where its source
/// has no room for more.
pub(crate) const SMALL_VALUES_BYTES: usize = 3 * LOCAL_MAX_STRING_BYTES;

/// How often [`build_fitted`] fits a call's values to a measured room.
const FIT_ATTEMPTS: usize = 3;

/// A value-bound failure as [`build_fitted`] reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ValueBound {
    /// What the rest of the observation leaves the call's values, when it was
    /// their total that failed ([`ObservationError::tool_value_room`]).
    pub(crate) room: Option<usize>,
}

impl ValueBound {
    pub(crate) fn of(error: &ObservationError) -> Option<Self> {
        error.bound_dimension().map(|_| Self {
            room: error.tool_value_room(),
        })
    }
}

/// What a tool part of a message repeats of its call. The arguments and the
/// result themselves live on the linked tool observation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ToolParts {
    /// The values as well, under the nested-value bounds.
    Values,
    /// The call ID, the name and the error state alone.
    References,
}

/// Build a message's observation. One with tool parts that fails a value
/// bound is built again with references to the calls, so a long argument or
/// result never fails a message whose own text fits. Under [`Retention::Small`]
/// the parts are references.
pub(crate) fn build_message_parts<T>(
    has_tool_parts: bool,
    retention: Retention,
    build: impl Fn(ToolParts) -> Result<T, CanonicalError>,
) -> Result<T, CanonicalError> {
    if retention == Retention::Small {
        return build(ToolParts::References);
    }
    match build(ToolParts::Values) {
        Err(error) if has_tool_parts && error.is_value_bound() => build(ToolParts::References),
        built => built,
    }
}

/// Set a call's derived searchable text (`target` is
/// [`BoundedTarget::SearchableArguments`] or
/// [`BoundedTarget::SearchableResult`]). Under [`ValueBounds::Replace`] and
/// [`ValueBounds::Strict`] the text is set as given, so one over its bound
/// fails the call's observation; under the retries of [`build_fitted`] it is
/// omitted and recorded instead. The caller adds the field's metadata only
/// when the text is set.
pub(crate) fn with_searchable_text(
    body: ToolObservation,
    target: BoundedTarget,
    text: &str,
    bounds: ValueBounds,
) -> Result<ToolObservation, ObservationError> {
    let omit = !matches!(bounds, ValueBounds::Replace | ValueBounds::Strict);
    match (target, omit) {
        (BoundedTarget::SearchableArguments, false) => body.with_searchable_arguments(text),
        (BoundedTarget::SearchableArguments, true) => body.with_bounded_searchable_arguments(text),
        (BoundedTarget::SearchableResult, false) => body.with_searchable_result(text),
        (BoundedTarget::SearchableResult, true) => body.with_bounded_searchable_result(text),
        (BoundedTarget::Arguments | BoundedTarget::Result, _) => {
            unreachable!("a tool value is no searchable text")
        }
    }
}

/// The budget a tool result that is one string gets. The text of a list's
/// content blocks is direct output text in every source.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ResultText {
    /// A string result is direct output text ([`JsonValue::try_from_source_tool_result`]).
    Direct,
    /// A string result keeps the structured bounds ([`JsonValue::try_from_source_value`]).
    Structured,
}

/// Convert a call's native arguments under the text `table` declares for
/// `name`, and keep the declaration on the body for validation. A record may
/// name the `namespace` of its tool, which can then be another tool than the one
/// a table lists: every string of its arguments is text as well.
pub(crate) fn with_source_arguments(
    table: &[ToolSpec],
    namespace: Option<&str>,
    name: Option<&str>,
    body: ToolObservation,
    arguments: &serde_json::Value,
    bounds: ValueBounds,
) -> Result<ToolObservation, ObservationError> {
    let listed = name.filter(|_| !namespace.is_some_and(mcp_shaped));
    let mut declared = argument_text(table, listed, bounds);
    if namespace.is_some() && bounds != ValueBounds::Strict {
        declared = unlisted(declared, bounds);
    }
    let (value, replaced) = bounded_or_strict(
        JsonValue::try_from_source_tool_arguments(&declared, arguments),
        bounds,
        || JsonValue::try_from_source_tool_arguments_bounded(&declared, arguments),
    )
    .map_err(|error| error.with_bound_category(CanonicalFieldCategory::ToolArguments))?;
    fitted(
        body.with_arguments(value)
            .with_argument_text(declared)
            .with_bounded_values(replaced)
            .with_operands_of(arguments),
        bounds,
    )
}

/// The body as converted, or with its values fitted or replaced as `bounds` says.
fn fitted(body: ToolObservation, bounds: ValueBounds) -> Result<ToolObservation, ObservationError> {
    match bounds {
        ValueBounds::FitTo(room) | ValueBounds::Listed(Some(room)) => {
            body.with_values_fitted_to(room)
        }
        ValueBounds::Small => body.with_values_fitted_to(SMALL_VALUES_BYTES),
        ValueBounds::Fit => body.with_fitted_values(),
        ValueBounds::Whole => body.with_replaced_values(),
        ValueBounds::Replace
        | ValueBounds::OmitText
        | ValueBounds::Listed(None)
        | ValueBounds::Strict => Ok(body),
    }
}

/// Convert a call's native result. See [`bounded_or_strict`].
pub(crate) fn with_source_result(
    body: ToolObservation,
    result: &serde_json::Value,
    text: ResultText,
    bounds: ValueBounds,
) -> Result<ToolObservation, ObservationError> {
    with_result_of(body, result, result, text, bounds)
}

/// The blocks of a result that are all text, joined into one string: direct
/// text with the tool-result budget. `kinds` are the types a source gives such
/// a block. `None` keeps the list, as for a block that also holds text in the
/// place of another kind, which the joined string would lose unseen.
pub(crate) fn joined_texts(
    blocks: &[serde_json::Value],
    kinds: &[&str],
    separator: &str,
) -> Option<serde_json::Value> {
    let texts = blocks
        .iter()
        .map(|block| {
            let kind = block.get("type")?.as_str()?;
            let more = block.get("resource").and_then(|held| held.get("text"));
            let text = block.get("text")?.as_str()?;
            (kinds.contains(&kind) && more.is_none()).then_some(text)
        })
        .collect::<Option<Vec<_>>>()?;
    (!texts.is_empty()).then(|| serde_json::Value::String(texts.join(separator)))
}

/// [`with_source_result`] for a result that may be a list of texts alone, which
/// a source joins into one string (`joined`): direct text. One that is replaced
/// whole still leaves the text of `blocks`.
pub(crate) fn with_joined_result(
    body: ToolObservation,
    joined: Option<&serde_json::Value>,
    blocks: &serde_json::Value,
    bounds: ValueBounds,
) -> Result<ToolObservation, ObservationError> {
    let result = joined.unwrap_or(blocks);
    with_result_of(body, result, blocks, ResultText::Direct, bounds)
}

/// The longest saved text that is read whole. The ends of one under this share the room;
/// of a longer one the start has all that it fills.
pub(crate) const WHOLE_SAVED_BYTES: usize = 1024 * 1024;
/// Lines of a saved text are kept or left out together up to this size.
const SAVED_BLOCK_BYTES: usize = 8 * 1024;

/// Of a result that its harness saved to a file.
#[derive(Clone, Debug)]
pub(crate) struct SavedResult {
    /// What stands for the file in the record.
    pub(crate) notice: String,
    pub(crate) read: SavedText,
}

/// What was read of the file.
#[derive(Clone, Debug)]
pub(crate) enum SavedText {
    /// All of it, which is short enough for one text.
    Whole,
    /// More than one text has room for.
    Long(Arc<Excerpt>),
    Unread,
}

/// What a call may keep of a text that is too long for one.
#[derive(Debug)]
pub(crate) struct Excerpt {
    /// Those of its lines that have room.
    lines: Option<String>,
    /// Whether they are for the rules alone, see [`ToolObservation::withholds_result`].
    /// Only the text as it was read tells that, not the lines.
    is_withheld: bool,
    replaced: Vec<BoundedValue>,
}

/// The room of an [`Excerpt`]. What stands beside it in an observation of a result
/// alone has the rest, so that it need not be shortened there.
const EXCERPT_ROOM: usize = SEMANTIC_MAX_TOTAL_BYTES - 1024;

impl Excerpt {
    /// Redaction reads all of `text` for this. If that is not the `whole` file, nothing
    /// tells what the rest makes of it, so what is kept is withheld.
    pub(crate) fn of(text: String, whole: bool) -> Result<Self, ObservationError> {
        #[cfg(test)]
        EXCERPTS.set(EXCERPTS.get() + 1);
        let mut blocks = Vec::new();
        let mut lines = text.as_str();
        if !whole {
            // The read can have ended in the last line. That gets no room, but stands for
            // all that was not read where the texts share it.
            let (before, cut) = text.rsplit_once('\n').unwrap_or(("", &text));
            lines = before;
            blocks.push(text_block(cut.to_owned() + &" ".repeat(WHOLE_SAVED_BYTES)));
        }
        blocks.splice(0..0, line_blocks(lines, SAVED_BLOCK_BYTES));
        let blocks = blocks.into();
        let (value, replaced) = JsonValue::try_from_source_tool_result_bounded(&text.into())?;
        let body = ToolObservation::new()
            .with_result(value)
            .with_bounded_values(replaced)
            .with_replaced_values()?;
        let replaced = body.bounded_values().to_vec();
        let body = match whole {
            true => body.with_result_text_of(&blocks, EXCERPT_ROOM)?,
            false => body.with_withheld_result_text_of(&blocks, EXCERPT_ROOM)?,
        };
        let lines = match body.result_or_text() {
            Some(JsonValue::String(lines)) => Some(lines.clone()),
            _ => None,
        };
        Ok(Self {
            lines,
            is_withheld: body.withholds_result(),
            replaced,
        })
    }
}

/// The long texts of one acquisition. Every pass over the source, every attempt at a
/// record and every result that names one shares them: each file is read, counted and
/// redacted once, and what an attempt that is given up took stays taken.
#[derive(Debug, Default)]
pub(crate) struct LongTexts {
    /// The bytes that may still be read of them.
    pub(crate) left: usize,
    /// What came of each file, `None` if it is no text.
    pub(crate) taken: HashMap<PathBuf, Option<SavedText>>,
}

/// [`with_source_result`] for the `text` of a saved result. Where it is replaced, as
/// it is too long, the call keeps those of its lines that have room.
///
/// The session holds the start of the text in the notice. Where that is not among the
/// lines, as its line has no room, the rules read the notice as well, as they do without
/// the file. Nothing is shown then: what its last line names can be behind its end.
pub(crate) fn with_saved_result(
    body: ToolObservation,
    text: &serde_json::Value,
    saved: &SavedResult,
    bounds: ValueBounds,
) -> Result<ToolObservation, ObservationError> {
    let (body, lines, is_withheld) = match &saved.read {
        SavedText::Unread => {
            let notice = saved.notice.as_str();
            let text = notice.into();
            let body = with_values_of(body, &text, &text, ResultText::Direct, bounds)?;
            let notice = vec![text_block(notice.to_owned())].into();
            let body = body.with_replaced_values()?;
            return body.with_result_text_of(&notice, text_room(bounds));
        }
        SavedText::Long(excerpt) => {
            let body = body
                .with_result(JsonValue::Null)
                .with_bounded_values(excerpt.replaced.iter().cloned());
            let lines = excerpt.lines.as_deref();
            (fitted(body, bounds)?, lines, excerpt.is_withheld)
        }
        SavedText::Whole => {
            let body = with_values_of(body, text, text, ResultText::Direct, bounds)?;
            (body, text.as_str(), false)
        }
    };
    if body.result_or_text() != Some(&JsonValue::Null) {
        return Ok(body);
    }
    let lines = lines.unwrap_or_default();
    let blocks = line_blocks(lines, SAVED_BLOCK_BYTES).into();
    let body = match is_withheld {
        true => body.with_withheld_result_text_of(&blocks, text_room(bounds))?,
        false => body.with_result_text_of(&blocks, text_room(bounds))?,
    };
    if holds_preview(&body, &saved.notice) {
        return Ok(body);
    }
    // The notice takes the room of as few lines as it can.
    let mut blocks = vec![text_block(saved.notice.clone())];
    blocks.extend(line_blocks(lines, 0));
    body.with_withheld_result_text_of(&blocks.into(), text_room(bounds))
}

/// Whether the result that `body` has holds the start of it that the `notice` gives.
fn holds_preview(body: &ToolObservation, notice: &str) -> bool {
    let preview = notice.split_once("\n\nPreview (");
    let preview = preview.and_then(|(_, preview)| preview.split_once('\n'));
    let preview = preview.and_then(|(_, preview)| preview.rsplit_once("</persisted-output>"));
    let (Some((preview, _)), Some(JsonValue::String(kept))) = (preview, body.result_or_text())
    else {
        return false;
    };
    let preview = preview.trim_end();
    let preview = preview.strip_suffix("\n...").unwrap_or(preview);
    matches!(JsonValue::string(preview), JsonValue::String(preview) if kept.contains(preview.trim_end()))
}

#[cfg(test)]
thread_local! {
    /// How often a long saved text was redacted for what is kept of it.
    pub(crate) static EXCERPTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn text_block(text: String) -> serde_json::Value {
    serde_json::json!({"type": "text", "text": text})
}

/// The lines of a text as content blocks, those together that are not over `most` bytes.
/// A line end stands between the texts of a list, so the list says what the text does. No
/// line is divided: half of one can hold a part of a secret that nothing tells, so a line
/// that has no room is left out whole. An empty text is none to a list, so an empty line
/// is beside another one.
fn line_blocks(text: &str, most: usize) -> Vec<serde_json::Value> {
    let JsonValue::String(text) = JsonValue::string(text) else {
        unreachable!("text stays text")
    };
    let mut blocks: Vec<String> = Vec::new();
    let mut lines = text.split('\n');
    let mut open = lines.next().unwrap_or_default().to_owned();
    for line in lines {
        if open.is_empty() || open.len() + line.len() < most {
            open.push('\n');
            open.push_str(line);
        } else {
            blocks.push(std::mem::replace(&mut open, line.to_owned()));
        }
    }
    match blocks.last_mut() {
        Some(last) if open.is_empty() => last.push('\n'),
        _ => blocks.push(open),
    }
    blocks.into_iter().map(text_block).collect()
}

/// [`with_values_of`], and whole lines from both ends of a text that has no room and
/// leaves the call nothing to read: padding hides nothing at an end. What redaction makes
/// of the whole text is not looked at, so no line is shown. A string with structured
/// bounds counts from the direct ones.
fn with_result_of(
    body: ToolObservation,
    result: &serde_json::Value,
    blocks: &serde_json::Value,
    text: ResultText,
    bounds: ValueBounds,
) -> Result<ToolObservation, ObservationError> {
    let body = with_values_of(body, result, blocks, text, bounds)?;
    if body.has_result_text() {
        return Ok(body);
    }
    let has_direct_bounds = |whole: &&str| {
        text == ResultText::Direct
            || JsonValue::try_from_source_tool_result(&(*whole).into()).is_err()
    };
    let texts: Vec<_> = match blocks {
        serde_json::Value::Array(blocks) => {
            let texts = blocks.iter().map(JsonValue::source_content_block_text);
            texts.flatten().collect()
        }
        whole => whole
            .as_str()
            .filter(has_direct_bounds)
            .into_iter()
            .collect(),
    };
    let lines = line_blocks(&texts.join("\n"), SAVED_BLOCK_BYTES);
    body.with_result_ends_of(&lines, text_room(bounds))
}

fn with_values_of(
    body: ToolObservation,
    result: &serde_json::Value,
    blocks: &serde_json::Value,
    text: ResultText,
    bounds: ValueBounds,
) -> Result<ToolObservation, ObservationError> {
    let (value, replaced) = match text {
        ResultText::Structured if result.is_string() => {
            bounded_or_strict(JsonValue::try_from_source_value(result), bounds, || {
                JsonValue::try_from_source_value_bounded(BoundedTarget::Result, result)
            })
        }
        ResultText::Direct | ResultText::Structured => bounded_or_strict(
            JsonValue::try_from_source_tool_result(result),
            bounds,
            || JsonValue::try_from_source_tool_result_bounded(result),
        ),
    }
    .map_err(|error| error.with_bound_category(CanonicalFieldCategory::ToolResult))?;
    let body = fitted(
        body.with_result(value).with_bounded_values(replaced),
        bounds,
    )?;
    // The text goes last: it takes only the room the values leave.
    body.with_result_text_of(blocks, text_room(bounds))
}

/// The room for the text kept of a result, with the values it is kept beside.
fn text_room(bounds: ValueBounds) -> usize {
    match bounds {
        ValueBounds::Replace | ValueBounds::OmitText | ValueBounds::Listed(None) => {
            SEMANTIC_MAX_TOTAL_BYTES
        }
        ValueBounds::FitTo(room) | ValueBounds::Listed(Some(room)) => room,
        ValueBounds::Small => SMALL_VALUES_BYTES,
        ValueBounds::Fit | ValueBounds::Whole | ValueBounds::Strict => 0,
    }
}

/// The strict conversion decides every value it admits, so an in-bound call
/// takes exactly today's path. Only a value it refuses on a bound, or whose
/// encoded size alone exceeds the observation aggregate (a call that could
/// never be built), takes the bounded conversion, which replaces the
/// over-bound parts by `null` and records them. Other errors still fail.
fn bounded_or_strict(
    strict: Result<JsonValue, ObservationError>,
    bounds: ValueBounds,
    bounded: impl FnOnce() -> Result<(JsonValue, Vec<BoundedValue>), ObservationError>,
) -> Result<(JsonValue, Vec<BoundedValue>), ObservationError> {
    match strict {
        Ok(value)
            if bounds == ValueBounds::Strict
                || value.encoded_byte_len()? <= SEMANTIC_MAX_TOTAL_BYTES =>
        {
            Ok((value, Vec::new()))
        }
        Err(error) if bounds == ValueBounds::Strict || error.bound_dimension().is_none() => {
            Err(error)
        }
        _ => bounded(),
    }
}

/// The argument keys among `keys` that a bounded conversion replaced, taken
/// before the body moves into its builder, so no facet is built from them.
pub(crate) fn replaced_arguments(
    body: &ToolObservation,
    keys: &[&'static str],
) -> Vec<&'static str> {
    keys.iter()
        .copied()
        .filter(|key| body.bounded_member(BoundedTarget::Arguments, key))
        .collect()
}

/// Where a native unit was admitted with replaced tool values, and which
/// field and bound: coordinates only, never content. Kept apart from
/// quarantined units, since the unit itself was projected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BoundedRecord {
    pub(crate) source_sequence: u64,
    pub(crate) target: BoundedTarget,
    pub(crate) dimension: BoundDimension,
}

/// The distinct (field, bound) pairs one unit's observations replaced.
pub(crate) fn bounded_records(
    source_sequence: u64,
    observations: &[CanonicalObservationV2],
) -> Vec<BoundedRecord> {
    let mut records: Vec<BoundedRecord> = Vec::new();
    for observation in observations {
        let ObservationBody::Tool(tool) = observation.body() else {
            continue;
        };
        for value in tool.bounded_values() {
            let record = BoundedRecord {
                source_sequence,
                target: value.target(),
                dimension: value.dimension(),
            };
            if !records.contains(&record) {
                records.push(record);
            }
        }
    }
    records
}

/// The table of one source's harness.
pub(crate) fn table(client: ClientId) -> Option<&'static [ToolSpec]> {
    Some(match client {
        ClientId::Claude => claude::tools::TOOLS,
        ClientId::ClaudeCowork => claude_cowork::tools::TOOLS,
        ClientId::Codex => codex::tools::TOOLS,
        ClientId::Copilot => copilot::tools::TOOLS,
        ClientId::OpenClaw => openclaw::tools::TOOLS,
        ClientId::OpenCode => opencode::tools::TOOLS,
        ClientId::Qwen => qwen::tools::TOOLS,
        ClientId::Pi => pi::tools::TOOLS,
        ClientId::Cursor => cursor::tools::TOOLS,
        ClientId::Antigravity => antigravity::tools::TOOLS,
        _ => return None,
    })
}

/// A name MCP servers give their tools. A harness table lists one only for a tool
/// of its own server ([`ToolSpec::own_server`]).
pub(crate) fn mcp_shaped(name: &str) -> bool {
    let name = name.trim_start().to_ascii_lowercase();
    name.strip_prefix("mcp")
        .is_some_and(|rest| rest.starts_with(['_', '-', '.', ':']))
}

/// Count, over the tool requests a source read produced, the calls whose name
/// no table row lists (and that are not MCP-shaped) and the declared calls
/// whose row names an operand the call lacks. Counting reads the observations
/// only: it changes none of them and carries no name, argument or path.
pub(crate) fn count(client: ClientId, observations: &[CanonicalObservationV2]) -> ToolTableCounts {
    let mut counts = ToolTableCounts::default();
    let Some(table) = table(client) else {
        return counts;
    };
    for observation in observations {
        let ObservationBody::Tool(body) = observation.body() else {
            continue;
        };
        if observation.stage() != ObservationStage::ToolRequested {
            continue;
        }
        let Some(name) = body.name() else { continue };
        match table.iter().find(|spec| spec.name == name) {
            None if !mcp_shaped(name) => {
                counts.unclassified_tool_calls = counts.unclassified_tool_calls.saturating_add(1);
            }
            // An operand replaced for its size is not drift.
            Some(spec)
                if !body
                    .bounded_values()
                    .iter()
                    .any(|value| value.target() == BoundedTarget::Arguments)
                    && body.operation().is_some_and(|op| spec.drifted(op)) =>
            {
                counts.tool_operand_drift = counts.tool_operand_drift.saturating_add(1);
            }
            _ => {}
        }
    }
    counts
}

/// The top-level members of a call's arguments: an object, the JSON-encoded
/// object some native envelopes carry as a string, or plain text.
pub(crate) enum Members<'a> {
    None,
    Object(&'a BTreeMap<String, JsonValue>),
    /// An encoded object. Each member stays raw JSON until a table asks for it,
    /// so a member nested past the parser's depth limit hides no other member
    /// and its text is never read as an operand.
    Decoded(BTreeMap<String, Box<serde_json::value::RawValue>>),
    /// Text that is not a JSON object at all.
    Raw(&'a str),
}

impl<'a> Members<'a> {
    pub(crate) fn of(arguments: Option<&'a JsonValue>) -> Self {
        match arguments {
            Some(JsonValue::Object(members)) => Self::Object(members),
            Some(JsonValue::String(text)) => {
                let decoded = text
                    .trim_start()
                    .starts_with('{')
                    .then(|| serde_json::from_str(text).ok())
                    .flatten();
                decoded.map_or(Self::Raw(text), Self::Decoded)
            }
            _ => Self::None,
        }
    }

    /// The decoded value of an encoded member; one nested too deep has none.
    fn decoded(&self, key: &str) -> Option<serde_json::Value> {
        match self {
            Self::Decoded(members) => serde_json::from_str(members.get(key)?.get()).ok(),
            _ => None,
        }
    }

    /// The text of an argument that is one string.
    pub(crate) fn text(&self, key: &str) -> Option<String> {
        match self {
            Self::Object(members) => match members.get(key) {
                Some(JsonValue::String(text)) => Some(text.clone()),
                _ => None,
            },
            Self::Decoded(_) => match self.decoded(key) {
                Some(serde_json::Value::String(text)) => Some(text),
                _ => None,
            },
            Self::None | Self::Raw(_) => None,
        }
    }

    /// Whether the call's argument object has a member under `key`.
    fn has(&self, key: &str) -> bool {
        match self {
            Self::Object(members) => members.contains_key(key),
            Self::Decoded(members) => members.contains_key(key),
            Self::None | Self::Raw(_) => false,
        }
    }

    /// The whole argument text of a call that carries no object.
    pub(crate) fn raw(&self) -> Option<&str> {
        match self {
            Self::Raw(text) => Some(text),
            _ => None,
        }
    }

    /// The strings of an argument that is a string or an array of them.
    fn strings(&self, key: &str) -> Vec<String> {
        match self {
            Self::Object(members) => match members.get(key) {
                Some(JsonValue::String(text)) => vec![text.clone()],
                Some(JsonValue::Array(items)) => items
                    .iter()
                    .filter_map(|item| match item {
                        JsonValue::String(text) => Some(text.clone()),
                        _ => None,
                    })
                    .collect(),
                _ => Vec::new(),
            },
            Self::Decoded(_) => match self.decoded(key) {
                Some(serde_json::Value::String(text)) => vec![text],
                Some(serde_json::Value::Array(items)) => items
                    .into_iter()
                    .filter_map(|item| match item {
                        serde_json::Value::String(text) => Some(text),
                        _ => None,
                    })
                    .collect(),
                _ => Vec::new(),
            },
            Self::None | Self::Raw(_) => Vec::new(),
        }
    }

    /// A command: one string, an argv array joined by spaces, or the whole
    /// argument text of a call that carries no object.
    pub(crate) fn command(&self, key: &str) -> Option<String> {
        match self {
            Self::Raw(text) => Some((*text).to_owned()),
            _ => self.text(key).or_else(|| {
                let argv = self.strings(key);
                (!argv.is_empty()).then(|| argv.join(" "))
            }),
        }
    }
}

const BEGIN_PATCH: &str = "*** Begin Patch";
const END_PATCH: &str = "*** End Patch";
/// First lines Codex's lenient parser accepts before `*** Begin Patch`.
const HEREDOC_MARKERS: &[&str] = &["<<EOF", "<<'EOF'", "<<\"EOF\""];

/// Whether `text` is a patch by Codex's boundary check (0.166.0 lenient mode,
/// `apply-patch/src/parser.rs`). After trimming, either the first line is
/// `*** Begin Patch` and the last is `*** End Patch`, or the first line is
/// exactly `<<EOF`, `<<'EOF'` or `<<"EOF"`, the last ends with `EOF`, and the
/// lines just inside them are the two markers (compared trimmed). Text before
/// the opening marker or after the closing one is not a patch, so no command
/// text can hide around one.
pub(crate) fn is_patch(text: &str) -> bool {
    let mut lines = text.trim().lines();
    let (Some(first), Some(last)) = (lines.next(), lines.next_back()) else {
        return false;
    };
    if HEREDOC_MARKERS.contains(&first) {
        let (Some(begin), Some(end)) = (lines.next(), lines.next_back()) else {
            return false;
        };
        last.ends_with("EOF") && begin.trim() == BEGIN_PATCH && end.trim() == END_PATCH
    } else {
        first.trim() == BEGIN_PATCH && last.trim() == END_PATCH
    }
}

/// File-operation headers of the `*** Begin Patch` format. `Move to` names the
/// new path of an updated file.
const PATCH_HEADERS: &[&str] = &[
    "*** Add File: ",
    "*** Update File: ",
    "*** Delete File: ",
    "*** Move to: ",
];

/// The files a patch in the `*** Begin Patch` format names. Only a header at
/// the start of a line counts, so content lines, which start with a space, `+`
/// or `-`, never do. Text without the `*** Begin Patch` line names nothing.
fn patch_targets(text: &str) -> Vec<String> {
    if !text.lines().any(|line| line.trim() == BEGIN_PATCH) {
        return Vec::new();
    }
    text.lines()
        .filter_map(|line| {
            let line = line.trim_end_matches('\r');
            PATCH_HEADERS
                .iter()
                .find_map(|header| line.strip_prefix(header))
        })
        .map(|path| path.trim().to_owned())
        .filter(|path| !path.is_empty())
        .collect()
}

#[cfg(test)]
mod tests;
