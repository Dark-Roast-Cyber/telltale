//! Which completed items are of a call that has its own record.
//!
//! Codex persists a completed item under the id of the call it is of. Whoever
//! writes the call chooses that id, so the id alone never decides: the tool
//! and its arguments, the search or the command must agree as well. Each call
//! record stands for one item. An item that agrees with none is read as what it
//! reports, so a wrong decision here reads a call twice and never hides one.
//! Source references are to the pinned commit
//! 83086188ae0614bd882818ff1aa23f3194962012.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde_json::Value;
use telltale_schema::record::RecordKind;

use super::native::{
    CodexContentBlock, CodexEnvelope, CodexNativeRecord, CodexToolFields, Key, key,
};
use crate::acquisition::containment::list_colliding_members;
use crate::source_read::collect_string_values;

/// How many call records an item is compared with. Past it the item counts as
/// another call's.
const COMPARED_CALL_RECORDS: usize = 16;

/// The longest name compared. Codex gives the model names of at most 128
/// bytes; an item holds the server's own. A longer one counts as another
/// tool's.
const COMPARED_NAME_BYTES: usize = 1_024;

/// Decides, for every completed item, which call it is of.
///
/// - A completed MCP call is a request as well unless a record of the same
///   call is in its session, so each call is requested exactly once. This
///   looks past the item: Codex never writes a call after its item, and a
///   source that holds one must still not count the call twice. Codex gives a
///   script's nested call the id `exec-` and a fresh UUID v4
///   (`core/src/tools/code_mode/delegate.rs`), which no call of the model
///   shares, so its item is its only record.
/// - An MCP item that agrees with a call in its arguments but not its name, or
///   the other way round, is read as a request of its own but counted with
///   that call: a name Codex rewrote cannot always be told, and a hook may
///   replace the arguments before the call runs (`updated_input` in
///   `core/src/tools/registry.rs`), which only the item then shows.
/// - The structured content of an MCP item is in the output of the call that
///   precedes it, so the item does not repeat it.
/// - A completed standalone search that follows the `web.run` call it is of
///   repeats that call, whose output is its result. It is counted as a record
///   and not projected. A search made by a script has no such call.
/// - Another item that follows a call under its id, but is of another search
///   or command, reports no call id: it is not that call's result.
///
/// For the last three only records before the item decide, so appending to the
/// rollout never changes an earlier item's decision. The first pass over a
/// rollout finds out what the first two need of the records after an item.
#[derive(Clone, Default)]
pub(super) struct SameCalls {
    /// The ids of the completed items of the whole rollout, of any session.
    items: BTreeSet<Key>,
    /// The call records under these ids so far, and the completed MCP items.
    calls: Vec<McpCallRecord>,
    mcp_items: Vec<McpItem>,
    /// What the MCP items of the first pass are counted by: the calls before
    /// them that none has taken yet, by id, and the requests they report.
    open: BTreeMap<Key, VecDeque<usize>>,
    requested: BTreeSet<(Key, Key)>,
    /// What each MCP item is, by position, once the whole rollout is known.
    decided: Option<BTreeMap<u64, Decision>>,
    /// The calls that no completed search or command has taken yet, by id.
    asked: BTreeMap<Key, Vec<Asked>>,
}

/// What a completed MCP item is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Decision {
    /// See [`CodexToolFields::requested_by_item`].
    requested: bool,
    /// See [`CodexToolFields::counted_with_call`].
    counted_with_call: bool,
    /// The output of a call before it holds its structured content.
    in_output: bool,
}

/// A call record that a completed MCP item may be of.
#[derive(Clone)]
struct McpCallRecord {
    id: Key,
    arguments: Key,
    name: Option<CallName>,
    position: u64,
    /// A `function_call`, whose output carries the item's structured content.
    function: bool,
}

#[derive(Clone)]
struct McpItem {
    id: Key,
    arguments: Key,
    /// The id with the exact names, and the arguments.
    request: (Key, Key),
    name: Option<ItemName>,
    position: u64,
    /// What it was counted as in the first pass.
    counted: Decision,
}

impl SameCalls {
    /// Sees a record while the rollout is read, before any is resolved.
    pub(super) fn observe(&mut self, value: &Value) {
        let item = value.get("payload").and_then(|payload| payload.get("item"));
        if let Some(id) = item.and_then(|item| item.get("id")).and_then(Value::as_str) {
            self.items.insert(any_session(id));
        }
    }

    /// Resolves the record at `position` of a pass, of the session of `owner`.
    pub(super) fn resolve(&mut self, position: u64, owner: &Key, record: &mut CodexNativeRecord) {
        if record.quarantine.is_some() {
            return;
        }
        if self.decided.is_none() {
            self.add_calls(position, owner, record);
        }
        if let Some(item) = McpItem::of(position, owner, record) {
            let decision = match &self.decided {
                Some(decided) => decided.get(&position).copied().unwrap_or_default(),
                None => self.count(item),
            };
            let tool = &mut record.tool;
            tool.requested_by_item = decision.requested;
            tool.counted_with_call = decision.counted_with_call;
            if decision.in_output {
                tool.structured_text = None;
            }
            if decision.requested && !decision.counted_with_call {
                record.contribution_strings = argument_contributions(&record.tool);
            }
        }
        self.resolve_result(owner, record);
    }

    /// Decides the MCP items after the first pass. `true` if one is counted
    /// otherwise than it was: Codex writes a call before its item, so only a
    /// rollout it did not write so has one.
    pub(super) fn settle(&mut self) -> bool {
        let decided = decide(&self.calls, &self.mcp_items);
        let counted = |decision: Decision| (decision.requested, decision.counted_with_call);
        let recount = self.mcp_items.iter().any(|item| {
            let decision = decided.get(&item.position).copied().unwrap_or_default();
            counted(decision) != counted(item.counted)
        });
        *self = Self {
            items: std::mem::take(&mut self.items),
            decided: Some(decided),
            ..Self::default()
        };
        recount
    }

    fn add_calls(&mut self, position: u64, owner: &Key, record: &CodexNativeRecord) {
        if record.accounting_kind() != RecordKind::ToolCall {
            return;
        }
        let blocks = record
            .blocks
            .iter()
            .flatten()
            .filter_map(|block| match block {
                CodexContentBlock::ToolUse {
                    id, name, input, ..
                } => Some((id.as_ref()?, None, name.as_ref()?, input.as_ref())),
                _ => None,
            });
        let own = record.tool.call_id.as_ref().zip(record.tool.name.as_ref());
        let own = own.map(|(id, name)| {
            let namespace = record.tool.namespace.as_deref();
            (id, namespace, name, record.tool.arguments.as_ref())
        });
        for (id, namespace, name, arguments) in blocks.chain(own) {
            if !self.items.contains(&any_session(id)) {
                continue;
            }
            let id = key(owner, &[id]);
            self.open.entry(id).or_default().push_back(self.calls.len());
            self.calls.push(McpCallRecord {
                id,
                arguments: comparable_arguments(arguments),
                name: CallName::new(namespace, name),
                position,
                function: record.envelope == CodexEnvelope::ResponseItem
                    && record.discriminator.as_deref() == Some("function_call"),
            });
        }
    }

    /// What `item` is by the records before it.
    fn count(&mut self, mut item: McpItem) -> Decision {
        let calls = &self.calls;
        let open = self.open.entry(item.id).or_default();
        let mut take = |agrees: &dyn Fn(&McpCallRecord) -> bool| {
            let mut compared = open.iter().take(COMPARED_CALL_RECORDS);
            let at = compared.position(|at| agrees(&calls[*at]))?;
            open.remove(at)
        };
        let name = item.name.as_ref();
        let same = take(&|call| call.arguments == item.arguments && is_named(call, name));
        if self.requested.insert(item.request) && same.is_none() {
            let like = take(&|call| call.arguments == item.arguments || is_named(call, name));
            item.counted = Decision {
                requested: true,
                counted_with_call: like.is_some(),
                in_output: false,
            };
        }
        let counted = item.counted;
        self.mcp_items.push(item);
        counted
    }

    fn resolve_result(&mut self, owner: &Key, record: &mut CodexNativeRecord) {
        let response = record.envelope == CodexEnvelope::ResponseItem;
        if response
            && record.accounting_kind() == RecordKind::ToolCall
            && let Some(id) = &record.tool.call_id
            && self.items.contains(&any_session(id))
        {
            let calls = self.asked.entry(key(owner, &[id])).or_default();
            if calls.len() < COMPARED_CALL_RECORDS {
                calls.push(asked(record));
            }
        } else if (record.tool.completed_search || record.tool.completed_command)
            && let Some(id) = &record.tool.call_id
            && let Some(calls) = self.asked.get_mut(&key(owner, &[id]))
        {
            let tool = &record.tool;
            let search = Search::of_item(tool.arguments.as_ref());
            let agrees = |asked: &Asked| match asked {
                Asked::Search(call) => tool.completed_search && *call == search,
                Asked::Other(call) => tool.completed_command && runs(call, tool),
            };
            match calls.iter().position(agrees) {
                Some(at) => {
                    calls.remove(at);
                    if record.tool.completed_search {
                        record.auxiliary = true;
                        record.tool = CodexToolFields::default();
                    }
                }
                None => record.tool.call_id = None,
            }
        }
    }
}

impl McpItem {
    fn of(position: u64, owner: &Key, record: &CodexNativeRecord) -> Option<Self> {
        let tool = &record.tool;
        if !tool.completed_mcp {
            return None;
        }
        let id = match &tool.call_id {
            Some(id) => key(owner, &[id]),
            // Under a damaged id it is of no other record's call.
            None => key(owner, &["", &position.to_string()]),
        };
        let name = tool.mcp_tool.as_ref();
        let name = name.map(|(server, tool)| (server.as_str(), tool.as_str()));
        let (server, tool) = name.unwrap_or_default();
        let arguments = comparable_arguments(record.tool.arguments.as_ref());
        Some(Self {
            id,
            arguments,
            request: (key(&id, &[server, tool]), arguments),
            name: name.and_then(|_| ItemName::new(server, tool)),
            position,
            counted: Decision::default(),
        })
    }
}

/// An id alone, whatever session its record is of.
fn any_session(id: &str) -> Key {
    key(&Key::default(), &[id])
}

fn decide(calls: &[McpCallRecord], items: &[McpItem]) -> BTreeMap<u64, Decision> {
    let mut decided = BTreeMap::new();
    let mut taken = vec![false; calls.len()];
    let mut open = BTreeMap::<(Key, Key), VecDeque<usize>>::new();
    for (at, call) in calls.iter().enumerate() {
        let key = (call.id, call.arguments);
        open.entry(key).or_default().push_back(at);
    }
    let mut requested = BTreeSet::new();
    let mut unmatched = Vec::new();
    for item in items {
        let call = open.get_mut(&(item.id, item.arguments)).and_then(|open| {
            let at = open
                .iter()
                .take(COMPARED_CALL_RECORDS)
                .position(|at| is_named(&calls[*at], item.name.as_ref()))?;
            open.remove(at)
        });
        if let Some(at) = call {
            taken[at] = true;
            let in_output = calls[at].function && calls[at].position < item.position;
            decided.entry(item.position).or_insert(Decision {
                in_output,
                ..Decision::default()
            });
        }
        if requested.insert(item.request) && call.is_none() {
            unmatched.push(item);
        }
    }
    let mut left = BTreeMap::<Key, VecDeque<usize>>::new();
    for (at, call) in calls.iter().enumerate().filter(|(at, _)| !taken[*at]) {
        left.entry(call.id).or_default().push_back(at);
    }
    for item in unmatched {
        let call = left.get_mut(&item.id).and_then(|left| {
            let mut compared = left
                .iter()
                .map(|at| &calls[*at])
                .take(COMPARED_CALL_RECORDS);
            let at = compared.position(|call| {
                call.arguments == item.arguments || is_named(call, item.name.as_ref())
            })?;
            left.remove(at)
        });
        decided.insert(
            item.position,
            Decision {
                requested: true,
                counted_with_call: call.is_some(),
                in_output: false,
            },
        );
    }
    decided
}

/// A call's arguments as one text to compare. Codex parses the JSON text of
/// the model's call and writes that value into its item
/// (`core/src/mcp_tool_call.rs#L146-L167` and `#L1048-L1052`), with no default
/// added and no path resolved: those steps work on a copy. So text is parsed,
/// also when the value it holds is JSON text itself; an empty text, no value
/// and an empty object are all no arguments; and members are in key order.
/// Codex may read the last digits of a long decimal otherwise than this build
/// does, so a decimal is compared to twelve digits.
fn comparable_arguments(arguments: Option<&Value>) -> Key {
    fn write(value: &Value, text: &mut String) {
        match value {
            Value::Object(members) => {
                text.push('{');
                for (key, value) in members.iter().collect::<BTreeMap<_, _>>() {
                    text.push_str(&Value::from(key.as_str()).to_string());
                    text.push(':');
                    write(value, text);
                    text.push(',');
                }
                text.push('}');
            }
            Value::Array(items) => {
                text.push('[');
                for item in items {
                    write(item, text);
                    text.push(',');
                }
                text.push(']');
            }
            Value::Number(number) => match number.as_f64().filter(|_| number.is_f64()) {
                Some(decimal) => text.push_str(&format!("{decimal:.11e}")),
                None => text.push_str(&number.to_string()),
            },
            _ => text.push_str(&value.to_string()),
        }
    }
    let mut arguments = arguments.cloned().unwrap_or_default();
    while let Value::String(json) = &arguments {
        arguments = match serde_json::from_str(json) {
            Ok(value) => value,
            Err(_) if json.trim().is_empty() => Value::Null,
            Err(_) => break,
        };
    }
    list_colliding_members(&mut arguments);
    let mut text = String::new();
    write(&arguments, &mut text);
    if matches!(text.as_str(), "null" | "{}") {
        text.clear();
    }
    key(&Key::default(), &[&text])
}

/// `name` with every other character than a letter, digit or `_` replaced by
/// `_`, as Codex writes names for the model.
fn plain(name: &str) -> String {
    let plain = |c: char| if c.is_ascii_alphanumeric() { c } else { '_' };
    name.chars().map(plain).collect()
}

fn joined(namespace: &str, name: &str) -> String {
    let (namespace, name) = (plain(namespace), plain(name));
    let namespace = namespace.trim_end_matches('_');
    format!("{namespace}__{}", name.trim_start_matches('_'))
}

fn letters(name: &str) -> String {
    let letters = name.chars().filter(char::is_ascii_alphanumeric);
    letters.map(|c| c.to_ascii_lowercase()).collect()
}

/// The hash Codex ends a name with: `_` and twelve hexadecimal digits.
const HASH_BYTES: usize = 13;

/// `name` without the hash it ends with, if it ends with one.
fn without_hash(name: &str) -> Option<&str> {
    let (start, hash) = name.split_at_checked(name.len().checked_sub(HASH_BYTES)?)?;
    let digits = hash.strip_prefix('_')?;
    let hex = |byte: u8| matches!(byte, b'0'..=b'9' | b'a'..=b'f');
    digits.bytes().all(hex).then_some(start)
}

/// The tool a call record names, as Codex names it to the model.
#[derive(Clone)]
struct CallName {
    /// Namespace and name as one, without `mcp__`.
    called: String,
    /// The name alone, when the record gives no namespace.
    alone: Option<String>,
    /// The letters and digits of a connector's name and tool together, and
    /// of the tool alone, without a hash.
    letters: [String; 2],
    /// Codex cuts a name to 128 bytes, of which it keeps two for a separator.
    cut: bool,
}

/// The tool a completed item names, by its server's own names.
#[derive(Clone)]
struct ItemName {
    called: String,
    server: String,
    tool: String,
    letters: String,
    connector: bool,
}

impl CallName {
    fn new(namespace: Option<&str>, name: &str) -> Option<Self> {
        let bytes = namespace.map_or(0, str::len) + name.len();
        if bytes > COMPARED_NAME_BYTES {
            return None;
        }
        let called = namespace.map_or_else(|| plain(name), |namespace| joined(namespace, name));
        let called = called.strip_prefix("mcp__").unwrap_or(&called);
        let plain = plain(name);
        let connector = called.strip_prefix("codex_apps__").unwrap_or_default();
        Some(Self {
            letters: [connector, &plain].map(|name| letters(without_hash(name).unwrap_or(name))),
            called: called.to_owned(),
            alone: namespace.is_none().then_some(plain),
            cut: bytes >= 126,
        })
    }
}

impl ItemName {
    fn new(server: &str, tool: &str) -> Option<Self> {
        (server.len() + tool.len() <= COMPARED_NAME_BYTES).then(|| Self {
            called: joined(server, tool),
            server: plain(server).trim_end_matches('_').to_owned(),
            tool: plain(tool),
            letters: letters(tool),
            connector: server == "codex_apps",
        })
    }
}

/// Whether a call record names the tool of an item (`codex-mcp/src/tools.rs`
/// and `codex-mcp/src/codex_apps.rs`): the server as namespace and then the
/// tool. Codex ends either with a hash where two would be the same, and cuts
/// the whole to 128 bytes before its hash. Connector tools of the `codex_apps`
/// server have the connector's name moved from the tool into the namespace. A
/// record with no namespace may name the tool alone; it states no server.
fn is_named(call: &McpCallRecord, item: Option<&ItemName>) -> bool {
    let (Some(call), Some(item)) = (&call.name, item) else {
        return false;
    };
    // `name` is `full`, or `full` with a hash, cut or not.
    let is = |name: &str, full: &str| {
        name == full
            || without_hash(name).is_some_and(|start| {
                let cut = start.trim_end_matches('_');
                start == full || call.cut && !cut.is_empty() && full.starts_with(cut)
            })
    };
    let tool = item.tool.trim_start_matches('_');
    call.alone.as_ref() == Some(&item.tool)
        || is(&call.called, &item.called)
        || call
            .called
            .strip_prefix(&item.server)
            .and_then(|rest| rest.split_at_checked(HASH_BYTES))
            .filter(|(hash, _)| without_hash(hash).is_some())
            .and_then(|(_, rest)| rest.strip_prefix("__"))
            .is_some_and(|name| is(name, tool))
        || item.connector
            && !item.letters.is_empty()
            && call.called.starts_with("codex_apps__")
            && call.letters.contains(&item.letters)
}

/// What a call asked for, to compare with the item under its id.
#[derive(Clone)]
enum Asked {
    /// A `web.run` call.
    Search(Search),
    /// Any other call: its arguments, parsed where they are JSON text.
    Other(Value),
}

/// What Codex reports of a `web.run` call in its item (`command_action` in
/// `ext/web-search/src/tool.rs`): every query of the first list that has any,
/// or else the first page to open, or else the first pattern to find. A page
/// is reported only by its URL, so nothing is reported of a call that names it
/// by a reference to an earlier result.
#[derive(Clone, Default, PartialEq)]
struct Search {
    queries: Vec<String>,
    url: Option<String>,
    pattern: Option<String>,
}

impl Search {
    fn of_call(commands: &Value) -> Self {
        let first = |key: &str| commands.get(key)?.as_array()?.first();
        let text = |value: &Value, key: &str| Some(value.get(key)?.as_str()?.to_owned());
        let url = |value: &Value| text(value, "ref_id").filter(|url| has_scheme(url));
        let queries = |key: &str| {
            let queries = commands.get(key).and_then(Value::as_array)?;
            let queries = queries.iter().filter_map(|query| text(query, "q"));
            Some(queries.collect::<Vec<_>>()).filter(|queries| !queries.is_empty())
        };
        if let Some(queries) = queries("search_query").or_else(|| queries("image_query")) {
            return Self {
                queries,
                ..Self::default()
            };
        }
        let opened = first("open").and_then(url);
        let found = first("find").filter(|_| opened.is_none());
        Self {
            url: opened.or_else(|| found.and_then(url)),
            pattern: found.and_then(|found| text(found, "pattern")),
            ..Self::default()
        }
    }

    fn of_item(action: Option<&Value>) -> Self {
        let field = |key: &str| action.and_then(|action| action.get(key));
        let text = |key: &str| field(key).and_then(Value::as_str).map(str::to_owned);
        let queries = field("queries").and_then(Value::as_array);
        let queries = queries.into_iter().flatten().filter_map(Value::as_str);
        Self {
            queries: text("query")
                .into_iter()
                .chain(queries.map(str::to_owned))
                .collect(),
            url: text("url"),
            pattern: text("pattern"),
        }
    }
}

fn has_scheme(url: &str) -> bool {
    url.split_once(':').is_some_and(|(scheme, _)| {
        scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b))
    })
}

fn asked(record: &CodexNativeRecord) -> Asked {
    let arguments = match &record.tool.arguments {
        Some(Value::String(text)) => {
            serde_json::from_str(text).unwrap_or_else(|_| Value::String(text.clone()))
        }
        arguments => arguments.clone().unwrap_or_default(),
    };
    if record.tool.web_run_call && record.discriminator.as_deref() == Some("function_call") {
        Asked::Search(Search::of_call(&arguments))
    } else {
        Asked::Other(arguments)
    }
}

/// What Codex may write before a call's command in the script it runs: a PATH
/// setup, or PowerShell's output encoding (`core/src/shell.rs` and
/// `shell-command/src/powershell.rs`).
const PATH_SETUPS: [&str; 2] = [
    "case \":${PATH-}:\" in ",
    "eval \"$(command -p printf '%b' ",
];
const POWERSHELL_SETUP: &str =
    "try { [Console]::OutputEncoding=[System.Text.Encoding]::UTF8 } catch {}\n";

/// Whether a completed command's argv is what the call asked to run: the
/// call's own argv, its words as one line, or a shell's argv with the call's
/// command as its script (`derive_exec_args` in `core/src/shell.rs`).
fn runs(call: &Value, item: &CodexToolFields) -> bool {
    let Some(Value::Array(argv)) = &item.arguments else {
        return false;
    };
    let command = match ["command", "cmd"].iter().find_map(|key| call.get(key)) {
        Some(Value::Array(command)) => return argv == command,
        Some(Value::String(command)) => command.as_str(),
        _ => return false,
    };
    let words = argv.iter().filter_map(Value::as_str).collect::<Vec<_>>();
    let is_flag = |word: &&str| matches!(*word, "-c" | "-lc" | "-Command" | "/c");
    let script = words.iter().position(is_flag);
    let script = script.and_then(|flag| words.get(flag + 1));
    let setup = script.and_then(|script| script.strip_suffix(command));
    words.join(" ") == command
        || setup.is_some_and(|setup| {
            setup.is_empty()
                || setup == POWERSHELL_SETUP
                || setup.ends_with("; ") && PATH_SETUPS.iter().any(|path| setup.starts_with(path))
        })
}

/// The argument strings of a request whose arguments are a value, not JSON
/// text: one read from its completed item, or a local shell call.
pub(super) fn argument_contributions(tool: &CodexToolFields) -> Vec<String> {
    tool.arguments
        .as_ref()
        .map(collect_string_values)
        .unwrap_or_default()
}
