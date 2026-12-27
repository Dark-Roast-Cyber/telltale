//! Per-session host state: the journal, the risk ledger (lifetime and
//! rolling) and the decisions awaiting an outcome. One directory per session,
//! serialized by an advisory file lock so concurrent hook processes (parallel
//! tool calls, subagents) append and score in a single order.
//!
//! Trust note: these files are writable by the same OS user as the agent.
//! They are integrity-relevant but not tamper-proof; see docs/threat-model.md.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions, TryLockError};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use telltale_schema::event::SanitizationContext::Metadata;
use telltale_schema::hooks_record::{HOOK_LABEL_MAX_BYTES, escaped_hook_label};

use crate::hooks::journal::{Journal, escaped};
use crate::hooks::policy::RiskHistory;
use crate::hooks::telemetry::label;

pub const STATE_VERSION: u32 = 1;
/// Decisions kept for outcome correlation; older ones are dropped.
const MAX_PENDING: usize = 1024;
/// Distinct subagents counted at session end.
const MAX_AGENTS: usize = 1024;
/// Grants a session keeps; a new one past the bound replaces the oldest.
pub const MAX_GRANTS: usize = 32;
/// New admissions need at most 11,634,847 JSON bytes: both queues and
/// their order vectors, 32 grants and one offer, 1024 agents and both
/// risk windows (see the full-ledger test). Leave deliberate headroom
/// for older ledgers and changes to the encoding.
const MAX_STATE_BYTES: u64 = 16 * 1024 * 1024;
/// The latest time a ledger can hold, in Unix milliseconds: the start of the year 9999.
/// Journal lines state no later year, so this leaves room for the times after it.
pub(super) const MAX_TIME_MS: i64 = 253_370_764_800_000;
/// How long a hook waits behind a session's other calls before it gives up with
/// `state_lock_timeout`. A harness that times a hook out runs the call (fail
/// open), and the shortest hook timeout installed is 30 s: this, plus the
/// evaluator's 10.5 s and one evaluation, has to stay under it.
pub const SESSION_LOCK_WAIT: Duration = Duration::from_secs(10);

/// The leading space is part of the reserved form. Even a literal of that
/// form needs escaping in telemetry, so every digest carries exactly the
/// label the raw value would have had, including for a literal stand-in.
fn digest_label(value: &str) -> Option<&str> {
    value.strip_prefix(' ').filter(|s| escaped_hook_label(s))
}

pub(super) fn ledger_identity(value: &str) -> Cow<'_, str> {
    if value.len() > HOOK_LABEL_MAX_BYTES
        || value.chars().any(char::is_control)
        || digest_label(value).is_some()
    {
        Cow::Owned(format!(" {}", escaped(value)))
    } else {
        Cow::Borrowed(value)
    }
}

/// Turn and session end have no incoming call to take the label from.
pub(super) fn ledger_label(value: &str) -> String {
    digest_label(value).map_or_else(|| label(value, Metadata), str::to_owned)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Allow,
    Ask,
    Deny,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Ask => "ask",
            Self::Deny => "deny",
        }
    }
}

/// A pre-execution decision remembered until the harness reports what happened.
///
/// Entries are keyed by a **journal ID** that is unique within the session;
/// the harness reports outcomes under `call_id`, which may repeat (a harness
/// without call IDs, a model-supplied ID reused by a nested call). When they
/// differ, the journal ID is the call ID plus the pending line's source time.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingDecision {
    pub record_id: String,
    /// The policy verdict.
    pub verdict: Verdict,
    /// Whether a verdict was returned to the harness (false in observe mode
    /// and for allow, which expresses no opinion).
    pub returned: bool,
    /// The verdict actually returned when it differs from `verdict`: an `ask`
    /// substituted by `deny` for a harness that cannot ask. Enforcement is
    /// accounted against this one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub returned_verdict: Option<Verdict>,
    pub action_score: u64,
    /// Tool name in the ledger's bounded form, possibly a stand-in.
    pub tool_name: String,
    /// Calling agent's ID in the same bounded form.
    pub agent_id: Option<String>,
    /// Turn ID at decision time (`Context::prompt_id`), bounded like `agent_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt_id: Option<String>,
    pub decided_at: String,
    /// Bounded correlation key, possibly a stand-in for the harness's call ID.
    /// Older entries without this field use the entry's own key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call_id: Option<String>,
    /// What the hook that asked the long-lived evaluator for this decision called its
    /// request, which no other request has. `None` for one made in the hook itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
}

impl PendingDecision {
    fn bound_identities(&mut self, key: &str) {
        if let Cow::Owned(id) = ledger_identity(self.call_id(key)) {
            self.call_id = Some(id);
        }
        for value in self
            .agent_id
            .iter_mut()
            .chain(&mut self.prompt_id)
            .chain([&mut self.tool_name])
        {
            if let Cow::Owned(id) = ledger_identity(value) {
                *value = id;
            }
        }
    }

    fn in_scope(&self, agent_id: Option<&str>, prompt_id: Option<&str>) -> bool {
        self.agent_id.as_deref() == agent_id
            && (prompt_id.is_none() || self.prompt_id.as_deref() == prompt_id)
    }

    /// The verdict the harness was given (the policy verdict unless substituted).
    pub fn effective_verdict(&self) -> Verdict {
        self.returned_verdict.unwrap_or(self.verdict)
    }

    /// Whether the harness was told not to run the call.
    fn was_denied(&self) -> bool {
        self.returned && self.effective_verdict() == Verdict::Deny
    }

    /// The correlation key for an entry stored under `key`.
    pub fn call_id<'a>(&'a self, key: &'a str) -> &'a str {
        self.call_id.as_deref().unwrap_or(key)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Settled {
    pub decision: PendingDecision,
    /// The outcome record a later result would supersede.
    pub outcome_record_id: String,
}

/// The most recent stopped call the user can allow with a grant line
/// (`runtime::Runtime`): the latest call returned with an ask or a deny,
/// when that call can be granted. A later stopped call replaces it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantOffer {
    /// The call's decision record.
    pub record_id: String,
    pub tool_name: String,
    /// The SHA-256 of the call's input, as the call's records carry it
    /// (`action.input_sha256`).
    pub input_sha256: String,
    /// The rules that matched the call, sorted.
    pub rule_ids: Vec<String>,
}

/// How far a grant reaches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantScope {
    /// The offered call, unchanged, once.
    Once,
    /// The offered call's detections on its tool, for the rest of the session.
    Session,
}

impl GrantScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Once => "once",
            Self::Session => "session",
        }
    }
}

/// What the user allowed with a grant line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grant {
    pub scope: GrantScope,
    pub tool_name: String,
    /// The detections allowed, sorted.
    pub rule_ids: Vec<String>,
    /// The input allowed: `Some` for a [`GrantScope::Once`] grant only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_sha256: Option<String>,
    /// The record ID of the `grant` lifecycle record that made it.
    pub granted_by: String,
    /// The decision record of the call it was offered for.
    pub offer_record_id: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SessionState {
    pub version: u32,
    /// Last source time written to the journal, in Unix milliseconds.
    pub last_time_ms: i64,
    pub cumulative_score: u64,
    /// The part of `cumulative_score` that no threshold counts: points of a chain
    /// that an earlier call completed from the same first step.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub repeated_score: u64,
    /// The rolling risk the time and command windows read. A ledger written
    /// before it existed starts it empty.
    #[serde(default)]
    pub risk: RiskHistory,
    pub scored_actions: u64,
    pub denied_attempts: u32,
    pub asked_attempts: u32,
    /// journal ID -> decision awaiting an outcome.
    pub pending: BTreeMap<String, PendingDecision>,
    /// Insertion order of `pending`, oldest first.
    pub pending_order: Vec<String>,
    /// journal ID -> calls a batch or turn settled without a result.
    /// Provisional: a later result for the same call supersedes the settlement.
    #[serde(default)]
    pub settled: BTreeMap<String, Settled>,
    #[serde(default)]
    pub settled_order: Vec<String>,
    /// Subagent ID -> first reported type, both in the ledger's bounded
    /// form. Either may be a stand-in.
    pub agents: BTreeMap<String, String>,
    pub prompts: u64,
    /// The stopped call a grant line would allow, if any.
    #[serde(default)]
    pub offer: Option<GrantOffer>,
    /// What the user allowed in this session, oldest first, at most
    /// [`MAX_GRANTS`].
    #[serde(default)]
    pub grants: Vec<Grant>,
}

fn is_zero(score: &u64) -> bool {
    *score == 0
}

/// Older ledgers can hold a literal of the reserved form. Mark the file
/// only when it contains a digest, so ordinary sessions keep their bytes.
#[derive(Serialize, Deserialize)]
struct StoredSession<T> {
    #[serde(flatten)]
    state: T,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    identity_digests: bool,
}

impl SessionState {
    /// Next strictly increasing source time (ms). Telltale identifies the
    /// pending action by its source time, so no two journal lines share one.
    pub fn next_time_ms(&mut self, now_ms: i64) -> i64 {
        let next = now_ms.max(self.last_time_ms + 1);
        self.last_time_ms = next;
        next
    }

    /// The journal ID for a new pending call: its correlation key plus the
    /// pending line's source time, which is unique per session, so every
    /// journal line and every `tool_use`/`tool_result` link is unique even
    /// when the key repeats, in parallel or in sequence. Collision-proof by
    /// construction (the part after the last `~` is the unique time, so two
    /// IDs are equal only for the same time); the check below also covers a
    /// legacy entry keyed by a raw harness ID.
    ///
    /// The ID is written into journal lines Telltale reads, and a call ID is
    /// harness- or model-supplied, so it is made safe first
    /// ([`crate::hooks::journal::safe_id`]); the ledger bounds its key separately.
    pub fn journal_id(&self, call_id: &str, time_ms: i64) -> String {
        let mut id = format!("{}~{time_ms}", crate::hooks::journal::safe_id(call_id));
        while self.pending.contains_key(&id) || self.settled.contains_key(&id) {
            id.push('~');
        }
        id
    }

    /// Keep `grant`; past [`MAX_GRANTS`] the oldest is dropped.
    pub fn add_grant(&mut self, grant: Grant) {
        self.grants.push(grant);
        if self.grants.len() > MAX_GRANTS {
            let excess = self.grants.len() - MAX_GRANTS;
            self.grants.drain(..excess);
        }
    }

    /// The grant that covers a call of `tool_name` with input `input_sha256`
    /// that matched `rule_ids` (non-empty), as `(scope, granted_by)`. A
    /// `once` grant for the same tool and input whose detections include
    /// every one of the call's is preferred, and is used up. Otherwise the
    /// most recent `session` grant for the same tool whose detections
    /// include every one of the call's covers it. Grants are never combined:
    /// each allowed one stopped call's detections together.
    pub fn use_grant(
        &mut self,
        tool_name: &str,
        input_sha256: &str,
        rule_ids: &[String],
    ) -> Option<(GrantScope, String)> {
        if rule_ids.is_empty() {
            return None;
        }
        let once = self.grants.iter().position(|grant| {
            grant.scope == GrantScope::Once
                && grant.tool_name == tool_name
                && grant.input_sha256.as_deref() == Some(input_sha256)
                && rule_ids.iter().all(|id| grant.rule_ids.contains(id))
        });
        if let Some(index) = once {
            let grant = self.grants.remove(index);
            return Some((GrantScope::Once, grant.granted_by));
        }
        self.grants
            .iter()
            .rev()
            .find(|grant| {
                grant.scope == GrantScope::Session
                    && grant.tool_name == tool_name
                    && rule_ids.iter().all(|id| grant.rule_ids.contains(id))
            })
            .map(|grant| (GrantScope::Session, grant.granted_by.clone()))
    }

    pub(super) fn remember_agent(&mut self, agent_id: &str, agent_type: &str) {
        if self.agents.len() < MAX_AGENTS {
            self.agents
                .entry(ledger_identity(agent_id).into_owned())
                .or_insert_with(|| ledger_identity(agent_type).into_owned());
        }
    }

    /// Bound the decision's raw identities and remember it under its journal ID.
    /// Direct insertion into the public maps bypasses this step. Only an
    /// unmarked ledger has its identities bounded when next opened.
    pub fn remember(&mut self, journal_id: &str, mut decision: PendingDecision) {
        decision.bound_identities(journal_id);
        if self
            .pending
            .insert(journal_id.to_owned(), decision)
            .is_none()
        {
            self.pending_order.push(journal_id.to_owned());
        }
        while self.pending_order.len() > MAX_PENDING {
            let oldest = self.pending_order.remove(0);
            self.pending.remove(&oldest);
        }
    }

    pub fn settle(&mut self, journal_id: &str, mut settled: Settled) {
        // No hook waits for the answer to a call that is over.
        settled.decision.request_id = None;
        if self
            .settled
            .insert(journal_id.to_owned(), settled)
            .is_none()
        {
            self.settled_order.push(journal_id.to_owned());
        }
        while self.settled_order.len() > MAX_PENDING {
            let oldest = self.settled_order.remove(0);
            self.settled.remove(&oldest);
        }
    }

    /// The provisionally settled call a result under `call_id` is of, by the
    /// same agent and, when the report carries one, the same turn: the oldest
    /// that was not denied, or else the oldest; with its journal ID. Narrower than [`take`](Self::take) because a result for a
    /// settled call is the exception, and must not be matched across agents
    /// or turns. All three IDs are raw values from the report.
    pub fn take_settled(
        &mut self,
        call_id: &str,
        agent_id: Option<&str>,
        prompt_id: Option<&str>,
    ) -> Option<(String, Settled)> {
        self.take_settled_key(&ledger_identity(call_id), agent_id, prompt_id)
    }

    /// Like [`Self::take_settled`], with `call_id` already bounded for the
    /// pending lookup. The agent and turn IDs are still raw.
    pub(super) fn take_settled_key(
        &mut self,
        call_id: &str,
        agent_id: Option<&str>,
        prompt_id: Option<&str>,
    ) -> Option<(String, Settled)> {
        let agent_id = agent_id.map(ledger_identity);
        let prompt_id = prompt_id.map(ledger_identity);
        let settled = self.settled_order.iter().filter_map(|key| {
            let decision = &self.settled.get(key)?.decision;
            decision
                .in_scope(agent_id.as_deref(), prompt_id.as_deref())
                .then_some((key, decision))
        });
        let journal_id = result_owner(settled, call_id)?;
        let settled = self.settled.remove(&journal_id)?;
        self.settled_order.retain(|id| id != &journal_id);
        Some((journal_id, settled))
    }

    /// The oldest pending call of this agent and turn reported under the raw
    /// `call_id` (first in, first out when a key repeats), with its journal ID. The
    /// scope is that of [`Self::take_settled`].
    pub fn take(
        &mut self,
        call_id: &str,
        agent_id: Option<&str>,
        prompt_id: Option<&str>,
    ) -> Option<(String, PendingDecision)> {
        let call_id = ledger_identity(call_id);
        let journal_id = self
            .pending_in_scope(agent_id, prompt_id)
            .find(|(key, decision)| decision.call_id(key) == call_id)
            .map(|(key, _)| key.clone())?;
        self.take_entry(&journal_id).map(|d| (journal_id, d))
    }

    /// The pending call of this agent and turn that a result under `call_id`, in the
    /// ledger's form, is of; see [`result_owner`].
    pub(super) fn take_finished_key(
        &mut self,
        call_id: &str,
        agent_id: Option<&str>,
        prompt_id: Option<&str>,
    ) -> Option<(String, PendingDecision)> {
        let journal_id = result_owner(self.pending_in_scope(agent_id, prompt_id), call_id)?;
        self.take_entry(&journal_id).map(|d| (journal_id, d))
    }

    /// The pending call of this agent under `call_id`, in the ledger's form, whatever
    /// its turn, if there is only one.
    pub(super) fn take_only_key(
        &mut self,
        call_id: &str,
        agent_id: Option<&str>,
    ) -> Option<(String, PendingDecision)> {
        let mut calls = self
            .pending_in_scope(agent_id, None)
            .filter(|(key, decision)| decision.call_id(key) == call_id);
        let journal_id = calls.next()?.0.clone();
        if calls.next().is_some() {
            return None;
        }
        drop(calls);
        self.take_entry(&journal_id).map(|d| (journal_id, d))
    }

    /// The pending calls of an agent and, where the report names one, a turn, from the
    /// oldest. Both IDs are raw. No agent ID means the main agent.
    pub(super) fn pending_in_scope(
        &self,
        agent_id: Option<&str>,
        prompt_id: Option<&str>,
    ) -> impl Iterator<Item = (&String, &PendingDecision)> {
        let agent_id = agent_id.map(|id| ledger_identity(id).into_owned());
        let prompt_id = prompt_id.map(|id| ledger_identity(id).into_owned());
        self.pending_order.iter().filter_map(move |key| {
            let decision = self.pending.get(key)?;
            decision
                .in_scope(agent_id.as_deref(), prompt_id.as_deref())
                .then_some((key, decision))
        })
    }

    /// Remove one pending entry by its journal ID.
    pub fn take_entry(&mut self, journal_id: &str) -> Option<PendingDecision> {
        let decision = self.pending.remove(journal_id)?;
        self.pending_order.retain(|id| id != journal_id);
        Some(decision)
    }
}

/// The journal ID of the call a result under `call_id` is of, among `calls` from the
/// oldest: the first that was not denied, as a denied call has no result, or else the
/// first, which then ran all the same.
fn result_owner<'a>(
    calls: impl Iterator<Item = (&'a String, &'a PendingDecision)>,
    call_id: &str,
) -> Option<String> {
    let mut denied = None;
    for (journal_id, decision) in calls.filter(|(key, d)| d.call_id(key) == call_id) {
        if !decision.was_denied() {
            return Some(journal_id.clone());
        }
        denied.get_or_insert(journal_id);
    }
    denied.cloned()
}

/// Exclusive handle on one session's directory. Dropping it releases the lock.
pub struct SessionHandle {
    dir: PathBuf,
    _lock: File,
    pub state: SessionState,
    /// Integrity signals found while opening, as closed telemetry codes. The
    /// files are writable by the agent's OS user. An oversized or unparseable
    /// ledger, a ledger from another state version, or a half-missing session
    /// is recovered from (a fresh ledger; the journal still carries the
    /// history) and reported. Other session-file failures (unreadable or
    /// unwritable files, a directory in place of a file) are not recovered
    /// here: they surface as `StateError` and the runtime applies its
    /// session-file failure policy.
    pub anomalies: Vec<&'static str>,
    /// How long opening waited for the session's lock.
    pub lock_wait: Duration,
}

#[derive(Debug)]
pub enum StateError {
    Io(&'static str, std::io::Error),
    Corrupt,
    /// The session's lock stayed taken; how long the open waited for it.
    LockTimeout(Duration),
}

impl StateError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Io(code, _) => code,
            Self::Corrupt => "state_corrupt",
            Self::LockTimeout(_) => "state_lock_timeout",
        }
    }
}

impl std::fmt::Display for StateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(code, error) => write!(f, "{code}: {error}"),
            Self::Corrupt => f.write_str("state_corrupt"),
            Self::LockTimeout(_) => f.write_str("state_lock_timeout: timed out"),
        }
    }
}

impl std::error::Error for StateError {}

/// Directory name for a session: a hash, so harness-supplied IDs never become paths.
pub fn session_key(harness: &str, session_id: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(harness.as_bytes());
    hasher.update([0]);
    hasher.update(session_id.as_bytes());
    hex::encode(&hasher.finalize()[..16])
}

fn not_regular() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        "not a regular file (symlink, FIFO, socket, device or directory)",
    )
}

/// Open a **runtime file** (session files, telemetry, the evaluator's log and
/// markers), refusing anything but a regular file at that very path (or, with
/// `create`, a file this call creates). These live in directories writable by
/// the agent's OS user, who could plant a symlink (redirecting a write
/// elsewhere) or a FIFO (blocking the hook on open or read until the harness
/// gives up and, on Claude Code, runs the call). The entry is checked before
/// the open and the handle after it; on Unix the open itself refuses to
/// follow a symlink or block on a special file, and on Windows it opens a
/// reparse point itself rather than its target, so a symlink or junction is
/// seen for what it is and refused (other reparse points, such as cloud
/// placeholder or deduplicated files, are still regular files).
pub fn open_regular(options: &mut OpenOptions, path: &Path) -> std::io::Result<File> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if !meta.file_type().is_file() => return Err(not_regular()),
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(path)?;
    if !file.metadata()?.file_type().is_file() {
        return Err(not_regular());
    }
    Ok(file)
}

/// Open an **operator input** (the configuration file, rule, package and
/// policy files) for reading. The operator chose these paths, and symlinks
/// there are routine (dotfile managers, Nix, MDM), so symlinks and Windows
/// reparse points are followed; what they resolve to must be a regular file,
/// checked on the open handle, and on Unix the open never blocks on a FIFO.
pub fn open_operator_input(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    if !file.metadata()?.file_type().is_file() {
        return Err(not_regular());
    }
    Ok(file)
}

/// Read a whole operator input as UTF-8 through [`open_operator_input`].
pub fn read_operator_input(path: &Path) -> std::io::Result<String> {
    use std::io::Read;
    let mut text = String::new();
    open_operator_input(path)?.read_to_string(&mut text)?;
    Ok(text)
}

/// Read the ledger through [`open_regular`], refusing more than 16 MiB.
pub fn read_regular(path: &Path) -> std::io::Result<Vec<u8>> {
    use std::io::{ErrorKind, Read};
    let file = open_regular(OpenOptions::new().read(true), path)?;
    let len = file.metadata()?.len();
    if len > MAX_STATE_BYTES {
        return Err(ErrorKind::FileTooLarge.into());
    }
    // The file can grow after the check. Read one extra byte to distinguish
    // a ledger at the limit from a valid prefix of a longer one.
    let mut bytes = Vec::with_capacity(len as usize + 1);
    file.take(MAX_STATE_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_STATE_BYTES {
        return Err(ErrorKind::FileTooLarge.into());
    }
    Ok(bytes)
}

/// Create a fresh regular file at `path`, replacing whatever entry was there
/// (a leftover, or a planted symlink or FIFO) without ever writing through it.
pub fn create_fresh(path: &Path) -> std::io::Result<File> {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    open_regular(OpenOptions::new().write(true).create_new(true), path)
}

/// Take a session's lock, or give up after `wait`, and say how long it took. A
/// blocking lock cannot time out, and polling behaves the same on every
/// platform.
pub(super) fn lock_within(lock: &File, wait: Duration) -> Result<Duration, StateError> {
    let started = Instant::now();
    let mut pause = Duration::from_millis(1);
    loop {
        match lock.try_lock() {
            Ok(()) => return Ok(started.elapsed()),
            Err(TryLockError::WouldBlock) => {}
            Err(TryLockError::Error(error)) => {
                return Err(StateError::Io("state_lock_failed", error));
            }
        }
        let waited = started.elapsed();
        if waited >= wait {
            return Err(StateError::LockTimeout(waited));
        }
        std::thread::sleep(pause);
        pause = (pause * 2).min(Duration::from_millis(20));
    }
}

impl SessionHandle {
    pub fn open(state_dir: &Path, harness: &str, session_id: &str) -> Result<Self, StateError> {
        Self::open_within(state_dir, harness, session_id, SESSION_LOCK_WAIT)
    }

    /// [`Self::open`], waiting at most `wait` for the session's lock.
    pub fn open_within(
        state_dir: &Path,
        harness: &str,
        session_id: &str,
        wait: Duration,
    ) -> Result<Self, StateError> {
        let dir = state_dir
            .join("sessions")
            .join(session_key(harness, session_id));
        create_private_dir(&dir).map_err(|e| StateError::Io("state_dir_create_failed", e))?;
        let lock = open_regular(
            OpenOptions::new().create(true).truncate(false).write(true),
            &dir.join("lock"),
        )
        .map_err(|e| StateError::Io("state_lock_open_failed", e))?;
        let lock_wait = lock_within(&lock, wait)?;
        let fresh = || SessionState {
            version: STATE_VERSION,
            ..SessionState::default()
        };
        let mut anomalies = Vec::new();
        let journal_present = std::fs::symlink_metadata(dir.join("journal.jsonl"))
            .map(|m| m.len() > 0)
            .unwrap_or(false);
        let path = dir.join("state.json");
        // Preserve the evidence if possible, but keep evaluating the call
        // even if the agent's user planted a huge or unparseable ledger.
        let mut corrupt = || {
            let _ = std::fs::rename(&path, dir.join("state.json.corrupt"));
            anomalies.push("state_corrupt_reset");
            fresh()
        };
        let state = match read_regular(&path) {
            Ok(bytes) => {
                match serde_json::from_slice::<StoredSession<SessionState>>(&bytes) {
                    Ok(stored)
                        if stored.state.version == STATE_VERSION
                            && stored.state.last_time_ms > MAX_TIME_MS =>
                    {
                        corrupt()
                    }
                    Ok(StoredSession {
                        mut state,
                        identity_digests,
                    }) if state.version == STATE_VERSION => {
                        if !identity_digests {
                            for (key, decision) in &mut state.pending {
                                decision.bound_identities(key);
                            }
                            for (key, settled) in &mut state.settled {
                                settled.decision.bound_identities(key);
                            }
                            for (id, ty) in std::mem::take(&mut state.agents) {
                                state.remember_agent(&id, &ty);
                            }
                        }
                        if !journal_present && state.last_time_ms > 0 {
                            anomalies.push("journal_missing_state_present");
                        }
                        state
                    }
                    // Another state version (an upgrade, not tampering):
                    // keep it aside and start over.
                    Ok(_) => {
                        let _ = std::fs::rename(&path, dir.join("state.json.stale"));
                        anomalies.push("state_version_reset");
                        fresh()
                    }
                    Err(_) => corrupt(),
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::FileTooLarge => corrupt(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if journal_present {
                    anomalies.push("state_missing_journal_present");
                }
                fresh()
            }
            Err(error) => return Err(StateError::Io("state_read_failed", error)),
        };
        Ok(Self {
            dir,
            _lock: lock,
            state,
            anomalies,
            lock_wait,
        })
    }

    pub fn journal(&self) -> Journal {
        Journal::new(self.dir.join("journal.jsonl"))
    }

    /// Stable scan path for this session (written under the lock).
    pub fn window_path(&self) -> PathBuf {
        self.dir.join("window.jsonl")
    }

    /// Atomically replace state.json (write temp, rename).
    pub fn save(&self) -> Result<(), StateError> {
        use std::io::Write;
        let tmp = self.dir.join("state.json.tmp");
        let state = &self.state;
        let identity_digests = state
            .pending
            .values()
            .chain(state.settled.values().map(|s| &s.decision))
            .any(|d| {
                d.call_id
                    .iter()
                    .chain(&d.agent_id)
                    .chain(&d.prompt_id)
                    .chain([&d.tool_name])
                    .any(|value| digest_label(value).is_some())
            })
            || state
                .agents
                .iter()
                .any(|(id, ty)| digest_label(id).is_some() || digest_label(ty).is_some());
        let bytes = serde_json::to_vec(&StoredSession {
            state,
            identity_digests,
        })
        .map_err(|_| StateError::Corrupt)?;
        // Inherited state can exceed today's admission bounds. Never
        // replace the ledger with one the next call would discard.
        if bytes.len() as u64 > MAX_STATE_BYTES {
            return Err(StateError::Io(
                "state_write_failed",
                std::io::ErrorKind::FileTooLarge.into(),
            ));
        }
        create_fresh(&tmp)
            .and_then(|mut file| file.write_all(&bytes))
            .map_err(|e| StateError::Io("state_write_failed", e))?;
        // rename replaces the directory entry; it never follows it.
        std::fs::rename(&tmp, self.dir.join("state.json"))
            .map_err(|e| StateError::Io("state_write_failed", e))
    }
}

/// A directory of its own for one evaluation when no state directory resolves:
/// created fresh under the caller-supplied temporary directory, owner-only (`0700` on
/// Unix; on Windows owned by the user with a protected ACL granting only the
/// user, `SYSTEM` and `Administrators`, see `crate::windows_security`), and
/// removed with everything in it
/// when dropped. Without a temporary directory, or with a relative one,
/// creation fails. The location is the environment's choice, so creation is
/// exclusive: it fails if anything exists at the name, a link included, and a
/// new random-looking name is tried; a few names taken in a row fail creation.
/// Where no owner-only directory can be made, creation fails and the caller
/// falls back to its failure policy.
pub struct ScratchDir {
    path: PathBuf,
}

impl ScratchDir {
    pub fn create(base: Option<&Path>) -> std::io::Result<Self> {
        let Some(base) = base else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "no temporary directory was supplied",
            ));
        };
        if !base.is_absolute() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "the temporary directory is not an absolute path",
            ));
        }
        for _ in 0..8 {
            let id = crate::hooks::telemetry::new_record_id();
            let name = format!("telltale-hooks-{}", id.trim_start_matches("tth:"));
            let path = base.join(name);
            // Not recursive: fails on any existing entry and never follows a
            // link at the name.
            match create_exclusive_private_dir(&path) {
                Ok(()) => return Ok(Self { path }),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
        }
        Err(std::io::ErrorKind::AlreadyExists.into())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        // Removes links found inside, never what they point to.
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[cfg(unix)]
fn create_exclusive_private_dir(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().mode(0o700).create(path)
}

#[cfg(windows)]
fn create_exclusive_private_dir(path: &Path) -> std::io::Result<()> {
    crate::windows_security::create_owner_only_dir(path)
}

#[cfg(not(any(unix, windows)))]
fn create_exclusive_private_dir(_path: &Path) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "no owner-only temporary directory on this platform",
    ))
}

/// Create `dir` and any missing parents owner-only: `0700` on Unix, and on
/// Windows owned by the user with a protected ACL granting only the user,
/// `SYSTEM` and `Administrators`, which the files later created in them
/// inherit. Directories that already
/// exist keep their permissions on both.
pub fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
    }
    #[cfg(windows)]
    {
        crate::windows_security::create_owner_only_dir_all(dir)
    }
    #[cfg(not(any(unix, windows)))]
    {
        std::fs::create_dir_all(dir)
    }
}

#[cfg(test)]
mod tests;
