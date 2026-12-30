//! Strict readback of one Telltale Hooks JSONL envelope. The runtime owns
//! record production; this module needs neither hooks nor the scan pipeline.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::LazyLock;

use jsonschema::{Validator, options};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use crate::action_record::{
    ACTION_RECORD_V1_CLIENTS, ACTION_RECORD_V1_ID, ActionRecordFinding, ActionRecordV1,
};
use crate::action_record_v2::{ACTION_RECORD_V2_ID, ActionRecordV2};
use crate::clients::ClientId;
use crate::destination_facts::DestinationFacts;
use crate::event::{PrivacySanitizer, SanitizationContext, id_for_logs, validate_rule_ids};
use crate::observation::ObservationStage;

/// Value of the `schema` field of a hooks record.
pub const HOOKS_RECORD_V1_ID: &str = "telltale_hooks.record.v1";
/// Published JSON Schema for the hooks envelope.
pub const HOOKS_RECORD_V1_SCHEMA: &str =
    include_str!("../data/telltale-hooks-record-v1.schema.json");
/// Maximum serialized Hooks JSONL record size, including its line feed. The
/// writer never writes a longer line. Labels are at most 256 bytes each; the
/// variable parts are embedded action records (up to 1 MiB for their own
/// consumer) and their rule/category lists. This allows about sixteen such
/// actions; the actions, summaries and envelope together must fit.
pub const HOOKS_RECORD_MAX_INPUT_BYTES: usize = 16 * 1024 * 1024;
/// Most items in each array of a hooks record: `evaluation.visibility_limits`,
/// `decision.rule_ids` and `decision.categories`, the `session_start`
/// `pinned_over` and `grant` `rule_ids` lifecycle lists, and `telltale`. An
/// upload's `destinations` keep their own bound of 16. Without it, a reader's
/// work for one line was bounded only by its bytes, and redaction of millions
/// of one-byte items took seconds.
///
/// What the writer can reach: visibility limits are a closed, deduplicated
/// vocabulary of about a dozen values and `pinned_over` names at most three
/// sources, so neither comes near it. The decision's lists and a grant's
/// rules are the distinct rules and categories of one call, a few hundred
/// with the bundled content, and a call's actions come from at most 128
/// projected pieces of its input and its history line; operator rules can
/// take these past the bound, and the writer replaces such a record as it
/// does an oversized one. 1024 is also the largest array bound of an action
/// record.
pub const HOOKS_RECORD_MAX_ARRAY_ITEMS: usize = 1024;

#[doc(hidden)]
pub const TELEMETRY_RECORD_TOO_LARGE: &str = "telemetry_record_too_large";

/// What every ID of a hooks host self-protection rule starts with. A grant
/// never covers a finding of such a rule.
pub const HOOKS_HOST_RULE_ID_PREFIX: &str = "tth.tamper.";

#[doc(hidden)]
pub const HOOK_LABEL_MAX_BYTES: usize = 256;
#[doc(hidden)]
pub const HOOK_LABEL_ESCAPE_PREFIX: &str = "tth-esc-";
#[doc(hidden)]
pub const HOOK_TEST_SIGNATURE_RULE_IDS: &[&str] = &["tth.test.ask", "tth.test.deny"];

#[doc(hidden)]
pub fn readable_hook_text(value: &str, max: usize) -> bool {
    !value.trim().is_empty() && value.len() <= max && !value.chars().any(char::is_control)
}

#[doc(hidden)]
pub fn readable_hook_label(value: &str, context: SanitizationContext) -> bool {
    readable_hook_text(value, HOOK_LABEL_MAX_BYTES)
        && value == value.trim()
        && PrivacySanitizer::passes_leave_unchanged(context, value)
}

#[doc(hidden)]
pub fn escaped_hook_label(value: &str) -> bool {
    hex_id(value, HOOK_LABEL_ESCAPE_PREFIX, 32)
}

static VALIDATOR: LazyLock<Validator> = LazyLock::new(|| {
    let schema: Value =
        serde_json::from_str(HOOKS_RECORD_V1_SCHEMA).expect("bundled hooks record schema is JSON");
    options()
        .should_validate_formats(true)
        .build(&schema)
        .expect("bundled hooks record schema compiles")
});

macro_rules! vocabulary {
    ($(#[$meta:meta])* $name:ident { $($(#[$variant_meta:meta])* $variant:ident),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(rename_all = "snake_case")]
        pub enum $name { $($(#[$variant_meta])* $variant),+ }

        #[cfg(test)]
        impl $name {
            const ALL: &'static [Self] = &[$(Self::$variant),+];
        }
    };
}

vocabulary!(
    /// What a record describes; it selects the blocks the record may hold.
    HooksRecordKind {
    /// The verdict for one tool call.
    Decision,
    /// How a decided tool call ended.
    Outcome,
    /// A finding in a tool call's result.
    ResultFinding,
    /// A session, subagent, prompt or grant event.
    Lifecycle,
    /// A hook that could not record its observation; see `error_code`.
    Error
});
vocabulary!(
    /// How much of a tool call Telltale evaluated.
    HooksEvaluationStatus {
    /// Every enabled rule could observe its target.
    Complete,
    /// Evaluated, with `visibility_limits` naming what rules could not see.
    VisibilityLimited,
    /// Not evaluated; `failure_code` names why.
    NotEvaluated
});
vocabulary!(
    /// The acquisition scope of an evaluation.
    HooksCoverage {
    /// The whole window was evaluated.
    WholeSource,
    /// Part of the window was evaluated.
    Partial,
    /// Coverage is not known.
    Unknown
});
vocabulary!(
    /// Which process evaluated a tool call.
    HooksEvaluator {
    /// The long-lived local evaluator.
    Daemon,
    /// The hook process itself.
    InProcess
});
vocabulary!(
    /// How one scan of a tool call's window ended.
    HooksScanResult {
    /// The scan ran and Telltale accepted the window.
    Passed,
    /// Telltale failed the window.
    Refused,
    /// Skipped: a projection past its budget goes to its pieces.
    SkippedPiecesOnly,
    /// Skipped: the recovery budget did not admit it.
    SkippedBudget,
    /// Skipped: the piece time limit had passed.
    SkippedLate,
    /// Not run: with no history, the whole-window scan was this one.
    SameAsWhole,
});
vocabulary!(
    /// How the scan of a call's session history ended.
    HooksHistoryScanResult {
    /// The scan ran and Telltale accepted the window.
    Passed,
    /// Telltale failed the window, or quarantined the call's own line.
    Refused,
    /// Skipped: the recovery budget did not admit it.
    SkippedBudget,
    /// Skipped: the time limit had passed.
    SkippedLate
});
vocabulary!(
    /// Whether the runtime returned its verdicts to the harness.
    HooksMode {
    /// Verdicts are returned to the harness.
    Enforce,
    /// Verdicts are recorded only.
    Observe
});
vocabulary!(
    /// The verdict the runtime reached for a tool call.
    HooksVerdict {
    /// Let the call run.
    Allow,
    /// Ask the user before the call runs.
    Ask,
    /// Block the call.
    Deny
});
vocabulary!(
    /// How much of the protection of a harness's own files, directory and launch is
    /// enforced (`hooks.harness_protection`), where that is not all of it.
    HooksHarnessProtectionLevel {
    /// Its rules are only recorded.
    Monitor,
    /// Those that only ask are only recorded.
    Standard
});
vocabulary!(
    /// A verdict returned in place of the one reached, as when a harness
    /// without an approval prompt is given a deny for an ask.
    HooksReturnedVerdict {
    /// A deny was returned.
    Deny
});
vocabulary!(
    /// Why the runtime reached its verdict.
    HooksDecisionBasis {
    /// No Telltale action was anchored at the call.
    NoFinding,
    /// Scored, but below every threshold.
    BelowThreshold,
    /// The call's own score reached a threshold.
    ActionScore,
    /// The session's lifetime score, or a rolling risk window, reached a
    /// threshold.
    SessionScore,
    /// Earlier denials in the session reached their limit.
    RepeatedDenials,
    /// The hook could not evaluate; `on_error` applied.
    EvaluationGap,
    /// The tool input could not be fully evaluated; `on_unevaluable`
    /// applied.
    UnevaluableInput,
});
vocabulary!(
    /// The unit of a rolling risk window.
    HooksWindowUnit {
    /// A window of seconds.
    Seconds,
    /// A window of tool calls.
    Commands
});
vocabulary!(
    /// How far an operator grant reaches.
    HooksGrantScope {
    /// The one offered call.
    Once,
    /// The rest of the session.
    Session,
    /// The project.
    Project,
    /// The user's sessions.
    User
});
vocabulary!(
    /// Why a grant was refused.
    HooksGrantRefusal {
    /// A subagent's prompt, or a harness that takes no grant line.
    NotUserPrompt,
    /// No stopped call was waiting for a grant.
    NoOffer
});
vocabulary!(
    /// How a tool call ended, as the harness reported it.
    HooksOutcomeResult {
    /// The call completed.
    Completed,
    /// The call failed.
    Failed,
    /// The call was interrupted.
    Interrupted,
    /// The call did not run.
    NotExecuted,
    /// The result is not known.
    Unknown
});
vocabulary!(
    /// Whether the harness respected the returned verdict.
    HooksEnforcement {
    /// A returned deny held: the call did not run.
    Honored,
    /// A returned deny did not hold: the call ran.
    Violated,
    /// A returned ask ended with the call not run.
    Declined,
    /// A returned ask ended with the call run.
    ProceededAfterAsk,
    /// No block was returned: the verdict was allow, or only recorded.
    NotReturned,
    /// No decision was recorded for the call.
    NoDecision,
    /// Enforcement is not known.
    Unknown,
});

/// One observation recorded by Telltale Hooks. Use [`Self::from_json`] or
/// [`Self::validate`] at a trust boundary; serde alone does not validate it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HooksRecordV1 {
    /// Always [`HOOKS_RECORD_V1_ID`].
    pub schema: String,
    /// The record's opaque identity.
    pub record_id: String,
    /// When the runtime wrote the record (RFC 3339).
    pub recorded_at: String,
    /// What the record describes; it selects the blocks below.
    pub kind: HooksRecordKind,
    /// The Telltale build that wrote the record.
    pub producer: HooksProducer,
    /// The harness and hook that reported the observation.
    pub harness: HooksHarness,
    /// The harness session the observation belongs to.
    pub session: HooksSession,
    /// The tool call, by labels and an input hash.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<HooksAction>,
    /// How Telltale evaluated the call.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evaluation: Option<HooksEvaluation>,
    /// The verdict, for a `decision` record.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision: Option<HooksDecision>,
    /// How a decided call ended, for an `outcome` record.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcome: Option<HooksOutcome>,
    /// The lifecycle event, for a `lifecycle` record.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lifecycle: Option<HooksLifecycle>,
    /// The closed error code of an `error` record.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    /// How long an `error` record's call waited for its session lock.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lock_wait_ms: Option<u64>,
    /// The unmodified Telltale action records the call produced.
    pub telltale: Vec<HooksActionEntry>,
}

/// The Telltale build that wrote a record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HooksProducer {
    /// The producer name.
    pub name: String,
    /// The producer's Telltale version.
    pub version: String,
    /// The Git revision the producer was built from.
    pub telltale_rev: String,
    /// The semantic identity of the rules that evaluated the call, when known.
    pub semantic_identity: Option<String>,
}

/// The harness and hook that reported an observation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HooksHarness {
    /// The harness adapter name, such as `claude-code`.
    pub name: String,
    /// The harness's hook event label.
    pub hook_event: String,
    /// The harness's permission mode label, when reported.
    pub permission_mode: Option<String>,
}

crate::debug_for_logs!(HooksSession { agent_type, cwd_sha256 } instead {
    session_id: id_for_logs("session", session_id),
    agent_id: agent_id.as_deref().map(|id| id_for_logs("agent", id)),
    prompt_id: prompt_id.as_deref().map(|id| id_for_logs("source-event", id)),
});

/// The harness session an observation belongs to. Labels are bounded
/// as the telemetry envelope ADR describes.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HooksSession {
    /// The harness session ID; empty for records without a session.
    pub session_id: String,
    /// The subagent ID, when a subagent made the call.
    pub agent_id: Option<String>,
    /// The subagent type, when reported.
    pub agent_type: Option<String>,
    /// The prompt ID, when reported.
    pub prompt_id: Option<String>,
    /// SHA-256 of the working directory, when reported.
    pub cwd_sha256: Option<String>,
}

/// One tool call, without its input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HooksAction {
    /// The harness's tool call ID, when reported.
    pub tool_use_id: Option<String>,
    /// The harness's tool name, when reported.
    pub tool_name: Option<String>,
    /// SHA-256 of the tool input, when present.
    pub input_sha256: Option<String>,
}

/// How Telltale evaluated one tool call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HooksEvaluation {
    /// How much of the call was evaluated.
    pub status: HooksEvaluationStatus,
    /// The acquisition scope, when evaluated.
    pub coverage: Option<HooksCoverage>,
    /// Closed reasons enabled rules could not see their targets.
    pub visibility_limits: Vec<String>,
    /// The closed reason the call was not fully evaluated.
    pub failure_code: Option<String>,
    /// Journal lines in the evaluated window.
    pub window_records: u64,
    /// Whether the window was cut to its bound.
    pub window_truncated: bool,
    /// Milliseconds spent preparing the evaluation.
    pub build_ms: Option<u64>,
    /// Milliseconds spent scanning.
    pub scan_ms: Option<u64>,
    /// Absent on old records; explicitly null when no wait was measured.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub lock_wait_ms: Option<Option<u64>>,
    /// Which process evaluated the call.
    pub evaluator: HooksEvaluator,
    /// Why the call was evaluated in-process instead of by the evaluator.
    pub evaluator_fallback: Option<String>,
    /// What each scan of the call did.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scans: Option<HooksScans>,
}

/// What the scans of one call did: counts, closed results and
/// milliseconds, never content. Counts and times add up over every evaluation
/// of the call; `whole`, `together` and `history` describe the last one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HooksScans {
    /// Variants of the call's input that were projected.
    pub variants: u64,
    /// How the scan of the whole window ended.
    pub whole: Option<HooksScanResult>,
    /// How the scan of the variants together ended.
    pub together: Option<HooksScanResult>,
    /// Absent on old records; explicitly null when no history scan ran.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub history: Option<Option<HooksHistoryScanResult>>,
    /// Pieces of the input that were scanned.
    pub pieces_scanned: u64,
    /// Pieces the input was split into.
    pub pieces_total: u64,
    /// Scanned pieces Telltale failed.
    pub pieces_refused: u64,
    /// The closed failure code of the first refused piece.
    pub first_refusal: Option<String>,
    /// Milliseconds of whole-window scans.
    pub whole_ms: u64,
    /// Milliseconds of variant scans.
    pub together_ms: u64,
    /// Milliseconds of piece scans.
    pub pieces_ms: u64,
    /// Milliseconds of history scans.
    pub history_ms: u64,
}

// Serde's ordinary Option decodes both an absent field and null as None.
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

/// The rolling risk window whose threshold decided a verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HooksRiskWindow {
    /// The window's unit.
    pub unit: HooksWindowUnit,
    /// The window's length in `unit`s.
    pub size: u32,
    /// The risk the window held, the call's own score included.
    pub score: u64,
    /// The ask or deny threshold the score reached, by the verdict.
    pub threshold: u64,
}

/// The verdict for one tool call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HooksDecision {
    /// Whether verdicts were returned to the harness.
    pub mode: HooksMode,
    /// The verdict reached.
    pub verdict: HooksVerdict,
    /// Whether a verdict was returned to the harness.
    pub returned: bool,
    /// The verdict returned in place of `verdict`, if it differed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub returned_verdict: Option<HooksReturnedVerdict>,
    /// Why the verdict was reached.
    pub basis: HooksDecisionBasis,
    /// Present only when a rolling risk window decided the verdict; `basis`
    /// is then `session_score`. Absent on records written before it existed.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub risk_window: Option<HooksRiskWindow>,
    /// The call's own score.
    pub action_score: u64,
    /// The session's score before the call.
    pub session_score_before: u64,
    /// The session's score including the call.
    pub session_score_after: u64,
    /// Calls denied earlier in the session.
    pub denied_attempts_before: u32,
    /// The distinct rule IDs of the call's findings.
    pub rule_ids: Vec<String>,
    /// The distinct categories of the call's findings.
    pub categories: Vec<String>,
    /// The operator grant that allowed the call, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grant: Option<HooksGrant>,
    /// Present only when `hooks.harness_protection` kept matched rules out of an
    /// enforced verdict. Absent on records written before it existed.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub harness_protection: Option<HooksHarnessProtection>,
}

/// Rules about a harness that matched and were only recorded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HooksHarnessProtection {
    /// The level in effect.
    pub level: HooksHarnessProtectionLevel,
    /// The verdict the call's score alone reaches with every rule counted.
    pub verdict: HooksVerdict,
    /// The call's score without `rule_ids`; the decision's verdict is reached on it.
    pub counted_score: u64,
    /// The rules, and the chains that need one of them, that did not count.
    pub rule_ids: Vec<String>,
}

/// An operator grant that allowed a call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HooksGrant {
    /// How far the grant reaches.
    pub scope: HooksGrantScope,
    /// The record or grant ID that established the grant.
    pub granted_by: String,
}

/// How a decided tool call ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HooksOutcome {
    /// The call's result as the harness reported it.
    pub result: HooksOutcomeResult,
    /// The hook event that reported the result.
    pub established_by: String,
    /// The decision record for the call, when known.
    pub decision_record_id: Option<String>,
    /// The verdict of that decision.
    pub prior_verdict: Option<HooksVerdict>,
    /// Whether that decision was returned.
    pub prior_returned: Option<bool>,
    /// The verdict returned in place of `prior_verdict`, if it differed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prior_returned_verdict: Option<HooksReturnedVerdict>,
    /// Whether the returned verdict held.
    pub enforcement: HooksEnforcement,
    /// The call's duration, when reported.
    pub duration_ms: Option<u64>,
    /// The earlier outcome record this one replaces, if any.
    pub supersedes: Option<String>,
}

/// A session, subagent, prompt or grant event, tagged by `event`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case", deny_unknown_fields)]
pub enum HooksLifecycle {
    /// A session started.
    SessionStart {
        source: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        pinned_over: Option<Vec<String>>,
    },
    /// A session ended, with its totals.
    SessionEnd {
        reason: Option<String>,
        cumulative_score: u64,
        scored_actions: u64,
        denied_attempts: u64,
        asked_attempts: u64,
        subagents: u64,
        unsettled_calls: u64,
    },
    /// A subagent started.
    SubagentStart {
        agent_id: String,
        agent_type: Option<String>,
    },
    /// A subagent stopped.
    SubagentStop {
        agent_id: String,
        agent_type: Option<String>,
    },
    /// The harness showed a permission prompt.
    PermissionPrompt {},
    /// The user submitted a prompt, by hash and length only.
    UserPrompt {
        prompt_sha256: String,
        prompt_bytes: u64,
    },
    /// An operator granted a stopped call.
    Grant {
        scope: HooksGrantScope,
        tool: String,
        rule_ids: Vec<String>,
        offer_record_id: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        grant_id: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        project_sha256: Option<String>,
    },
    /// A grant was refused.
    GrantRefused { cause: HooksGrantRefusal },
    /// A standing grant was revoked.
    GrantRevoked { grant_id: String },
    /// Any other lifecycle hook.
    Other {},
}

/// One Telltale action in a record, with its delivery key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HooksActionEntry {
    /// The action record's delivery key.
    pub delivery_key: String,
    /// The unmodified action record.
    pub record: HooksActionRecord,
    /// An upload's destination facts, beside the record.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destinations: Option<DestinationFacts>,
}

/// One Telltale action record in a hooks envelope, unmodified: v1
/// (`telltale.action.v1`) for a client v1 can name, and v2
/// (`telltale.action.v2`) for any other. v1 is frozen with a closed client
/// vocabulary, so a client added later has only v2 records; a client v1 can
/// name never gets v2 here, so each client has one encoding. Both carry the
/// fields the envelope reads with the same meaning, and the same delivery key
/// for the same action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum HooksActionRecord {
    /// A `telltale.action.v1` record.
    V1(ActionRecordV1),
    /// A `telltale.action.v2` record.
    V2(ActionRecordV2),
}

macro_rules! shared_field {
    ($record:expr, $field:ident) => {
        match $record {
            HooksActionRecord::V1(record) => &record.$field,
            HooksActionRecord::V2(record) => &record.$field,
        }
    };
}

impl HooksActionRecord {
    /// Whether a hooks envelope carries `client`'s actions as v1 records.
    pub fn uses_v1(client: ClientId) -> bool {
        ACTION_RECORD_V1_CLIENTS.contains(&client)
    }

    /// The record's schema ID.
    pub fn schema(&self) -> &str {
        shared_field!(self, schema)
    }

    /// The record's delivery key.
    pub fn delivery_key(&self) -> String {
        match self {
            Self::V1(record) => record.delivery_key(),
            Self::V2(record) => record.delivery_key(),
        }
    }

    /// The record's client name.
    pub fn client(&self) -> &str {
        shared_field!(self, client)
    }

    /// The record's source ID.
    pub fn source_id(&self) -> &str {
        shared_field!(self, source_id)
    }

    /// The record's semantic identity.
    pub fn semantic_identity(&self) -> &str {
        shared_field!(self, semantic_identity)
    }

    /// The action's observation stage.
    pub fn stage(&self) -> ObservationStage {
        *shared_field!(self, stage)
    }

    /// Empties the text of its evidence, as of a field cut on both sides. Its delivery
    /// key does not depend on that.
    pub fn withhold_evidence(&mut self) {
        let evidence = match self {
            Self::V1(record) => &mut record.evidence,
            Self::V2(record) => &mut record.evidence,
        };
        for evidence in evidence {
            evidence.redacted_value.clear();
            evidence.highlight = None;
            evidence.elided_before = true;
            evidence.elided_after = true;
        }
    }

    /// The action's source-reported time.
    pub fn occurred_at(&self) -> Option<&str> {
        shared_field!(self, occurred_at).as_deref()
    }

    /// The action's promotion score.
    pub fn promotion_score(&self) -> u64 {
        *shared_field!(self, promotion_score)
    }

    /// The action's rule IDs.
    pub fn rule_ids(&self) -> &[String] {
        shared_field!(self, rule_ids)
    }

    /// The action's categories.
    pub fn categories(&self) -> &[String] {
        shared_field!(self, categories)
    }

    /// The action's canonical findings.
    pub fn canonical_findings(&self) -> &[ActionRecordFinding] {
        shared_field!(self, canonical_findings)
    }
}

/// Stable categories for hooks consumer failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HooksRecordErrorCategory {
    /// The line is not JSON.
    Malformed,
    /// The record version is not supported.
    Version,
    /// The line is too large or does not match the schema.
    Structure,
    /// A delivery key or action source does not match.
    Identity,
    /// The record is internally inconsistent or carries unredacted text.
    Semantic,
}

/// Closed diagnostic data; never contains input text or a parser error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HooksRecordError {
    category: HooksRecordErrorCategory,
    code: &'static str,
}

impl HooksRecordError {
    const fn new(category: HooksRecordErrorCategory, code: &'static str) -> Self {
        Self { category, code }
    }

    /// The failure category.
    pub const fn category(self) -> HooksRecordErrorCategory {
        self.category
    }

    /// The closed failure code.
    pub const fn code(self) -> &'static str {
        self.code
    }
}

impl fmt::Display for HooksRecordError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "hooks record error: {}", self.code)
    }
}

impl std::error::Error for HooksRecordError {}

use HooksRecordErrorCategory::{Identity, Malformed, Semantic, Structure, Version};

macro_rules! rejection_codes {
    ($($name:ident: $category:ident => $code:literal),+ $(,)?) => {
        $(const $name: HooksRecordError = HooksRecordError::new($category, $code);)+
        impl HooksRecordError {
            /// Closed vocabulary returned by the strict record reader.
            pub const CODES: &'static [&'static str] = &[$($code),+];
            /// The same diagnostic used when a reader rejects before buffering.
            pub const INPUT_TOO_LARGE_CODE: &'static str = INPUT_TOO_LARGE.code();
        }
    };
}

rejection_codes! {
    ACTION_SOURCE_MISMATCH: Identity => "action_source_mismatch",
    DELIVERY_KEY_MISMATCH: Identity => "delivery_key_mismatch",
    FINDING_SUMMARY_MISMATCH: Semantic => "finding_summary_mismatch",
    INCONSISTENT_EVALUATION: Semantic => "inconsistent_evaluation",
    INCONSISTENT_GRANT: Semantic => "inconsistent_grant",
    INCONSISTENT_KIND: Semantic => "inconsistent_kind",
    INCONSISTENT_LIFECYCLE: Semantic => "inconsistent_lifecycle",
    INCONSISTENT_OUTCOME: Semantic => "inconsistent_outcome",
    INCONSISTENT_VERDICT: Semantic => "inconsistent_verdict",
    INPUT_TOO_LARGE: Structure => "input_too_large",
    INVALID_ACTION: Semantic => "invalid_action_record",
    INVALID_DESTINATIONS: Semantic => "invalid_destinations",
    MALFORMED_JSON: Malformed => "malformed_json",
    SCHEMA_MISMATCH: Structure => "schema_mismatch",
    SCORE_MISMATCH: Semantic => "score_mismatch",
    UNREDACTED_TEXT: Semantic => "unredacted_text",
    UNSUPPORTED_RECORD_VERSION: Version => "unsupported_record_version",
}

impl HooksRecordV1 {
    /// Read one complete JSON object, optionally including its trailing JSONL
    /// newline. Reserve one byte for the line feed if it is not supplied.
    /// Redaction is a fixed-point check under the current sanitizer.
    pub fn from_json(bytes: &[u8]) -> Result<Self, HooksRecordError> {
        let value = checked_value(bytes)?;
        check_embedded_actions(&value)?;
        drop(value);
        // Deserialize from bytes so duplicate members are rejected, even
        // though the JSON Schema validator takes an already parsed Value.
        let record: Self = serde_json::from_slice(bytes).map_err(|_| SCHEMA_MISMATCH)?;
        record.validate_semantics()?;
        Ok(record)
    }

    /// Apply the same wire and semantic checks to an in-process record.
    pub fn validate(&self) -> Result<(), HooksRecordError> {
        let bytes = serde_json::to_vec(self).map_err(|_| SCHEMA_MISMATCH)?;
        let value = checked_value(&bytes)?;
        check_embedded_actions(&value)?;
        self.validate_semantics()
    }

    fn validate_semantics(&self) -> Result<(), HooksRecordError> {
        self.validate_kind()?;
        for action in &self.telltale {
            if action.delivery_key != action.record.delivery_key() {
                return Err(DELIVERY_KEY_MISMATCH);
            }
            let record = &action.record;
            let hook_source = ClientId::from_name(record.client())
                .is_some_and(|client| client.owns_hook_journal(record.source_id()));
            // Before native hook journals, the integrated 0.7.2 development
            // build read every hook through its Claude-format window.
            let legacy_source = self.producer.version == "0.7.2"
                && record.client() == "claude"
                && record.source_id() == "claude.projects";
            let stage = if self.kind == HooksRecordKind::ResultFinding {
                ObservationStage::ToolResultReturned
            } else {
                ObservationStage::ToolRequested
            };
            if !(hook_source || legacy_source)
                || self.producer.semantic_identity.as_deref() != Some(record.semantic_identity())
                || record.stage() != stage
            {
                return Err(ACTION_SOURCE_MISMATCH);
            }
            if let Some(facts) = &action.destinations
                && (!record
                    .rule_ids()
                    .iter()
                    .any(|id| id == "exfil.outbound_upload")
                    || !facts.is_valid())
            {
                return Err(INVALID_DESTINATIONS);
            }
            // A v2 record holds its own destination facts: the entry's are
            // the same, so a consumer reads them in one place.
            if let HooksActionRecord::V2(record) = record
                && record.destinations != action.destinations
            {
                return Err(INVALID_DESTINATIONS);
            }
        }
        if let Some(evaluation) = &self.evaluation {
            evaluation.validate(self.kind)?;
        }
        if let Some(decision) = &self.decision {
            decision.validate(self.kind, self.evaluation.as_ref(), &self.telltale)?;
        }
        if let Some(outcome) = &self.outcome {
            outcome.validate(&self.harness, self.error_code.as_deref())?;
        }
        if let Some(lifecycle) = &self.lifecycle {
            lifecycle.validate(&self.harness, &self.session)?;
        }
        self.validate_text()
    }

    fn validate_kind(&self) -> Result<(), HooksRecordError> {
        use HooksRecordKind::*;
        let evaluated = matches!(self.kind, Decision | ResultFinding);
        let size_error =
            self.kind == Error && self.error_code.as_deref() == Some(TELEMETRY_RECORD_TOO_LARGE);
        let outcome = self.kind == Outcome;
        let requires_action = evaluated
            || self.kind == Outcome
            || matches!(self.lifecycle, Some(HooksLifecycle::PermissionPrompt {}));
        if self.evaluation.is_some() != evaluated
            || self.decision.is_some() != evaluated
            || self.outcome.is_some() != (self.kind == Outcome)
            || self.lifecycle.is_some() != (self.kind == Lifecycle)
            || (!evaluated && !self.telltale.is_empty())
            || (self.kind == ResultFinding && self.telltale.is_empty())
            || (self.kind != Error && self.action.is_some() != requires_action)
            || (self.kind != Error && self.lock_wait_ms.is_some())
            || (size_error && self.lock_wait_ms.is_some())
            || (self.kind == Error && self.error_code.is_none())
            || (!matches!(self.kind, Error | Outcome) && self.error_code.is_some())
            || self.action.as_ref().is_some_and(|action| {
                action.tool_name.is_none()
                    || (action.input_sha256.is_none()
                        && (!(outcome || size_error) || action.tool_use_id.is_none()))
                    || (outcome && action.input_sha256.is_some())
            })
        {
            return Err(INCONSISTENT_KIND);
        }
        Ok(())
    }

    fn validate_text(&self) -> Result<(), HooksRecordError> {
        use SanitizationContext::{Diagnostic, Metadata, Summary};
        let view = Option::<String>::as_deref;
        check_text(
            Metadata,
            [self.producer.version.as_str(), self.harness.name.as_str()],
        )?;
        let no_session = self.session.session_id.is_empty()
            && (self.kind == HooksRecordKind::Error
                || self
                    .lifecycle
                    .as_ref()
                    .is_some_and(HooksLifecycle::is_terminal));
        check_labels(
            Metadata,
            [
                (!no_session).then_some(self.session.session_id.as_str()),
                (!(no_session
                    && self.kind == HooksRecordKind::Error
                    && self.harness.hook_event.is_empty()))
                .then_some(self.harness.hook_event.as_str()),
                view(&self.harness.permission_mode),
                view(&self.session.agent_id),
                view(&self.session.agent_type),
                view(&self.session.prompt_id),
                self.action
                    .as_ref()
                    .and_then(|action| view(&action.tool_use_id)),
                self.action
                    .as_ref()
                    .and_then(|action| view(&action.tool_name)),
                self.outcome
                    .as_ref()
                    .map(|outcome| outcome.established_by.as_str()),
            ]
            .into_iter()
            .flatten(),
        )?;
        check_text(Diagnostic, self.error_code.as_deref())?;
        if let Some(evaluation) = &self.evaluation {
            check_text(
                Diagnostic,
                evaluation
                    .failure_code
                    .as_deref()
                    .into_iter()
                    .chain(evaluation.evaluator_fallback.as_deref())
                    .chain(
                        evaluation
                            .scans
                            .as_ref()
                            .and_then(|s| view(&s.first_refusal)),
                    ),
            )?;
            check_text(
                Metadata,
                evaluation.visibility_limits.iter().map(String::as_str),
            )?;
        }
        match &self.lifecycle {
            Some(HooksLifecycle::SessionStart {
                source,
                pinned_over,
            }) => {
                check_labels(Metadata, view(source))?;
                check_text(Metadata, pinned_over.iter().flatten().map(String::as_str))?;
            }
            Some(HooksLifecycle::SessionEnd { reason, .. }) => check_labels(Summary, view(reason))?,
            Some(
                HooksLifecycle::SubagentStart {
                    agent_id,
                    agent_type,
                }
                | HooksLifecycle::SubagentStop {
                    agent_id,
                    agent_type,
                },
            ) => {
                check_labels(
                    Metadata,
                    std::iter::once(agent_id.as_str()).chain(view(agent_type)),
                )?;
            }
            Some(HooksLifecycle::Grant { tool, .. }) => check_labels(Metadata, [tool.as_str()])?,
            _ => {}
        }
        Ok(())
    }
}

fn checked_value(bytes: &[u8]) -> Result<Value, HooksRecordError> {
    if bytes.len() > HOOKS_RECORD_MAX_INPUT_BYTES
        || (bytes.len() == HOOKS_RECORD_MAX_INPUT_BYTES && !bytes.ends_with(b"\n"))
    {
        return Err(INPUT_TOO_LARGE);
    }
    let value: Value = serde_json::from_slice(bytes).map_err(|_| MALFORMED_JSON)?;
    if let Some(schema) = value.get("schema").and_then(Value::as_str)
        && schema != HOOKS_RECORD_V1_ID
    {
        return Err(UNSUPPORTED_RECORD_VERSION);
    }
    if !VALIDATOR.is_valid(&value) {
        // Keep the cross-field diagnostic when the wire schema also rejects
        // a contradictory local_only claim.
        let conflicting_local_only = value["telltale"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|entry| entry.get("destinations"))
            .any(|facts| {
                facts["local_only"] == true
                    && (facts["complete"] == false
                        || facts["destinations"]
                            .as_array()
                            .is_some_and(|entries| !entries.is_empty()))
            });
        if conflicting_local_only {
            return Err(INVALID_DESTINATIONS);
        }
        return Err(SCHEMA_MISMATCH);
    }
    Ok(value)
}

fn check_embedded_actions(value: &Value) -> Result<(), HooksRecordError> {
    for entry in value["telltale"].as_array().ok_or(SCHEMA_MISMATCH)? {
        let bytes = serde_json::to_vec(&entry["record"]).map_err(|_| INVALID_ACTION)?;
        match entry["record"]["schema"].as_str() {
            Some(ACTION_RECORD_V1_ID) => {
                ActionRecordV1::from_json(&bytes).map_err(|_| INVALID_ACTION)?;
            }
            Some(ACTION_RECORD_V2_ID) => {
                let record = ActionRecordV2::from_json(&bytes).map_err(|_| INVALID_ACTION)?;
                // v1 names this client: its actions are v1 records here.
                if ClientId::from_name(&record.client).is_none_or(HooksActionRecord::uses_v1) {
                    return Err(INVALID_ACTION);
                }
            }
            _ => return Err(INVALID_ACTION),
        }
    }
    Ok(())
}

fn check_text<'a>(
    context: SanitizationContext,
    texts: impl IntoIterator<Item = &'a str>,
) -> Result<(), HooksRecordError> {
    if !texts
        .into_iter()
        .all(|text| PrivacySanitizer::passes_leave_unchanged(context, text))
    {
        return Err(UNREDACTED_TEXT);
    }
    Ok(())
}

fn hex_id(value: &str, prefix: &str, digits: usize) -> bool {
    value.strip_prefix(prefix).is_some_and(|suffix| {
        suffix.len() == digits
            && suffix
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    })
}

fn check_labels<'a>(
    context: SanitizationContext,
    labels: impl IntoIterator<Item = &'a str>,
) -> Result<(), HooksRecordError> {
    if !labels
        .into_iter()
        .all(|label| escaped_hook_label(label) || readable_hook_label(label, context))
    {
        return Err(UNREDACTED_TEXT);
    }
    Ok(())
}

impl HooksEvaluation {
    fn validate(&self, kind: HooksRecordKind) -> Result<(), HooksRecordError> {
        if self.scans.as_ref().is_some_and(|scans| {
            kind != HooksRecordKind::Decision
                || scans.pieces_refused > scans.pieces_scanned
                || scans.pieces_scanned > scans.pieces_total
                || (scans.first_refusal.is_some() && scans.pieces_refused == 0)
        }) {
            return Err(INCONSISTENT_EVALUATION);
        }
        Ok(())
    }
}

impl HooksDecision {
    fn validate(
        &self,
        kind: HooksRecordKind,
        evaluation: Option<&HooksEvaluation>,
        actions: &[HooksActionEntry],
    ) -> Result<(), HooksRecordError> {
        use HooksDecisionBasis::*;
        use HooksVerdict::*;
        let result_finding = kind == HooksRecordKind::ResultFinding;
        let should_return =
            self.mode == HooksMode::Enforce && self.verdict != Allow && self.grant.is_none();
        if self.returned != should_return
            || (self.returned_verdict.is_some() && (!self.returned || self.verdict != Ask))
            || (result_finding && (self.verdict != Allow || self.basis != BelowThreshold))
        {
            return Err(INCONSISTENT_VERDICT);
        }
        // A grant covers the rules that count.
        let recorded_only = self.harness_protection.iter();
        let recorded_only: Vec<_> = recorded_only.flat_map(|p| &p.rule_ids).collect();
        let counting = || {
            self.rule_ids
                .iter()
                .filter(|id| !recorded_only.contains(id))
        };
        if let Some(grant) = &self.grant
            && (self.mode != HooksMode::Enforce
                || self.verdict == Allow
                || !matches!(self.basis, ActionScore | SessionScore | RepeatedDenials)
                || !evaluation
                    .is_some_and(|evaluation| evaluation.status == HooksEvaluationStatus::Complete)
                || counting().next().is_none()
                || counting().any(|id| id.starts_with(HOOKS_HOST_RULE_ID_PREFIX))
                || !valid_grant_reference(grant))
        {
            return Err(INCONSISTENT_GRANT);
        }
        let score = actions
            .iter()
            .map(|action| action.record.promotion_score())
            .max()
            .unwrap_or(0);
        // What the verdict was reached on.
        let counted = self
            .harness_protection
            .as_ref()
            .map_or(score, |left_out| left_out.counted_score);
        if let Some(left_out) = &self.harness_protection
            && (self.mode != HooksMode::Enforce
                || counted > score
                || left_out.rule_ids.is_empty()
                || !left_out.rule_ids.is_sorted_by(|a, b| a < b)
                || !left_out
                    .rule_ids
                    .iter()
                    .all(|id| self.rule_ids.contains(id)))
        {
            return Err(INCONSISTENT_VERDICT);
        }
        let before = self.session_score_before;
        let after = self.session_score_after;
        // A request reports only the increase after saturation. Test
        // signatures and grants can leave the session score unchanged. The
        // record does not say whether the built-in test signatures were on.
        let test_signature = !self.rule_ids.is_empty()
            && self
                .rule_ids
                .iter()
                .all(|id| HOOK_TEST_SIGNATURE_RULE_IDS.contains(&id.as_str()));
        let expected_after = before.saturating_add(score);
        // A window decides only a scored call that it counts, and holds at
        // most what the session counted before the call plus the call's own
        // score: the window keeps a share of the same points. The schema
        // keeps its size and threshold positive.
        if let Some(window) = self.risk_window
            && (self.basis != SessionScore
                || self.verdict == Allow
                || counted == 0
                || window.score < window.threshold
                || window.score < counted
                || window.score > expected_after)
        {
            return Err(INCONSISTENT_VERDICT);
        }
        let increase = expected_after - before;
        let test_score = test_signature && self.action_score == score;
        let consistent_score = if result_finding {
            after == expected_after && self.action_score == score
        } else if self.grant.is_some() {
            after == before && (self.action_score == increase || test_score)
        } else {
            (after == expected_after && self.action_score == increase)
                || (after == before && test_score)
        };
        if !consistent_score {
            return Err(SCORE_MISMATCH);
        }
        let rules: BTreeSet<_> = actions
            .iter()
            .flat_map(|action| action.record.rule_ids())
            .collect();
        let categories: BTreeSet<_> = actions
            .iter()
            .flat_map(|action| action.record.categories())
            .collect();
        if !self.rule_ids.iter().eq(rules) || !self.categories.iter().eq(categories) {
            return Err(FINDING_SUMMARY_MISMATCH);
        }
        Ok(())
    }
}

fn valid_grant_reference(grant: &HooksGrant) -> bool {
    match grant.scope {
        HooksGrantScope::Once | HooksGrantScope::Session => hex_id(&grant.granted_by, "tth:", 32),
        HooksGrantScope::Project | HooksGrantScope::User => hex_id(&grant.granted_by, "g-", 12),
    }
}

impl HooksOutcome {
    fn validate(
        &self,
        harness: &HooksHarness,
        error_code: Option<&str>,
    ) -> Result<(), HooksRecordError> {
        use HooksEnforcement as E;
        use HooksOutcomeResult::{NotExecuted, Unknown};
        use HooksVerdict::{Allow, Ask, Deny};
        let prior = self.decision_record_id.is_some();
        if prior != self.prior_verdict.is_some()
            || prior != self.prior_returned.is_some()
            || self
                .decision_record_id
                .iter()
                .chain(&self.supersedes)
                .any(|id| !hex_id(id, "tth:", 32))
            || (self.prior_returned == Some(true) && self.prior_verdict == Some(Allow))
            || (self.prior_returned_verdict.is_some()
                && (self.prior_returned != Some(true) || self.prior_verdict != Some(Ask)))
            || self.established_by != harness.hook_event
            || error_code.is_some_and(|code| {
                code != "outcome_ambiguous"
                    || self.result != Unknown
                    || self.supersedes.is_none()
                    || !prior
            })
        {
            return Err(INCONSISTENT_OUTCOME);
        }
        let verdict = if self.prior_returned_verdict.is_some() {
            Some(Deny)
        } else {
            self.prior_verdict
        };
        let expected = match (self.prior_returned, verdict, self.result) {
            (None, _, _) => E::NoDecision,
            (Some(true), Some(Deny), NotExecuted) => E::Honored,
            (Some(true), Some(Ask), NotExecuted) => E::Declined,
            (Some(true), _, Unknown) => E::Unknown,
            (Some(true), Some(Deny), _) => E::Violated,
            (Some(true), Some(Ask), _) => E::ProceededAfterAsk,
            _ => E::NotReturned,
        };
        if self.enforcement != expected {
            return Err(INCONSISTENT_OUTCOME);
        }
        Ok(())
    }
}

impl HooksLifecycle {
    fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::GrantRevoked { .. }
                | Self::Grant {
                    scope: HooksGrantScope::Project | HooksGrantScope::User,
                    ..
                }
        )
    }

    fn validate(
        &self,
        harness: &HooksHarness,
        session: &HooksSession,
    ) -> Result<(), HooksRecordError> {
        use HooksGrantScope::{Project, User};
        let invalid = INCONSISTENT_LIFECYCLE;
        match self {
            Self::Grant {
                scope,
                rule_ids,
                grant_id,
                project_sha256,
                ..
            } => {
                let terminal = matches!(scope, Project | User);
                if terminal != grant_id.is_some()
                    || (*scope == Project) != project_sha256.is_some()
                    || validate_rule_ids(rule_ids).is_err()
                    || rule_ids.is_empty()
                    || !rule_ids.windows(2).all(|pair| pair[0] < pair[1])
                {
                    return Err(invalid);
                }
            }
            Self::SessionStart {
                pinned_over: Some(sources),
                ..
            } if !sources.windows(2).all(|pair| pair[0] < pair[1]) => {
                return Err(invalid);
            }
            _ => {}
        }
        if self.is_terminal()
            && (harness.hook_event != "terminal" || !session.session_id.is_empty())
        {
            return Err(invalid);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
