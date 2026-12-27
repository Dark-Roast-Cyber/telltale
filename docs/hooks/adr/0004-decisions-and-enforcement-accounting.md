# ADR 0004: Host promotion policy, never `allow`, outcome-based enforcement accounting

Status: Accepted (2026-11-04)

## Decision

1. **Policy is host-owned** (Telltale's contract: promotion thresholds belong
   to the host). Defaults follow Telltale's bands: `ask` at action score 50,
   `deny` at 90; cumulative session score `ask` at 150, `deny` at 300 (off
   unless set since the
   [rolling risk addendum](#addendum-2026-12-16-rolling-risk-windows)); after
   3 denied attempts any scored call is denied. Unscored calls are always
   allowed: history raises scrutiny of risky calls, it never blocks benign
   ones. The session ledger counts denied attempts too, because intent
   matters for repeated bypass attempts.
2. **Never return `allow`**. In Claude Code a hook `allow` skips permission
   prompts; the hook only adds restrictions. No-opinion is "print nothing".
3. **Enforcement is accounted from outcomes, not decisions.** A returned
   `deny` is `honored` only when the harness settles the call without a
   result (`PostToolBatch`); a later `PostToolUse` for it is `violated`.
   `ask` resolves to `declined` or `proceeded_after_ask`; we never claim who
   approved. Session end marks unsettled calls `unknown`.
4. **Observe mode** records the verdict it would return (`returned: false`).
   It is the default and cannot block since
   [ADR 0008](0008-detect-only-by-default.md), which also limits the
   "denied attempts" of point 1 to denials that were returned.
5. **Failure**: `on_error` (`allow` default, `ask`, `deny`) for evaluation
   gaps; invalid configuration denies tool calls; `settings --fail-closed`
   adds Claude Code's `onFailure: "block"` on the PreToolUse hook entry.
6. **Agent-controllable evaluation gaps never fail open by default.**
   `on_error` covers hook infrastructure failures; `on_unevaluable`
   (default `ask`) covers tool input Telltale cannot evaluate. Before
   applying it, a quarantined call is re-evaluated as a bounded projection
   that covers every byte (`crates/telltale/src/hooks/projection.rs`). Added after an independent
   security review showed a padded `description` turned a deny into an allow.
7. **Batch settlement is provisional.** A result that arrives after
   `PostToolBatch` settled the call supersedes the settlement
   (`outcome.supersedes`), so a denied call that ran is reported `violated`.
8. **Deny reasons** name Telltale rule IDs and the record ID, never evidence
   text. (Trade-off: rule IDs help a benign user and slightly help an
   adversarial agent; revisit with a `reason_detail` option.)

## Evidence

Real Claude Code 2.1.318 runs (docs/hooks/e2e/): deny honored in
default and `bypassPermissions` modes and inside a subagent; `ask` declined
in headless `-p`; crash fails open by default and closed with `onFailure`
on the hook entry, while matcher-level `onFailure` is ignored.

## Rejected alternatives

- Using `PermissionRequest` as the decision point: it fires only when the
  harness would prompt, so it misses calls already allowed by rules.
- Treating `deny` as proof of prevention.

## Addendum (2026-11): harnesses that cannot ask, turn-end settlement, synthetic correlation

Context: the Copilot CLI, Codex CLI and OpenCode contracts
(docs/hooks/harnesses/README.md, "Runtime contract gaps"), verified against the
real binaries with stub hooks.

9. **An `ask` the harness cannot put to a human is returned as `deny`.**
   Evidence: on Codex a returned `ask` lets the call run (E2E); OpenCode v1
   has no ask; OpenCode v2 `--auto` approves an ask (E2E). The adapter states
   per event whether an ask reaches a human (`Context::can_ask`; it depends
   on run mode in OpenCode v2) from one adapter constant that the registry
   (`Harness::can_ask`) also reads, so the payload-less path
   (`render_verdict`) and the runtime cannot disagree. That path has no run
   mode, so the registry value must be `false` for a harness where *any*
   run mode auto-approves an ask; the adapter may only refine it to `true`
   per event for a run mode verified to prompt or refuse. Every decision is
   a `Decision` with private fields, constructible only through
   `Response::decision`, which applies the substitution: a type guarantee
   covering policy verdicts, `on_unevaluable`, `on_error` (`fail`,
   `fail_strict`, `policy_response`) and any failure policy added later.
   The reason ends by telling the model to ask the user (see the 2026-11-22
   addendum). Telemetry keeps the policy verdict (`decision.verdict`,
   ledger counts) and records the substitution as `decision.returned_verdict`
   and `outcome.prior_returned_verdict`, present only when they differ.
   Enforcement is accounted against the returned verdict: a substituted deny
   that held is `honored`, one that ran is `violated`. Claude Code and
   Copilot (`-p` refuses an ask it cannot show) keep `ask`. Deferred, not
   added: a knob that downgrades `ask` to allow-and-record on such a harness
   (it would make an evaluation-driven ask fail open by configuration).
10. **Turn-end settlement is weaker evidence than `PostToolBatch`.** No
   harness except Claude Code has a batch event or a post event for a
   hook-denied call; Copilot `agentStop` and Codex `Stop` (with `turn_id`)
   end a turn without a call list. `Event::TurnSettled` settles the pending
   calls of the context's agent and, when the harness has turn IDs, of its
   turn (`Context::prompt_id`: Claude Code `prompt_id`, Codex `turn_id`;
   no harness has both, so no new field). A call becomes `not_executed`
   only when this hook returned a decision for it (a deny, or an ask that
   was put to a human: `honored` / `declined`); otherwise it is `unknown`
   (`not_returned`), because another hook, a native rule or a failure may
   have stopped it. `outcome.established_by` names the event, so consumers
   can weigh `PostToolBatch` above `Stop`/`agentStop`. Like batch
   settlement it is provisional: a late result supersedes it (point 7),
   but only from the same agent and, when the result carries one, the same
   turn. Settlement is idempotent: the state is saved before the settlement
   lines are journaled, so a journal failure (reported as an error record)
   never makes a retry settle or journal the same call twice. OpenCode
   settles each call explicitly (`tool.execute.after`, tool part
   `state.status`, `session.tool.*`), which fits `BatchSettled` per call;
   it needs no turn event.
11. **Correlation keys may repeat; journal identities may not.** Copilot
   hooks carry no call ID; OpenCode v2 Code Mode inner calls reuse the outer
   call's id; Codex and OpenCode v1 IDs are model-supplied and only unique
   in composite form, which the adapter builds statelessly. The runtime
   settles repeated keys first in, first out (pending before provisionally
   settled), but a result goes to a call that was not denied before one that was.
   Both only among the calls of the agent that the report is from and, when it
   carries one, of its turn. A report without an agent ID is the main agent's.
   Where the harness itself makes the call ID (Claude Code's `toolu_…`), a report
   that fits no call of its turn is of the only pending call of its agent with that
   ID: a prompt sent while a call runs starts the next turn before its result. The ledger keeps call, agent and turn IDs and tool names
   unchanged up to 256 UTF-8 bytes unless they contain a control character
   or have the reserved form: one ASCII space followed by `tth-esc-` and
   32 lowercase hexadecimal digits. Otherwise it stores the first 16 bytes
   of SHA-256 over the original bytes in that form. A literal of that form
   therefore gets its own digest. `identity_digests: true` distinguishes
   files containing stand-ins from older files where every ID was literal.
   Every journal `tool_use` is identified by the journal-safe key plus
   the pending line's source time (`<key>~<ms>`, unique per session), so
   every journal line identity is unique and each result links to its own
   request inside the window Telltale scans, whether the key repeats in
   parallel or in sequence. (A superseded settlement leaves two result
   lines for one request; the later one is authoritative.) Telemetry
   reports the harness key's bounded label. The leading space makes even
   a literal stand-in need a telemetry digest, so dropping that space
   from a stored digest gives the same label at settlement.

   **Accepted limit when switching builds mid-session.** An older build
   drops the marker when it saves the ledger. Its raw IDs could be any
   string, so without the marker we must treat even a stand-in as a literal
   and digest it again. A call ID digested twice no longer matches a result
   or batch reporting the original ID; the literal spelling of its stand-in
   can match instead. If the evaluator did not answer, looking up the
   original ID misses the recorded decision and the hook evaluates the
   request again.
   An agent or turn ID digested twice fails the corresponding scope check.
   A pending call settled at turn or session end can report a different
   tool-use ID, tool name or agent label from its decision, but still links
   to it by record ID. A returning subagent can be counted twice if there
   is room. Losing the marker does not reset the scores.

   Synthetic keys follow one convention,
   `tth-syn-<sha256(session, agent, tool, canonical input)[..32]>`
   (`runtime::synthetic_call_id`), so consumers tell them from harness IDs
   by the prefix alone; Copilot post events repeat `toolArgs`, so the key is
   rebuilt identically. A synthetic key names a call shape, not a call: a
   result under one that only matches a *settled* entry may belong to that
   call or to a later identical call whose request left no record (hook
   failure, timeout, eviction). It is never resolved toward `honored` or
   `violated`: the settlement is superseded by `result: unknown` with
   `error_code: outcome_ambiguous`, and the execution the harness reported
   is recorded as a second outcome for the same `tool_use_id` with the
   reported result (`completed`/`failed`) and `enforcement: no_decision`.
   Read the pair as: "the earlier claim for this call is withdrawn; a call
   of this shape ran, and no decision of ours is known to apply to it". A
   consumer that keeps only the latest outcome per `tool_use_id` sees the
   `no_decision` execution; the withdrawal is the record with
   `supersedes` set. In every Copilot and Codex capture a
   call's post event precedes its turn's stop event (24 files), so a result
   arriving after a turn settlement is the exception this rule bounds.
   Remaining limit: identical calls pending at the same time, or a repeat
   whose request this hook never recorded while the first is still pending,
   are attributed in request order.

## Addendum (2026-11-04): a harness that fails open on every failure

Codex CLI 0.166.0 fails open on hook crash, timeout, invalid output and a
missing binary, has no fail-closed option, and never runs an untrusted user
hook (E2E, `docs/hooks/e2e/2026-11-04-codex-cli-0.166.0.md`).
Decisions:

1. `codex-cli settings --fail-closed` prints nothing and exits non-zero
   with the reason. A flag that changes nothing would claim protection that
   does not exist.
2. Codex `forbidden` exec-policy rules are the only native control that
   holds when the hook is absent. `codex-cli execpolicy` prints rules that
   forbid starting another Codex session, the precondition of every
   hookless relaunch (verified with the hook binary missing). They are
   documented as literal and partial: Codex matches whole commands only
   for plain scripts, so some shell constructs and indirect launches
   escape them, and they cannot protect the hook's files: the
   agent can delete them while the hook is healthy.
   They are an optional backstop, never counted as enforcement in
   telemetry (no hook decision exists for a call they refuse).
3. Managed hooks (`requirements.toml`, `allow_managed_hooks_only`) need no
   trust and cannot be removed by the agent. Shipping them belongs to
   managed deployment.
4. A payload the hook cannot use is answered on stdout when it may be a tool
   call, never with an exit code alone, because no exit code means the same
   thing everywhere: exit 1 blocks on Copilot, runs the call on Codex and is a
   non-blocking error on Claude Code. Exit 2 on a stop event is a prompt to
   continue, so a damaged `Stop` looped on real Codex until the run was killed;
   other named events now always exit 1. A payload naming no event gets each
   harness's own block under `on_error = "deny"`. A verdict here takes the
   stricter of `on_error` and `on_unevaluable`, the runtime's rule for failures
   an agent can bring about.

## Addendum (2026-11-22): the route of an ask is a setting

`hooks.ask` chooses how an ask reaches the user. `human`, the default, is the
rule of the first addendum: the ask goes to the harness where a person
answers its prompt, and is substituted with a deny elsewhere. `model`
substitutes on every harness. Decisions:

1. One setting for every harness, not one per harness. The operator's
   question is whether a person at the harness's prompt or the model in the
   conversation carries the ask, and a harness that cannot ask has only the
   second answer.
2. The model route is the existing substitution, through the one place that
   applies it (`Response::decision`), so policy asks, `on_error`,
   `on_unevaluable` and payload-less answers all follow the setting. Nothing
   is added to the record: `decision.returned_verdict` already says a deny
   was returned for an ask, and the ledger still counts an ask.
3. The substituted deny's reason tells the model what to do: stop, tell the
   user what it was about to do and why it was stopped, and ask how to
   proceed. It says that repeating the call will not run it, because that is
   true: Telltale takes no approval from the conversation. Text there is
   written by the model or passes through it, and a model must not be able
   to approve its own exception.
4. An approval that takes effect is a separate feature with its own trust
   boundary (who approved, bound to which call, for how long), tracked
   outside this decision. Until it exists, the user's ways forward are other
   instructions, running the command themselves, or tuning the rule.

Rejected: returning an `allow` once the model reports that the user agreed
(the model's report is the thing not trusted); a per-harness route map (no
harness needs a different answer than its capability gives).

## Addendum (2026-12-16): rolling risk windows

Status: Accepted. Amends point 1
([#479](https://github.com/Dark-Roast-Cyber/telltale/issues/479)): its
session thresholds become rolling windows
([README](../README.md#rolling-risk)).

1. `hooks.thresholds.time_windows` (`seconds`, `ask`, `deny`) and
   `command_windows` (`commands`, `ask`, `deny`), each window checked on its
   own and counting the current call. Defaults: 60 seconds at 100/200 and 300
   at 150/300; 5 commands at 100/200 and 20 at 200/400. An empty list turns
   that kind off. The runtime ignores a window validation would refuse,
   which only a configuration an embedder hands over unvalidated has.
2. The lifetime thresholds stay, off unless set; an explicit 0 covers every
   scored call. The action and repeated-denial thresholds are unchanged. The
   strictest verdict wins.
3. A window counts denied attempts, and result findings when they arrive (in
   a command window, in their request's slot). A call with no finding takes a
   command slot and is never stopped on history. Test signatures and calls a
   grant covered count nowhere, as in the lifetime score.
4. A session keeps one total per Unix second and one slot per request, keyed
   by its decision record ID, each only as far back as the longest configured
   window reaches (at most 3600 totals and 1023 slots). The windows count
   each call's promotion score; the lifetime score counts the same points but
   saturates, so no window exceeds it. On read, too many totals or slots,
   seconds not strictly increasing or ahead of the stored clock, a clock past
   the year 9998, or a slot ID longer than 36 bytes reset the ledger
   (`state_corrupt_reset`). These
   checks do not authenticate points, times or record IDs. The clock is
   the wall clock, held at the latest second recorded, and every request and
   result moves it, one that counts nowhere too.
5. A verdict a window decided records the window beside `basis:
   session_score` ([ADR 0005 addendum](0005-telemetry-envelope.md#addendum-2026-12-16-triggering-risk-window)).

Rejected: lifetime-only defaults, which escalate on points from any time in
a session; recomputing the windows by replaying the session's events, whose
cost grows with the session.

## Addendum (2026-12-17): session ledger size

The hook reads and rewrites `state.json` as a whole. New entries together
fit in 11,634,847 bytes even with both queues full and the widest JSON
escaping. We allow 16 MiB to leave room for older entries and encoding
changes. Check the open file's length before reading, then read at most
one byte past the limit to catch growth. This bounds file bytes, not the
memory a hostile document can take to decode.

An older build can still write without this limit, and the agent's OS user
can edit the file. Treat an oversized ledger like malformed JSON: try to
rename it to `state.json.corrupt`, report `state_corrupt_reset` and start
with a fresh ledger. The journal remains and the call is still evaluated.
An older build's ledger can have grown past the limit from hook input
alone. Treating size as a read failure would leave that session on the
failure policy for every later call.

Never save a ledger the next call would discard. If the encoded replacement
exceeds 16 MiB, leave the old file intact and report `state_write_failed`.
Trimming could change a grant or lose a pending decision. A prompt, request
or result may already be in the journal without its ledger update. A tool
request gets the stricter of `on_error` and `on_unevaluable` in enforce mode,
even if evaluation had reached a verdict.

An inherited grant with a very large rule list, an old raw journal key or
a hand edit can leave so little room that a tool request's save no longer
fits. In enforce mode each such request gets the failure policy instead of
its verdict. In observe mode the harness is told nothing either way, and an
`error` record replaces the decision record. The agent's OS user can
already force the enforce-mode answer by making the file unreadable. An
update that shrinks the ledger still succeeds: session end clears the
queues, offer and grants. If none does, a new session starts with a
separate ledger.
