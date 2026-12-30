# ADR 0005: Host envelope around unmodified ActionRecordV1

Status: Accepted (2026-11-04)

## Context

Telltale: "Hosts forward these; they do not design their own action format"
(`docs/embedding.md`, host wire). Telltale models detections, not hook
decisions, harness lifecycle, or whether enforcement held; Event 4.0 alert
records are planned but inactive.

## Decision

One JSONL record per hook observation, schema `telltale_hooks.record.v1`
(`schemas/telltale-hooks-record-v1.schema.json`), kinds `decision`,
`outcome`, `result_finding`, `lifecycle`, `error`. Detection content travels
only as `telltale: [{delivery_key, record: ActionRecordV1}]`, unmodified and
strictly re-validatable with `ActionRecordV1::from_json`. Host fields cover
what Telltale does not: harness and hook identity, permission mode, session,
subagent and prompt IDs, verdict, basis, scores, enforcement outcome, and
evaluation status (coverage, visibility limits, failure codes, timings).

Privacy: no prompts, tool inputs, outputs, or paths. Inputs and cwd appear
only as SHA-256; prompt length and hash only. Telltale's redacted evidence is
the only content.

## Consequences

- SIEM mapping (Elastic, Splunk HEC) happens at the transport boundary,
  per Telltale guidance; a later issue covers shipping.
- When Telltale ships Event 4.0, re-evaluate whether decision/outcome
  records should move into it; keep `delivery_key` stable across that move.

## Addendum (2026-11-26): upload destination facts

Status: Accepted. Amends "Decision" for 0.8.0; the record version stays
`telltale_hooks.record.v1` because the field is optional and additive.

An entry of `telltale` whose action carries `exfil.outbound_upload` may also
hold `destinations`: the upload's destination facts
(`DestinationFacts`: `destinations`, `complete`, `local_only`), beside the
unmodified record. Evidence is redacted, so without them a host cannot tell
an upload to its own artifact host from one to an unknown host.

This adds one content source to the privacy statement above. Besides
Telltale's redacted evidence, a record may now carry destination entries:
hosts and at most two path segments or an object-storage bucket and prefix,
built from parsed URL parts in a closed alphabet, never a port, userinfo,
query or fragment, and kept only when the evidence sanitizer leaves them
unchanged. A strict reader checks them with `DestinationFacts::is_valid`.

## Addendum (2026-11-26): strict readback

Status: Accepted. Adds a supported reader; the record version is unchanged.

Pass a complete JSONL line to `telltale_schema::hooks_record::HooksRecordV1::from_json`.
Embedding hosts can use `telltale_core::HooksRecordV1` with or without the
`hooks` feature. `validate()` applies the same checks to a record built in
memory. Ordinary serde deserialization alone is not validation.

`HOOKS_RECORD_MAX_INPUT_BYTES` is 16 MiB per JSONL record, including its
line feed. The writer never appends a longer line. The runtime replaces
an oversized record with an `error` record coded `telemetry_record_too_large`,
keeping the original ID, time, producer, harness, session and optional action.
The verdict is unaffected. An outcome can still link to the original ID
even when the corresponding decision was replaced.

`HOOKS_RECORD_MAX_ARRAY_ITEMS` is 1024 items in each envelope array:
`evaluation.visibility_limits`, `decision.rule_ids`, `decision.categories`,
`pinned_over` and a grant's `rule_ids` in `lifecycle`, and `telltale`. An
upload's `destinations` keep their bound of 16. The schema states the bound,
so the reader rejects a longer array (`schema_mismatch`) before it checks
the array's items. Without it, the work for one line was bounded only by
its bytes, and a line of a few million one-byte items took seconds. The
writer replaces a record whose actions, rule or category lists, or grant
rules exceed the bound with the same `telemetry_record_too_large` record.
Visibility limits (a closed vocabulary, each named once) and `pinned_over`
(at most three names) cannot reach it.

The consumer checks the published envelope schema, validates each embedded
action with `ActionRecordV1`, and checks internal consistency. This includes
the blocks allowed for each kind, delivery keys, destination facts, verdicts,
grant and outcome accounting, and scores and summaries derived from the
embedded findings. A grant never covers a finding of a host self-protection
rule (`tth.tamper.*`). The consumer validates one record at a time; it cannot
confirm that a record linked by ID exists or that a harness reported truthfully.
It also does not check that an embedded action's client is the one the named
harness is read as: harness names are an open vocabulary owned by the
adapters, and the records file is not authenticated either way.

Open-form text must already be a fixed point of the current sanitizer.
Harness labels follow the encoding in the next addendum. Redaction
changes can also make a line from a different producer version fail. A
successful check is evidence about the current sanitizer, not authentication
or a guarantee that the line contains no sensitive information.

Errors contain only a category and a stable code:

| Category | Codes |
| --- | --- |
| Malformed | `malformed_json` |
| Version | `unsupported_record_version` |
| Structure | `input_too_large`, `schema_mismatch` |
| Identity | `delivery_key_mismatch`, `action_source_mismatch` |
| Semantic | `inconsistent_kind`, `invalid_action_record`, `invalid_destinations`, `inconsistent_evaluation`, `inconsistent_verdict`, `inconsistent_grant`, `score_mismatch`, `finding_summary_mismatch`, `inconsistent_outcome`, `inconsistent_lifecycle`, `unredacted_text` |

## Addendum (2026-11-26): bounded telemetry labels

Status: Accepted. Amends the privacy statement in "Decision": harness labels
are content too, and are now bounded as follows.

The writer now checks native labels before putting them in a record.
These are `harness.hook_event` and `permission_mode`, session, agent and
prompt IDs and agent type in `session`, `action.tool_use_id` and
`tool_name`, `outcome.established_by`, and lifecycle `source`, `reason`,
subagent `agent_id` and `agent_type`, and grant `tool`. A label stays as
reported only if it is nonblank, at most 256 UTF-8 bytes, has no control
characters or leading or trailing whitespace, and is unchanged by the
Metadata sanitizer (Summary for a session-end reason). An absent optional
label remains absent or null as specified by its field; empty sentinels
still identify terminal or unhandled records without a session.

Other labels become `tth-esc-` followed by the first 32 lowercase hex
digits of SHA-256 of the raw value. Equal raw values produce equal stand-ins
across records. This is a keyless hash: someone who can guess a low-entropy
raw value can hash the guess and recognize its stand-in.

The strict reader accepts only a readable label or a stand-in of the stated
shape. An earlier file can contain raw labels that now fail readback.
The change is at the telemetry boundary; the journal, state, evaluation and
harness response continue to use their existing encodings. Record IDs and
links are unchanged.

When a terminal grant starts from a tool-name stand-in, `telltale hooks
allow` asks for the exact native tool name before asking for confirmation.
It verifies the name against the stand-in and stores the native name for
the existing exact grant match. The confirmation displays the stand-in.
`allow` skips oversized input lines and checks that the grant lifecycle
record fits the shared 16 MiB bound before storing the grant.
## Addendum (2026-11-26): size rotation and incremental readback

`hooks.telemetry.max_size_bytes` defaults to 100 MiB; zero disables
rotation. Before an append would exceed the threshold, the writer archives
the nonempty active file as `<stem>-YYYY-MM-DD[.<counter>].<extension>` and
appends to a fresh file. A single record larger than the rotation threshold
is written whole to an empty file. The 16 MiB per-line limit still applies.
`hooks.telemetry.keep` defaults to five archived files; zero keeps only the
active file. Cleanup removes the oldest archives after the append.

Writers try for up to 200 ms to take an exclusive lock on a stable sidecar
named by appending `.lock` to the active file name, even when their own
rotation is disabled. If the sidecar cannot be opened or locked, the writer
appends to the active path without rotating or pruning. That append can
race another writer's rename and land in the file that was just archived.
`telltale hooks allow` still searches that file while it is retained.
If rotation fails or directory discovery reaches its entry bound, the writer
reports the rotation failure and attempts to append through its already-open
handle. Cleanup reports failed removals and continues with the other archives.
These failures do not turn a successful append into a write error or change
the verdict.

Before an append, the writer checks the last byte on the same open file. An
unterminated tail gets an LF before the new record so a torn append does not
poison that record. This is best effort on the unlocked fallback path. The
separator counts toward rotation size, but terminates the old fragment:
the new serialized record, including its own LF, still fits the 16 MiB bound.
Both writer and reader refuse multiply linked records files using the same
opened-handle admission check. Refusal leaves the hook's verdict unchanged.
Unix journal opens are nonblocking before regular-file validation, so a FIFO
substituted during discovery cannot stall the hook.

Embedding hosts can poll `HooksRecordFeed` (the `hooks-record-feed` feature)
without enabling the Hooks runtime.
It returns strictly validated records and closed-code rejections, each
rejection identifying an opaque generation and byte offset. An incomplete
line in the active file is deferred until its line feed arrives. Recent mode
that selects nothing anchors its checkpoint search to the initial snapshot.
Malformed fragments completed by the separator are rejected separately from
the next successful append; incomplete archived tails remain skipped. Empty
separator lines advance the cursor without a rejection. Persist the
cursor only after handling the batch. If its generation was deleted or
replaced, or was truncated below the cursor, a gap notice means records may
have been lost. The feed resumes at the oldest available position and may
return records the caller has handled before.
A fallback append that lands in a just-archived file can be missed by a feed
that has already moved past that generation.

## Addendum (2026-11-29): action record versions

`telltale[].record` holds one of two versions: an `ActionRecordV1` for a
client that v1 can name, and an `ActionRecordV2` (`telltale.action.v2`) for
any other client. v1 is frozen with six clients, so a later client such as
`pi` has only v2 records. Each client therefore has one version. The strict
reader rejects a v2 record for a client v1 can name, a v1 record for a client
it cannot name, and any other `schema`. A v2 record carries its own
`destinations`, and these must equal the entry's `destinations`, so a
consumer can read the facts from the entry for either version.

The fields the envelope reads are the same in both versions and mean the
same: `client`, `source_id`, `semantic_identity`, `stage`, `occurred_at`,
`promotion_score`, `rule_ids`, `categories` and `canonical_findings`. The
delivery key of an action is also the same in both. Before this change,
Hooks scored and recorded only v1 records. A harness whose client v1 cannot
name then got no records, and its calls were never scored. Records of the
v1 clients are unchanged. A consumer that accepted only `telltale.action.v1`
now rejects a Pi envelope; it reads the others as before.

## Addendum (2026-12-16): triggering risk window

Status: Accepted. The record version stays `telltale_hooks.record.v1`
because the field is optional and additive.

A `decision` whose verdict a [rolling risk](../README.md#rolling-risk) window
decided carries `decision.risk_window`: `unit` (`seconds` or `commands`),
`size`, `score` and `threshold`. Its `basis` stays `session_score`, so a
consumer that groups by basis is unchanged. The strict reader accepts the
field only with that basis, a verdict other than `allow`, a scored action,
and a score that reaches the threshold, counts the action's promotion score
and is at most `session_score_before` plus it (saturating). That bound holds
for a granted call too, whose `session_score_after` stays at
`session_score_before`. The writer caps a window's score at that bound, so
a record stays readable even after the ledger was edited by hand, the only
way a window can exceed it. A strict reader built before this field rejects
such a record as an unknown field.

## Addendum (2026-12-30): findings that were only recorded

Status: Accepted. The record version stays `telltale_hooks.record.v1`
because the field is optional and additive.

A `decision` of an enforcing hook from which
[`hooks.harness_protection`](../README.md#harness-protection) kept a matched rule
carries `decision.harness_protection`: `level`, the `rule_ids` that did not count (rules,
and chains that need one of them), the `counted_score` the verdict was reached on, and
the `verdict` the call's whole score alone reaches. `decision.rule_ids`, `action_score`
and the session scores still cover every finding. The strict reader accepts the field
only under `enforce`, with rules the decision lists and a score that is not above the
call's; a window's bound and a grant's rules are then checked against what counted. A
strict reader built before this field rejects such a record as an unknown field.
