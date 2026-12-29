# Telemetry Output

> **Website:** For an approachable overview of telemetry output and SIEM integration, see [AgentArchaeology.ai/telltale/telemetry-output](https://agentarchaeology.ai/telltale/telemetry-output/).

Telltale emits compact JSONL events for local review, forwarding, dashboards,
and alerting. The default scan path writes one canonical JSON object per line
to a local file; optional delivery paths can wrap the same event body for a
specific sink without changing the event schema.

Event 3.0 remains the current supported and frozen compatibility/output
contract. Production Event4 output and CanonicalPayload are inactive. A
non-production Event4 4.0 foundation exists in `telltale-schema`; sinks do not
emit it.

## Default JSONL Sink

By default, `telltale scan` uses the `user` path profile and appends native Event
3.0 telemetry to an operating-system-standard per-user JSONL path:

| OS | Default user telemetry path |
| --- | --- |
| Linux | `$XDG_STATE_HOME/telltale/logs/telltale-events.jsonl` or `~/.local/state/telltale/logs/telltale-events.jsonl` |
| macOS | `~/Library/Logs/Telltale/telltale-events.jsonl` |
| Windows | `%LOCALAPPDATA%\Telltale\Logs\telltale-events.jsonl` |

```sh
cargo run --bin telltale -- scan --once --emit-activity
```

Use `--path-profile system` for managed service deployments, or
`--path-profile project` when you intentionally want repo-relative development
paths such as `logs/telltale-events.jsonl` and `state/telltale-state.json`.
Explicit `--log-path` and `--state-path` flags still override profile defaults.
Service managers can set `TELLTALE_LOG_PATH` and `TELLTALE_STATE_PATH` instead
of repeating flags. Unknown inherited variables are ignored.

Use `--dry-run` when validating fixtures or command behavior without writing
events:

```sh
cargo run --bin telltale -- scan --once --dry-run --no-local-config --root tests/fixtures/session_stores
```

The JSONL sink is the stable interchange point. Each line is a complete event
that follows [schemas/event.schema.json](../schemas/event.schema.json).

### Event 3.0 consumer boundary

The lower-level `telltale-schema` crate exposes `Event3Record` for external
consumers that already have one terminal Event 3.0 JSON object. It parses the
exact JSON object, requires `schema_version: "3.0"`, validates the frozen strict
schema, applies the existing identity/family/risk semantics, and returns typed
common and family projections. It does not deserialize native `Event`, read
session stores, add provenance, reorder events, deduplicate, or execute the
response guidance. Errors are stable classified codes and never include raw
JSON or input-derived values. The current and historical Event 3.0 schema
artifacts remain byte-identical at SHA-256
`9014a15c010bc613b4deb7e0195ec56f702e9e950fb13a12c6937a733e38d754`.

Native `Event` is the trusted producer model. `Event3Record` is the consumer
view of already terminal-safe bytes; it is not a producer, provenance record,
session-store reader, or action executor.

### Runtime-neutral local journal polling

Embedding hosts that need a typed local journal view can opt into
`telltale_core::LocalEventFeed` with the `local-event-feed` feature. It is below the CLI and uses the same public
path-profile resolution semantics through `LocalEventFeedConfig::for_profile`.
The host calls `poll` on its own timer or event loop; no background runtime,
watcher, busy-loop, sidecar lock, persistent cursor, database, or outbox access
is involved.

```rust,no_run
use telltale_core::{
    LocalEventFeed, LocalEventFeedConfig, PathDefaults, PathProfile, StartupMode,
};

// The host names the directories; the library reads no environment.
let mut defaults = PathDefaults::default();
defaults.home = Some("/home/user".into());
let config = LocalEventFeedConfig::for_profile(
    PathProfile::User,
    None,
    &defaults,
    StartupMode::Beginning,
);
let mut feed = LocalEventFeed::new(config)?;
// The host chooses when to poll; this is not a watcher or a scheduler.
let batch = feed.poll()?;
assert!(batch.bytes_read <= 1024 * 1024);
# Ok::<(), Box<dyn std::error::Error>>(())
```

`Beginning` reads discoverable generations oldest-to-newest. `End` skips
historical complete lines while retaining the active partial frame, and
`Recent` is bounded by both event count and bytes; it never searches unbounded
history for a requested count. Both apply to a journal that the first poll finds.
One that appears after a poll that found none is read from its start. If the first poll
finds a journal but cannot read it, the start stays pending and the next poll tries
again. What is written until one succeeds counts as history: `End` skips it, and `Recent`
gives it only within its bounds. Each poll until then is not `caught_up` and has a notice
that says why, such as `journal_unavailable`, with `startup_boundary_unavailable` if the
journal was lost between finding and reading it. A host that must not miss those events
starts a new feed with `Beginning`. Only LF-complete records are parsed through the
existing `Event3Record` consumer. Malformed, oversized, partial, replaced,
truncated, unsafe, and uncertain generations appear as bounded static-code
notices with no paths, OS text, raw JSON, or evidence. Deduplication retains
only a bounded FIFO map of public event IDs and exact-line SHA-256 values;
identical replay is suppressed, conflicting bytes fail closed, and eviction or
restart ends the suppression guarantee. Physical order is the journal order,
not timestamp order. The feed recognizes only Telltale's built-in rotation
namespace; external rotation is surfaced as bounded uncertainty. The private
durable outbox remains a separate delivery mechanism and is not a query API.

For each result, `FeedBatch.bytes_read` is the actual journal payload bytes
physically read during that poll, which is at most `max_bytes_per_poll`. The feed reads
blocks of up to 64 KiB. When `max_events_per_poll` ends a poll within a block, the next
poll reads the rest of it again and counts it again, so the sum over all polls can exceed
the size of the journal. Not counted are the first 64 bytes of each file, which the feed
compares at each poll to recognize it. `bytes_read` is not a cursor substitute; a
drain-only poll that emits pending records may report zero. `caught_up` means
the currently discoverable eligible bytes and records were drained consistently
with the startup floor and a stable observation. It is false when a budget,
bound, partial frame, unresolved condition, or generation gap remains. It does
not mean no future events, complete sessions, current event time, or that
excluded Recent history does not exist. An archived generation that ends within a
line keeps it false for as long as that file is kept; everything else is still read.

A `Recent` feed whose file is cut in place goes by the size it finds at its next poll. If
that is below the point the feed began at, it goes on from what is left: it gives what is
added after that, and everything if the file was written anew. If the file is that long
again, what stands before that point is skipped, as at startup, also if it was written
anew. The batch then has the notice `replaced_generation` if the first 64 bytes differ,
and `truncated_generation` if the file is shorter than what was read. To read all of it,
start a new feed with `Beginning`.

## Producer / Detector Provenance Manifest

The separate `telltale config provenance` command prints one compact
`ProducerProvenanceManifestV1` JSON object. It identifies the effective compiled
Rule v1 output semantics, its active rule count and separately represented opaque
policy label, the exact Event 3.0 contract, risk and operational-alert thresholds,
allowlist suppression semantics, and the audited activity, session-summary,
baseline, process-chain, and install-inventory switches. The CLI uses the same
`resolve_scan_config` and rule resolver as scan. The public Rust entry point is
`Pipeline::producer_provenance_manifest` in `telltale-core`; it uses the
pipeline's effective compiled rules and resolved `ProducerProvenanceOptions` and
does not resolve filesystem paths, managed tiers, policy files, or allowlist
paths.

`PipelineBuilder` is an in-memory convenience for bundled/explicit rule and
policy documents, not a replacement for the CLI path resolver. `LocalEventFeed`
uses the public path-profile resolver for journal selection and remains separate
from provenance assembly.

The manifest has three distinct SHA-256 identities. Rule and suppression
fingerprints identify their own effective content; the full
`producer_manifest_id` hashes the canonical manifest payload without that ID.
All are rendered as `sha256:` plus 64 lowercase hexadecimal characters.

Three independent version labels apply to Rule v1 provenance:

- the producer manifest schema remains `ProducerProvenanceManifestV1`, version 1;
- `rules.canonicalization` is currently
  `rule-v1-compiled-compatibility-v2`;
- the rule fingerprint preimage uses domain
  `telltale:producer-rule-v1-fingerprint:v2`.

The current Rule v1 identity is derived from compiled output semantics,
including target exclusions and a declared segment scope (the default field
scope adds nothing, so field-scoped rules keep their fingerprints). Policy
names, source YAML formatting, line endings, paths, and descriptive rule
title/description or rule/modifier false-positive guidance do not affect it.
Rule and modifier order remain identity-bearing because evaluation emits
ordered rule IDs and evidence.
Suppression provenance declares
canonicalization `suppression-v1-effective-v1`; suppression criteria are
included only in the domain-separated digest preimage. The manifest exposes
state, count, and fingerprint, never suppression names or criteria.

Historical well-formed manifest-schema-v1 documents using rule canonicalization
`rule-v1-compiled-compatibility-v1` remain accepted; newly produced manifests
use the current canonicalization and fingerprint domain above. The other fixed
digest domains are
`telltale:producer-suppression-v1-fingerprint:v1` and
`telltale:producer-provenance-manifest-v1-id:v1`, each followed by a NUL
separator before its canonical JSON payload.

This is a content-integrity comparison aid, not authentication, attestation,
encryption, telemetry, a scan/run/host/tenant identity, or a claim that any
historical Event 3.0 record was produced under the manifest. Digests can have
guessable preimages for low-entropy configuration. The command performs no event,
state, sidecar, journal, outbox, or manifest-file writes. Event 3.0 remains
unchanged and has no manifest linkage.

The embedded process-chain rules, source-adapter definitions, MCP detector definitions,
timeline/correlation/baseline algorithms, and Event 3.0 schema are immutable
binary or frozen-contract assets for this v1 manifest. They are identified by
the normal Telltale package/build identity rather than an open-ended asset graph;
the process-chain enablement switch is represented. Scan-local roots, source
files, MCP/session observations, state, and delivery destinations are deliberately
excluded.

Semver alone does not distinguish same-version custom binaries, so package or
artifact identity is still required alongside the manifest when immutable
embedded detector assets matter. Client-scoped scans may suppress
install-inventory observations; client and source selection remain intentionally
outside the manifest, so it is not per-scan or per-event proof.

The identity fields have deliberately limited meanings:

- `event_id` is the Event 3.0 record identity. It is not a session, source,
  delivery-attempt, host, or device identity.
- `session_id` is semantic agent-session correlation when present. It is not
  globally unique across machines.
- `source_path_hash` is privacy-safe source correlation when present. It is not
  the path, is not reversible, and is not host identity.
- `timeline_anchors.entry_index` locates the corresponding normalized session
  timeline entry. It is not a canonical observation ID and does not guarantee
  immutable source-history storage. If the source later disappears, Event 3.0
  remains authoritative while rich session context may be unavailable.

Event 3.0 has no public scan or run identity; health counters are operational
observations, not scan IDs. Host, device, tenant, and collector metadata are
outside Event 3.0.

The timing fields retain their current coarse meanings: `timestamp` is valid
source time normalized to UTC milliseconds when available, otherwise local
observation time with `time_source`, `time_confidence`, and an optional
`time_override_reason`; `event_time` retains source/derived event time; and
`observed_at` and `ingested_at` are local scan/ingestion timestamps. Identity
is carried by `event_id`, `session_id`, source-derived hash, and optional
timeline anchors. Taxonomy, risk contributions, redacted/hashed evidence, and
response fields retain their Event 3.0 meanings; response is guidance, not an
executed action. Health counters are operational observations and are not scan
identity.

JSONL remains the complete-line durable first-write boundary, with
at-least-once delivery. Receivers deduplicate by `event_id`: identical
canonical-byte replay is valid, while conflicting canonical content for the
same ID is an integrity failure. File order is not universal event ordering.
The private outbox is not the public consumer query API, and future observation
lifecycle semantics belong to Event4 rather than this contract.

## Scan Diagnostics

Every scan also prints one JSON summary to stdout. This local diagnostic is not
a native Event 3.0 payload and is not appended to JSONL or wrapped for HEC. In
addition to the existing delivery and event totals, diagnostic sections explain an
otherwise ambiguous zero-detection result without exposing session content:

- `source_processing` reports selected sources, successful parses, empty and
  failed parses, the number of normalized records, and fixed counts for user,
  assistant, tool-call, tool-result, session-metadata, and other records.
  `evaluated_window_count` counts evaluated windows; it exceeds the parsed
  source count when a backlog was drained in several windows.
  `incomplete_window_source_count` counts sources whose last evaluated window
  was still cut when the scan stopped draining; the next scan continues the
  backlog. It is 0 for a source that failed before a window was evaluated, so it
  does not show that a backlog is finished: the `source_backlog_unfinished`
  warning below does. A `--history all` scan adds `"history": "all"`.
  `quarantined_unit_count` counts native units excluded for an oversized or
  invalid value, for an ambiguous session ID or for exceeding evaluation
  capacity, once each even when an
  overlapping window re-reads them, and `quarantined_units` lists up to 1,000
  of them as `{source,
  session_id, native_id, source_sequence, code, bound_category,
  bound_dimension}`, where `code` is `unbounded_value`,
  `invalid_tool_input` (an OpenCode tool input of a type its status does not
  allow), `invalid_body` (a value the canonical body
  cannot hold, such as a requested tool name with a line break),
  `oversized_native_cell` (a stored payload, or an OpenClaw agent-store zstd
  frame's declared window, declared content size or decoded size, over the
  8 MiB read cell limit),
  `invalid_compressed_cell` (an OpenClaw agent-store zstd frame that is
  corrupt, truncated or fails its checksum), `compressed_native_cell` (an
  OpenClaw agent-store frame in a compression Telltale does not decode, such
  as one that needs a zstd dictionary), `ambiguous_session_identity` (the
  unit's session ID equals another one of the source once Unicode-normalized,
  and is not the one stored in that form), `missing_session_id` (neither the
  record nor another one of its source states a session, so no event can report
  it), `conflicting_session_ids` (the record states two sessions, so it is
  evaluated under neither), `invalid_tool_request` (a call
  with neither a name nor arguments; the record's other calls are evaluated),
  `unreadable_record` (a line that is no JSON object or is over 8 MiB, or a record
  of a shape its harness does not write, of which nothing could be evaluated),
  `source_ceiling_exceeded` or `source_read_interrupted` (the rest of a
  [file over 128 MiB](embedding.md#large-files) from there on was not read) or
  `evaluation_capacity_exceeded`, which any source also reports for calls and
  messages it had no evaluation work left for, and for those of the sessions it
  leaves out: of more than 4,096, the ones written last are evaluated.
  Of a record over a bound or with an unknown content part, the calls, results
  and text that can be read by themselves are evaluated.
  A record with a value its harness never writes is listed here too, but it is
  evaluated without that value. Its `code` names the first one:
  `unusable_content` (a content part, text or state that cannot be read, or a
  type or role that is not that of the tool call or result it holds),
  `unusable_session_id` (in a Codex or Copilot file that names its session it is
  evaluated in that one; elsewhere its session is named `unusable-session-` and a
  hash of the stated id, apart from every other session; events show that name as
  `[session:<hash>]`), `unusable_call_id`
  (the call and its result are not linked), `unusable_tool_name`,
  `colliding_names` (names in the arguments or result that are one once
  Unicode-normalized; that name then holds a list of every value),
  `unusable_record_id` (it is no identifier, or an earlier record has it too),
  `missing_records` (a Codex rollout numbers its records, the number of this one
  is not the next, and the records without a number before it do not stand for
  those between: lines were deleted or moved. The same goes for a subagent's
  rollout that ends within the history copied from its parent), or
  `unusable_session_metadata` (an agent, model or provider). These records, and those listed as `missing_session_id`,
  `conflicting_session_ids`, `invalid_tool_request`, `invalid_tool_input` (an OpenCode call whose input is
  no object) or `unreadable_record`, also cause the warning
  `damaged_records_observed`. Two more kinds of record are evaluated in the same
  way but are no damage: one with a tool name, or a call ID in a content block,
  that is only too long is listed as `unbounded_value`, and a Copilot request
  without a usable ID or name as `invalid_copilot_tool_request`. In a message of
  a Qwen or OpenClaw JSONL file, and for a tool name there, a value lost to a size
  bound counts as damage, under the codes above.
  A source of which no record can be read fails
  instead. A last line that has no line end and is not complete is still being
  written: it is not listed, and a later scan reads it.
  An OpenCode message with parts that cannot be
  read or evaluated is listed once per reason, under the codes in
  [message parts](opencode-live-ingestion.md#message-parts), and its other parts
  are evaluated. A damaged row of an OpenCode store has a code and an ID of
  [its own](opencode-live-ingestion.md#damaged-rows). An entry with the code
  `older_messages_not_sampled`, `timestamp_messages_not_named`,
  `orphaned_native_parts_not_named`, `untimed_native_rows_not_named`,
  `unread_records_not_named`, `damaged_records_not_named` or `records_not_named`
  stands for as many messages, parts or records as its `source_sequence` says. The
  last three are of a file over 128 MiB with more than 65,536 such records. The
  count adds all of them,
  and these entries come first in the list. These are coordinates only, never
  content. Quarantine makes `selected_source_coverage` `partial`.
  `waiting_large_source_count` is present when `watch` left files over
  128 MiB that changed or were not read completely for a [later scan](install.md#optional-watch-mode), which makes the
  coverage `partial` too.
  `bounded_value_unit_count` counts native units evaluated with an
  over-bound tool value replaced (the unit's other values are evaluated and
  nothing is derived from the replaced one): a value over its own bound, or
  tool values the observation cannot hold together with the call's other
  fields or the fields derived from them, where the largest are replaced
  until the call fits and, when that is not enough, every tool value of the
  call. A searchable text derived from a call that is over its own bound is
  omitted before the values are fitted or replaced whole; values within
  their own bounds are kept unless the cap on recorded replacements is
  reached. A rule condition that reads an omitted searchable text is not
  evaluated for that call. A call that cannot be held even with its values replaced
  keeps the handling above. Each unit is counted once even when an
  overlapping window re-reads it, and `bounded_value_units` lists every
  entry (one per replaced field and bound) of up to 1,000 units as `{source,
  session_id, native_id, source_sequence, target, dimension}`, where `target`
  is `arguments` or `result` (a replaced value) or `searchable_arguments` or
  `searchable_result` (an omitted searchable text) and `dimension` is the
  bound; a count above the
  distinct units listed means the list was cut. In both lists an ID that holds a
  credential in a recognized form is replaced by a marker with its hash. These
  are coordinates only, never content, and also make `selected_source_coverage` `partial`. Each
  evaluated window of such a source emits one `scanner_error` with `error`
  evidence `canonical_values_bounded`, also when it emits
  `canonical_units_quarantined` or another error. Its `bounded_sessions` and
  `bounded_units` evidence count the sessions and units with such values in that
  scan. It is reported again when a further session has some, or when their number
  in all scans of the source reaches the next power of two. For damaged records, those
  that cause `damaged_records_observed`, `canonical_units_quarantined` has one
  `damage` evidence for each `code` among them and `damaged_units` with their
  number. It is reported again when a source has a further kind of damage, when a
  further session has a damaged record, or when their number over all scans reaches
  the next power of two. Records whose session cannot be told count as of one.
  Above 64 that number is an estimate, and of very many sessions only the first
  256 are told apart. A source that fails as a whole emits a `scanner_error` with
  another `error`, such as `canonical_acquisition_failed`. Its
  `unread_records` evidence is the number of lines or rows that the source holds: of
  an OpenCode store those written after its cursor, and at most 65,536 of one table.
  It is reported again when the source was read in between and when that number has
  reached the next power of two. A failure that says nothing about the content, such
  as of a locked store or a file that may not be read (`acquisition_code`
  `source_read`), has no `unread_records` and is reported once. When units were not
  evaluated for capacity, `canonical_units_quarantined` also has
  `unevaluated_sessions` and `unevaluated_units` evidence, which count their
  sessions and them. The event tells that these sessions are partly or wholly
  unscored, not each unit that is. The event is reported again only when a further
  session has such units, when their number in all scans of the source reaches the
  next power of two, or when sessions that are left out because the source has
  more than 4,096 were written to since the last such scan, so that no scan
  evaluated them. Growth from 17 to 18 units in a session already reported writes
  no event; the next one comes at 32. Every scan that reads such units shows them
  in its summary (`quarantined_unit_count`, `quarantined_units` and the
  `evaluation_capacity_exceeded` warning), and `scan --once
  --fail-on-source-errors` exits with status 3 each time. Session files are read
  whole, so that is every scan. An OpenCode store is resumed ten minutes before
  the last row read, so older rows are shown only by the scan that first read
  them. A unit that is read again counts once towards the number in all scans,
  which is an estimate when there are many, while the counts of the event are
  those of its scan. In a source with very many such sessions only the first ones
  are told apart, and only the number of units decides for the others. In a file
  over 128 MiB all units not evaluated are counted, but only the first 65,536 and the
  first of each other session are listed. When the end of such a file was not read,
  `canonical_units_quarantined` says why with `reason` evidence,
  `source_ceiling_exceeded` or `source_read_interrupted`, and is reported once for
  each reason, also when it was reported for other units before. The health
  event's `scanner_error_count`
  leaves out `canonical_values_bounded`, so replaced values alone do not set
  `telltale status` attention or reach the `max_scanner_errors` alert;
  `canonical_units_quarantined` and every other scanner error still count.
  `process_event_omitted_count` counts process-chain detections without an event,
  because a source had more than it can retain. All were evaluated, and each
  session shows the most severe, unless the source ran out of evaluation work and
  that call costs more to read again than its share of what is left. Such a window emits one `scanner_error` with
  `error` evidence `canonical_process_events_omitted`, unless units of it were
  quarantined.
  `evidence_match_omitted_count` counts rule matches whose evidence no session
  detection shows, because a source matched more often than it can retain or an
  event exceeded its size (see [busy sources](embedding.md#busy-sources)).
  Every match was evaluated and scored, so it changes neither coverage nor
  baselines nor `--fail-on-source-errors`. The detection marks each rule that
  lost evidence with an `evidence_omitted` item, which counts evidence items
  instead. A detection that shows less because the source matched more often
  than it can retain, or because its anchors alone do not fit one event, is
  reported again when any match of a rule that would report it again is new or
  changed, shown or not, and not because it shows others, fewer or all of them.
  When such a detection is not repeated and no earlier one was marked, one
  `scanner_error` per session with `error` evidence
  `canonical_evidence_omitted` and the `session_id` says so instead; it is not
  in `scanner_error_count`. An event that only leaves out evidence to fit 1 MiB
  keeps every anchor and is identified by what it shows and how much it leaves
  out: a changed match it does not show is not reported, and it has no such
  notice. Should the same detection later pass one of the bounds above, it may
  be reported once more.
  `unclassified_tool_calls` counts tool requests whose name no source tool
  table lists and that are not MCP-shaped, and `tool_operand_drift` counts
  declared requests whose table row names an operand (a command, file or URL
  argument) that the call does not carry. Both are plain counts across the
  selected sources, never a tool name or argument, and neither changes a
  verdict, score or event.
  `skipped_activity_facts` counts the activity facts (tool names, path classes,
  network hosts and call times) left out of the counts baselines are built from,
  because one is over 4 KiB or holds a control character, or because the source
  already has 4,096 distinct ones. The records they come from are evaluated.
  Any skipped fact makes its source's accounting, and so
  `selected_source_coverage`, partial, replaces no baseline of that source, and
  changes no exit status.
  When activity or MCP usage events cannot be built at all, the source's
  detections are still reported, with one `scanner_error` whose `error`
  evidence is `canonical_activity_failed`, unless the window already has a
  scanner error for quarantined units or process chains without an event. Its
  accounting is then partial and replaces no baseline.
  Development builds after RC1 additionally report
  `evaluation_complete_source_count`, `visibility_limited_source_count`,
  `accounting_complete_source_count`, and `accounting_partial_source_count`.
  Evaluation completion and whole-source accounting coverage are independent:
  successful acquisition may have limited evaluation visibility, and OpenCode
  accounting remains partial even when evaluation completes normally.
  `selected_source_coverage` is `no_sources`, `partial` (any selected source
  rejected, visibility-limited, or partial-accounting), or `complete` otherwise.
  This describes only selected acquired inputs under the active rules, not
  exhaustive discovery, immutable files, every source capability, or absence
  of threats. Empty successful inputs do not prove useful detection coverage.
  `failures` groups rejected sources by typed processing stage, acquisition
  code, and optional canonical bound category/dimension, with `source_count`.
  These aggregates contain no paths, identities, content, measured sizes, or
  raw error text. `processing_code` preserves a closed, content-free processing
  error reason when available; acquisition failures have a null processing code,
  while later-stage failures without acquisition details have null acquisition
  and bound fields. Event 3.0 scanner error codes are unchanged. Existing parse counters retain their meaning:
  `parse_error_source_count` includes any source-processing rejection. An OpenCode
  store that failed after its first window is not among them, because what was read
  until then is kept: it is only in `failures`, and `source_parse_error_observed`
  reports it too.
  With [`scan.max_source_bytes`](install.md#source-admission) set,
  `admission` reports `{max_source_bytes, deferred_source_count,
  deferred_reason, deferred_bytes, largest_deferred_bytes}`: sources skipped
  before acquisition because their observed file size was over the limit, with
  `deferred_reason` `source_size_over_limit` and the summed and largest
  observed sizes in bytes. With none deferred, `deferred_bytes` is 0 and
  `deferred_reason` and `largest_deferred_bytes` are null. A deferred source counts in
  `selected_source_count` and in none of the parse counts, `failures` or
  scanner errors, makes `selected_source_coverage` `partial`, and adds the
  `source_admission_deferred` warning. A full scan with deferred sources
  cannot establish a new client-wide parse outage for their client.
  Without the setting there is no `admission` key.
- `source_processing.unsupported_formats` reports `{count, truncated, details}`
  for harness storage formats Telltale recognizes but no longer reads (see
  [retired formats](session-sources.md#retired-formats)). `count` covers every
  artifact found. `truncated` is true when an artifact search stopped at its
  bound (64 files per format), so `count` is then a lower bound. `details`
  lists up to 100, at least one of each (client, format) found, each
  `{client, format, source_path_hash, last_modified_at}`: the closed format
  code (such as `opencode_message_part`), the Event 3 path hash of the
  artifact, and its file modification time as RFC 3339 UTC, or null when the
  filesystem does not report one. Modification time does not show that the
  harness was used. Only file and schema metadata are read, never a row or
  record. A selected source skipped as a retired format counts in
  `selected_source_count` and in none of the parse counts, `failures` or
  scanner errors, advances no cursor and changes no baseline. It makes
  `selected_source_coverage` `partial`; an artifact that is no selected
  source, such as a Copilot process log, leaves coverage unchanged. Either
  adds the `unsupported_harness_format` warning, and stderr gets one plain
  line per format, such as `warning: OpenCode: unsupported message/part
  SQLite format; sessions not scanned; last modified 2026-12-20T14:32:00Z.`
  The entry repeats on every full scan while the artifact exists; targeted
  watch scans do not search for Copilot artifacts. Watch reports an OpenCode
  store whenever it looks for new sources.
- `detection_flow` reports effective detection candidates before state
  deduplication, matched rule-ID references, allowlist-marked candidates,
  state-deduplicated candidates, and emitted detections. Effective candidates
  equal emitted plus state-deduplicated detections.
- `runtime` reports the package version, embedded build hash, and best-effort
  executable observation. The executable path is represented by a path hash and
  its bytes by a streaming SHA-256 digest; unavailable executable observations
  degrade to a bounded status without aborting the scan.
- `effective_configuration` reports hashed path provenance for local config,
  log/state resolution, rules and overrides, policy/allowlist selection,
  project config, and startup output selection. Rule sources and replacement
  winners are identity-hashed. `rules.community` is `enabled`, `installed_only`,
  or `disabled`, and `rules.packages` lists each active rule package's ID,
  version, content SHA-256, origin, and any replaced embedded version. Output projections expose only sink name/type,
  selection/origin, JSONL destination hashes, secret/TLS posture, and delivery
  posture; endpoints, credentials, credential references, hosts, indices,
  sourcetypes, and CA paths are excluded. `settings` lists each
  [operational setting](install.md#operational-settings) with its effective
  `value`, `default`, `origin` (`default`, `settings_file`, `environment`, or
  `cli`), and `source`: the winning file's path hash, the variable name, or the
  flag.
- `source_discovery` reports privacy-safe discovery accounting. A full scan uses
  `basis=current_full_scan` and performs checked discovery for that scan. A
  targeted watch scan uses the retained
  `basis=watch_source_index_snapshot` and sets
  `performed_for_current_scan=false`; every other watch scan refreshes the
  current discovery result. A watch scan with `basis=current_full_scan` can
  leave out the sources it knows to be unchanged, and so can
  [`scan --once`](install.md#what-a-repeated-scan-reads);
  `source_processing.unchanged_source_count` counts them. They are not in
  `selected_source_count`, nor in the record and detection counts, and coverage
  describes the selected ones. It is `no_sources` when every source was left out. The
  key is absent when no source was left out. `source_counts`, here and in `health`
  events, counts every source, also those left out. `returned_source_count` counts sources found for the
  requested clients before `max_sources`. `operational_source_count` is the capped
  count for a full scan or the number of sources in the watch index.
- Checked discovery reports only the first error category (`invalid_root`,
  `traversal`, or `other`). On that error, the CLI uses the best-effort partial
  result and marks `best_effort_fallback_used`; this is first-error status, not
  a total failure count. Project configuration reports the mode
  (`default_roots`, `configured_documents`, or `none`) and attempted,
  successful, failed-document, and loaded-project counts. A failed configured
  document contributes no projects.
- `rule_notices` lists what a policy or override names and nothing has, and a rule
  set left empty, with the [kinds of `telltale rules
  validate`](rule-format.md#validating-rules). A message names the policy file without
  its folder.
- `diagnostic_warnings` contains constant-only `{code, classification, basis}`
  observations. Failure codes are `project_config_load_failed`,
  `source_discovery_degraded`, `source_parse_error_observed`,
  `damaged_records_observed`, which reports that at least one record states no
  usable session or two of them, or holds a call, ID, name or session value that its
  harness does not write; the rest of its source is evaluated,
  `source_mostly_unread`, which reports that more than half of the records of at
  least one source are such records and could not be read, wholly or in part, as
  after a change of the harness's format,
  `large_source_incomplete` (a [file over 128 MiB](embedding.md#large-files) was
  not read to its end),
  `evaluation_capacity_exceeded`, which reports that at least one unit was
  quarantined with that code, and `source_activity_omitted`, which reports that
  the activity and MCP usage events of at least one source could not be built.
  Its detections are kept.
  `source_admission_deferred` (`classification=coverage_limitation`,
  `basis=source_processing`) reports that the admission limit deferred a
  source; it does not change the exit status, even with
  `--fail-on-source-errors`. `unsupported_harness_format`
  (`classification=coverage_limitation`, `basis=source_processing`) reports
  a retired harness format and does not change the exit status either.
  `source_position_ahead_of_clock` (`classification=coverage_limitation`,
  `basis=source_processing`) reports a session store whose saved cursor is ahead
  of the scan's clock, so what is written there until then is not evaluated; see
  [recovery](opencode-live-ingestion.md#failure-recovery-and-coverage).
  `scan` and `watch` also print it on stderr, and `telltale status` lists it in
  `attention_reasons` while it lasts.
  `source_backlog_unfinished` (`classification=coverage_limitation`,
  `basis=source_processing`) reports that a selected source has an unfinished
  backlog: it is read oldest first, and its newer activity has not been
  evaluated yet. That is a source counted in `incomplete_window_source_count`,
  or one whose saved backlog this scan failed to continue. Without
  source failures, its absence is the signal that every selected source was read
  up to its newest activity. `scan`
  and `watch` also print it as a warning on stderr, `telltale status` lists it in
  `attention_reasons` until a scan finishes the backlog, and it does not change
  the exit status.
  Suspicious
  zero codes are `no_sources_selected`,
  `selected_sources_produced_no_records`,
  `all_selected_sources_parse_failed_or_empty`, `no_tool_records_observed`,
  and `no_effective_detection_candidates`; the record and parse-failure
  zeros consider only sources that were not deferred. `scan` does not
  give `no_sources_selected` when it left out unchanged sources; the others then
  describe the sources that were read. `Ok([])` is a parse success;
  empty sources do not imply parse failure when another source is productive,
  and repeated state-deduplicated positives do not imply zero candidates.
  These are observations only: they are not health verdicts, security alerts,
  Event 3.0 fields, sink payloads or persisted state, and they do not change
  the default exit status. `scan --once --fail-on-source-errors` exits with
  status 3 when any warning has `classification=observed_failure`. It exits
  only after the scan has persisted what it would without the flag: nothing for
  `--dry-run`, and no scan state for `--history`. Exit 1 still means the
  command failed.
  `session_store_environment_ignored` (`classification=coverage_limitation`,
  `basis=source_discovery`) reports that a non-`.` `--root` was given while
  `CODEX_HOME`, an `OPENCODE_DB` other than `:memory:`, or one of a selected
  client's [relocation variables](session-sources.md#relocation-variables) is
  set. That root does not read those variables, so a relocated store is not
  scanned.
  `fixture_layout_not_read` (the same classification and basis) reports that the
  root holds session stores and also a [fixture tree or its
  marker](session-sources.md#fixture-behavior), which was not read.
  `no_active_rules` (`classification=coverage_limitation`, `basis=rules`) reports
  that no rule is active and that no policy [says so on
  purpose](policy-modes.md#names-that-nothing-has).
  Discovery and project-load diagnostics never include roots, paths, source IDs,
  loader errors, or operating-system error text.
  Post-RC1 development builds also emit `source_coverage_partial` with
  `classification=coverage_limitation` and `basis=source_processing` when the
  selected-source coverage is partial. Exit zero still means the scan command
  completed, not complete detection coverage: inspect this warning, processing
  counts, failure groups, and discovery degradation before accepting a canary.

The existing top-level `log_path` field remains raw for compatibility and is a
local diagnostic caveat. Newly added path fields use hashes. These diagnostic
sections are stdout-only: they are not Event 3.0 fields and are not written to
JSONL or HEC.

Allowlisting marks a detection informational and does not necessarily prevent
emission. Scanner-error events remain visible through the existing scan totals
but do not inflate the detection-only flow. The top-level `detection_count`
is one of those totals: it counts every non-activity candidate, scanner errors
included, so a scan whose only source failed reports `detection_count: 1`.
Use `detection_flow.emitted_detection_count` for emitted detections. With an active rule policy, the
stdout-only summary reports `policy_match_accounting` with `status=available`,
the source/session-scoped pre-policy candidate count, fully filtered candidate
count, and filtered matched rule-ID reference count. These counts are computed
from the in-memory post-override rule set and the existing session projection;
they are not Event 3.0 fields and are not written to JSONL or HEC. If diagnostic
compilation, evaluation, snapshot integrity, monotonicity, or aggregation
fails, status is `unavailable` and all three counters are null. Without a
configured policy, status remains `not_applicable` and no diagnostic matching
work is performed.

### Sources over a limit

Telltale limits how much of one source it reads and evaluates, so that no single
file can use up a machine's memory or keep a scan from the other sources. When a
source as a whole exceeds these limits and calls or messages in it were not
evaluated, that is always reported:

- as a `scanner_error` event, `canonical_units_quarantined` with the number of
  sessions and units, or the failure of the whole source. It is written when that
  is first seen, and again as described above, not by every scan;
- in the summary of every scan that reads those parts: `quarantined_units` or
  `failures`, with `selected_source_coverage` `partial`;
- by exit status 3 of `scan --once --fail-on-source-errors`.

Treat such a source as unchecked, not as clean, also when it has other
detections. Look at the source itself: what fills it, which agent wrote it, and
whether that fits the work done there. Heavy ordinary use can exceed a limit, and
so can a file made to do so.

Three other cases are reported above and do not change the exit status: evidence
that an event leaves out, where every match was evaluated and scored; a single
value or record over its own bound, where the rest of the source was evaluated;
and a source that the configured `scan.max_source_bytes` defers.

### Scan summary forms

`scan` and `watch` take `--summary full` (the default) or `--summary counts`.
`counts` prints the same summary without
`source_processing.quarantined_units` and
`source_processing.bounded_value_units`, the only lists with one entry per
native unit. Every other key is unchanged: `quarantined_unit_count`,
`bounded_value_unit_count`, `failures`, `selected_source_coverage` and
`diagnostic_warnings` still report the same values, so a consumer that reads
counts works with either form. With up to 1,000 units in each list, a full
summary can reach hundreds of kilobytes per scan.

The schedulers Telltale generates use `--summary counts`: the Linux user
timer (whose summaries go to the systemd journal), the macOS LaunchAgent and the
Windows Scheduled Task (both of which discard them), and the
`config/examples/` systemd units and task template. To see the unit
coordinates, run the scan by hand with `--summary full`; add `--dry-run` to
write nothing. The opt-in diagnostics records below do not carry the lists.

### Opt-in diagnostics records

`scan` can also append one record per scan to a separate diagnostics file,
covering where the scan spent its time and what the process used. It is off by
default, and each category is enabled on its own:

| Category | Settings file | Environment | Flag |
|---|---|---|---|
| Scan phase timings | `diagnostics.scan_phases: true` | `TELLTALE_DIAGNOSTICS_SCAN_PHASES=1` | `--diagnostics scan-phases` |
| Process resources | `diagnostics.process_resources: true` | `TELLTALE_DIAGNOSTICS_PROCESS_RESOURCES=1` | `--diagnostics process-resources` |

Precedence follows the other [operational settings](install.md#operational-settings).
The flag takes a comma-separated list or can be repeated, and it can only turn a
category on. `scan --once` and `scan --interval-seconds` write records;
`watch` does not. `--dry-run` still writes a record, though it writes no
events or state.

The file defaults to `diagnostics/telltale-scan-diagnostics.jsonl` in the state
file's directory. Set `diagnostics.path`, `TELLTALE_DIAGNOSTICS_PATH` or
`--diagnostics-path` to move it. It is outside the event log, so a shipper
glob for `telltale-events*.jsonl` does not collect it. To ship it, give it its
own input and dataset; it is not Event 3.0. A path on or beside the event log,
on the state file or its lock and manifest files, or on the durable queue's
database or the lock and SQLite files beside it is refused.

Each record is one JSON line:

```json
{"schema":"telltale.scan_diagnostics","version":1,"recorded_at":"2026-11-19T04:32:34.854Z",
 "telltale_version":"0.7.2","command":"scan_once","dry_run":false,"history":false,"backfill":false,
 "delivery_posture":"durable_first_write","outcome":"completed","failure_stage":null,"scan_duration_ms":70,
 "counts":{"selected_source_count":1,"parsed_record_count":40,"evaluated_window_count":1,"emitted_count":2},
 "scan_phases":{"startup_us":226437,"discovery_us":186,"preparation_us":26915,"source_processing_us":43149,
  "detection_assembly_us":118,"event_selection_us":158,"state_save_us":5659,"canonical_write_us":6487,
  "durable_admission_us":null,"remote_delivery_us":18,"report_us":2168,"total_us":84862},
 "process_resources":{"process":{"wall_us":311299,"user_cpu_us":271994,"kernel_cpu_us":33888,
  "peak_memory_bytes":53506048,"peak_memory_measure":"linux_vm_hwm"},
  "scan":{"wall_us":84862,"user_cpu_us":77617,"kernel_cpu_us":985}}}
```

The example is wrapped here; the file holds one line per record. A section
appears only when its category is enabled.

- `outcome` is `completed` or `failed`. A failed scan names the phase it
  failed in as `failure_stage` and keeps its exit status. `counts` and
  `scan_duration_ms` are null when the scan stopped before measuring them.
- `scan_phases` times are monotonic microseconds. The phases from `discovery`
  to `report` follow each other without gaps and add up to `total_us`, which
  runs from the start of the scan to the record being written. `discovery`
  through `detection_assembly` is the span `scan_duration_ms` measures; state
  save and delivery come after it. `startup_us` is the time from command start
  to the first scan and appears only on a command's first record. A phase that
  did not run is null, which is different from 0. With a durable queue,
  `durable_admission` covers the canonical write and queue admission together,
  and the retry of already queued events that runs first. `remote_delivery`
  also covers writing a sink-failure alert and saving its episode state; if
  that alert cannot be written, `failure_stage` is `canonical_write` or
  `durable_admission`.
- `process_resources.process` covers the whole command so far: wall time since
  it started, user and kernel CPU time, and peak memory. These values grow across
  `--interval-seconds` scans. Peak memory is the process's lifetime peak, not
  the peak of one scan. `process_resources.scan` covers this scan alone: its
  wall time and the CPU time it used.
- `peak_memory_measure` names the counter behind `peak_memory_bytes`. Values
  from different measures are not comparable:

  | Measure | Platform | Source |
  |---|---|---|
  | `linux_vm_hwm` | Linux | `VmHWM` in `/proc/self/status`. It is approximate; after memory is freed, a later reading can sit a few hundred KiB lower. |
  | `macos_max_rss` | macOS | `ru_maxrss` from `getrusage`, in bytes. |
  | `windows_peak_working_set` | Windows | `PeakWorkingSetSize` from `GetProcessMemoryInfo`. Windows readings await native validation. |

  A counter the platform cannot provide is null, not 0.

Records hold only these fields: no paths, source or session identifiers,
prompts, tool commands or error text. A record is at most 4 KiB. The file
rotates to one `.1` generation at 1 MiB and is not flushed to disk on each
write. Two scans writing at once, such as a `--history` scan beside a routine
scanner, can take the file a record past that size or lose a generation when
both rotate. If a record cannot be
written, the scan prints `warning: diagnostics not written (<class>)` to
stderr, with `<class>` one of `overlap`, `unsafe_target`, `too_large`,
`rotate`, `open` or `write`. Events, state and the exit status are the same
as without diagnostics.

## Event Families

Common event types include:

- `activity`: redacted per-session activity summaries. Each one is a
  cumulative summary of its session, emitted again when the session changes,
  so do not sum `record_counts` across a session's activity events. The
  `tool_call` entry of `record_counts` counts native records that request a
  tool: a record holding several calls counts once, while `tool_names` and the
  baseline name every call. OpenCode session-message rows are the exception:
  they count once per call.
- `activity` with `check_name=install_inventory`: metadata-only installed-agent
  inventory collected on a cadence. Evidence records agent, confidence, and
  `kind:name` signals. Path material stays inside the hashed agent JSON, not
  as readable evidence text, and the event does not include raw transcript or
  session contents.
- `detection`: rule matches, risk scores, categories, and response guidance.
- `session_risk_summary`: optional per-session rollups from already-redacted
  activity and detection events.
- `health`: source-discovery and scanner health status. A scan writes it when
  something changed, and optionally on an interval as a
  [liveness heartbeat](#liveness-heartbeat). Its `scanner_error_count` counts
  the scan's `scanner_error` candidates before deduplication, except
  `canonical_values_bounded` (replaced over-bound tool values). For sources a
  watch scan left out as unchanged, it adds what their last read counted. A scan
  that reads session files over 128 MiB can write another one after each. Its counts
  are of the scan so far. Its evidence `scan_first_event` is the ID of the first event
  that scan wrote, if there was one: alerts from there on still stand.
- `scanner_error`: source-acquisition or scan errors that should be visible to operators.
- `operational_alert`: operator-facing threshold and delivery alerts, including
  `alert_type=sink_delivery_failure` when a configured remote sink (Splunk HEC,
  Elastic bulk) could not be delivered to after retries, and
  `alert_type=source_parse_outage` (check name `operational_alert`) once per
  client when a full scan selected sources for that client and every one failed
  processing (acquisition, parsing, evaluation or a later stage).
  That client is unmonitored, so the alert is a `warning`; each per-source
  `scanner_error` stays `informational`, as Event 3.0 fixes that family's
  severity. Targeted (watch) scans see only changed sources and do not raise it.
  State records the outage, so an unchanged outage alerts once. A full scan
  in which one of the client's sources processes successfully clears it, so a
  recurrence alerts again.
  `--backfill` re-emits all events, so each full backfill scan repeats the
  alert while the outage lasts.
  `alert_type=unsupported_harness_format` (check name `operational_alert`,
  `threshold=supported_format_required`) marks a harness format Telltale no
  longer reads, once per (client, format) episode however many artifacts or
  projects it spans. `actual_value` carries only
  `client=<id>; format=<code>; artifact_count=<n>; newest_last_modified_at=<RFC 3339 or unknown>`,
  with `; truncated=true` after the count when the search stopped at its
  bound; the count and newest time then cover only the files examined.
  State records the episode, so later scans, restarts and watch stay quiet
  while the format is present, except that every `health` event a scan
  writes is followed by the alert again, so `telltale status` keeps it as an
  attention reason. The repeat never causes a health event or a rescan. The
  episode clears when a scan that looked at every source of that client finds
  none: a targeted (watch) scan, a `--client` scan of another client, a
  degraded or `--max-sources`-truncated discovery, a scan that deferred one
  of the client's sources, or one in which one of its sources failed or its
  artifact search could not read part of its path never clears it. A
  recurrence after that alerts again; `--backfill` repeats it on every scan.
  A store already read in the current format that now looks retired is a
  source failure instead (see
  [retired formats](session-sources.md#retired-formats)).
- `correlation`: cross-session patterns built from emitted telemetry.
- `process_chain`: process-relationship detections with risk attribution and a
  terminally sanitized `process` context.

Scanner state deduplicates session-risk summaries by risk posture, not growing
event or tool-call counts. Changed classification (`detection_classes`,
`signal_types`, `analytic_intents`, `atlas_tags`) re-emits both detections and
summaries. Detections also re-emit for changed posture or new evidence, except
evidence from rules explicitly classified as informational or low severity;
`network.download` always retains new evidence. Unknown rules and
unattributed evidence are not treated as routine. `--backfill` bypasses this
deduplication. On upgrade, an event whose full content matches what the older
scanner last emitted is learned without re-emission. A detection whose content
changes under the corrected rules, and a summary whose counts grew since its
last emission, re-emit once on the first scan. A downgrade can re-emit events
whose newer fingerprints the older scanner does not recognize. Receiver-side
deduplication remains necessary.

A detection is held back when all that changed is that evidence is gone, as when
an OpenCode call leaves the
[window that is read again](opencode-live-ingestion.md) or a session file is
rewritten. It then shows nothing that no earlier detection of the session showed:
each match, its rules, tags, agent and model have to be known, and its severity and
score may not be higher than the highest reported. The same command run again is a
new match. A match is known by a hash of its rule, observation, time and text before
redaction, so another redaction alone repeats nothing. A match of `execution.shell`,
which matches every command, counts when it shows the text of a command that no other
match shows. When it only says that a shell ran, as for `make test`, it is not news.

The same goes when nothing is gone but a session file was rewritten: a call that took
the place of an identical one, at another time, is reported once. The first scan with
this release learns the times of what an earlier one reported, and repeats nothing.

Such a detection is still decided by its content, so lost evidence, or another score,
can repeat it, when what it rests on is not known in full:

- the event left out evidence, or a match has no time;
- a chain declares no link, or the event does not show all steps of one. A download
  that is run often is such a chain: the event names it but shows the download alone;
- a rule has more than 1,024 matches in the session;
- a sink failed to take an earlier detection, and nothing delivers it again. The
  detection then stays unknown for all sinks, so that this one still gets what it
  missed. With durable delivery the outbox repeats a failed delivery to every
  remote sink, also one given on the command line, so nothing is lost until it
  gives a delivery up, after the last attempt or because the sink rejected it. With
  the default settings the last attempt comes [seconds after the
  first](#how-long-durable-delivery-tries). The next scan then takes no earlier detection as known, of any session, nor any that
  was held back since. It does the same when the outbox was deleted or replaced, or
  cannot be read. If something had been held back, `watch` then reads every session
  once, even if none changes. One over 128 MiB that it has read it reads again only
  if something of it was held back, and after its
  [wait](install.md#optional-watch-mode);
- the state does not know the session. An earlier release reported it, or its entry
  was dropped: scanner state keeps up to 1,024 hashes for a session and 32,768 in
  total, about 1 MiB, and the sessions reported longest ago go first.

Turning on [related-step scoring](detection-model.md#related-step-scoring) lowers
scores. It repeats no detection that the state knows in full. It can repeat, once,
those listed above, so any session when the setting is turned on together with an
upgrade. Turning it off can repeat a detection once, with its higher score.

Events other than detections are not held back in this way. A session-risk summary is
known by its score, so another score reports it again, also a lower one, and a process
chain is reported again when earlier calls of its session are no longer read.

The terminal Event boundary preserves established lowercase-hex
`source_path_hash` values and canonical ATT&CK IDs (`T1234` or `T1234.001`).
Native output always carries the trusted compile-time Telltale package version;
public credential-bearing SemVer mutations are replaced with that version.
Known `source_counts` keys use the canonical `<client>.<source-kind>` form.
Non-canonical public values are deterministically emitted as a SHA-256 source
hash, a `mitre:<sha256>` identifier, or a `source_count:<sha256>` map key;
collision suffixes retain each source-count value without merging. These
corrections intentionally change emitted bytes for noncanonical public inputs,
including mutated native version metadata, but not canonical constructor output,
event identity, or delivery mechanisms. Historical JSONL/Elastic export keeps
safe historical version metadata.

### Liveness heartbeat

Without it, a scan writes `health` only when something changed: a source
inventory change, a new `scanner_error` or an alert (and on every `--backfill`
scan). The first scan always writes one, as the inventory baseline, even when it
finds no sources. Ordinary full scans suppress unchanged standing warnings, so a
quiet, healthy host writes no events, and a stopped timer, crashed service or
removed binary looks the same. Full backfill scans repeat those alerts.

A `watch` cannot count the errors of sessions it has not read since it started.
It reports an inventory change, and evaluates the `max_scanner_errors` alert,
only by a scan after every session has been read. New sessions alone therefore
write no `health` event, and a remote sink that fails is noticed only with the
next event of another kind. `watch --initial-scan` reads every session at the
start; a due heartbeat does so whenever it is due.

The heartbeat is off by default. Set `events.health_heartbeat_interval_seconds`
in `settings.d`, `TELLTALE_HEALTH_HEARTBEAT_INTERVAL_SECONDS`, or
`--health-heartbeat-interval-seconds` on `scan` and `watch` (`0` is off; see
[operational settings](install.md#operational-settings)). A full scan then
writes the ordinary `health` event (`check_name=source_discovery`) when that
many seconds have passed since the recorded enabled-mode health event, even
if nothing changed. Enabling it without a recorded marker makes it due
immediately, even if health was recently written while the heartbeat was off.

- It is the existing Event 3.0 `health` event with no new field. It is
  delivered and replayed like any other event. Operational alerts are not
  repeated.
- While the heartbeat is enabled, any `health` event, for whatever reason,
  restarts the interval. Scanner state records that time, so a timer-driven
  `scan --once` decides across runs. The time is saved with scanner state,
  after the event's required local JSONL or durable outbox write; if that
  write fails, the heartbeat stays due. A failed best-effort remote delivery
  is reported like any other event's.
- While disabled, health events neither create nor update the heartbeat marker.
  A marker from an earlier enabled run remains unchanged and is reused when
  the heartbeat is enabled again.
- `--dry-run` writes nothing, as before. A `--history` pass never writes or
  records a heartbeat. `--backfill` writes `health` on every scan, as before,
  which restarts the interval while the heartbeat is enabled.
- The check runs only when a full scan runs. `scan --once` from a timer, or
  `scan --interval-seconds`, writes the heartbeat on the first scan after the
  interval has passed. `watch` runs one full scan when the heartbeat comes
  due, idle or not; except in `--dry-run`, that scan saves state like any watch
  scan that writes events, and counts as one `--iterations` scan. An
  `--initial-scan` remains uncounted even when it handles a due heartbeat;
  `--iterations 1` still requires one later triggered scan. Idle delivery wakeups
  still do not scan or save state. Watch reads the recorded time at startup, so an
  overdue heartbeat runs right away. Targeted watch scans never write a
  heartbeat on their own.
- If no heartbeat marker timestamp can be parsed from otherwise readable
  scanner state, the heartbeat is due. A selected timestamp later than the
  current clock (the clock moved back) also counts as due. Watch rechecks its
  remembered time against the wall clock on wakeups and after coalescing
  changes, so clock jumps do not leave a stale deadline.

To alert on a silent scanner, use `health` events, not detections or
activity, which depend on agent activity. Event 3.0 has no host field, so
group by the host or device identity your collector attaches. Alert when the
newest `event_type=health` event from a host that should run Telltale is
older than N. Choose N above the interval plus the scan cadence (the timer
period, or watch's debounce/rate-limit delay), scan time, and delivery delay.
A host that never sent `health` produces no rows, so compare against your list
of expected hosts.

### Event 3.0 timing

Native Event 3.0 resolves `timestamp` from a valid source timestamp when one is
available, normalizing it to UTC with millisecond precision. A missing or
unparseable source timestamp, or a source timestamp more than five minutes in
the future, falls back to the local observation time and records the reason in
`time_override_reason`; `time_source` and `time_confidence` identify the
resulting posture. `event_time` retains the source/derived event time when
available. `observed_at` and `ingested_at` are local scan/ingestion timestamps,
not source event time. These are the frozen coarse Event 3.0 semantics; a
future observation lifecycle belongs to a separately reviewed Event 4.0
architecture.

### Event 3.0 freeze policy

Event 3.0 is the stable external compatibility contract for the scanner and
deterministic detection layer, established and frozen in v0.6 and still current
for v0.7. After this freeze, only
security, privacy, correctness, documentation, and compatibility fixes may
change its implementation or evidence. New runtime observation lifecycle,
gateway telemetry, decisions, actions, approvals, or runtime/browser/OS
context belong to Event 4.0 or future architecture and must not be added
implicitly to Event 3.0.

## Sinks and Delivery Failures

**Development hardening (not release qualification):** non-loopback HTTP
endpoints now require `tls.allow_insecure_http: true` in outputs configuration.
This lab-only choice emits a warning: credentials and telemetry are plaintext.
Use HTTPS normally; certificate verification remains enabled by default.
Only literal loopback IPs may use HTTP without this opt-in (`localhost` is not
an IP exemption). Credential-bearing CLI HEC endpoints use the same validation
and require HTTPS outside loopback; use outputs configuration for a lab opt-in.
Endpoint user information and fragments are rejected. HTTP redirects are never
followed, including same-origin redirects; configure the final collector URL.
Redirect responses block durable rows for operator correction and explicit
release rather than declaring them poison. Plaintext HTTP requests bypass ambient
proxies so loopback-only HTTP cannot escape through a proxy. HTTPS retains
environment proxy support and end-to-end certificate verification.

Beyond the default local JSONL sink, scans can deliver the same events to
Splunk HEC and the Elasticsearch Bulk API, configured centrally through
`outputs.d` YAML files under the standard config roots (`/etc/telltale`, the
user config dir, or `--config-dir`); an annotated example ships in
[config/examples/telltale-outputs.yaml](../config/examples/telltale-outputs.yaml).
Remote delivery uses bounded in-memory retries where applicable; on failure the scan continues
and emits an `operational_alert` event with `alert_type=sink_delivery_failure`
(check name `sink_delivery`) to the remaining healthy sinks. The failed sink
never receives its own failure alert, so delivery problems cannot cascade.
A standing `authentication_blocked` identity, including its HTTP status, or a
`sink_response_blocked` identity alerts once per episode. The episode continues
while that identity is unchanged and the sink has had no successful delivery
since the alert. The next failure alerts immediately after a successful
delivery, a class-identity change, or a previously
blocked row failing again after an explicit blocked-delivery release. Other
delivery failure classes bypass duplicate suppression and alert on every
failure. Every delivery attempt still runs, and stderr, the
full `sink_failures` summary, and outbox status are recorded on every failure.
Suppression starts only after the alert is stored or delivered. A required
alert-storage failure leaves the episode unlatched and fails the command after
printing the original delivery-failure summary.
These alerts are not counted in the health event's `emitted_count`. A failure
writing the local JSONL sink itself still aborts the scan, because that file
is the durable record. Local JSONL serializes the complete batch before opening
the file, holds a permanent sidecar lock across
rotation and append, flushes and synchronizes the file before returning, and
therefore before scanner state commit. Empty batches return before lock,
rotation, or file creation. On Unix, file creation and
rotation also sync the parent directory. On Windows, writable file handles are
flushed and renames use write-through semantics; parent-directory durability is
not asserted.

A write that fails halfway, as on a full disk, is undone: the file is cut back to what
it was, and the scan fails. If the disk refuses the synchronization instead, the bytes
stay, because they can already be stored or read; the scan fails with a warning, and
what the next scan finds again is in the log twice. A process that is killed while it
writes can leave whole records, which are then in the log twice too, and a last one
without its end. The next scan removes that unfinished record, or adds the line end if
nothing else is missing, and says so on stderr. It does this only if what follows the
last line end is certainly the start of a Telltale record, or a valid one. Anything else
is kept and the write is refused, such as the zero bytes that a power loss can leave.
The error says how many bytes at the start of the file are good: stop Telltale, copy the
file, and cut the original to that length.

## Delivery Guarantees

Local JSONL is the durable first write and bounded local handoff record. Newly
emitted noncanonical source-hash, MITRE, and source-count-key values, plus
mutated native version metadata, are corrected before that first write. In
durable mode, SQLite reconciles and
replays the exact terminal-sanitized canonical bytes written to JSONL; it is not
a second canonical payload representation and does not reserialize persisted
historical bytes during replay. JSONL is the ingress/recovery source until
reconciliation, not an indefinite system of record or a file retained until
downstream ACK. Direct
Splunk HEC and Elastic HTTP delivery are best-effort sinks with bounded
in-memory retries, not queues. A process exit or restart discards pending direct
delivery attempts, while the JSONL record remains available to an external
shipper when JSONL is enabled. Uncertain responses and retries can produce
duplicate delivery.

Splunk HEC delivery requires an HTTP 2xx response containing a JSON object with
integer `code: 0`; HTTP success alone is not acceptance. Known transient HEC
codes (8–9, 17–20, 23–27) share the bounded retry budget with transport failures,
429, and 5xx. Token/authentication codes (1–4, 21–22) block durable rows; known
payload rejections (5–7, 10–16) dead-letter them. A 2xx response that breaks off or
times out before its end counts as no response and is retried, for Elasticsearch too.
A response that declares no length and is cut looks like a malformed one, so it blocks.
Unknown codes and complete but empty or malformed responses block durable rows for
operator investigation, rather than acknowledging or declaring the event poison. Response text is never included in
delivery diagnostics. This checks HEC request acceptance, not indexer acknowledgment.

**Durable rollback boundary (Issue 69):** HEC response validation adds persisted
`sink_application_retryable` and `sink_response_blocked` error classes. This
build reads existing outboxes, but builds predating this change reject rows
containing either new class when decoding delivery state, even though the SQLite
schema version is unchanged. A binary-only downgrade is not supported once these
classes have been written. Best-effort sinks have no outbox migration.

Before upgrading a durable deployment, stop all scanners, dispatchers, and
schedules and take a verified backup of the old binary,
configuration, scanner state, canonical JSONL with rotations, and outbox with
its SQLite/coordination sidecars. See the inventory and quiescing guidance in
[controlled deployment](controlled-deployment.md#back-up-and-quiesce).
The durable outbox records each present JSONL generation's file identity.
A restore that creates a new file for the log that was read last is read from its start,
with a warning that `the log last read is gone`. Events that the outbox has are not sent
again. Up to 0.9.0-rc.1 this stopped every scan.
A copied backup is evidence for reconciliation, not a resumable durable set.

#### When durable delivery refuses the log

These states stop every scan, because Telltale cannot tell which events it has read or
cannot read the log:

| The message contains | What happened | What you can do |
| --- | --- | --- |
| `missing present generation` | A log file that is not the one last read is gone, and nothing shows that all of it was read. | Move the file itself back if you have it; a copy has another file identity. Otherwise use a new outbox. |
| `not all of it was read` | A rotated file sorts before the log that was read last, but the outbox does not have all its events. Someone put it there or changed it, or a release up to 0.9.0-rc.1 named it so while durable delivery was off. | Use a new outbox: it reads this file too. If you move the file away instead, delivery goes on, but the events that are only in it are never sent. |
| `generation was truncated` | The log is shorter than what was read of it, as after an older version was copied over it. | Use a new outbox. |
| `integrity check failed` or `complete line boundary` | The part of the log that was read has changed, or another file has its identity. | Use a new outbox. |
| `reappeared as` | A rotated file has the identity of a log file that was deleted earlier. It sorts before the log that was read last. | Use a new outbox. If you do not need its events, you can move that file out of the log directory instead. |
| `different canonical JSONL journal` | The path of the local JSONL has changed. | Set it back, or use a new outbox. |
| `is damaged or empty` | A line in the middle of the named log is no Telltale record. A new outbox does not help, because it reads the same line. | Delete that line as shown below. |
| `then cut the original to its first` | The log, or a rotated one, ends with bytes that are no record. | Stop Telltale, copy the file, and cut the original to the length that the message names. |

An unfinished last line is different. If it can be the start of a Telltale record, the next
scan removes it and says so in a warning. It is compared with the first members of a record
up to `schema_version`: their order, the times and the known words. What follows is not
compared, and a line that ends earlier shows less. So an unfinished line of another program
is removed as well if it starts exactly like that.

To use a new outbox, stop Telltale and set `delivery.outbox_path` to a path that does
not exist yet. The next scan reads all log files that are there and sends all their
events, so the receiver gets those again that it already has. Events that still wait in
the old outbox and are in no log file any more are not sent. Keep the old outbox until
you know that you do not need them.

To delete a damaged line, stop Telltale and copy the log to another directory. Then write
the copy back without that line, here line 12. This works on Linux and macOS:

```sh
cp -p telltale-events.jsonl /another/directory/damaged.jsonl
LC_ALL=C sed '12d' /another/directory/damaged.jsonl > telltale-events.jsonl
```

The log has to stay the same file, so do not use `sed -i` or an editor that saves a new
file. All other events are read. If more than one line is damaged, the next scan names the
next one. Keep the copy: when two records ran together in that line, both are only there.

You can switch to best-effort delivery and back. The log files written in between are then
read and sent, so the receiver gets their events a second time. But best-effort delivery
deletes rotated files beyond `keep`. If the log was rotated more often than that, the file
that was read last is gone, as told below.

A warning, `was never read, so its events were not sent`, comes for a file that a release
up to 0.9.0-rc.1 passed over without telling, once and again if its length changes.
Delivery goes on. A new outbox sends the events of that file too, as long as the file is
there.

Two changes do not stop anything. A rotated log file that was read completely can be
deleted by hand: its events are in the outbox, and a warning says that it is gone. And a
new log file can get the file identity of a deleted one, which some file systems do at
once. It is read from its start if it comes after the log that was read last.

A log that is missing is told once in a warning, and delivery goes on, because the events
in it cannot be read any more:

- `the log last read is gone`: durable delivery reads all logs that are left from their
  start. Events that it has already are not sent again. What was written to the missing
  file after the last scan read it is not sent.
- `is missing before`: the names count the logs of a day, and a number was left out after
  the log that was read last. Someone deleted a log that durable delivery had not read,
  such as one from a time when it was off. Releases up to 0.9.0-rc.1 could also leave out
  a number by themselves.
- `the local JSONL was gone`: there are rotated logs but no active one, in either delivery
  mode. This also comes after a scan that was killed while it rotated the log; then nothing
  is lost.

Two cases leave nothing to notice: the last log of a day, when the next day begins with its
first name, and the active log as long as there is no rotated one.

Do not change rotated logs. Telltale notices when the end of one that was read no longer
is what it read, as when an event was added. It does not notice a change that keeps the
length and the last record. Before a file is deleted, all its records are compared with the
outbox, and one that differs stays on disk.

There is no supported restore procedure for an earlier durable snapshot.
If recovery is needed, preserve the complete live set and use a compatible
binary to repair forward. Do not replace a JSONL generation, mix an outbox
and scanner cursor from different snapshots, rename error classes, delete rows,
or silently reset the queue. Reconcile post-backup events explicitly; replay can
deliver already accepted events again.

Remote-only output is valid but has no built-in persistent replay. After retry
exhaustion, or process exit/restart while the endpoint is unavailable, events
may be lost. Elastic uses `_id = event_id`, so a redelivery overwrites the same
document rather than duplicating it, but this is not an exactly-once guarantee.
Best-effort Elastic bulk items that fail with status 408, 429, or 5xx are
resent alone, as a new bulk request for the same chunk. Transport, HTTP-status,
and item resends share one `retry.max_attempts` budget and backoff per chunk,
so a chunk never makes more than `max_attempts` requests, and the reported
attempt count is that total. If only retryable item failures remain when the
budget is exhausted, the failure class is `http_status` with the first such
item's status. Any other item failure (for example 400, 413, or 422) makes
the request `sink_application_rejected` after retryable items are retried.
Both diagnostics keep the failed-item count and status codes and exclude
response content.
A scan sends its events to a best-effort sink in batches. One that the receiver
rejects for what it holds (HTTP or item status 400, 413 or 422, or an HEC payload
rejection) is lost for that sink, but the later ones are still sent, and the first
such error is reported. The same holds when Elasticsearch takes a part of a batch and
refuses other items for now (408, 429 or 5xx) until `max_attempts` is used up; the next
batch then waits for as long as another attempt would have. Any other failure, such as no
connection, a request that is refused as a whole until its attempts are used up, a batch
of which nothing was taken, or refused credentials, ends the delivery and is the one
reported.

If the receiver answers 429 or 5xx with a `Retry-After` in seconds, the next attempt does
not come sooner. Durable delivery waits for at most an hour because of it. A best-effort
sink waits for up to 30 seconds, and makes no other attempt if it is asked for more. A date
is not read.

A failure of a best-effort sink says what became of its events, in `sink_failures` of the
scan summary and in the `sink_delivery_failure` alert:

| `sink_failures` | Alert | Events |
| --- | --- | --- |
| `event_count` | `events` | all of this delivery |
| `refused_count` | `refused` | the receiver answered that it did not take them |
| `uncertain_count` | `uncertain` | it may have them: an attempt got no answer, one of a gateway (5xx), or one that does not say it |
| `not_sent_count` | `not_sent` | never sent, because an earlier batch failed |

None of the last three is sent again later; durable delivery does that. The entry of a
durable sink has no counts, because its events are in the outbox. Durable single-event sends instead require exactly one
`index` item with the matching `_id`, a consistent `errors` flag, and status/result
`200`/`updated` or `201`/`created` before acknowledgment. Item statuses 408, 429,
and 5xx use the persisted retry budget; 401/403 block for operator action;
confirmed 400/413/422 item rejections are permanent. Malformed, mismatched,
inconsistent, or otherwise unrecognized outcomes block rather than acknowledge
or declare the event poison. Diagnostics exclude response content. These are
at-least-once-oriented handoff semantics, not an
exactly-once guarantee: crashes around delivery, retries, and external rotation
can still require downstream deduplication.
Durable delivery is at-least-once; receivers should deduplicate by `event_id`
within their deployment context. The same ID with different canonical bytes is
an integrity failure, not a new event.

These local durability statements cover flushed file contents and the
platform-specific parent-directory behavior above; they are not a claim of
crash-proof delivery across every filesystem or operating-system failure.

### How long durable delivery tries

**With the default `retry` settings, durable delivery gives an event up within
seconds of a receiver outage.** The default is 3 attempts, with 500 ms and then 1 s
between them, or whenever the next scan or the once-per-second delivery of `watch`
comes. A request that gets no answer adds up to `timeout_ms` to each attempt. No
connection, a timeout, status 408, 429 or 5xx and a transient HEC code each use up an
attempt. Refused credentials do not: such an event is `blocked` and waits for you.

An event that is given up counts in `given_up_count` and is not sent again by itself.
Once the receiver is back, [`telltale delivery retry-blocked
--given-up`](#releasing-blocked-deliveries) sends it again. It also stays in the local
JSONL until that log is deleted, from which you can send it yourself, for example with
[`telltale export`](#optional-export-and-sink-paths).

If a receiver can be away for longer, set `retry` for each durable sink:

```yaml
    retry:
      max_attempts: 17
      base_delay_ms: 5000
```

The wait doubles after each attempt, from `base_delay_ms` up to 24 hours. This
setting covers an outage of about 69 hours, such as a weekend; 16 attempts cover
about 45 hours, and each further one adds up to a day. Consider before you use it:

- after the receiver is back, an event that waited for long is sent only at its next
  attempt, which can be up to a day later;
- waiting events count towards `max_pending_events` and `max_pending_bytes`. A scan
  whose events no longer fit is refused, so leave room for what comes in during an
  outage;
- attempts are made only while `watch` or a scan runs;
- **use such values with durable delivery only.** A best-effort sink waits between its
  attempts within the scan, so the scan would stand still for as long.

### Durable storage boundaries

Durable admission is serialized for cooperating Telltale writers by the private
outbox sidecar lock. The canonical JSONL is written and the scanner state saved before
anything is sent. Only when the queue has no room for a batch is ready work sent first,
for at most half of the time below, so an acknowledged row can release capacity without
a restart; blocked and retry-delayed rows remain capacity-consuming until their normal
state transition or an explicit release. The admission lock covers recovery, selection,
transport attempts and result commits, capacity inspection, JSONL append, and
reconciliation, also with distinct scanner-state paths. Contention fails immediately with
structured `DurableStorage`: the losing invocation does not send, update delivery state,
or prune generations. This is not a distributed lock service and does not prevent
at-least-once crash replay duplicates.

`telltale scan` begins deliveries for at most 5 seconds in all, however many sinks there
are and also when it reads session files over 128 MiB one after the other: it sends once
all are read and what they gave is in the local JSONL. What is left waits for the next
scan. `telltale watch` delivers once a second, at
most 16 events for each sink and none begun after 100 ms, so it notices changes and stop
signals meanwhile. In both:

- the sinks are served at the same time, so a slow one takes nothing from the others, and
  another one begins each time;
- events go out in the order they were found, a retry that is due in its own place. If more
  than 64 retries of a sink are due, those that are due for the longest come first;
- a sink's turn ends at a failure that the next event would meet too, such as no
  connection, 429, 5xx or refused credentials. An outage so uses up the attempts of
  one event at a time;
- a request under way may still take the sink's `timeout_ms`. A scan holds the state,
  log and outbox locks until then, and another scan that starts meanwhile is refused.

Total network time therefore depends on the time budget and the longest timeout, not on
the backlog or the number of sinks. An alert about a failed sink is sent to the others
outside this budget. Reconciliation and storage costs remain separate limitations below.

Queue capacity is set under `delivery:` in `outputs.d` with
`max_pending_events` (default 100000) and `max_pending_bytes` (default
536870912, 512 MiB). Both must be positive, and best-effort delivery rejects
them. They limit admission of new work into the pending queue; they are not a
disk quota (see terminal payload retention below). Replay of already accepted
canonical JSONL and the delivery of ready work continue at or over a limit, including
after a limit is lowered. A refusal is structured `DurableStorage` naming
`pending_events` or `pending_bytes`:

- A refused source batch is rejected before its canonical JSONL append and
  before scanner-state progress for that batch. Dispatch earlier in the same
  invocation may already have changed delivery state.
- A follow-up `sink_delivery_failure` alert is admitted separately, after the
  source batch and its scanner state have committed. If capacity refuses the
  alert, the command can exit nonzero even though the source events were
  accepted.

Monitor durable queue health, canonical JSONL growth, and the process
supervisor's exit status independently. Watch reacts to source changes: for a
refused source that has not changed since, restart with
`telltale watch --initial-scan` or run `telltale scan --once` once capacity is
available.

The outbox parent and database must be private to the user running Telltale.
Who can read them:

- **Unix:** the owning user, and root. A missing parent is created `0700` and
  the database `0600`. An existing parent must be owned by the effective user,
  grant nothing to group or others, and give the owner `rwx`. If it is the
  user's own and empty, as a killed scan of an earlier release could leave
  it, it is made `0700`. Any other parent is refused, and the message names
  the command that helps; a link is refused as well. An existing
  database must be owned by the effective user, grant nothing to group or
  others, and have one hard link.
- **Windows:** the owning user, `SYSTEM` and `Administrators`, as root can
  read on Unix (a service running as `SYSTEM`, such as a log forwarder, can
  read them; an administrator could take ownership anyway). A missing parent
  and the database are created with the current user as owner and a protected
  access control list granting full control to those three, inherited by what
  is created in the parent. An existing parent or database must be owned by
  an identity the process creates files as, the Windows counterpart of the
  effective UID: the current user, or the process's default owner, which is
  `Administrators` in a typical elevated run (the built-in Administrator
  account keeps itself), as a root process on Unix accepts a root-owned
  directory. Any other owner is refused, and a run whose default owner is the
  user refuses an `Administrators`-owned parent or database. It must also
  grant no principal other than the user, `SYSTEM` and `Administrators` any
  access (inheritable entries on the parent included), give the process's own
  identities read and write through their own entries (list, add and traverse
  on the parent), not be a link or junction, and the database must have one
  hard link. Telltale still names the current user as owner of the parent and
  database it creates. In an elevated run, the files SQLite and the admission
  sidecar create inside the parent (the rollback journal and the `.lock` file)
  inherit the parent's access control list but may be owned by
  `Administrators`;
  Telltale does not check those files' owner.

A directory that grants anyone else access, such as one created outside the
user profile, which typically inherits a `Users` entry, is refused: name a
parent that does not exist yet and let Telltale create it. Anything that
cannot be verified is refused before outbox or sidecar creation, before a
prospective canonical JSONL append, and before scanner-state progress; a
requested durable policy is never downgraded to best-effort. Like file modes,
these checks do not stop the same user or an administrator. Windows has no
parent-directory flush: the canonical JSONL relies on flushed file handles and
write-through renames there. Network filesystems are unsupported for durable
storage.

The durable guarantee assumes private local storage controlled by a cooperating
Telltale process/user boundary. Hostile same-OS-principal actors and
privileged/root/admin actors are outside the durable-storage threat model.
Path, advisory-lock, and stable-identity checks are useful integrity defenses
for cooperating writers, but they are not an atomic pathname-to-opened-SQLite
object binding against those excluded actors. A stronger opened-object-aware
SQLite/VFS design would be needed for that defense and is not implemented.

Three storage limits remain explicit:

1. **Reconciliation memory:** the bounded unread-capacity inspection is not a
   bound on replay ingest. Reconciliation currently snapshots complete discovered
   JSONL generations and builds their payload plan in memory. Keep generations
   within available process resources; arbitrary-size or streaming reconciliation
   is not claimed, and an oversized generation is not permission to advance an
   unverified cursor.
2. **Terminal payload retention:** SQLite retains canonical payload bytes for
   `Acked` and `Dead` history. Terminal rows are excluded from pending queue
   limits, and there is no automatic purge or compaction guarantee, so
   private outbox storage may grow beyond configured pending limits.
3. **External writers:** verified rotation deletion coordinates only with writers
   that honor Telltale's JSONL sidecar lock. A non-cooperating local writer can
   race the final path check and unlink; external rotation/writers in the managed
   generation namespace and network filesystems are unsupported durable
   configurations. The verification and fail-safe retention checks reduce this
   risk but cannot provide atomic deletion against an actor that ignores the
   lock.

## Future local collector boundary

The public out-of-process extension boundary is exactly
`terminal/emittable Event 3.0 -> durable JSONL -> future generic vendor-neutral
local collector transport`. This transport is not implemented here. Event 3.0
is independent of transport. Sink identity, transport, delivery policy, and
persistence role remain separate concerns:
a future local IPC transport may be `BestEffort`, and a durable transport need
not be HTTP. Future transport work should reuse generic structured delivery
classification and outbox dispatch rather than require a foundational sink
refactor.

The future local collector implementation and protocol are deferred. There is
no local collector protocol or public plugin ABI, and durable delivery does not
change Event 3.0. Adopter-specific integrations remain outside the core
contract; JSONL-only is not the final adoption architecture.

### Durable queue health

When durable downstream delivery is configured, scan summaries and the
`effective_configuration.outputs.delivery` projection include
`durable_queue_health`. `telltale status --outbox-path PATH` exposes the same
health without reading event payloads. The health object is metadata-only and
has this shape:

```json
{
  "mode": "durable",
  "sinks": {
    "sink-id": {
      "pending_depth": 0,
      "pending_bytes": 0,
      "oldest_pending_age_seconds": null,
      "blocked_count": 0,
      "dead_count": 0,
      "given_up_count": 0,
      "given_up_retryable_count": 0,
      "resting_count": 0,
      "attention_reasons": [],
      "last_success_at": null,
      "last_error": null
    }
  }
}
```

Values are independent for each stable sink identity. `pending_depth` and
`pending_bytes` include `pending` rows, including retry-delayed rows, and
`blocked` rows awaiting operator action. `oldest_pending_age_seconds` is based
on the oldest event creation timestamp among those rows. `dead_count` counts
permanent/dead rows and is not part of pending depth; `acked` rows are excluded
from both. `blocked_count` is the part of `pending_depth` that is not sent before
someone acts. `given_up_count` is `dead_count` without the rows that were closed because
their event was not to be sent, and `given_up_retryable_count` is the part of it that
failed for something temporary until the attempts were used up. `resting_count` counts
events that wait for a sink that is [not configured](#when-the-durable-sinks-change). They
are in no other count.
`last_success_at` and `last_error.at` are persisted Unix
milliseconds from sink state transitions. `last_error` contains `at`, the
structured error `class`, and, when applicable, an HTTP `status`; it never
contains response bodies or event bytes.

`attention_reasons` holds closed codes, which `telltale status` adds to its own:

| Code | Meaning | Until |
| --- | --- | --- |
| `delivery_blocked` | The sink refused the credentials, or its answer was not understood. | the events are [released](#releasing-blocked-deliveries) |
| `delivery_given_up` | Telltale stopped trying to send an event. | it is sent again; 7 days if the sink refused the event for good, because then nothing can send it |
| `delivery_pending` | An event has waited for an hour or more. | it is sent |
| `delivery_resting` | Events wait for a sink that is not configured. | the sink is configured again; 7 days after the newest of them was found or last tried |

A time that cannot be right, such as one in the future, never ends the 7 days.

In the scan summary, `delivery.status` says how the delivery stands when the scan ends:

| Value | Meaning |
| --- | --- |
| `delivered` | Every event for a configured sink was sent or, with durable delivery, given up. The counts above tell of the latter, and `resting_count` of what is kept for a sink that is not configured. |
| `pending` | No delivery failed in this scan, but events wait for a sink or are blocked. |
| `failed` | A delivery failed in this scan; see `sink_failures`. |
| `unknown` | No delivery failed in this scan, but the outbox cannot be read. |
| `not_delivered` | No sink is enabled. |
| `not_attempted` | Dry run. |

More values and codes can be added. Treat one that you do not know as not delivered, or as
a reason to look.

`mode` is `not_configured` when no durable outbox is selected and
`unavailable` when the bounded read-only lookup cannot validate or open the
outbox. Health lookup uses SQLite's bounded busy timeout and fails closed for
locked, corrupt, or inaccessible state. It does not repair state or authorize
delivery. Queue health is not a cross-sink total: independent sinks can have
different depth, age, dead, success, and error values. These metrics describe
local durable replay state only and do not prove receiver acceptance or
exactly-once delivery.

If the outbox lookup succeeds but the optional status journal is missing,
empty, lacks native health, or cannot be strictly read, `status --outbox-path`
still prints the valid queue health and exits successfully. The top-level
`status` is `unavailable`, scanner-health fields and `detection_count` are null,
and an additive `journal_status` object reports `availability: unavailable`
with the bounded reason `no_native_health` or `journal_read_failed`. No raw
reader diagnostic is included; queue availability does not imply scanner health.
`attention_required` is true there if the outbox or the scanner state gives a reason, and
null otherwise, because nothing is known of the last scan (see [Check Scanner Status](install.md#check-scanner-status)).
Event 1.0/2.0 records, including an obsolete record after valid Event3 health,
make the journal unavailable rather than producing `historical_only` or healthy
scanner status. Without a valid outbox lookup, journal failures retain their
existing error/exit behavior.
Status inspection does not create storage or parents, reconcile, prune, or
change delivery state.

### When the durable sinks change

A sink is its `name`. You can add, remove and rename sinks at any time; scans and the local
JSONL go on. The next scan first gives what is already in the local JSONL to the sinks it
was written for, and then:

- **An added sink** gets the events found from then on, not earlier ones.
- **A sink that is removed, disabled or has another name now** is sent nothing more. The
  events that still wait for it rest: they take no room in the queue, no other sink gets
  them, and nothing about them changes. The scan that notices it warns once, and the count
  stays in `resting_count`.
- **A sink whose name is configured again** gets its resting events without a command, in
  the [usual order](#durable-storage-boundaries), as fast as scans or `watch` can send
  them. Blocked ones stay blocked until you [release](#releasing-blocked-deliveries) them.

Events that waited when a name came back do not count towards `max_pending_events` and
`max_pending_bytes` any more, so they refuse no scan, even if the receiver is still away.
For a time the queue can so hold more than its limit, by at most what waited for that sink
before. A [release](#releasing-blocked-deliveries) does the same: neither the released
events count any more nor any event of that sink that came before the last of them, also
if it waited all the time.

If the end of the local JSONL is damaged so that Telltale cannot repair it, scans are
refused with what to do, as without a change of sinks. The new sinks count from the first
scan after the repair; what the repair brings to light goes to the earlier ones.

The endpoint does not matter, so a server can move. It also means that whatever server has
the name gets what waits for it. **If a new server must not get the waiting events of the
old one, give the sink a new name.**

If a sink is missing in one scan by mistake, for example with `enabled: false`, it does not
get the events which that scan finds, also not later. That is all it loses. The warning says
so: `is no longer configured: it does not get what scans find from now on`. The events are
in the local JSONL, from which you can send them with
[`telltale export`](#optional-export-and-sink-paths). A missing environment variable or
secret file does not remove a sink: the scan fails.

A running `telltale watch` reads the outputs when it starts. After a change, restart it.
Until then it goes on sending with its old names and endpoints, and what it finds goes to
the old sinks only. If other scans have the new outputs meanwhile, a sink that only one
side has is removed and comes back again and again: a warning says so each time, and the
queue limits do not hold for it.

Releases up to 0.9.0-rc.1 can use the outbox if their sinks are those of the last scan;
otherwise they stop with `configured durable sink identities changed`. They send nothing for
a name that is not configured, and what waits for one that is back like anything else. But
they count all of it as `pending_depth` and towards the limits, so they can refuse a scan
with `durable capacity exceeded` where this release goes on.

### Releasing blocked deliveries

After repairing a sink's credentials or endpoint, an operator can explicitly
release all of that sink's blocked rows for retry (including ambiguous HEC
responses, after investigating the endpoint):

```sh
telltale delivery retry-blocked \
  --outbox-path /var/lib/telltale/outbox/outbox.sqlite \
  --sink corp-splunk
```

The command updates only blocked rows for the exact sink identity. It preserves
attempt and error history, and schedules them immediately. It prints only
`released_blocked=<count>`; a valid sink with no blocked rows reports zero. So does one
that the last scan did not have, with a warning. Released events do not count towards the
queue limits any more, nor does any event of the sink that came before the last of them,
also if it was not blocked. This goes for `--given-up` as well. The command waits
for up to 15 seconds for a scan that is sending.

With `--given-up` it releases the events that were [given
up](#how-long-durable-delivery-tries) after a temporary failure instead, such as an
outage: they get all their attempts again. It prints
`released_given_up=<count> refused_for_good=<count>`. The second count is of events that
stay given up, because the sink refused what they hold and would again. A request that
timed out may have arrived, so an event can arrive twice.

`telltale config validate` reports the `outputs.d` delivery posture, while each
scan summary reports its effective posture and delivery status, including
whether Telltale's `built_in_persistent_replay` field is true only when durable
policy activates Telltale's built-in replay/outbox; otherwise it is false.
Scan CLI HEC overlays can change the runtime posture; they are not part of the
`config validate` report. These reports do not create remote history or imply
external-shipper replay capability.

Enable optional activity and session summary events when dashboards need more
than detection-only output:

```sh
cargo run --bin telltale -- scan --once --emit-activity --emit-session-risk-summary
```

Installed-agent inventory is separate from session-store discovery. It checks
metadata such as executable names, package roots, VS Code-style extension IDs,
and globalStorage presence to identify installed tooling even when no sessions
exist. By default, scans collect and emit this inventory at most once every 24
hours according to the state file. Tune the cadence with
`--install-inventory-interval-seconds` or
`TELLTALE_INSTALL_INVENTORY_INTERVAL_SECONDS`; use `0` to collect every scan, or
`--install-inventory-disabled` to suppress inventory for a run.

## Privacy Boundary

Telemetry should be useful without becoming a transcript dump. Telltale emits
redacted excerpts, evidence hashes, rule IDs, risk scores, source metadata, and
bounded context by default. It should not emit raw secrets, full auth files, raw
private keys, complete `.env` values, or full session bodies.

See [privacy-model.md](privacy-model.md) for the evidence classes and redaction
rules that govern emitted event content.

## Public Examples And Release Evidence

Public documentation, release notes, and support evidence should follow the same
privacy boundary as emitted telemetry: use synthetic fixtures or already-redacted
event output, not live session stores, raw transcripts, local telemetry logs,
scanner state, workstation paths, SIEM endpoint details, or credential-like
values. Keep host-specific validation observations in local-only notes and
recreate public examples with fixture-backed commands when evidence is needed.

## Forwarding To SIEMs

Forward the active JSONL file for the path profile your deployment actually
uses. A safe starter pattern is:

1. Write events locally with the default path profile, `TELLTALE_LOG_PATH`, or an
   explicit `--log-path`.
2. Validate the event shape against the schema.
3. Configure the shipper to read the active JSONL event path. For Filebeat,
   include the matching rotated generations so it can resume after downtime.
4. Keep human-readable diagnostics, scanner state, credentials, and raw agent
   session stores outside the forwarded telemetry path.

For default workstation installs, that active file is the `user` profile path,
such as `~/.local/state/telltale/logs/telltale-events.jsonl` on Linux. For
managed service deployments, run scans with `--path-profile system` or
explicit `TELLTALE_LOG_PATH`/`TELLTALE_STATE_PATH` values and point shippers at
the system path, such as `/var/log/telltale/telltale-events.jsonl` on Linux. The
project profile uses `logs/telltale-events.jsonl`; use an explicit path when an
operator intentionally selects another destination.

Use explicit file paths instead of broad log directory monitors so diagnostic
logs or source logs do not get indexed as Telltale events. For Splunk Universal
Forwarder deployments, install timestamp and JSON parsing props on the tier that
performs parsing (the indexer or a heavy forwarder; a UF with indexed JSON
extractions may also apply them before forwarding). The `telltale:json` timestamp
parser expects Telltale's canonical `timestamp` field to remain the first JSON
field.

For managed deployments, prefer OS-native rotation first. Keep the active file
name stable, such as `/var/log/telltale/telltale-events.jsonl` on Linux, and configure
`logrotate`, `newsyslog`, a Windows scheduled task, or your endpoint collector to
rotate completed files without changing the active shipper target. The Linux
starter example is `config/examples/telltale-logrotate`.

## Built-In Rotation

For user-profile installs and cross-platform consistency, Telltale includes
built-in size-based rotation. No OS-specific tooling (`logrotate`, `newsyslog`,
Scheduled Tasks) is required.

When the active JSONL file exceeds the configured max size, Telltale renames it
to a date-stamped rotated file and starts a fresh active file. The active file
name stays `telltale-events.jsonl`. Rotated files are named
`telltale-events-YYYY-MM-DD.jsonl`, with a counter suffix (`.1`, `.2`) for
same-day rotations. Files beyond the keep count are deleted oldest-first.
With durable delivery a file is deleted only once all its events are in the outbox. If
Telltale is killed while it deletes one, a file of up to about the max size can stay
beyond the keep count. A later scan deletes it when its turn comes.

For a Windows user-profile deployment with built-in rotation, set both paths on
the same Filebeat `filestream` input.

```yaml
paths:
  - '${LOCALAPPDATA}\Telltale\Logs\telltale-events.jsonl'
  - '${LOCALAPPDATA}\Telltale\Logs\telltale-events-????-??-??*.jsonl'
```

Keep the existing input ID and fingerprint settings when adding the rotated
path so Filebeat can resume from recorded offsets. Size the rotation retention
to cover the expected shipper downtime.
[Filebeat rotation guidance](https://www.elastic.co/docs/reference/beats/filebeat/file-log-rotation).

Defaults:

| Setting | Default | Env var |
| --- | --- | --- |
| Max size | 100 MB (104_857_600 bytes) | `TELLTALE_LOG_ROTATE_MAX_SIZE` |
| Keep count | 5 | `TELLTALE_LOG_ROTATE_KEEP` |

CLI flags override env vars:

```sh
telltale scan --once --emit-activity --log-rotate-max-size 52428800 --log-rotate-keep 10
```

To disable built-in rotation (for system-profile deployments that use OS-native
`logrotate` instead):

```sh
telltale scan --once --emit-activity --log-rotate-disabled
```

The local JSONL file is a **bounded handoff record**, not the canonical store.
Once events are shipped to a SIEM or central log platform, that platform is
canonical. Rotation keeps local retention bounded without external tooling.

## Optional Export And Sink Paths

Each delivery path uses the same terminal canonical event payload:

- `telltale export --format jsonl` reads existing JSONL telemetry.
- `telltale export --format elastic-bulk` writes Elasticsearch Bulk API pairs.

Export admission accepts Event3 regular files only, with inclusive limits
of 8 MiB per physical frame (including terminators), 1 GiB per journal,
1,000,000 distinct event IDs, and 64 MiB of ID text. Event 1.0/2.0 input is
explicitly rejected; use a retained [v0.7.0 binary](https://github.com/Dark-Roast-Cyber/telltale/releases/tag/v0.7.0)
to read or export those journals. Relocation with that binary does not convert
their schema. Duplicate IDs still require byte-identical objects, excluding line
terminators. Exceeding a limit fails explicitly rather than truncating output.
Summary and ordinary filtered exports stream records; non-summary output is
sanitized into a temporary spool before publication, so an invalid tail produces
no output prefix. The spool is capped at 1 GiB and removed on normal completion
or errors. Status also streams rather than retaining the journal.
Timeline/correlation and other retaining readers additionally cap
retention at 128 MiB of admitted frames and 100,000 records. Split larger evidence
journals before using these retaining modes. These are physical input limits,
not promises about allocator overhead or immutable acquisition snapshots.
- `telltale scan --splunk-hec-endpoint ... --splunk-hec-token ...` can post the same
  events through a Splunk HEC envelope when a deployment explicitly opts in.

Sink-specific metadata belongs at the sink or export layer. Do not add
deployment-specific SIEM fields to the canonical event body.
