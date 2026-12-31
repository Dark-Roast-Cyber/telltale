# OpenCode live ingestion limits and recovery

The 0.7 canonical cutover introduced a regression relative to 0.5: native
OpenCode tool output became ordinary structured JSON, with a 4,096-byte string
limit. One supported large result rejected the entire acquisition. The older
parser passed these outputs through without this canonical policy. Restoring
the unbounded parser would lose the newer resource admission guarantees.

## Native schemas

Telltale reads one schema, checked inside the same read snapshot as its rows:

- **OpenCode v2** (`session_v2` and `session_message`, checked against
  OpenCode source from v2.0.27 to v2.6.7): read whenever both tables and their
  required columns exist, even beside the older `message`/`part` tables, whose
  rows are not read. Assistant content is read from the message row and from
  `session_part` rows; see [message parts](#message-parts).
- **An older store** with only the `message`/`part` tables is not read. It is
  reported as the [retired format](session-sources.md#retired-formats)
  `opencode_message_part`: in `source_processing.unsupported_formats`, with one
  `unsupported_harness_format` alert per episode, never as a failure or a clean
  empty scan. Such a store is evaluated once OpenCode migrates it.
- **Anything else** fails the source as `unsupported_source_schema`, reported
  in `source_processing.failures` with a `scanner_error`, never as a clean
  empty scan. That includes one v2 table alone, a missing required column, a
  v2 name used as a view or in another case beside the older tables, and a
  `session_part` that lacks a required column or its primary key
  `(message_id, ordinal)` or is not a table.

For v2, one `session_message` row, with its parts, is one native unit. Only the
message and part columns and the session `agent`/`model` are selected; other
session columns and tables are never read. Assistant `text`, user text and tool entries are mapped;
reasoning, attachments and switch, synthetic, system, skill, compaction and idle
rows are counted but not mapped. Unknown variants in a message row fail the
source; an unknown part is reported and left out alone. Activity
contributions (tool names, path classes, network hosts) come only from tool
input and shell commands; tool results, errors and
shell output are not scanned for them.

Every tool entry emits `ToolRequested`. Completed and error entries also emit
`ToolResultReturned`; an error reports `Failed`, including user declines,
which OpenCode stores as `aborted` errors. Execution stages are emitted for
`executed: true`. OpenCode sets that field from provider execution, so local
tools report `false`. Telltale keeps the value as a reported fact and does not
claim local execution from it. The built-in agent `shell` tool is the exception:
its completed metadata reports how the command settled (`exit`, `signal` or
`timeout`) only after the command ran, so such an entry also emits
`ToolExecutionCompleted`. Both outcome stages carry an exit code when reported,
a reported signal as `tool.signal`, and `timeout: true` as `Failed`. An exit
code alone, including zero, is neither success nor failure. Background commands,
which return before they settle, make no claim from metadata. `shellID` can also
occur in running/error metadata and never becomes a correlation. Plugins can
replace `shell`: these are source-reported outcomes, not authenticated OS-side
effects. User `!` shell commands (`shell` rows) map to
a `shell` tool with reported start, exit code, output and `timeout`/`killed`
status.

### Message parts

OpenCode keeps assistant content (text, reasoning and tool calls) in one of two
places:

| OpenCode | Assistant content |
| --- | --- |
| Before v2.2.2 | Inline, in the message row's `content` array. |
| v2.2.2 to v2.3.2 | Inline. From v2.2.6, `experimental.part_rows: true` writes parts. |
| v2.4.0 and later | One `session_part` row per entry; the inline array is empty. `experimental.part_rows: false` writes inline. |

An upgrade does not rewrite old messages, so one store usually holds both.
Telltale reads both and maps them the same way: the same call gives the same
observations, identities and detections in either place. A message can hold
both after a downgrade. Its parts are read first and then its inline entries,
as OpenCode does. A tool call that such a message stores twice, with the same
ID, name and input and without two different results, is one call: it keeps the
place of its first entry and the state that got furthest, also after OpenCode
moves the inline entries. An entry that says it is reasoning but holds the input of a
call is evaluated as that call and listed as `unusable_content`. Reasoning text itself
is never kept.

Releases of Telltale before this support read a message with parts as empty and
reported a clean scan. The first scan after an upgrade reads those messages, once:

- it starts at the earliest message instead of the cursor, in the usual windows;
- below the cursor's ten-minute overlap it selects only messages that have
  parts, so messages that were already read are not read or reported again;
- the cursor's checkpoint does not move back, and no reset is needed. A large
  store takes several scans to catch up; the cursor keeps its place. Messages
  are read oldest first, so new activity is evaluated once the catch-up reaches
  it. Until then each scan warns with `source_backlog_unfinished`, in the
  summary and on stderr, and `telltale status` lists it as an attention reason.
  `watch` continues the catch-up with each scan that a change starts. To
  finish it at once, stop `watch` and repeat `telltale scan --once` with the
  same state until the warning is gone. Do not wait for
  `incomplete_window_source_count` to be 0: a scan that fails before it reads a
  window leaves it at 0 as well.

OpenCode updates a part without touching its message until the step ends. While
a step runs, its message therefore counts by the newest `time_updated` of its
own row and its parts, so a tool call or result that arrives after the cursor
passed the message is in the next scan. That can happen to the newest assistant
message of a session, and to an earlier one when OpenCode settles an interrupted
Code Mode call after a restart or a client rewrites the content of a message.
Telltale checks the newest assistant message of every session, by its `seq`, and
the messages of the 4,096 parts stored last. Of the messages whose `seq` is damaged,
it also checks the one of each session that was stored last, because it can be the one
still running. In every window the check goes over the assistant messages twice, in the
index on `(session_id, type, seq)` that OpenCode creates, and reads the parts of those
it found by key. A store without that index has its message table read twice instead.
The cost grows with the number of messages and with the parts of those checked, up to
ordinal 32,767, not with the size of the stored tool output. A later
change to an older part, without an update of its message, is not noticed. A
part that names another session than its message never moves the cursor.

Nothing a message holds is dropped silently. An entry with a value that cannot
be kept (`unbounded_value`, `invalid_body` or `invalid_tool_input` below) is left
out alone, wherever it is stored, and so is an entry that cannot be read. The
message is listed in
`source_processing.quarantined_units` with the reason, which marks the source as
partial:

| Code | Entry |
| --- | --- |
| `unknown_content_variant` | A type this release does not know. A part or inline entry that holds a tool call by its fields is evaluated as one, listed as `unusable_content`, and a strict scan exits with status 3. |
| `invalid_native_part` | No valid JSON object, type (up to 64 bytes), ordinal (up to 32,767) or time. A tool call in it is evaluated when its JSON object can be read. |
| `oversized_native_cell` | Beyond 8 MiB of part data or 10,000 parts in one message. Smaller parts after it are still read. Also all parts of a message, or its reasoning alone, that no longer fit the read, when the read cannot stop before it (see below). |
| `conflicting_session_ownership` | Names another session than its message. A tool call in it is evaluated as one of that message. |
| `unbounded_value`, `invalid_body` | One of its own values is over a bound or cannot be represented. |
| `invalid_tool_input` | A tool call whose input is not an object, or not text while the call streams. An input that is a text is evaluated as the request. |
| `misplaced_native_part` | Text stored for a message that is not from the assistant. A tool call stored there is evaluated. |
| `invalid_assistant_content` | The message has parts, and its inline content is no array. |
| `orphaned_native_part` | Its message is not in the store. Each such part is listed, with the ID of that message and its own ordinal as the position. A tool call in it is evaluated, whatever type the part states and in the session that it names. |
| `orphaned_native_part_not_read` | The same, and it was not evaluated: there was no room for it after those stored last, or it holds no valid JSON object. |
| `orphaned_native_parts_not_named` | More parts like that than the 10,000 a scan names, which are the ones stored last. The unit names none, and its position is how many there are. They were not evaluated. |
| `unknown_tool_status`, `invalid_tool_state`, `invalid_message_text` | A call whose state, or a text, cannot be read. The request of a call with a readable input is evaluated. |

In a message without parts, an entry that cannot be read is listed as
`unusable_content`. A message is listed as `unreadable_record` when its content
is no array, its user text no text, or it holds no shell command.
These two codes and `invalid_tool_input` are reported as a failure, like a
[damaged row](#damaged-rows).

A call without a usable ID or name, or with argument names that are one once
Unicode-normalized, is evaluated without that, in parts and inline alike. It is
listed as in every other client, as `unusable_call_id`, `unusable_tool_name` or
`colliding_names`, and reported as a failure like a [damaged row](#damaged-rows).
A name OpenCode stored as the model wrote it, but that cannot be kept, is no
damage: the call is evaluated without it and listed as `invalid_body` or
`unbounded_value`.

OpenCode deletes parts with their message and stores them for assistant messages
only, so orphaned, misplaced and foreign parts come from another writer. An
orphaned part is reported as a failure, like a [damaged row](#damaged-rows). The
first scan, the catch-up and a history scan look for orphans among all parts. A
routine scan looks among the 4,096 parts stored last, for orphans, for parts of
another session and for parts without a valid time or ordinal, because none of them brings its
message into the scan. It lists them again in each scan. Such a part that is no
longer among them is reported when its message is next written.

A finished message that ended to run tools (`finish: "tool-calls"`) but holds
no tool call in either place is listed as `tool_calls_not_found`. This is a
guard against the next change of storage: calls kept somewhere Telltale does
not look show up as a gap instead of a clean scan.

### Damaged rows

A `session_message` row with a value that OpenCode does not write there costs
at most itself. It is listed in `source_processing.quarantined_units`, which
marks the source as partial, and the scan goes on. A message whose `type` and
`data` can be read is evaluated, whatever is wrong with the columns that name
and place it:

| Code | Row | Evaluated |
| --- | --- | --- |
| `invalid_native_row` | Its `type` is no text of up to 64 bytes or not that of the tool call or shell command it holds, or its `data` no JSON object. | Its parts, unless they are text and the `type` is damaged. With readable `data`, its tool calls or shell command. |
| `untimed_native_row` | Its `time_updated` is no integer, so it has no place in the read order. It neither moves the cursor nor holds it. | Yes, on every scan, for the ones stored last and within the size of a read. Findings are not repeated. |
| `untimed_native_row_not_read` | The same, and there was no room for it. It hides no other row. | No. |
| `untimed_native_rows_not_named` | More rows like that than the 10,000 a scan names. Its position is how many. | No. |
| `unusable_record_id` | Its `id` is no text, empty or over 4,096 bytes, or holds a line break, a slash, a backslash, `..`, or text that is not in Unicode NFC. | Yes, under `unusable-record-` and a hash. |
| `unusable_session_id` | Its `session_id` is no identifier of up to 4,096 bytes. | Yes, in a session `unusable-session-` and a hash of the stated ID, which events show as `[session:<hash>]`. A message that states none, or one that is no text, is alone in its session. |
| `unusable_sequence` | Its `seq` is no integer from 0. | Yes, placed by its own time. |
| `unusable_session_metadata` | A session or message states an agent, model or provider that cannot be one: another type, a control character, over 4,096 bytes, or a session model over 8 MiB. | Yes, without that value. |

A field of `data` that cannot be read, such as a time or a status of another
type, or a copy of `id` or `type` that OpenCode does not store there, is left out.
The message is evaluated without it and listed as `unusable_content`. A tool call
or shell command is evaluated as a request whenever its input can be read.

A row is listed once, by its first code in this table's order, except that an
unusable session comes before an unusable ID. The ID of such an entry is
`row-<rowid>-<hash>`, or `session-<hash>` for a session. The hash covers the
types and sizes of the columns and the row's time, never a value, so the ID
stays the same until the row changes. A message that states an unusable agent,
model or provider itself is listed by its own ID.

What stands for an unusable ID is a hash of that ID, or, when the store does not
keep IDs unique or the ID is no text, of the row's number, session, position and
creation time. It stays the same while the row does, so no detection is repeated,
and no two rows share one. An ID or session that itself starts like such a
substitute is replaced too.

These rows are reported as failures. The scan summary has the warning
`damaged_records_observed`, and `scan --once --fail-on-source-errors` exits with
status 3 on every scan that reads such a row, after it has written its
detections and state.

A row without a time is found only by looking at every row, so every scan does
that, and lists what it finds each time.

Rows in a format this release does not know must not pass as damage. A scan
fails, and the cursor stays, when it can read nothing of the rows it selects and
nothing of the ten stored last, or when none of those ten has a time. The next
readable row that is stored ends that. An unknown message `type` always fails
the scan.

One case is not told apart: when a scan reads rows of a new, unreadable format
together with rows it can read, as the first scan after an OpenCode update can,
the new rows are listed as `invalid_native_row`, `unreadable_record` or
`unusable_content` and the cursor passes them. A
later scan fails once it selects no readable row and finds none among the ten
stored last. After updating Telltale to a release that knows the format, run
`telltale scan --once --history all` to evaluate the passed rows.

### Selection and windows

Identity is the message ID plus the assistant entry's `content` index, which is
the part's `ordinal` for a part. It survives copying the database, vacuuming,
in-place updates and the move from inline content to parts. Selection uses the
`time_updated` columns, which OpenCode refreshes on every in-place update without
changing `seq`. Bootstrap takes the newest 5,000 messages; incremental reads take
up to 25,000 from the prior message high-water minus ten minutes, with the same
keyset pages, exhaustion check and regression check as parts. An incremental
read stops early once the stored payloads it took, parts included, reach twice
the window budget, so a large backlog is read a window at a time. In a store
with parts, bootstrap also stops at 64 MiB of payloads or 50,000 rows, counting
what it loads, newest first. It then lists the newest message it left out as
`older_messages_not_sampled`, with how many of the 5,000 it left out as the
position; a history scan, below, reads the rest. Every part
counts toward 50,000 entries per read, whatever it holds and whether it is
loaded; transcript reads have the same bound and continue after it. Reasoning is not
kept, but is searched for tool calls, up to 48 MiB per read. An incremental or
transcript read stops there and the next one goes on. In a bootstrap, which looks at the
newest messages first, and inside one `time_updated`, the messages after that are
still evaluated, and reasoning that was not searched is listed as
`oversized_native_cell`. A v2 selection is evaluated in **rolling windows**:
- a window ends on a message boundary when it reaches the row limit, the
  8 MiB retained-semantics budget or 4,096 sessions, and never splits rows that
  share one `time_updated`. The cursor cannot stop inside such a group. In a
  store with a `session_part` table, a group that is larger than a window is
  read up to 25,000 messages and the unchanged byte budgets, and the cursor
  passes the rest: messages that do not fit are not evaluated and are listed as
  `timestamp_capacity_exceeded`, those of sessions past the session limit as
  `session_capacity_exceeded`, and those read without their parts as
  `oversized_native_cell`. The first 10,000 are named;
  `timestamp_messages_not_named` then has the timestamp in milliseconds as its
  ID, and its position is how many more there are;
- one scan drains a cut selection window after window, up to 64 windows. Each
  next window re-reads the tail of the last one (at most half of it, and at
  most one hour before its high-water), so a correlation that straddles the cut
  is still evaluated whole. Detections found again in that tail are
  deduplicated like those of the routine overlap; when the tail alone would
  fill a window, the next one starts strictly after the high-water;
- if bundled rules exhaust the evaluation work budget on a window, or its
  detections exceed the retained projection capacity (4,096 items, 4 MiB), the
  scan re-reads a window at half its size until it fits. Later windows of that
  scan keep the size that fit, and it doubles again after four windows fit.
  The first whole timestamp group may exceed the reduced target, but never
  the unchanged production read or retained-semantics budgets: it is the
  smallest window the cursor can represent. That window may spend as much work
  again on scoring and [shows less](embedding.md#busy-sources). Its rows that
  even this leaves unread, or read by only some rules, are quarantined as
  `evaluation_capacity_exceeded`, and the others are reported, so one dense row
  or tied group cannot stop a drain. When that window holds more sessions than
  are evaluated, the rows of the others are quarantined the same way;
- `source_processing.evaluated_window_count` counts the windows. A source
  still cut after 64 windows is counted in `incomplete_window_source_count`;
   its cursor carries a `draining` flag and a raw `continue_after_time_updated`
   cut, and the next scan continues strictly after that cut. If the cut is later
   than ten minutes before the scan that stored it, the next scan starts at those
   ten minutes instead, or at ten minutes before its own start if the clock was set
   back: a message written after that scan can be dated before the
   cut. After a complete window it starts there too, if the position is later than the
   start of that scan. A cut or position more than ten minutes ahead stays as it is, with the
   warning `source_position_ahead_of_clock`. Embedding scans
   evaluate one window per call, with
   `session_part_window:` tokens carrying both checkpoint and cut. The ten-minute overlap returns once a
  window completes;
- in a store without a `session_part` table, one timestamp holding more rows
  than a whole window, or more content than its budget, fails as
  `LimitExceeded` on every read. In any store, a row over the SQLite admission
  bounds below fails the same way.

### Chains that began before the overlap

A chain can count the calls between its steps and set no time limit. A scan that
goes on from a cursor therefore looks back at each session it selects a message
of, and so does each further window of a backlog or a history scan: at every
message between the selected ones, and before them at the messages with the last
ten tool calls. If a selected call completes a chain that
began there, the session's detection has both steps. It is reported once, but
for the two cases at the end of this section.
Earlier messages count for nothing else: not for activity, counts, baselines or
quarantine.

What was selected comes first. Earlier messages take only the room it leaves, and
a scan reads at most 256 messages or 1 MiB of them for one session and 10,000
messages or 16 MiB for all: the sessions that changed last first, or in a backlog
those that come first. In a backlog these limits hold for each window. It stops at a
message it cannot read whole. A session whose limit falls between its selected
messages is evaluated as it was selected. No warning says that a limit was
reached.

A chain is not found this way:

- when its first step lies before what a first scan or a backfill selects. The first
  scan after a release that did not read parts does not look back either;
- in a window of a backlog that holds a message of the session and leaves an earlier
  one of it to the next window. This takes messages that were written in another order
  than they have in the session. The next window finds the chain if it holds the last
  step;
- when a step is more than ten calls back, or one of its calls has no time;
- when the store lacks the unique index on `(session_id, seq)` that OpenCode
  creates, because each scan would then read the whole table;
- by a custom modifier without a `link`, or by a process-chain rule. Neither of them
  looks back.

The state remembers which chains it reported, up to 1,024 hashes for one session and
32,768 for all, the oldest going first. From 1,024 hashes of a session on, or once those
of a session were dropped, the content of the detection decides: nothing is sent again,
but a new chain whose event says the same as one that was sent is not reported either.
While both steps of a second chain are within the overlap, the
[limit for all sources](rule-format.md#a-second-chain-in-one-session) applies.

A chain can be sent once more, without new activity in its session, when its first alert
had no room to show its last step: the state then does not know that chain until a scan
that looks back has sent it. After an upgrade, a chain can also be sent once more if the
earlier release had dropped the hashes of its session and kept new ones since. Neither
comes again at a later scan.

When a best-effort sink fails, the local log and every other sink still get the chain,
once. As with any detection, the sink that failed gets it later only if what the event
says changes, such as when other evidence is no longer read. Later chains are reported as
before.

Drain checkpoints do not follow the raw continuation back. One that was ahead of the
scan that stored it goes back to the start of that scan while a drain is unfinished. If a
cut falls below the prior checkpoint, the next read starts after the raw cut,
so unseen late or backdated rows in the unfinished overlap are not skipped.
Regression detection still requires a row at or after the higher checkpoint,
including during a drain. Required outputs gate installation of both values.
A successful empty final window also clears the drain, without lowering the
checkpoint, so later backdated rows are read by the normal overlap.
An older `draining` cursor or `session_message_drain:` token lacks the raw cut;
the new reader conservatively replays the checkpoint's ten-minute overlap before
issuing a new continuation. Already-skipped rows outside that overlap cannot be
recovered by this upgrade; use a separately selected history scan for those.
Older readers reject the new field/token coordinate rather than misread it.
Do not strip the raw-cut field while leaving `draining: true`, or rewrite a new
window token into an old drain token carrying only the checkpoint: older readers
can then skip unfinished overlap. Finish the drain with the new reader, or
restore a coordinated earlier source/state/token snapshot with matching accepted
output. Tokenless bootstrap is not an overlap-safe rollback; see the
[migration guide](migrations/0.7.0.md#opencode-v2-changes-after-rc2).

Rows that cannot be mapped within a size bound are quarantined by coordinates,
never by content, while the rest is evaluated: a row over the 64 KB text
budgets, a request input over a contribution bound, a requested tool name the
canonical body cannot hold (`invalid_body`), a stored payload over
the 8 MiB read cell limit (`oversized_native_cell`), which is never loaded,
and rows that exceed evaluation capacity even in the smallest window
(`evaluation_capacity_exceeded`). When session IDs anywhere in the store are
equal once Unicode-normalized, they would all be reported as one session. Only
the session stored under the normalized ID is evaluated; the rows of the others
are quarantined (`ambiguous_session_identity`). If none is stored that way, all
of them are. OpenCode's own IDs are ASCII and need no lookup.
Shell commands, including user `!` commands, keep the 64 KB direct-text budget;
the `command.text` copy of a command counts once toward an observation's 64 KB
total.

**History scans.** A first scan of a store samples only the newest 5,000
messages and can report detections from past sessions, once, with their
original event times. Older messages are not read by later scans. For a
forensic pass over everything a v2 store still holds, run:

```sh
telltale scan --once --history all --client opencode --log-path ./history.jsonl
```

It reads from the earliest message in overlapping windows without the
64-window limit, prints `history: N windows evaluated` to stderr every 50
windows, deduplicates detections within the run, and never reads,
locks or writes scan state, so it can run beside a routine scanner and
repeating it reports again. The stdout summary carries `"history": "all"` with
the usual window, quarantine and failure counts.

An embedding host reads the same from `ResumeToken::from_earliest`, and then goes on with
what is new; see [reading a store for the first
time](embedding.md#reading-a-store-for-the-first-time).

Events are evaluated in session `seq` order. Known gaps: forked
sessions copy history with the parent's older `time_updated`, reverts delete
rows, and a clock rollback can hide updates outside the overlap.

Progress is a `session_part` cursor (CLI) or a
`resume:v1:opencode.sqlite:session_part:` token (embedding). The name says that
the reader knew message parts, whether or not the store has any, so the cursor
stays valid when OpenCode adds the table. A `session_message` cursor or token is
from a release that did not read parts and starts the catch-up above; the first
`session_part` cursor takes over its checkpoint and replaces it. An older
Telltale release does not use a `session_part` cursor: it bootstraps the store
again, and rejects state with an unfinished one. Its bootstrap can skip
messages, so after another upgrade the scan continues from the `session_part`
cursor and reads what the older release read once more. A `part` cursor
or token from a release that read older stores still decodes but never resumes
anything, so a migrated store bootstraps instead of skipping history older than
that watermark. Scans keep such a cursor; `telltale cursor reset` can discard it.

## Supported text

Direct `tool.result` strings have a text budget of 65,536 UTF-8
bytes, checked before and after NFC normalization. OpenCode uses this for output
and error text.
When a result is a list of content blocks, as text beside an image is, the text of
its text blocks and embedded text resources is direct text too, in every session
source: all of it together has this budget. Past it, the largest text is replaced
and reported, and the rest is read. Everything else in the list, image data
included, keeps the structured bounds.
Other nested result strings retain ordinary bounds; objects are not converted to prose.
A tool argument or result value over its bound no longer rejects the source: the
value alone is replaced, the rest of the call is evaluated, the cursor moves on,
and the unit is listed in `source_processing.bounded_value_units`.

The exact `apply_patch` tool's direct `arguments.patchText` string also gets the
65,536-byte text budget. OpenCode's [public tool schema](https://github.com/anomalyco/opencode/blob/dev/packages/opencode/src/tool/apply_patch.ts)
defines this as full authored patch text. The exception requires the exact tool
and field name and a string value. Nested lookalikes, other tools and other
arguments do not qualify. The object with `patchText` replaced by null must still
fit ordinary structured bounds. No patch parser or execution claim is introduced.

OpenCode v2 stores get the same 65,536-byte budget for these exact argument
fields: `shell`/`bash` `command`, `patch`/`apply_patch` `patchText`, `write`
`content`, `edit` `oldString`/`newString`, `execute` `code` and
`subagent`/`task` `prompt`. A tool that OpenCode's table does not list, such as an MCP
server's, gets it for every string argument that is not nested in another. A `shell` or `bash` command's `command.text` carries
the whole command, so a rule can match text at its end. For v2 results:
- all-text results are joined into one text;
- error results are their message text, with the reported error type kept as
  `tool.error_type`;
- `data:` file URIs keep only their media type, with the dropped length as
  `tool.result.omitted_bytes`.

The `code` of `execute` is JavaScript that calls other tools, and is never run or
evaluated. OpenCode stores no entry of their own for those calls. Read of it are the
commands of `shell` calls, as `tools.shell({ command: … })`, also with `tools?.shell` or
`tools["shell"]`, where each is written out as one string or as a text in an
`// @input:` block. No rule sees a command that the script puts together, takes from a
variable or a template with values, or writes in brackets, one in an object that
something is spread into after it, or one of a `shell` that the script takes out of
`tools` and calls under a name of its own. Nor are the files read that a script writes.
The command of a script that writes out exactly one is evaluated as a direct call's is,
and of several each by itself. A script whose brackets or strings do not close is
evaluated as command text. At v2.6.6 a script can call `shell` only with the
`full_codemode` setting (read from its source:
[shell](https://github.com/anomalyco/opencode/blob/bd15a6c20e7fc1af357e209f5627f184e644c40c/packages/core/src/tool/plugin/shell.ts#L936-L950),
[input blocks](https://github.com/anomalyco/opencode/blob/bd15a6c20e7fc1af357e209f5627f184e644c40c/packages/core/src/codemode/input-blocks.ts)).

v2 `read`, `write` and `edit` paths become `resource.path`. A command duplicated
in arguments and `command.text` fits up to roughly 32 KB within the
per-observation aggregate.

An entry of a v2 row (its text or one tool call) whose own values still exceed a
bound is **quarantined**, not fatal:
- the entry emits nothing and contributes nothing; the row's other entries are
  evaluated. A row over 8 MiB is left out whole, except for its parts;
- the row is listed by session, message ID, `seq` and bound code (never content) in
  the scan summary's `source_processing.quarantined_units`;
- it marks the source with one degraded `scanner_error`;
- the rest of the selection is evaluated, and the cursor moves past it.

A v2 row whose only over-bound values are tool argument or result values is
not quarantined: those values are replaced, the row's other facts are
evaluated, and it is listed in `source_processing.bounded_value_units` with a
`canonical_values_bounded` `scanner_error` instead.

Malformed or unknown rows, identity failures and aggregate caps still fail the
source. Padding a payload past the limits therefore produces a located finding
instead of blinding the scan.

Both fields remain subject to the unchanged **65,536 encoded semantic bytes per
observation**, including other facts and facets. JSON quotes, escaping and NFC
matter. A message observation may hold 262,144 instead. A result-only observation
accepts 65,534 ASCII bytes; a `bash` result with no other facts accepts 65,528.
Passing conversion does not imply the assembled
observation fits. These are field policies, not limits tailored to an installation.

| Boundary | Limit |
| --- | --- |
| Ordinary structured string / encoded value | 4,096 UTF-8 bytes / 16,384 JSON bytes |
| Structured depth / array items / object members / key bytes | 6 / 64 / 32 / 64 |
| Direct result text and exact patch text | 65,536 raw UTF-8 bytes; aggregate can be tighter |
| All text blocks of one result together | 65,536 raw UTF-8 bytes; aggregate can be tighter |
| Direct message text | 262,144 raw UTF-8 bytes; aggregate can be tighter |
| Semantic body and facet aggregate | 65,536 encoded bytes per observation; 262,144 for a message |
| Retained canonical semantics | 8 MiB per acquisition, checked before retention |
| SQLite cell / selected envelope / rows | 8 MiB / 128 MiB / 100,000; joined and unused columns count |
| Session attestations / contribution keys | 4,096 (partial accounting past them) / 4,096 per acquisition |
| Evaluated sessions | 4,096; a window with more is read in smaller ones |
| Evaluation observations / retained projection items / material | 65,536 / 4,096 / 4 MiB |
| Shared evaluation work | 256 MiB of charged byte visits, including projection and optional comparison |
| Evidence preview | Existing sanitizer: 4,096 input bytes, at most 512 redacted output bytes |
| Serialized-event marker-check / Event 3.0 input | 1 MiB per event |

OpenCode opts into the new converters; other source adapters keep their existing
conversion policies. Builder validation applies these field policies to direct
embedding construction too. Ordinary arguments, names, facets, identifiers and
local originals have not acquired larger string limits.

## Evaluation and privacy

Accepted content reaches matching in full. Rule v1 borrows canonical result text;
standalone selectors copy it once without repeating NFC normalization. Control
selectors that never visit a result exclude its direct text from reservations.
Matcher scans, full-content hashing and sanitization remain charged.

Within one session evaluation, matches of the same observation and selector
reuse bounded redacted evidence and its full-content hash. This cache retains
no raw transcript and counts against existing retention capacity. Each rule
still retains attributed evidence and timeline associations. Detection content,
identities and deduplication policy are unchanged.

Assignment redaction reserves decoding and partitioning linearly, then charges
reached key/value scans before execution. Previously one quote reserved the
square of the entire 4,096-byte preview, rejecting ordinary structured output.
No secret recognition, replacement or encoding rules change. Long pathological
key attempts still incur quadratic charged work and can exhaust the same budget.
The encoded-URL search reserves 128 visits per byte of a text with a percent
escape, a bound on what its linear search reads. Oversize or excessive
workload still rejects the source; none of these budgets is increased.

The shorter emitted preview is intentional and does not limit detector input.
Full-value hashing preserves suffix distinctions. Stable observation identity
remains coordinate-based. Existing detection fingerprints suppress identical
projected events; they do not deduplicate every observation across read windows.

## Failure, recovery and coverage

Extraction opens SQLite read-only, with a five-second busy timeout and one
transaction snapshot across its message pages, including committed WAL
contents. Scanning does not repair, checkpoint or rewrite the session database.
Malformed state, unsupported variants, bound failures and evaluation/projection
failure reject the failed window atomically. A later-window failure retains
earlier successful windows and their raw continuation, with the failure reported.
OpenCode
bound diagnostics expose only closed field/dimension enums, never payloads,
dynamic keys, source IDs, paths or measured sizes.

Progress is staged only after successful processing. Required canonical JSONL
persistence, or durable outbox retention, precedes scanner state installation.
Rejected acquisition contributes no new progress; earlier successful windows
remain eligible. Required persistence failure leaves the prior stored cursor,
including its raw continuation.
After input becomes supported or the sink is repaired, restart with the same
state/output configuration: the inclusive overlap retries pending data. Deleting
state or bypassing rejection is not required. Remote-only best-effort delivery
retains its documented non-recoverable posture; this change adds no durability.

A store regressed below the cursor fails the same way. That includes a restored
or replaced older copy and a store whose newest messages were deleted (ordinary
session deletion can do this). The scan finds no message with an integer
`time_updated` at or after the cursor. It emits a privacy-safe `scanner_error`
and reports acquisition code `resume_regressed` in
`source_processing.failures`. The cursor is not advanced, reset or replaced.
The scan also says so on stderr and names the cursor reset.
Scans resume on their own once OpenCode writes a message at or after the cursor.
Changes the store lost before that point stay unevaluated. `--backfill` reads the
newest bootstrap window without the cursor and stages no cursor or baseline.
`--rebuild-baselines` reads unchanged stores too, from the cursor, and rebuilds
baseline snapshots only. For an explicitly accepted
history gap, use the targeted cursor reset below, not deletion of the state file:
deleting the file discards every other source's state as well.
The check does not detect a replaced store whose newest message is at
or after the cursor, or a clock rollback while such messages remain. When the
store goes back to an earlier copy and then to the original, what the original
gained in between and the cursor passed is not read either.

A message or part with a time ahead of the clock moves the cursor there, and what
OpenCode writes until then is not selected. While the cursor is more than the
ten-minute overlap ahead of the scan's clock, each scan warns with
`source_position_ahead_of_clock`, in the summary and on stderr, and `telltale
status` lists it in `attention_reasons`. A scan also warns when it had to go on from
such a cursor although the clock has caught up meanwhile, and when the cursor is more than
a week later than the scan that stored it, as after a scan with a clock that had lost its
date. Correct the clock
if it is wrong. If a stored message has the wrong time, delete its session in
OpenCode and then use the cursor reset below; while that message exists, the
next scan moves the cursor ahead again.

### Explicit operator cursor reset

This is **cursor reset, not rebaseline or history recovery**. It is a separate
state-only maintenance action. Pause every scan/watch process or schedule using
the state file, and keep them paused through inspection, reset and any retry.
Retain a coordinated source/state/output snapshot if restoration may be needed.
Prefer repairing/restoring the source or completing its drain without reset.

Inspect the **explicit existing native state file** (there is no environment or
profile default):

```sh
telltale cursor list --state-path /path/to/telltale-state.json
```

The JSON result lists only OpenCode SQLite cursors, with opaque
`source_instance_id`, `table`, checkpoint, observation time, drain/cut and
`cursor_digest`. It does not discover or open source stores, load rules/config,
activate sinks, or print paths/content. The source instance is the existing
SHA-256 of the scanner's exact stored path spelling, **not** a new canonicalized
path or database identity. It matches the scanner's `source_path_hash` for that
same path spelling. Match the intended stored source; do not guess from another
path spelling. Map keys and stored source/schema ownership must agree.

Select exactly one listed instance and table (`session_part`, `session_message`,
or `part` for a cursor kept from an earlier release), and copy its fresh digest:

```sh
telltale cursor reset --state-path /path/to/telltale-state.json \
  --source-instance-id <64-lowercase-hex> --table session_part \
  --expect-cursor <cursor_digest> --accept-history-gap
```

The reset atomically removes **that entire cursor record**: checkpoint,
`draining` and raw continuation together. It preserves every other source and
schema cursor, baseline contributions/snapshots, observations, inventory and
source/detection fingerprints. It never changes source history, canonical JSONL
or the outbox and emits no Event 3 record. Its JSON acknowledgement is a
maintenance result, not evidence that any source was evaluated.

An unfinished drain is refused unless the operator additionally passes
`--abandon-incomplete-drain`. This also applies to older `draining: true`
records without a raw cut. The separate acknowledgement accepts loss of the
unfinished continuation: pending rows outside the subsequent bootstrap window
may remain unevaluated. No raw cut is stripped from a surviving record, no
embedding token is rewritten, and this is **not an overlap-safe downgrade**.
Other unfinished cursors retain their downgrade rejection. To avoid abandonment,
finish with the current reader or restore coordinated source/state/output.

A subsequent normal scan attempts the existing uncursored newest-5,000
bootstrap under all normal bounds. Normal overlap resumes on later incremental
scans; unfinished windows retain raw-cut continuation. Discarding a dormant
`part` cursor does not reset `session_message` or `session_part` progress, or
vice versa. Empty/missing/unsupported stores do not acquire invented progress or
become successfully recovered through reset. Required canonical output/durable
outbox persistence still precedes installation of any newly evaluated progress.
Maintenance itself evaluates nothing and installs no scan progress, so it does
not require a scan-output transaction.

Retained deduplication can suppress identical earlier projections; changed
selected-window aggregates can emit again. Reset does not promise exactly-once
replay, whole-store evaluation, a whole-source baseline or recovery of lost or
omitted history. For v2, a separately selected `--history all` scan can inspect
history the store still retains; it neither restores deleted history nor repairs
the routine cursor.

Validation, selection, required-acceptance, lock and preparation failures leave the
state file unchanged. Missing selections fail without writing; absence is not
proof that an earlier reset succeeded. A changed digest rejects stale selection,
including changed observation time or continuation. Do not automatically refresh
the digest and retry: review the fresh selection with scanners still paused.
`cursor_reset_outcome_unknown` means installation may have occurred (for example,
rename succeeded but parent-directory sync failed); `cursor_reset_committed_ack_failed`
means replacement completed but stdout acknowledgement failed. Inspect state
before retrying either case; never roll back newly installed state or discard a
recreated cursor blindly. No state migration or compatibility conversion occurs.

Bootstrap and backfill select the **newest 5,000 messages**. Changes older than
the overlap, messages outside bootstrap selection, upstream omissions/truncation
and unsupported rows remain coverage limitations. Accounting remains
`PartialSource`, even for a store that fits in the sample, and cannot replace a
whole-database baseline.

OpenCode scan/watch evaluates bounded selected windows, **not cumulative session
snapshots or exactly-once actions**. An unchanged `scan --once` retains cursor
high-water, but bootstrap-to-incremental selection can change session activity/
detection evidence and fingerprints, emitting another aggregate. Identical later
incremental projections are suppressed. Do not count these emissions as new
actions solely by Event 3 event ID; retain the evidence's selected-window meaning.
Observation timestamps can refresh; byte-identical state files are not promised.

The earlier live validation emitted one additional detection and six activity
events without a source append, then settled to zero. Its production-risk note
remains relevant: consumers treating every aggregate as a new action can miscount
activity or promote duplicate incidents. The isolated two-part store on the
starting commit and the corrected build showed 2/1/1 parsed records and 2/2/0
emitted aggregates. Current synthetic characterization of the same two tool
calls in a v2 store shows 6/3/3 parsed records (each call is a message, a
request and a result) and the same 2/2/0 emitted aggregates, with unchanged
database/WAL bytes and high-water; earlier fingerprints remain retained. Both whole-source baseline
snapshots and source contributions stay empty because `PartialSource` cannot
replace whole-source accounting.

This limitation is accepted as nonblocking **only within the existing bounded
selected-window/session-aggregate contract**, not because it predates this change.
Cumulative snapshots, exactly-once actions, or global replay invariance would be
different acceptance criteria. Neither arbitrary suppression of changed evidence
nor installation of a partial baseline is safe; no persisted reconciliation
redesign is promised by this candidate.

The public embedding facade persists nothing. Without a resume token it reads the
bounded bootstrap selection, and from `ResumeToken::from_earliest` the whole store in
windows; with a host-persisted `ResumeToken` it applies the
same incremental read policy as the CLI cursor: overlapping complete tokens
and strict raw-cut continuation tokens, with the same whole-timestamp-group rule
rather than ordinary selection overflow. Checkpoint regression is
`AcquisitionError::ResumeRegressed`; see
[embedding recovery](embedding.md#resuming-opencode-scans). It has no persisted
suppression. Repeated scans of unchanged selected input have stable action
semantics and Event 3 semantic projections, apart from fresh event IDs and
materialization clocks.
Detailed replay identities require source time and unambiguous semantic preimages;
selection, continuation, or duplicate ambiguity can change identity or availability.
Retain fallback coordinates bound independently to exact source identity. Measured
adoption through an isolated vendor-neutral public facade passed 33 and 75
downstream-consumer tests; this supports that adoption path, not native platform,
live append, or release qualification. Updates outside overlap and unsampled
history remain coverage limits.

## Validation scope

Synthetic tests cover realistic multiline output, raw UTF-8 and encoded-size
boundaries, malformed/oversized nested input, the exact patch exception, stable
IDs across content changes, detection and hashing beyond 4,096 bytes, active WAL
append, fresh-process repeats, required output failure, cursor retention on
rejection, repair and restart. Existing multi-page WAL snapshot, inclusive ties,
overlap updates, late-page rejection and activation tests remain relevant.

Earlier live validation used one Windows OpenCode Desktop v2.0.24 store on
2026-10-06, using default discovery, bundled rules, `--no-local-config`, isolated
temporary logs/state and no `--allow-fixtures`. Transcripts and private workstation
evidence stay outside the repository. Append is claimed live only if upstream
changes are observed; deterministic WAL tests otherwise cover append/recovery.

That validation exercised the older `message`/`part` reader, which Telltale no
longer reads. The corrected debug build acquired 283 selected native records
(88 messages and 195 eligible parts), with zero parse errors. The summary reported five detections
(including one process-chain detection) and eight activity events using bundled
rules. All 21 JSONL objects across bootstrap and repeats, including health,
validated against the Event 3.0 schema with format validation. Incremental
repeats acquired 102 records, retained cursor
high-water and settled to zero emitted events after the transition described
above. This establishes supported live acquisition of the selected window,
not complete historical coverage or unrestricted production readiness.
After the final admission changes, a fresh default-discovery bootstrap again
acquired 283 records without parse errors, reported five detections and eight
activity events, and produced 14 schema-valid JSONL objects. A repeat using the
settled incremental state acquired 102 records and emitted zero events.

Database and WAL hashes were unchanged during that scan series. A later check
saw changed WAL bytes without changed message/part counts or update high-water;
no live append to these session tables was demonstrated. Tests exercise committed
WAL append, same-state restart, failed required JSONL persistence, rejected input
and repair instead. All validation artifacts and source hashes remain temporary
workstation evidence, outside the repository.

Workspace library tests, doctests, formatting and strict workspace/all-target
Clippy passed. The broad Windows CLI run passed 237 tests and failed eight.
Three release/document checks passed after repairing the inherited process PATH;
the release-pin byte hash is affected by this checkout's CRLF conversion and
passes on the LF starting-commit archive. Two cross-process lock tests pass on
both the starting commit and corrected build when isolated; two scan-concurrency
tests fail on the starting commit too,
at their ten-second startup deadlines. The temporary lock-holder lifetime is
also only thirty seconds. These timing-sensitive failures are not treated as
passing release gates or as demonstrated regressions in this change.
Subsequent candidate test-harness repairs address the confirmed concurrency
defects with focused Linux synthetic validation; they do not retroactively pass
that Windows run. The exact original eight failing test names are unavailable,
and no native Windows rerun is available. Required candidate gates remain pending.

### OpenCode v2 session-message validation

On 2026-10-13, bounded live validation used OpenCode v2.0.28 on Fedora Linux 44,
read-only aggregate SQLite queries, discovery, bundled rules, `--no-local-config`,
isolated temporary logs/state and no `--allow-fixtures`. The v2.0.28 tagged shell,
result, publisher and updater code matched the settlement evidence path.

Five generated agent `shell` calls all reported `executed: false` and `time.ran`.
Foreground exit 0, exit 3, timeout and signal calls each emitted request,
execution-completed and result stages; the background call emitted only request
and result (14 observations across five calls). Exit codes carried no status;
the signal was `SIGTERM`; timeout reported `Failed` without an exit or signal.
Background metadata remained `running` with `shellID` after the command finished.
A bounded recent acquisition returned 16 native rows and 50 observations; one
local error and one running entry gained no execution stage. Historical shell
error metadata also carried `shellID`, refuting the background-only description.

The default bootstrap and two CLI repeats each reported one parse-error source,
zero parsed records and `invalid_native_contribution`, before canonical mapping.
No SQLite cursor was installed. All seven emitted JSONL objects (one health,
one scanner error and five static MCP inventory activity events) validated
against Event 3.0 with format checking. Repeats emitted zero new objects, but
the source still failed: successful ingestion and incremental settling were
**blocked**, not passed. Existing fail-closed contribution bounds were not relaxed.
The v2 adapter then scanned terminal tool results and shell output for contributions;
a synthetic test reproduces `invalid_native_contribution`
from a long encoded token in a tool result. Contributions are now request-side
only, with the bound unchanged for input. The earlier run does not establish
successful ingestion with the request-side fix.

No denial/interruption was deliberately generated. Historical user `!` shell
rows existed but their mapping was not live-validated. Changes occurred during
the scan series, so unchanged-store repeat behavior, controlled live append,
other OpenCode versions/platforms and release qualification remain unvalidated.
Temporary data and harnesses were deleted; tests remain synthetic.

On 2026-10-14, with request-side contributions, row quarantine and window
draining in place, a read-only validation with aggregate evidence only drained
the newest 5,000 messages in 2 scans in about 30 seconds (previously 31 scans
and about 9.5 minutes). A `--history all` pass over the whole store evaluated
1,627 windows and 996,406 records (re-reads included) in about 13 minutes with
no source failure, reported 292 quarantined units by coordinates, and emitted
16,758 objects that all validated against Event 3.0. That build reported a
quarantined row again when an overlapping window re-read it, so 292 is an
upper bound on distinct quarantined rows; such a row is now reported once. Correlations straddling a window
cut are covered by synthetic tests only. The limits listed above still apply.
