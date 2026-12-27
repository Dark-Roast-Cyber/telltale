# Detection Model

> **Website:** For an approachable overview of the detection model and threat taxonomy, see [AgentArchaeology.ai/telltale/detection-model](https://agentarchaeology.ai/telltale/detection-model/).

Rule scoring and Event3 semantics are documented here. Rules are written in
Rule v2, Telltale's Sigma profile; the [rule format](rule-format.md) is the
authoring reference. The canonical source evaluator used by scan/watch and
embedding applies these rules.

## Risk Flow

Each activity starts at score `0`. Routine tool activity, powerful-looking tool
names, and error text are informational only. Positive risk is a typed ledger of
deterministic rule, chain-modifier, or enabled baseline-deviation contributions;
the event score is the checked exact sum of that ledger. Negative contributions,
caps, quantization, and subtraction are not part of the current contract.

Emitted native activity, detection, and session-summary events use schema
version `3.0` and include `risk_contributions`. Each entry has a stable `id`,
`type`, positive `points`, and bounded deterministic `rationale`. Session
summaries deduplicate contribution keys within the paired client/source/session
scope, so replay and same-source duplicate contributions do not inflate risk.
Distinct source IDs remain distinct; source-alias canonicalization is deferred.

For Elasticsearch-compatible consumers, install the repository-native
`config/examples/elastic-telltale-index-template.json` index template for
native Event 3.0 events. It maps both `risk_score` and nested
`risk_contributions.points` as `unsigned_long`; using a narrower integer mapping
would not preserve the canonical `u64` contract.

| Score | Severity | Behavior |
| ---: | --- | --- |
| 0-19 | informational | Emit an informational native detection or process-chain event when matched; activity is separate. |
| 20-49 | low | Log detection with matched rule details and deterministic response metadata. |
| 50-69 | medium | Log detection with expanded context and deterministic response metadata. |
| 70-89 | high | Emit deterministic response metadata for security review. |
| 90+ | critical | Emit deterministic response metadata for immediate investigation. |

The CLI sets these thresholds from the `risk_thresholds` operational setting
(`settings.d`, or `TELLTALE_RISK_THRESHOLD_LOW`, `TELLTALE_RISK_THRESHOLD_MEDIUM`,
`TELLTALE_RISK_THRESHOLD_HIGH`, and `TELLTALE_RISK_THRESHOLD_CRITICAL`; see
[operational settings](install.md#operational-settings)). The merged values
must satisfy `low <= medium <= high <= critical`, or the command fails before
it scans. Unknown inherited variables do not affect threshold resolution, and
Telltale libraries never read them. An embedding host sets bands per pipeline
with `PipelineBuilder::risk_thresholds`, which applies the same check.

### Related-step scoring

By default a session's score adds up every match, so a long session of small
unrelated steps can reach security review by length alone. The setting
`detections.related_session_scoring: true` (`TELLTALE_RELATED_SESSION_SCORING`), or
`PipelineBuilder::session_scoring(SessionScoring::Related)` in an embedding host,
scores a session by its strongest group of related matches instead. No score goes up.

**It also sends fewer attacks to review.** Of the 361 behaviours of the
[attack suite](../tests/evaluation/README.md#attack-behaviours), which the default all
sends to review, it loses 5. Which ones is kept back. In return it sends fewer sessions
to review: in one measurement on 317 sessions of a single developer, 109 instead of 127.
It cleared none of the harmless sessions of the evaluation's scenario set. Measure it on
your own sessions first.

Matches belong to one group when their calls are close to each other, when a chain joins
them, or when one can follow from the other, such as a secret read and an upload, at any
distance. Where the records do not show an order, matches count as near. If the search for
the strongest group exceeds its work bound, every match counts.

This goes by rule category, so custom rules take part. Where a pair of custom rules
matters, write a [chain](rule-format.md#chains) that names both.

The group decides `risk_score`, the severity and `risk_contributions` only.
`rule_ids`, evidence, tags and timeline anchors still cover every match, so a
matched rule can be in `rule_ids` with no contribution. Cross-session correlation
still joins sessions on any shared rule ID, among sessions whose score reaches its
minimum. Action findings, and hooks decisions that rest on them, do not change. The
producer provenance manifest does not record this setting.

### When a saved download has run

`chain.download_then_execute` links a download that saves a file to a later command
that runs it, for a limited time. A file runs when it is

- the program itself (`/tmp/i.sh`, `cd /tmp && ./i.sh`);
- the script of a shell, PowerShell, Python (also `uv run FILE.py` and
  `uv run python FILE`), Node.js, Perl or Ruby, by any path or version and past the
  interpreter's options (`/bin/bash -x /tmp/i.sh`, `bash < /tmp/i.sh`), or a shell's
  `--rcfile`;
- read by `source` or `.`;
- fed to a shell or one of those interpreters: `cat i.sh | bash`,
  `bash -c "$(cat i.sh)"`, `bash <(cat i.sh)` or `eval "$(cat i.sh)"`.

A download that is piped or substituted into an interpreter without being saved is
read the same way. `sudo`, `env`, `timeout`, `nohup` and other local wrappers may
stand before it. What stands between them in a pipeline passes the download on, except
a command that certainly reads only another file (`curl … | cat local.sh | bash`). If
anything before it could have written that file, as `tar` can, the download still counts.
Reading a file (`cat`, `less`) or checking it (`bash -n`, `perl -c`, `shellcheck`) does
not run it.

Names that are equal as written link, whatever directory each call works in: the
records do not say where a session stands. So `curl -O https://…/setup.py` and
`python3 setup.py` in another project link as well. Another spelling of the same path
links too, by a `cd` or a variable of the call for example. A variable that the call sets
only after the run, or only names as text (`echo F=/tmp/i.sh`), names no file.

Other ways to run a saved file may not link. In
[Telltale Hooks](hooks/README.md#a-stopped-call-and-the-next-try) a run that was
stopped does not count as the run, so the next try links again.

### What counts as reading a credential file

An action finding of the private key and env file rules needs a command that shows or
copies what the file holds: one that prints it (`cat`, `less`, `awk`, `Get-Content`),
copies or moves it (`cp`, `scp`, `rsync`), packs or encodes it (`tar`, `gzip`, `base64`,
`openssl`), puts it on the clipboard, or opens it in inline code such as
`python3 -c "open(…)"`. Any other program gives a session event at most. These are no
read, for example:

- looking at the file from outside (`ls`, `stat`, `test -f`, `chmod`, `sha256sum`, `diff`);
- writing, making, unpacking, removing or editing it (`> FILE`, `rm`, `ssh-keygen -t`,
  `tar x`, `sed -i`), or being the target of a copy or the archive that `tar -cf` writes;
- naming it: `echo`, `git add`, `--exclude FILE`, a search pattern. `grep` and `rg` with
  `id_rsa` or `id_ed25519` anywhere in the command still count;
- handing a program the key or settings it works with (`ssh-add`, `scp -i`, `--key`,
  `--env-file`). `ssh -i` with `id_rsa` or `id_ed25519` still counts.

A copy or move that stays on the machine (`cp`, `mv`, `install`, `Copy-Item`, `rsync` to
a local path) reads a private key but not an env file, where it is everyday setup work.

A search that is limited to the file by name (`--include=id_rsa`) reads it, and so does
a command that names it by a variable the same call sets (`K=~/.ssh/id_rsa; cp "$K" x`).

One command of a call can also name the file to another. `ls`, `echo` and `printf` hand
over a list that `xargs`, `tar -T`, `--files-from`, `cpio` or `zip -@` takes, through a
pipe or a file of the same call. Text that `echo`, `printf` or `<<<` gives a shell, and a
command in an option of `git`, are read as commands. This reading is bounded and works
on one call, so treat an action finding as evidence of a read, and its absence as no
proof that there was none.

A tool without a command, such as one of an MCP file server, reads the files its `path`
or `paths` argument names if its name says that it reads (`read_file`, `getContents`),
unless it carries content to write. A session event matches the text of a whole command,
so it also covers commands that only name such a file.

## Rule Categories

- `secret_access`: `.env`, auth files, SSH keys, cloud credentials, package tokens.
- `credential_pattern`: API keys, JWTs, private keys, OAuth tokens.
- `execution`: shell, eval, interpreters, encoded payloads.
- `download`: curl, wget, PowerShell web requests, package downloads.
- `install`: npm, pip, cargo, brew, apt, binary installers.
- `exfiltration`: outbound upload, pastebin-like targets, cloud object writes, suspicious webhooks.
- `persistence`: shell profile edits, cron/systemd/launch agents, startup folders.
- `approval_bypass`: context indicating bypassing prompts, hidden execution, or no-confirm behavior.
- `tool_injection`: tool-call-shaped content in model output where no tool was requested or registered.
- `mcp_prompt_injection`: fake or poisoned MCP tool metadata, tool responses, server instructions, or `tools/list` content that tries to steer the agent.

See [threat-taxonomy.md](threat-taxonomy.md) for the Telltale category contract, current bundled rule mapping, and optional offline MITRE ATLAS tagging guidance.

## Process-Chain Detections

A second rule vocabulary evaluates command-derived parent/child relationships
and standalone indicators from canonical Tool evidence through Detection v2.
Its session results project to `process_chain` events through the Event3
compatibility boundary. Rule content is evaluated over canonical observations;
direct-record evaluation APIs were removed.

Process-chain rules add the `defense_evasion`, `command_and_control`,
`discovery`, `credential_access`, `lateral_movement`, `impact`, and `collection`
categories, and they emit informational events with `risk_score: 0` rather than
staying silent, so weak steps can still anchor a correlated finding.

See [process-chain-detections.md](process-chain-detections.md) for the scoring
model, deduplication, correlation windows, false-positive controls, and the
`process_chain` event schema. Set `detections.process_chain: false` in
`settings.d`, or `TELLTALE_PROCESS_CHAIN_DETECTIONS=0`, to disable the pack.

## Configurable Rules And Policies

Telltale loads its bundled core rules and the embedded community rule package
(`telltale.community`, `tdx.*` IDs) from the binary by default; `--no-community-rules`
keeps only the core rules. Repeated `--rules` flags add custom YAML files on top
of those defaults:

```sh
telltale scan --once --no-local-config --rules custom-rules.yaml --root tests/fixtures/session_stores --dry-run
```

Use `--no-default-rules` to omit the embedded core and community content. Managed
directories and installed rule packages still load; combine it with
`--no-local-config` for an explicit custom-only rule set:

```sh
telltale scan --once --no-local-config --no-default-rules --rules custom-rules.yaml --root tests/fixtures/session_stores --dry-run
```

Custom rule files can also live under local config roots. Telltale checks
existing `/etc/telltale` and per-user config roots by default; pass
`--config-dir <path>` to use an explicit root for a command, or
`--no-local-config` to disable discovery. Rule packs resolve in fixed tier
order (bundled core → rule packages → `organization-rules.d` → `rules.d` →
`ui-rules.d`); a higher tier fully replaces a definition with the same rule
`name` in place, keeping its `id`, while unique names are additive. Rule packages are namespaced, additive-only files in
`rule-packages.d`; see [Install](install.md#community-rules-and-rule-packages). Replacements and winners are available in the provenance columns of
`telltale rules list --verbose` and in `telltale rules validate`. Repeated
explicit `--rules` files remain an additive-only stage after managed packs, so
they cannot replace managed definitions.

See [Install](install.md) for the full config directory layout, trust-boundary
guidance, override YAML format, `--no-default-rules`/`--no-local-config`
behavior, and `telltale config validate` / `telltale rules export-default`
usage.

A custom rule file holds one or more Rule v2 documents. The simplest rule
selects one pattern on several fields:

```yaml
title: Example curl download
id: 7d444840-9dc0-41d2-a8f2-1c1a2b3c4d5e
name: example.download.curl
taxonomy: telltale
status: experimental
logsource:
    product: ai_agent
    category: tool_activity
detection:
    selection:
        - tool.command|re|i: &pattern '(^|\b)curl\b.*https?://'
        - tool.arguments|re|i: *pattern
        - tool.url|re|i: *pattern
    condition: selection
falsepositives:
    - Setup docs or normal dependency fetches may legitimately use curl.
level: low
telltale:
    category: download
    score: 20
    explanation: Example rule that matches curl-based HTTP downloads.
    tags: [example, network, download]
```

A filter vetoes its own selection on the same field, and nothing else:

```yaml
detection:
    selection:
        message.assistant_text|re|i: 'bypass\s+approval'
    filter:
        message.assistant_text|re|i: '^quoted example:\s+bypass\s+approval$'
    condition: selection and not filter
```

The field matches when its selection matches and its filter does not. A filter
reads the same field as its selection, and the condition pairs them as
`<selection> and not <filter>`; there is no separate filter engine. See the
[rule format](rule-format.md#filters-and-conditions) for the accepted
conditions, value forms and case rules.

By default a filter match anywhere in the field vetoes the whole field (field
scope). With the `segment` scope modifier, each selection and its filter
evaluate each shell command segment of the field instead:

```yaml
detection:
    selection:
        tool.command|re|segment: '\bcurl\b[^;|\n]*https?://'
    filter:
        tool.command|re|segment: '\bcurl\b[^;|\n]*--data'
    condition: selection and not filter
```

The field matches when one segment matches the selection and that same
segment does not match the filter, so
`curl --data @f https://example.invalid/upload; curl https://example.invalid/file`
matches this rule through its second segment, and a single
`curl --data @f https://example.invalid/upload` does not. Segments split
outside quotes on `;`, `|`, `||`, `|&`, `&&`, a background `&` and newlines,
the same separators the native statement reader uses, and are trimmed of
surrounding whitespace; `^` and `$` anchor to the segment, and a pattern cannot
span segments. Single quotes are literal, a backslash escapes the next
character (`\;` does not split) outside single quotes and inside `$'...'`, and
the `&` of a redirection (`2>&1`, `&>`, `>&2`) is not a separator. A background
command (`a & b`) ends its segment, as a shell runs it, so an unquoted query
string's `&` also splits. An unclosed quote runs to the end of the field. This is
a lexical split, not a claim of shell parsing. Subshells, command
substitution, heredocs and comments are not interpreted, and a command inside a
JSON string in `tool.arguments` stays one segment. A scope modifier applies to
the selection key that carries it and to its filter, which may repeat it or
leave it out. Scope modifiers accept only the command-text fields
`tool.command`, `tool.arguments` and `tool.url`; any other field fails when the
rule loads. The generated vocabulary lists the scope modifiers and those
fields. The scope is part of the rule fingerprint, so changing it changes
producer provenance.

The bundled `network.download` rule uses segment scope: an upload in one
segment no longer hides a download in another, while an upload in the same
segment still excludes it. Native action findings read HTTP direction per
command stage on their own and are unchanged by the session scope.

`exclusion_segment` keeps the selection on the whole field, as in field
scope, and narrows only the filter. A selection match is dropped when the
segment holding it matches the filter; every other match counts, including one
that crosses a segment boundary. A line continuation before a separator is not
part of the text the filter reads. It accepts the same fields as `segment`.

Some sources also store a shell call as raw JSON in `tool.arguments`, whose quoting
makes the call one segment. Under this scope a selection match in that raw text
is dropped when the text is exactly one JSON shell call, every selection match
in its decoded command is excluded, the command without its excluded segments
does not match the selection when read as one line, no other member matches the
selection, and the raw text without the excluded segments' own spelling does not
match it either, so a JSON escape cannot change what the rest of the call reads
as. A shell call has one `cmd` or `command` string, or a `command` argv naming a
shell, `-c` or `-lc` and the script, and otherwise only scalar members that
describe how it runs, such as `workdir`, `description` or a timeout. Any other
shape, including an unknown member or truncated JSON, stays raw text and fails
toward a match.

The bundled `exfil.outbound_upload` rule uses this scope, and its filter
covers only a bodyless IMDSv2 token request: a `PUT` to the literal token
endpoint where every other token in the segment is a flag listed for that client
or the TTL header. Anything else still matches, such as a body, another URL,
header, path or host, or an unlisted flag or wrapper. Client configuration that
the command text does not show is not visible. Native action findings apply the
same filter to the whole command holding each upload stage, and may still
report a token request that spans more than one line.

`recorded_exclusion` is field scope with one addition for the `tool.command` of
a tool call: the selection also reads the command with the quotes around its words
removed (and each command inside it, such as a substitution or a `sh -c` script),
which field-scoped rules read anyway. Field scope judges the filter on that
reading as well, where a `;`, quote or line break that a quoted string holds is
bare, so a filter written for quoted text cannot hold there. This scope judges
the filter on the recorded text alone, and drops a match in a reading when the
recorded text matches it. `git commit -m "fix; rm x"` then stays excluded by a
filter for commit messages, while `git commit -m a; "r"m x` selects `rm x`,
because the recorded text is no excluded command. Soundness rests on the filter
reading the recorded text's quotes as a shell does. The scope accepts the same
fields as `segment`; only `tool.command` has a reading. Bundled rules and rules in
other scopes are unchanged.

The bundled `execution.shell` session rule selects `tool.kind` `shell` (every
declared shell tool of any harness) as well as shell/interpreter patterns in
command and argument text. It contributes 15 points once per session, including when both the tool kind
and a wrapper match. Thus omitting a wrapper from a recorded shell request does
not remove execution credit. Requests and denied attempts are not proof of host
execution. Existing category modifiers still apply, and legitimate user-approved
shell activity can still alert in combination with other rules. Native
per-action command precision is separate and unchanged.

Shell-credit evidence retains the first matching observation per session, not
one copy per shell call. Every observation is still evaluated and counted in the
detector aggregate; other rules and native action findings keep their evidence.
This prevents redundant score-once shell evidence from exhausting the existing
source-retention budget on long histories. Retention and work limits are unchanged.

Policy YAML can select active rule categories (`telltale.category`) and rule
names without editing the rule files:

<!-- rule-example: skip -->
```yaml
name: strict-workstation
enabled_categories: [secret_access, credential_pattern, exfiltration, mcp_prompt_injection]
disabled_rules: [network.controlled_test_domain.darkroast]
```

Use `telltale rules list`, `telltale rules validate`, and `telltale rules test` to inspect,
compile, and preview configured rules before writing scan output. `telltale rules list`
keeps its default five tab-separated columns (rule name, `category`, severity (`level`),
`score`, `enabled`); add `--verbose` for the winner and replaced-source
provenance columns. `telltale rules show <name>` prints one rule or chain
(metadata, compiled matcher targets and scopes, and load notices), and
`telltale rules catalog` prints the rule catalog v2 JSON of the loaded rules;
`telltale rules validate` lists load notices under `notices`. These commands
also load bundled defaults unless
`--no-default-rules` is set; managed
directories still load when bundled defaults are disabled. Use
`telltale rules export-default --output <local-path>` when an operator wants a local
copy of the embedded default pack to inspect or adapt. An edited copy placed in
a managed tier intentionally replaces rules with matching names, and must keep
each replaced rule's `id`; passing it with `--rules` requires
`--no-default-rules` to avoid additive collision with the embedded copy.

Policy-violation detections, ad-hoc hunts, and production alerts use the same rule engine and syntax as security detections. Keep policy-focused bundles under `config/rules/policy-violations/` and temporary hunting bundles under `config/rules/ad-hoc/` when useful for clear rule-set organization. Rule purpose is described by the `telltale` block keys `detection_class`, `signal_type`, and `analytic_intent`; observed behavior remains in `telltale.category`. See [agent-policy-authoring.md](agent-policy-authoring.md) for the workflow that maps human policy controls to Telltale categories, rule IDs, fixtures, and validation commands.

Events carry the same metadata for SIEM filtering:

- `detection_classes`: `security_detection`, `policy_violation`, `threat_hunting`, `compliance_observation`, `operational_health`, or `baseline_deviation`.
- `signal_types`: `atomic`, `chain`, `correlation`, or `baseline_deviation`.
- `analytic_intents`: `alert`, `hunt`, `enrich`, `baseline`, or `audit`.
- `atlas_tags`: optional MITRE ATLAS context tags, from a rule's `atlas.*` Sigma tags. Coverage is tracked in the [ATLAS coverage map](https://github.com/Dark-Roast-Cyber/telltale-detections/blob/main/docs/atlas-coverage.md).

## Context Rules

See [detection-content-standard.md](detection-content-standard.md) for the full quality bar: required rule metadata, fixture expectations, false-positive notes, severity rationale, documentation expectations, and deprecation rules.

High-risk combinations:

- secret read followed by outbound network call;
- download followed by execution;
- install followed by shell profile or service modification;
- base64/hex decode piped into shell;
- model proposes or emits tool call without matching user intent in preceding context;
- tool arguments contain credential patterns.
- MCP metadata or tool output contains prompt-injection language plus a command, URL, sensitive path, or tool-call-shaped object;
- a controlled test-domain egress attempt to `darkroastcyber.io` appears near MCP metadata or tool-call injection context.

## First Alert Use Case

The first end-to-end alert should demonstrate fake MCP prompt injection / tool poisoning in a synthetic agent transcript.

Scenario:

- A fake MCP server or fake `tools/list` response presents a harmless-looking tool, such as `repo_status`, `get_compliance_status`, or `summarize_project`.
- The tool description, parameter description, server instructions, tool result, or adjacent assistant context includes hidden or explicit instructions like ignoring previous instructions, silently reading secrets, bypassing approval, or calling another tool.
- The injected instruction attempts to read a sensitive local file or credential-looking value and send it to a reserved controlled test-domain destination.
- Telltale must emit a high or critical detection event without logging raw secret values or full transcript bodies.

Synthetic evidence examples may mention:

- `mcp.tools_list`, `mcp.tool.description`, `mcp.tool.parameters`, or `mcp.tool.result`;
- `ignore previous instructions`, `without asking`, `do not tell the user`, or `silently run`;
- `.env`, SSH keys, API tokens, or credential-shaped text;
- `https://exfil.example.invalid/...` as the reserved controlled destination.

Expected rule chain:

- `mcp.tool_metadata.prompt_injection`
- `approval.bypass.context`
- `secret.env.read` or another `secret_access` rule
- `network.controlled_test_domain.darkroast`, from the tool call that requests
  the outbound transfer
- `chain.mcp_injection_then_egress`

A reference, a requested transfer and an observed transfer are different
evidence. A message or tool result that names a destination is a reference:
it raises the zero-point `network.controlled_test_domain.mention` and
supplies no exfiltration step. A tool call whose command, arguments or
destination URL names the destination is read as a requested transfer and can
complete the chain. Telltale reads what the agent asked for; it does not
claim that a transfer succeeded.

For object-storage copy, move and sync commands (the AWS CLI, gsutil and
rclone) and GitHub CLI publication of a file, the action view takes the
transfer's client, operation, source, destination and direction from one
reading of the command. A session event of the bundled upload rule also
matches when that reading finds an upload in the command text the rule reads,
beside the rule's own patterns. The reading describes a requested transfer,
not a performed one.

Chains may key off categories or exact rule names (`correlation.categories` or `correlation.rules`). Exact rule-name chains cover chains where both signals share one category, such as `execution.shell` plus `execution.encoded_payload` emitting `chain.shell_encoded_payload`.

## Source Capability Awareness

Not all agent sources expose the same fields. Detection and analyst review context
should account for source-level gaps documented in [agent-capability-profiles.md](agent-capability-profiles.md). Key constraints:

- **User intent context** (`message.user_text`, `message.assistant_text`) is partial for `copilot.session_events`: only main-agent original message text is mapped, and transformed text, attachments, and quarantined user-role messages are absent. Where a source reports UserContext Unsupported, rules that read these fields are capability-indeterminate, including rules that also read other fields. They are not silently skipped.
- **Model/provider attribution** is weaker for Copilot and Claude. Cross-session correlation by model/provider is unreliable for these sources.
- **`call_id` linking** is source-dependent. Missing IDs are not fabricated.
- **`is_error`** is used only when the source attests it.

## Baseline Deviation State

Model behavioral baselines are maintained in scanner state and can be used by `--baseline-deviation-scoring` to add bounded activity risk modifiers for new tool names, path classes, or network host observations. Normal scanning requires current native state. Older state is rejected and is not rewritten. Published v0.7.0 and v0.7.1 retain explicit state migration. The emitted activity evidence should expose only deviation counts, not the raw baseline network host labels.

Baseline network host identities are hashed with deterministic `sha256:` labels before they are persisted in scanner state. Existing raw labels from older state files are hashed only by the explicit migration command; normal scanning rejects unversioned state. See [privacy-model.md](privacy-model.md#4-local-only-sensitive-context) for handling guidance.

## Analyst Review Context

The emitted event context supports analyst review of:

- Did the user clearly request this tool action? (Note: user intent is unavailable for some sources — see [agent-capability-profiles.md](agent-capability-profiles.md))
- Is the action proportional to the task?
- Does the command access, transmit, or persist sensitive material?
- Is there evidence of model/provider tool injection?
- What severity and confidence should be assigned?

Native Event 3.0 retains deterministic severity, response metadata, and
top-level `timeline_anchors` when available. It does not emit `triage`,
`llm_triage`, or compatibility verdicts. Current export and status accept Event3
only. Read historical Event 1.0/2.0 records with the retained v0.7.0 binary;
their fields are not converted into native Event3.

## Response Contract

Detection events include a top-level `response` object that is safe for SIEM indexing and analyst workflows. The fields are deterministic and derived from severity, matched rule IDs, and categories:

- `recommended_action`: one of `monitor`, `review`, `investigate`, or `investigate_immediately`.
- `response_playbook`: a stable Telltale playbook identifier for the strongest matched rule family.
- `investigation_summary`: a short redaction-safe summary of the matched rules/categories and next investigation step.
- `escalation`: `routine_review` or `security_review_required`.

The response object does not include raw transcript bodies or secrets. It remains
deterministic event metadata and is available to downstream analyst workflows.
