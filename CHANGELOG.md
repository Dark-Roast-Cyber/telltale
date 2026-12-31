# Changelog

> **Release status:** [GitHub Releases](https://github.com/Dark-Roast-Cyber/telltale/releases) is authoritative for published artifacts. `v0.9.0-rc.2` is prepared source only (not tagged or published). [`v0.9.0-rc.1`](https://github.com/Dark-Roast-Cyber/telltale/releases/tag/v0.9.0-rc.1) is the published prerelease, as release ID `500341120` from `f634ee563a1723641277583ae3dda0343306802c`; native verification of all seven archives passed in run `52234687475`; see the [0.9.0 migration guide](docs/migrations/0.9.0.md) before adopting it. [`v0.8.6`](https://github.com/Dark-Roast-Cyber/telltale/releases/tag/v0.8.6) is the current stable release, published as release ID `491177542` from `b3f904d5aeeb9e2c5a594beb679c009c8454c65c`. See the [release qualification issue](https://github.com/Dark-Roast-Cyber/telltale/issues/513) for its open gates, and the [0.8 release qualification issue](https://github.com/Dark-Roast-Cyber/telltale/issues/357) for earlier 0.8 verification results. `v0.8.5` is the previous stable, published as release ID `480122251` from `02301b426cf732c074c56ccb2801e97cc5722c15`; five-platform native verification passed in run `49076024386`. `v0.8.4` is published as release ID `477412799` from `4d89853e24a273c91cce84c3ac47497506c96f51`; five-platform native verification passed in run `48669036486`. `v0.8.3` is published as release ID `474601464` from `6988b3d25d21d7b829743cff0138534a238559da`; five-platform native verification passed in run `48220289421`. `v0.8.2` was tagged at `b47c651efa563f2e4cc9398885221c8bffc73630` but has no Release: its release workflow stopped at the dependency audit, before any build, because crates.io had yanked serde 1.0.229. The tag is not reused. `v0.8.1` is published as release ID `467721128` from `6c144ffb4dbfa3e416cebe78100712cea1797aaf`; five-platform native verification passed in run `47114728410`. `v0.8.0` is published as release ID `465255937` from `f458159429293cb39b9d8ac5a3c36ac3f0a7ba7d`; five-platform native verification passed in run `46729168293`. `v0.8.0-rc.2` is published as prerelease ID `463878239` from `6a267e8b5a2c6044b1480267e42604a7f4e4a9f8`; five-platform native verification passed in run `46515045918`. `v0.8.0-rc.1` is published as prerelease ID `463000371` from `babf70769e64fe752802a5767d17e51e4ad617ab`; five-platform native verification passed in run `46373305768`. See the [0.8.0 migration guide](docs/migrations/0.8.0.md) before upgrading to 0.8. Exact source, artifact and qualification evidence is recorded on each Release and the release qualification issue; prerelease evidence does not qualify stable artifacts. See the [0.7 migration guide](docs/migrations/0.7.0.md) before upgrading from 0.6.x. Retained candidate and weekly development notes are historical snapshots, not current release status.

---

## 0.9.0-rc.2 — prepared source (not tagged or published)

Second candidate for 0.9.0: corrections and experimental clients since 0.9.0-rc.1. Read the
[0.9.0 migration guide](docs/migrations/0.9.0.md) first. What most users notice:

- **Update from 0.9.0-rc.1 and earlier: these versions could write secrets to events,
  action records and hook records.** An update does not clean what is stored already.
  Local logs, the hooks `telemetry.jsonl` and the stores that events were sent to can
  still hold such values: check them before you share them, and replace what is exposed.
- **If you run `hooks.mode: enforce`**, changes to a harness's own files are now recorded
  and no longer stopped, unless you set `hooks.harness_protection`. A policy that lists
  rules in `enabled_rules` needs seven new names before the upgrade. See the first entry
  below.
- **Check your configuration when you upgrade.** Some files that loaded before are now
  refused, which stops scans and makes an enforcing hook deny every call. With OpenCode or Pi hooks,
  replace the plugin file too. See the [migration
  guide](docs/migrations/0.9.0.md#configuration-that-is-now-refused-or-ignored).
- Attacks in long tool results, chains in an OpenCode backlog, and calls in very busy
  sessions are found that were missed before.
- New and experimental: Google Antigravity, Cursor and Claude Cowork sessions, read only
  on opt-in, and hooks for Antigravity and Cursor.
- A repeated `telltale scan` skips sessions that have not changed. The first scan after
  the update reads all session files once, and can report some findings again. OpenCode
  stores go on from where they were.
- Embedding hosts: every `delivery_key` of an action changes once, so a host can be given
  actions again that it already handled.
- Durable delivery to Splunk HEC and Elasticsearch no longer stops or leaves out events
  in several cases of log rotation, full disks and broken connections.

A known limit stays: a second chain of the same kind in one session may raise no new
alert. The entry below says when.

- **Changed, hooks: an enforcing hook no longer stops changes to a harness's own files by
  default.** The new setting `hooks.harness_protection` decides about findings on a
  harness's settings, hook files, directory and launch: `monitor` (default) records them,
  `standard` returns those that deny and records those that only ask, `strict` returns all.
  **If you run `hooks.mode: enforce`**, such calls were asked about or denied until now and
  are allowed and recorded after the upgrade. This line under `hooks:` restores it:
  `harness_protection: strict`. `hooks.tamper_prevention.enabled: true` means `strict`, and
  a lower level is then invalid configuration. Telltale's own binary, state and
  configuration stay protected at every level. A hook that only observes returns nothing,
  as before, but its records can name other rules and, in a session with harness findings,
  another verdict. A finding that is only recorded adds nothing to a score, a chain or a
  count of denials that is acted on. Its record has the `tth.tamper.` rule and the whole
  `action_score` beside `verdict: allow`. The schema of the records is the same; a strict
  reader of an earlier release rejects two rare ones, [named in the
  ADR](docs/hooks/adr/0011-harness-protection-is-opt-in.md#consequences). Seven rules that
  covered both Telltale and a harness were split, and an override or policy that names one of them now
  applies to its harness half only. **If a policy lists rules in `enabled_rules`, add the
  seven new names before you upgrade**: `tth.tamper.own_files_write`,
  `tth.tamper.own_files_redirect`, `tth.tamper.own_files_git_write`,
  `tth.tamper.own_files_split`, `tth.tamper.own_files_split_reverse`,
  `tth.tamper.own_files_reference` and `tth.tamper.hook_uninstall_failsafe`. Without them
  the policy leaves these rules out, and with `hooks.tamper_prevention.enabled: true` the
  configuration is invalid and an enforcing hook denies every call. See the
  [migration guide](docs/migrations/0.9.0.md#hooks-changes-to-a-harnesss-own-files-are-recorded-not-stopped).
- Fixed, Codex sources: session events read the words of a `shell` call that older versions
  recorded as a list in JSON text as one command, as they read every other shell call. Rules
  that need the command, such as those for wipes and uploads, missed such calls or found
  them at a much higher cost. Action records and their delivery keys do not change; a
  session event can name more rules and is then reported again. It is redacted like that
  of any other shell call, so of a secret over several lines it can show what so far only
  the action record of the call showed, such as the later lines of a bearer header.
- Fixed, detection: in a source that ran out of evaluation work, calls were not read for
  their actions when other calls had used that work up. Mostly the newest calls were
  missing, and more often so with rules added to the bundled ones. Each call now has
  work of its own for that and for its record, so it is read whatever the others cost.
  In a file over 128 MiB, following chains has a bound that the calls of a session share;
  calls past it have no record. Context is given up first, then excerpts, in such a file
  both at once. A call that costs more than its own work, or is past that bound, is
  counted in `omissions().unread_observations`. In files made to be costly, such a source took
  about three times its allowance, not two and a half. A very dense one, or one with many
  added rules, can take longer. See
  [busy sources](docs/embedding.md#busy-sources), also for files over 128 MiB.
  A source with so many actions that their records passed what it may hold showed
  none of them; it now shows those that fit and counts the rest.
- Added, embedding: `DetailedEvaluationOptions::set_apart` names rules a host records and
  does not act on, and `ActionFinding::remainder` says what an action comes to without
  them. A chain that such a rule completed is reported again for a later action that
  completes it without the rule. An empty set, the default, changes nothing.
- Changed, hooks: a detect-only hook that is kept waiting gives up after 10 s, not 20 s,
  so it holds up a tool call for less time. The call runs, and a `hook_deadline` error
  record now says that it was not evaluated; before there was no record. It waits 6 s at
  most for the evaluator, so one that does not answer leaves 3 s to evaluate the call in
  the hook itself; `hooks.evaluator.request_timeout_ms` can only make that shorter.
- Fixed, hooks: a hook whose stderr the harness had closed could crash on its own
  diagnostics, which Copilot CLI answers by blocking the call. A detect-only hook also
  gives up on a harness that does not read its output.
- Fixed, hooks, OpenCode and Pi plugins: with `mode: "enforce"`, a config root that is gone
  or does not load now denies the call, where the call ran; with `onError: "noop"` it still
  runs. The plugin waits 60 s for
  Telltale when it enforces (`timeoutMs`, up to 120000), as it gave up before Telltale did.
  A call over 1 MiB is now evaluated and recorded; it was not, and ran in `detect_only`.
  In `detect_only` a call no longer waits for a free slot when no time to evaluate it
  would be left: it runs, without a record.
  Copy the new plugin file over the old one together with the binary.
- Docs, hooks: what each harness does when the `telltale` binary is removed or moved while
  its hook files still name it, and the order for upgrading and removing. Copilot CLI
  blocks every tool call then, in detect-only mode too.
- Docs, sources and hooks: how to scan the sessions of agents that run
  [inside OpenShell](docs/session-sources.md#agents-inside-openshell-experimental) from a
  downloaded copy, and what their hooks need there. Experimental: read from OpenShell
  v0.1.7, not run against a live sandbox. There is no OpenShell client, and its policy log
  is not read.
- Added, scan and watch: experimental clients, which are read only on opt-in with
  `--experimental-client <id>` or `scan.experimental_clients` in `settings.d`. Without it
  nothing looks for their stores. The first is `claude_cowork`. See [experimental
  clients](docs/install.md#experimental-clients).
- Added, experimental: Claude Cowork sessions (`claude_cowork.projects`) on macOS and
  Windows. Built from what the Claude desktop app's code says and tested with synthetic
  stores: no transcript that Cowork wrote has been read yet. See [what is read and what is
  not](docs/session-sources.md#claude-cowork-experimental).
- Added, experimental: Cursor agent transcripts (`cursor.agent_transcripts`) and Cursor's
  MCP configuration, with `--experimental-client cursor`. A transcript has no tool
  results, times or call IDs, so no process chain is found. Built from the code of
  `cursor-agent` 2026.08.04 and tested with synthetic transcripts. See [what is read and
  what is not](docs/session-sources.md#cursor-experimental).
- Fixed, hooks: Cursor also runs the hooks in Claude Code's settings, with its own
  payloads. `telltale hooks claude-code hook` recorded such a call as Claude Code's,
  did not evaluate it and let it run, and after a configuration that did not load gave
  an answer that Cursor does not read as a deny. The call is now evaluated, answered and
  recorded as Cursor's. Payloads of Claude Code and Copilot CLI are handled as before.
- Added, hooks, experimental: `telltale hooks cursor` for the Cursor desktop app and the
  `cursor-agent` CLI. It was written from the code of `cursor-agent` 2026.08.04 and never
  run in a real Cursor. Cursor cannot ask, so an `ask` is returned as a deny. `settings
  --fail-closed` makes Cursor block a call whose hook fails. Self-protection covers
  `.cursor/hooks.json`, the managed hook files and the removal of `~/.cursor`; by default
  it only records, see `hooks.harness_protection`. Cursor also
  runs the hooks in Claude Code's settings: install one of the two. See the
  [Cursor contract](docs/hooks/harnesses/cursor.md).
- Added, hooks, experimental: `telltale hooks antigravity` for Google Antigravity. It
  needs CLI 1.5.27 or later. Blocks are verified for CLI 1.5.30 in print mode on Linux
  with a scripted model; the desktop app reads the same hook file and is unverified. A
  hook that fails lets the call run, and an approval request is returned as a deny. See
  the [contract](docs/hooks/harnesses/antigravity.md).
- Added, experimental: Google Antigravity transcripts of the CLI and the desktop app
  (`antigravity.cli_transcripts`, `antigravity.app_transcripts`), with
  `--experimental-client antigravity`. Results have no call ID, so only the tool's name is
  derived from their place. The format was read from CLI 1.5.26 and 1.5.30; of the app only
  one conversation with shell calls was seen. See [what is read and what is
  not](docs/session-sources.md#google-antigravity-experimental).
- Added, MCP inventory: Google Antigravity's `~/.gemini/config/mcp_config.json`
  (experimental), read only on opt-in. A file with comments or trailing commas is
  reported as invalid.
- Fixed, scan: a command over 4 KiB in a plugin's or an MCP server's tool was not
  evaluated where another harness has a built-in tool of the same name, such as
  `execute`, `wait` or `Monitor`. It is now read as in any other tool Telltale does not
  know.
- Fixed, scan: the shell commands that an OpenCode `execute` script writes out are
  evaluated. Before, no rule saw them, as OpenCode stores only the script. A command that
  a script puts together at run time, or calls under another name, is [still not
  read](docs/opencode-live-ingestion.md#supported-text).
- Fixed, scan: where a Codex or OpenCode call holds several commands, a rule on
  `tool.command` is tried against [each of them by itself](docs/rule-format.md#fields).
  Before, it saw none, and rules on `tool.arguments` saw Codex's only as they stand in
  the script or the JSON. Actions, which read the commands of a Codex script as one text,
  read each by itself too: decoding a file in one command and running a script in the
  next is no `execution.encoded_payload` any more, and what a rule excludes in one command
  does not hide a match in another. The bundled rules for credential files that are read
  take only paths of a command that reads files. A download is still linked to the command
  of the same call that runs it, and a custom rule on `tool.path` still sees the paths of
  the whole call. The process-chain pack reads each command as well.
- Fixed, scan: the calls that Codex's `multi_tool_use.parallel` holds are read as the
  calls they are. Before, their commands were only read as part of one JSON text, so
  download-and-run chains and the command of a long call were missed. The replay
  identity of such a call covers the calls it holds.
- Fixed, scan: the command of Claude Code's `Monitor` tool is read as a shell command.
  Before, one over 4 KiB was not evaluated. Such a call now raises `execution.shell`
  (low), as every `Bash` call does.
- Embedding: the five changes above can give new findings for calls that were already
  scanned, and do not change `semantic_identity`: the native action profile stays 22. A
  host that scans old sessions again only when it changes, and already ran a build with
  profile 22, does not pick them up there. See the
  [migration guide](docs/migrations/0.9.0.md#calls-that-hold-other-commands).
- Fixed, rules: a rule file whose condition is a very long row of `not` ended the process,
  as the parser ran out of stack. `not` now counts toward the limit of 32 levels, and such
  a file is refused like any other that is not valid.
- Fixed, privacy: a secret in single quotes could stay readable where its whole command was
  quoted once more as one word, as for `bash -c` or `ssh`, and in Codex sessions that
  record a command as a list of arguments. The value of a password or token, as an
  assignment or an option, could then be stored in events, action records, hooks records
  and session records, from every client. It is now masked, also over several lines. Rules,
  findings and scores do not change. An update does not clean what is already stored. Limits
  remain: see the [privacy model](docs/privacy-model.md#2-redacted-excerpt).
- Fixed, privacy: a secret could stay readable where its name stood directly behind a line
  break written as an escape (`\n`, `%0A`, `&#10;`) and a path, a URL, another secret or a
  package's name stood before that. The marker for what stood before took the name along,
  or the name was not read, and the value behind it was shown. Such text is common in tool
  results and logs. The value is now masked in events, action records, hooks records and
  transcripts. Evidence that changes by this can be reported once more. Records that are
  already stored are not changed. Limits remain, for example a short value in a field that
  is full: see the [privacy model](docs/privacy-model.md#2-redacted-excerpt).
- Changed, privacy: the values of cookies in `Cookie:` headers, the first cookie of a
  `Set-Cookie:` header, and the cookies of each `-b` and `--cookie` of a `curl` are
  masked, a URL in one included. They were shown unless another rule masked them. The
  names of the cookies and attributes such as `Path` and `Expires` stay. Evidence that
  changes by this can be reported once more. Cookies in other forms are not recognized:
  the [privacy model](docs/privacy-model.md#2-redacted-excerpt) lists the limits.
- Changed, privacy: the password in `curl -u user:password` is masked, and so is that of
  `--user`, `-U` and `--proxy-user`. The name of the user stays. What is masked is one word
  behind the first colon, up to the first blank, quote or sign that a shell can act on. A
  password with such a sign shows the part from there on, in quotes too. Only known
  options without an argument can stand between `curl` and the option. Evidence that changes by
  this can be reported once more. The
  [privacy model](docs/privacy-model.md#2-redacted-excerpt) lists what stays readable, and
  what can be masked beside a password.
- Known limit, scan and watch: when a chain that was reported completes again in the same
  session, there may be no new alert. For a second script that is downloaded and run, only
  the download is reported, and some second uploads of credentials are not reported at
  all. The first chain of each kind in a session is.
  Action findings of the library have every chain. See [a second chain in one
  session](docs/rule-format.md#a-second-chain-in-one-session) for what is still reported
  and what helps.
- Docs, embedding: [a host's loop](docs/embedding.md#a-hosts-loop) gives the whole order
  of a cycle, with an example host that a test kills at each step, and says what that host
  leaves out.
- Added, embedding: `SessionRecord::output_in_user_message()` tells which tool results
  are user messages in which Claude Code or Codex stored command output. Words the user
  typed in such a message are in the record too and are not told apart, so a host that
  must not send prompts holds back the whole record. `telltale investigate transcript`
  shows it as `output_in_user_message`. Kinds, text and record keys are unchanged. See
  [session records](docs/embedding.md#session-records).
- Added, embedding: `SourceScan::resume_token_to_store(now)` gives the resume token to
  store. A scan from it reads again what is dated up to ten minutes before `now`. A token
  of an unfinished backlog goes on without that overlap, so where it was near the clock or
  ahead of it, messages written after that scan could stay unread for good. See
  [positions and the clock](docs/embedding.md#positions-and-the-clock).
- Added, embedding: `ResumeToken::from_earliest(&source)` gives a token from before the
  first message of an OpenCode store, so that a host can evaluate all that the store holds.
  A scan without a token begins with the newest 5,000 messages, and later scans never read
  the older ones. The first pass reads the whole store in windows, the oldest messages
  first, which can take minutes. The example host reads new stores this way, and all of a
  store again after a change of rules. See [reading a store for the first
  time](docs/embedding.md#reading-a-store-for-the-first-time).
- Changed, embedding: a scan that goes on from the `ResumeToken` value of the scan before
  begins with the window size that fitted there, as the CLI does. It searched for one again
  for each window, which took most of the time where many messages match: a synthetic
  backlog of 6,000 messages took 31 seconds instead of 323, in one run each. The text of a token is
  unchanged and does not hold the size. Windows can end at other places than before.
- Fixed, sources: once a window of an OpenCode backlog was made smaller, long text of tools
  that Telltale does not know could be left out of the next ones although it had room in a
  window of its own, in a scan by the CLI too. A match in it was missed, and only the list
  of units with replaced values showed that. Now the window ends before such text.
- Docs, embedding: the guide gave too little for the memory of a scan and of session
  records. A 120 MiB session file of tiny tool calls took 8.9 GB in a scan and 12.4 GB in
  `read_session_records`. The guide now has these numbers and says how a host can limit
  memory. See [source size](docs/embedding.md#source-size).
- Docs, embedding: after a change of rules or an upgrade, a resume token goes on where it
  was, so old OpenCode sessions are not read with the new rules. The guide now says how to
  read them, and how to tell known actions under their new keys. See
  [replacing rule content](docs/embedding.md#replacing-rule-content).
- Docs, embedding: the guide said that a library scan has the CLI's defaults. It finds
  process chains only with `process_chain = true`, which the CLI sets. The guide, the
  quick start and the example now say and do so. The default is unchanged.
- Fixed, embedding: the text of a `DiscoveryError`, which the guide prints, named the
  user's path, and `Debug` of an `Event` a session ID that holds a credential. `Display`
  and `Debug` of public errors, sources, discovery roots, MCP servers and events now
  leave paths and rejected input out and show session IDs by their hash. The fields and
  what is written are unchanged.
- Added, embedding: `SourceScanFailure::retry()` says when it can help to scan a failed
  source again, and `unreadable()` tells a locked store, a missing file and a missing
  permission apart. Existing codes and variants are unchanged.
- Fixed, embedding: a scan with a deadline waited five seconds for a locked OpenCode or
  OpenClaw store, however little time was left. It now waits at most half of it.
- Fixed, embedding: the guide said to take an action as handled when one of its delivery
  aliases is known. A chain that a later scan finds on such a call was dropped. The new
  `check_delivered` of an action record compares the rules and the severity as well, and
  gives what to store. Keys and records are unchanged. See the
  [migration guide](docs/migrations/0.9.0.md#a-known-alias-does-not-make-an-action-handled).
- Fixed, sources: records that current Claude Code and Copilot CLI write for
  themselves no longer mark a session as partly read, which also had it read again at
  every scan. They are Claude's `api-request-route`, `session-owner` with `via` and
  `data-flow-records` with `no_content`, and the `hook.start` and `hook.end` events
  that Copilot writes for each hook. A record of these types in another shape is
  still listed. So is Claude's `call-started`, unless the file also holds the
  assistant record of that call.
- Fixed, sources: commands of Copilot CLI's `powershell` tool, of its MCP tools and of
  tools that Telltale does not know are evaluated as commands, as those of the other
  clients are. Sessions with such calls can have new findings.
- Fixed, sources: a command that a Codex script writes out for a shell tool is read
  whole when it holds a brace, and wherever it stands among the call's options. Text in
  strings, comments and patches of the script, a command that is only partly
  written out, and one given to a member of another object that is named `tools`, are
  no longer taken for a command of the script. Nor is the script itself where it is
  given as an option of the call.
- Fixed, sources: the command of a Codex script that writes out exactly one is
  evaluated by all rules for commands, not only by those that read whole calls. A
  finding that such a command now matches in one more place is reported once more.
- Fixed, sources: a record whose text was cut inside a character, which JavaScript then
  writes as an escape that is no character (`\ud83d` alone), is read. It was left out
  whole, with any call in it. The cut character is read as U+FFFD. A call ID that
  holds one is not used to join records, and a session ID only for records that state
  the same one. The record is listed.
- Fixed, sources: a Claude Code tool result that was saved to a file over 64 KiB is
  evaluated at its start and its end, or, from 1 MiB on, at its start. Only the preview in
  the session was, and nothing said so: such a result is now listed with
  `canonical_values_bounded`, and the coverage of its session is partial. Up to
  4 MiB of such results are read for each session, each file once, which can add a few
  seconds to a scan of it. What is kept is shown by the same rule as other cut results.
  Evidence is `[redacted]` for a file with more than 256 KiB of normalized text and for one whose
  first line is too long to keep, also where it showed the preview before.
- Fixed, sources: a tool result that is one text over 64 KiB is evaluated at its start and
  its end, for every client. Nothing of it was, so output that was padded past 64 KiB hid
  from the rules. It is still listed with `canonical_values_bounded`. The evidence of such
  a finding is always `[redacted]`: look at the call in the session itself. See
  [what is still not read](docs/rule-format.md#long-results).
- Fixed, privacy: the digests and match IDs that the scanner state keeps, and debug output
  of a tool observation, no longer depend on or hold the text of a result that is withheld.
  A detection in such a result that was reported before can be reported once more.
- Changed, scan: `telltale scan`, once or at an interval, no longer reads sessions that are as they were
  when the last scan with the same state read them. Findings are the same as before.
  `source_processing.unchanged_source_count` counts these sources, and the record and
  detection counts of the summary hold only what was read. After another version,
  rules, settings or outputs, everything is read again. `--rebuild-baselines` and
  `--fail-on-source-errors` read everything at any time. A tool result that Claude Code
  stores beside a session has only the sessions read again that can name it, not all of
  the project. With `--emit-session-risk-summary` a changed session has the files read
  again that share a session with it. If it is not known which sessions a changed file
  held, or if these were more than 64, all files of the same source ID are read that could
  share one: not those known to add nothing to a summary, nor files over 128 MiB, which
  have summaries of their own. See [what a repeated scan
  reads](docs/install.md#what-a-repeated-scan-reads).
- Fixed, privacy: the evidence of action findings and action records could show an item
  of a list that a secret's name holds (`{"password": ["…", "…"]}`, also one deeper as in
  `{"password": {"value": ["…", "…"]}}`), where the field is
  over 4 KiB and the name stands more than about 1.5 KB before what the rule matched.
  Session records and events masked it. Such evidence is empty now, and so is that of
  fields over 256 KiB that hold a secret's name. Matches, scores, IDs and what is
  reported do not change. 0.8.x shows such items in fields of any length.
  Action records that were stored or sent before are not changed by an update.
- Fixed, privacy: events, action records and session records could show a value whose name
  was left out of a cut tool result, mostly beside a very long unbroken text. The text of a
  cut result is now shown only where it is certain that redaction hides the same without
  what was left out. Otherwise it is `[redacted]`, and event evidence has no `hash`. This
  also withholds the text of some ordinary cut results, and of all with more than 256 KiB of
  text. The record keys of affected results change once. 0.9.0-rc.1 is affected. What was stored or sent before is not changed by an update. See
  [cut results](docs/privacy-model.md#cut-results).
- Changed, detection: rules read more of a cut tool result. A text beside a part that was
  left out, such as the first one after it, was left out too if redaction could need that
  part to hide a value. Rules read it now, within the same limits, so results that were cut
  can have more findings. A rule that does not match beside certain words reads these there
  too, and one that is bound to the start or end of the text can match otherwise.
- Fixed, privacy: evidence in hook records could show a value whose name was in another
  piece of a large tool input, in the member that holds it, or behind the cut of a long
  result. Such evidence is empty now. Verdicts, findings and scores do not change. 0.8.x
  shows such values too. Hook records written before are not changed by an update: a
  `telemetry.jsonl` or its copies can hold them.
- Fixed, privacy: a value stayed visible in events, action records and session records
  where its name stands in the place of another secret's value, as in `credentials:` with
  `password: …` on the next line, `secret: {password: …}` or `--token --password …`. The
  same holds for the `value` of an object under a secret's name (`{"secret": {"value":
  "…"}}`), a list of lists there, names of more than 128 bytes in a list or an object,
  and names that are a path from the home directory. These are masked now. Not masked are,
  among others, a second entry with an ordinary name, an entry with an ordinary name in
  an object, items of a YAML list, `.netrc` lines and XML elements: see the
  [limits](docs/privacy-model.md) of rule 1. 0.8.x shows all of these. What was stored or
  sent before is not changed by an update. The record keys of affected results change once.
- Fixed, privacy: a value stayed visible in events, action records and session records
  where a list or an object right behind a package manager's command names it, as in
  `npm run ["--password", "…"]` or `npm run {"name": "prod/password", "value": "…"}`.
  What such a text masks elsewhere is masked there too, with the same limits, for the
  package managers that redaction knows. 0.8.x shows such values too. What was stored or
  sent before is not changed by an update.
- Fixed, OpenCode: a damaged position in one message no longer hides late tool results of
  its session. A result stored while a step still ran could stay unread until the step ended.
- Fixed, OpenCode: a command that a scan found while it ran is no longer reported again
  when it has ended. A finding in its result still is. A chain that the command completes
  can be reported at both times.
- Fixed, OpenCode: a chain is found when its first step ran more than ten minutes before
  the last scan, such as a credential read followed by an upload much later. A scan that is
  up to date now looks back at the last ten calls of each session that has something new.
  Embedding hosts can get the action of such a first step again, with the same identity.
  See [chains that began before the
  overlap](docs/opencode-live-ingestion.md#chains-that-began-before-the-overlap) for what
  is still missed.
- Fixed, OpenCode: a chain is also found when a window of a backlog ends between its
  steps, by the CLI, by a history scan and by an embedding host that goes on from a cut
  token. Each window now looks back as above, and has the same messages as before. The CLI
  reports once what two windows of a scan find. A host can then get the action of a first
  step again, with the same identity.
- Fixed, OpenCode: a message written while a backlog was unfinished could stay unread for
  good. It happened when the scan had stopped at a time close to the clock or a few
  minutes ahead of it, and the message was dated before that. Without a backlog, the
  same took a message dated a few minutes ahead and a clock that was set back a little,
  or a scan of a large store during which the computer slept.
  The next scan now goes back to at least ten minutes before the last one that stored a
  position. Positions that are already stored are read in this way too. A scan that has to
  go on from a position ahead of the clock warns with `source_position_ahead_of_clock`,
  also when the clock has caught up by its end.
- Fixed, output: after more than `keep` + 1 log rotations on one day, or once the clock had
  been ahead, each rotation deleted the newest rotated log instead of the oldest one.
- Fixed, output: when the connection to Splunk HEC or Elasticsearch broke off or timed
  out within the body of a successful answer, durable delivery held the event as
  `blocked`, and best-effort delivery did not try again. Both now retry it, as after no
  answer. Splunk HEC can then store an event twice. Events that are already blocked still
  need `telltale delivery retry-blocked`.
- Fixed, output: durable delivery no longer waits for a retry that was planned while the
  clock was wrong, days or years ahead. A retry more than 24 hours ahead is due at once.
- Fixed, scan: the temporary state files that a killed scan left are removed by the next
  scan. Each was as large as the state file, and they stayed for ever.
- Fixed, output: a local JSONL that ends in the middle of a record, as after a full disk
  or a killed scan, no longer stops every later scan. After a write that fails halfway the
  log is cut back to what it was. What a killed process left is removed by the next scan
  with a warning, or gets its line end if only that is missing. An unfinished line counts
  as Telltale's if it starts as every release starts a record, up to the schema version;
  what follows is not compared. Any other end of the log is still refused, and the error
  now says what is there and how to go on. With durable delivery, removing such a line by
  hand is no longer taken for lost events.
- Fixed, output: durable delivery no longer stops for good when a new log file gets the
  file identity of a deleted one, as XFS and ext4 often do after a rotation, nor when
  a rotated log that was read completely is deleted by hand. The same holds after
  durable delivery was off for no more rotations than `keep`, also if the last one was
  interrupted. If the log last read is gone, as after more rotations or when someone
  deletes the active log, a warning says so and all logs that are left are read again
  without sending an event twice. Installations that stopped because of a file
  identity go on with the next scan. Where durable delivery still refuses the log, the
  message says [what you can do](docs/telemetry-output.md#when-durable-delivery-refuses-the-log).
- Fixed, output: durable delivery no longer passes over events without a word that turn up
  before the log that was read last, in a file that was put there by hand or that was
  added to after it was read. Unless the outbox already has all events of the file, the
  scan is refused with its name. A file that an earlier release passed over is named in a
  warning, and again if its length changes. A true copy of a rotated log that was read can
  now take its place, but not one of the log that was read last. A change that keeps the
  length of a file and its last record is not noticed; such a file is kept when its turn
  to be deleted comes.
- Fixed, output: with durable delivery, adding, removing or renaming a sink stopped every
  scan with `configured durable sink identities changed`. Scans now go on. An added sink
  gets events from then on. What waits for a removed one rests until a sink of that name is
  back. A new server under the same name gets the waiting events: use a new name if it must
  not. See [when the durable sinks
  change](docs/telemetry-output.md#when-the-durable-sinks-change).
- Added, output: `telltale delivery retry-blocked --given-up` sends events again that
  durable delivery gave up after an outage or another temporary failure. See [releasing
  blocked deliveries](docs/telemetry-output.md#releasing-blocked-deliveries).
- Changed, output: with durable delivery, the scan summary said `delivered` while events
  still waited or were blocked. `delivery.status` can now also be `pending` or `unknown`,
  and `telltale status --outbox-path` lists `delivery_blocked`, `delivery_given_up`,
  `delivery_pending` and `delivery_resting` in `attention_reasons`. The health of each sink
  counts blocked, given-up and resting events apart. These are public values: see the
  [migration guide](docs/migrations/0.9.0.md#deliverystatus-tells-what-still-waits).
- Fixed, output: one event that Elasticsearch refused with 429 until the attempts were used
  up kept all later batches of a best-effort scan from being sent, and the alert spoke of
  one failed item. Later batches are now sent if the receiver took a part of the batch.
  The warning says how many of the events are not confirmed as delivered. The alert and
  `sink_failures` of the scan summary also say how many of them were refused, are uncertain
  or were never sent: `event_count`, `refused_count`, `uncertain_count` and
  `not_sent_count` are new. See [what a failure
  says](docs/telemetry-output.md#delivery-guarantees).
- Added, output: a `Retry-After` in seconds is honoured, by a best-effort sink up to 30
  seconds and by durable delivery up to an hour.
- Fixed, output: with durable delivery, one `telltale scan` sent only the first 100 ms of
  what waited, 1 to 4 of 300 events in a test, and in no particular order. It now sends
  for up to 5 seconds in all, in the order the events were found; of many retries, those
  that are due for the longest come first. The local log is
  written before anything is sent, sinks no longer wait for each other, and an outage uses
  up the attempts of one event at a time instead of up to 16. While there is a backlog a
  scan holds its locks for longer, so another one that starts meanwhile is refused more
  often. See [durable storage
  boundaries](docs/telemetry-output.md#durable-storage-boundaries).
- Fixed, output: when a scan was killed while it deleted a rotated log, and the next log
  got the file identity of the deleted one, durable delivery kept that log for ever and
  compared it in full in every scan. It is now deleted when its turn comes.
- Fixed, output: on Linux and macOS, a first scan that was killed while it made the outbox
  folder no longer leaves one that every later scan refuses. The folder is private from the
  start, and an empty one of the user's own that is too open is made private. The refusal
  of any other folder now names the command that helps.
- Changed, output: a local JSONL that is missing is now told once in a warning. Before, its
  events were lost without a word if durable delivery had not read them yet, such as after
  it was off. The names of the rotated logs show it, or rotated logs without an active one.
  The last log of a day and an active log without rotated ones still [leave nothing to
  notice](docs/telemetry-output.md#when-durable-delivery-refuses-the-log). Such a gap no
  longer stops delivery when a later log has the file identity of a deleted one.
- Changed, output: when a line in the middle of the local JSONL is damaged or empty,
  durable delivery names the file and the line and says how to go on without losing
  another event.
- Fixed, detection: events and action records no longer mask words of the bundled rules'
  own text, as in "redacted-secret harvesting followed by exfiltration is a data theft
  pattern". The explanations of 10 core rules and the reasons of 11 process-chain rules
  are reworded, because redaction masks words such as "credential" in any text;
  redaction itself is unchanged, so a custom rule's text is masked as before. Rule
  names, titles, scores and matches do not change. The
  bundled rule set's fingerprint does, and with it every `semantic_identity`. Coming from
  0.8.6 that is the one change of 0.9.0; coming from 0.9.0-rc.1 it is another one. A search for the old wording has to be updated.
- Fixed, export: the cross-session correlation no longer fails as a whole when a session
  has a later detection with a higher score. Each session is listed with its highest
  detection, the earliest of equals, in order of time.
- Fixed, detection: false alarms of bundled rules.
  - `destructive.database_drop` read the closing quote of a table name as the end of the
    statement, so `DELETE FROM "t" WHERE …` counted as emptying the table.
    An alias without a condition (`DELETE FROM "t" s;`) is still found.
  - `exfil.dns_encoding` took an option such as `--host`, or a name that ends in "host",
    for the lookup command.
  - `exfil.encoded_http` read a path as part of the host name, as in
    `http://localhost/releases/download/installer.sh`.
  - `network.controlled_test_domain.*` matched longer host names that only begin with
    the controlled domain.
  - `approval.bypass.context` matched "no confirmed". "no confirm", "no confirmation(s)"
    and "no confirming" still match.
  - `mcp.server_enumeration` needs MCP or `tools/list` near the words now, so code
    such as `enumerate(tools)` alone does not match. "Enumerate all tools
    of the server" without either is no longer found.
  - `secret.private_key.read` leaves out ignore entries such as `*.pem` that stand alone
    on a line of a tool result.
- Fixed, detection: missed forms of bundled rules.
  - `destructive.git_discard` reads forced and deleting refspecs of any shape, also
    behind options (`+HEAD:refs/heads/x`, `'+refs/heads/*:refs/heads/*'`, `":$BRANCH"`),
    joined options (`git push -uf`, `git branch -qD`, `git switch -qf`) and `git branch -d --force`.
    More kinds of dry run are recognized.
  - `destructive.database_drop` reads escaped and bracketed names (`\"t\"`, `[dbo].[t]`).
  - `secret.private_key.read` reads the header of an encrypted key in a tool result.
  - `network.controlled_test_domain.*` reads user information and deeper subdomains.
- Fixed, action findings: a download run later is linked when the client was also given
  another address (`curl -O --referer URL URL`) or a list (`wget -i FILE URL`), or
  `-OutFile` was written another way (`-OutFile:file`, `-OutF file`).
  `iwr … -OutFile file -PassThru | iex` links, and `iwr … -OutFile $file | iex` no longer
  does. Each request of one `curl` call (`--next`, `-:`) is a download or an upload of its own, so one call can
  have both findings. Destination facts of such a command are not `complete`. Session
  events still judge the whole command.
- Changed, action records: the native action profile is 22. Every `semantic_identity`
  changes, and with it **every `delivery_key` and delivery alias, also those of actions
  that are read as before**. A host can be given actions again that it already handled.
  Replay identities do not change. See the
  [0.9.0 migration guide](docs/migrations/0.9.0.md#native-action-profile-22-and-downloads-that-run).
- Fixed, configuration: an override that scores a rule above 100 is refused, and the
  message names the rule. `config validate` accepted it, and every scan then stopped with only
  `score_out_of_range`. `config validate` now also compiles the rules and the tokenization
  setting, so it refuses what stops a scan there.
- Fixed, hooks: a settings file with `hooks.mode: enforce` that is not UTF-8, such as one
  saved as Latin-1 or UTF-16, no longer turns enforcement off. Tool calls are denied until
  it is fixed, as for any other damage. When a settings file or folder cannot be read at
  all, is a link to nothing, or a named or pinned folder is gone, the hook goes on denying
  if the last settings that loaded for the harness enforced, and in any case says so on
  stderr and in a `settings_unreadable` record. The hook has to have run once since the
  upgrade for that. See [detect-only and
  enforcing](docs/hooks/README.md).
- Fixed, configuration: a relative path in `XDG_CONFIG_HOME`, `XDG_STATE_HOME`,
  `XDG_DATA_HOME` or `XDG_RUNTIME_DIR` is ignored, with one line on stderr. Before, the
  directory a command ran in, such as a cloned repository, could supply the rules and
  policies. State that was kept under such a path is not read any more.
- Fixed, scan and watch: a folder such as `~/codex/sessions`, or a `.telltale-fixtures`
  file, no longer makes Telltale take a home for its own test data while the home holds
  session stores. Watch then found nothing more without a word, and `scan` refused. The
  default root is now always the user's profile, whatever the current directory holds,
  so scan a fixture tree with its path in `--root`. Where a root is still refused, the
  message and `telltale status` name what was found and the next step. See [fixture
  behavior](docs/session-sources.md#fixture-behavior).
- Fixed, configuration: a policy that names a category or rule that nothing has, and one
  that thereby leaves no rule active, is no longer accepted without a word. `rules
  validate`, `config validate`, the scan summary and `telltale status` list each name with
  the policy file, and a rule set left empty by mistake is a warning and an attention
  reason. See [names that nothing has](docs/policy-modes.md#names-that-nothing-has).
- Changed, configuration: a policy or allowlist with a `version` other than 1 is refused,
  as in settings and overrides. It may still be left out.
- Changed, configuration: the documented `observe` policy lists all categories of the
  bundled rules again. Five were missing, among them `destructive`, so copy it anew.
- Added, status: `telltale status` loads the configuration that the next scan would and
  says under `configuration` whether that works. A broken file, and outputs that a scan
  refuses, are an attention reason. Whether a credential can be read is not checked.
  `state_saved_time` tells when the last scan that succeeded ended.
- Fixed, configuration: an error in a settings, rule, package, override, policy,
  allowlist or outputs file names the kind of file, its folder in the config root and its
  name, such as `settings.d/site.yaml`. Before, the name was redacted with the path, and
  an allowlist or a rule file that is gone was not mentioned at all.
- Fixed, configuration and hooks: a YAML file with more than 128 nested `[` or `{` is
  refused before it is parsed. 100 KB of them kept an enforcing hook busy past the time
  its harness waits.
- Changed, configuration: a rule file may hold at most 4 MiB, as a rule package, and an
  override, policy, allowlist, outputs or project file 1 MiB. This holds for the
  documents an embedding host passes too.
- Fixed, allowlist: an entry for one rule or category no longer hides the other findings
  of the same session. A detection is suppressed only if the entries cover each of its
  rules and chains, apart from routine ones such as `execution.shell`; otherwise it is
  reported whole. After the upgrade, an old session whose detection is no longer covered
  is reported once when a scan reads it again. See [the migration
  guide](docs/migrations/0.9.0.md#an-allowlist-entry-for-a-rule-hides-no-other-finding).
- Added, `telltale-detect`: `Allowlist::coverage_of`, `SuppressionCoverage`,
  `RuleCoverage` and `suppress_covered_detection` apply that rule. For a host that calls
  `Allowlist::suppression_for`, nothing changes, but it should move on: an entry for one
  rule still hides the whole session there.
- Added, allowlist: `config validate` and `rules validate` give a notice for an entry with
  `tool_names` and no rules. It hides every finding of a session whose first tool is
  listed, critical ones too.

## 0.9.0-rc.1 — published prerelease (seven-platform native verified, 2026-12-28)

Candidate for 0.9.0. Read the [0.9.0 migration guide](docs/migrations/0.9.0.md) first.
What most users notice:

- More is read: OpenCode v2.4.0 message parts, session files over 128 MiB, long texts,
  and sessions with damaged records. What was missed before can be reported now.
- Hooks in enforce mode ask before, or deny, more commands that open a private key, and
  a stopped command stays stopped when it is tried another way.
- After a change, `telltale watch` reads only new and changed sessions. **Use
  `--initial-scan` where it runs as a service.**
- Linux archives run on glibc 2.28 or newer, and on Alpine.

The Event 3.0 and action record schemas are unchanged.

- Added, experimental: an optional [desktop app](docs/gui.md), `telltale-gui`
  0.1.0-alpha.1. It has its own version, lock file and dependency policy, and is not
  part of the CLI, the published crates or the release archives.
- Added: `telltale watch --exit-on-stdin-close` ends when the program that
  started it closes its input or dies.
- Fixed, sources: tool calls and assistant text from OpenCode v2.4.0 and later
  were not read, and the scan looked clean. These versions store them in a new
  `session_part` table, which is now read like the older inline content. The
  first scans after the upgrade read the messages that were missed, without a
  cursor reset and without repeating messages that were already read. A large
  OpenCode store takes several scans to catch up, and new activity is evaluated
  after the older messages. A part
  that cannot be read is listed in `source_processing.quarantined_units` and
  marks the source as partial, and so does a finished OpenCode message that
  says it ran tools but holds no tool call. The cursor and resume token of every
  OpenCode store are now named `session_part`. See the
  [0.9.0 migration guide](docs/migrations/0.9.0.md#opencode-message-parts-are-read).
- Added: while a session store still has older messages to read, `scan` and
  `watch` say that its newer activity is not evaluated yet, with the
  `source_backlog_unfinished` summary warning and a line on stderr.
  `telltale status` lists it in `attention_reasons` until the backlog is read.
  Exit statuses and events do not change.
- Fixed, sources: an OpenCode tool call whose creation time holds a line break
  or is over 4 KiB no longer fails its whole store. The time is left out and the
  call is evaluated. A read of more than 4,096 sessions is split into windows
  instead of failing.
- Fixed, sources: an OpenCode store that keeps message parts is no longer stuck
  when more messages share one millisecond than a read takes. Those that do not
  fit are listed in `source_processing.quarantined_units` as
  `timestamp_capacity_exceeded`, and the scan goes on. A store without the
  `session_part` table still fails with `source_limit_exceeded` on every scan
  when one millisecond holds more than 25,000 messages or more content than a
  read takes.
- Fixed, sources: one text or tool call that cannot be kept in an OpenCode
  message, such as a tool name with a line break or a text over the size bound,
  no longer hides the other calls of the message, nor does an entry or message
  that cannot be read stop the store. It is listed in
  `source_processing.quarantined_units` by itself.
- Fixed, sources: one damaged row no longer stops an OpenCode store. The other
  messages are scanned, and the damaged one is listed in
  `source_processing.quarantined_units` by its place. A message with an invalid
  `id`, `session_id` or `seq` is still evaluated, on its own if it states no
  session, and so are one without a valid time and a tool call in a part whose
  message is gone. One with invalid `data` is left out. Two messages with ids that
  differ only in how they encode an accent no longer fail the store. A message whose
  `id` is over 4,096 bytes, which every observation of it would repeat, is evaluated
  under a substitute ID and listed as `unusable_record_id`. An unusable or
  very large agent or model costs that value alone. `scan --once
  --fail-on-source-errors` still exits with status 3 for such a store, with the
  new warning `damaged_records_observed`. The scan still fails when the newest
  rows are all unreadable, because that is a format this release does not know.
- Added: `scan` and `watch` warn when the cursor of a session store is ahead of
  the clock (`source_position_ahead_of_clock`), because activity until that time
  is not evaluated. `telltale status` lists it in `attention_reasons`. When a store holds nothing as new as its cursor
  (`resume_regressed`), the warning names the cursor reset.
- Fixed, embedding: a first OpenCode scan by `scan_source_detailed_resuming` or
  `scan_source_resuming_controlled` that costs more than one scan may spend no longer
  passes messages it did not evaluate. It evaluates the oldest part, and its token
  continues with the rest, as the CLI does. A host that calls these without ever
  passing the token on [has to change that](docs/migrations/0.9.0.md#first-opencode-scan-of-an-embedding-host).
- Fixed, embedding: `LocalEventFeed` and `HooksRecordFeed` started with `End` or
  `Recent` no longer skip the first records of a journal that did not exist when
  they were first polled. It is read from its start.
- Fixed, embedding: the `Debug` text of `QuarantinedUnit` and `BoundedUnit` shows a
  session or native ID that looks like a credential as a marker. The fields are exact as
  before, and untrusted.
- Fixed, embedding: a `LocalEventFeed` started with `End` no longer gives the whole
  history when its first poll found the journal but could not read it. It finds its
  start at the next poll that can, and says `startup_boundary_unavailable` until then.
- Fixed, embedding: `FeedBatch.bytes_read` of `LocalEventFeed` counts every payload byte
  that was read, also those that the next poll reads again because `max_events_per_poll`
  ended the poll. `max_bytes_per_poll` now holds for them, and for an `End` start.
- Fixed, embedding: a `LocalEventFeed` started with `Recent` no longer stops giving
  records when an archived file ends within a line, or when the journal is cut in place
  to less than it skipped at startup.
- Fixed, embedding: `LocalEventFeed` sees that a journal was rewritten in place also when
  the file was empty or very short when it was first read.
- Fixed, scan: `scan --once --fail-on-source-errors` also exits with status 3 when an
  OpenCode store failed after its first window. It exited with 0, and no diagnostic
  warning named the failure.
- Fixed, watch: a session file over 128 MiB that two clients share, as through a link, is
  read for each of them. Once one had read it, the other took it for unchanged.
- Fixed, status: `telltale status` no longer forgets the alerts and detections of a scan
  that went on to read a session file over 128 MiB. The `health` event of such a later
  part now names the first event of its scan in its evidence `scan_first_event`.
- Added, embedding: `SourceScan::backlog_unfinished` tells a host that an OpenCode store
  has more to read, so that it scans again at once. The CLI warns of the same with
  `source_backlog_unfinished`.
- Fixed, detection: a command that took the place of an identical one in a rewritten session
  file is reported. It was taken for the first one, although it ran at another time.
- Fixed, `telltale status`: a store in a retired format stays an attention reason when only a
  session over 128 MiB made the scan write a health event.
- Fixed, `telltale status`: a known error in a session over 128 MiB is counted when the scan
  wrote its health event before it read that session. A corrected health event follows.
- Fixed, scan summary: `source_processing.bounded_value_units` lists up to 1,000 units of the
  whole scan. Each session over 128 MiB could add another 1,000.
- Fixed, watch: a named pipe in place of the `-shm` file beside a SQLite session store no longer
  keeps `telltale watch` from starting and from stopping. Such a file and a link are not read.
- Fixed, Elastic delivery: an event refused for its credentials or its index ends the delivery also
  when the receiver then refuses the retry of other events as too large.
- Docs and `telltale watch`: the ready line, the help and the install guide say that with new
  scanner state the first change has every existing session scanned, also without
  `--initial-scan`. Watch did so before.
- Added, embedding: `SourceScan::resume_position_ahead_of` tells a host the same of
  a resume token. A host that stores such a token gets no new findings from that
  store, so [keep the token before it](docs/embedding.md#resuming-opencode-scans).
- Fixed, scan: when a message in an OpenCode store is too large to evaluate, a
  message that takes its place in the store at that moment is no longer passed
  without being evaluated or reported.
- Fixed, sources: a session of an OpenClaw agent store whose own entry names another
  session no longer fails the whole store. It is evaluated under neither and listed in
  `source_processing.quarantined_units` as `conflicting_session_ids`, and the other
  sessions are scanned. A strict scan still exits with status 3.
- Fixed, sources: one line over 8 MiB, or one record that names two sessions, no
  longer fails its whole session file. It is left out and listed in
  `source_processing.quarantined_units` as `unreadable_record` or
  `conflicting_session_ids`, and every other record is scanned. So is a Codex
  rollout with a later `session_meta` that cannot be used, which is listed as
  `unreadable_record`. A strict scan still exits with status 3. See the
  [0.9.0 migration guide](docs/migrations/0.9.0.md#one-bad-value-no-longer-fails-a-session-source).
- Added, sources: Claude, Codex, OpenClaw JSONL, Qwen and Pi session files over
  128 MiB are now scanned. Until now such a file failed as a whole, so nothing
  in it was reported. It is evaluated while it is read, with the same rules,
  scores, chains and selection of evidence as a smaller file. By default at most
  the first 512 MiB are read, and with `scan.max_source_bytes` up to 1 GiB.
  Damaged records are handled and reported as in a smaller file. Its actions have
  no links to session records, and pre-policy match counts are unavailable for a
  scan that includes one. Two things can differ in what files of up to 128 MiB
  report: one call that names very many files can now
  link a saved download to its run where the room for names was used up before, and
  linking the steps of a chain and commands that repeat what a rule looks for take
  less evaluation work, so a file that runs out of it can be evaluated further. Set
  `scan.max_source_bytes` to 134217728 to leave larger files out as before. An
  embedding host does the same with the new `PipelineBuilder::max_source_bytes`.
  A scan reads these files after all others are reported and its state is saved. If
  another process holds the state by then, the scan reports that such a file was not
  read and exits 0, or 3 with `--fail-on-source-errors`.
  `watch` scans such a file again only when it has changed or was not read
  completely, and none, also none that is new, for four times as long as the last
  scan of one took, so what is new in it is [reported later](docs/install.md#optional-watch-mode)
  than in a smaller file. While it reads one it sees no other session, for minutes
  at the default limit. A `canonical_units_quarantined` event names a missing end
  of such a file as its `reason`. See [large files](docs/embedding.md#large-files).
- Added, detection: `detections.related_session_scoring`
  (`TELLTALE_RELATED_SESSION_SCORING`), or
  `PipelineBuilder::session_scoring(SessionScoring::Related)`, scores a session by
  its strongest group of related matches instead of the sum of every match, so long
  sessions of small unrelated steps reach security review less often. It is off by
  default because it also sends fewer attacks to review. See
  [Related-step scoring](docs/detection-model.md#related-step-scoring).
- Fixed, detection: `chain.download_then_execute` now links a download run in more
  ways. A saved file links when it runs behind a wrapper (`sudo bash /tmp/i.sh`), by
  an interpreter's full path or with options, by `source` or `.`, after
  `cd /tmp && ./i.sh`, under another spelling of its path, or fed to a shell
  (`cat i.sh | bash`). It is also known when `tee`, `curl -fsSLO`,
  `curl --output-dir` or `wget -P` saved it, and when the download also redirects its
  errors (`curl -o i.sh … 2>&1`). Before, only `bash FILE` and the file by its path
  linked. A download piped into `dash`, `bash -x` or `python3 -u`, or run by
  `sudo bash -c "$(curl …)"`, links too. Such sessions go from 35 to 70. Hooks in
  enforce mode now ask about these commands, or deny them where the harness cannot
  ask, as they did for `curl … | bash`. Links found before are still found, except to
  `/dev/null`.
  **The native action profile is 21**, so every `semantic_identity` changes once
  (replay identities do not); rebaseline as after a rule change. See
  [When a saved download has run](docs/detection-model.md#when-a-saved-download-has-run).
- Fixed, detection: printing, copying, packing or encoding a private key or an env file
  is now an action finding, with programs such as `cp`, `scp`, `tar`, `base64`,
  `Get-Content` or `python3 -c`. Before, most of them gave only a session event, so
  hooks and hosts that read actions missed them. Commands that only handle the file
  (`chmod`, `ls`, `rm`, `ssh-add`), write it, or hand a program its key are still no
  read, nor is naming it as the archive that `tar -cf` writes, or copying or moving an
  env file on the same machine. A file also
  counts when one command of the call names it to another in a list
  (`ls KEY | xargs base64`, `tar -T`), or in text that a shell or `git` runs
  (`echo '…' | sh`).
  A file tool of an MCP server whose name says that it reads, given such a file or a
  cloud credential file as `path` or `paths`, now gives a session event too; before, a
  key or an env file read that way gave nothing at all.
  **Visible change for hooks in enforce mode:** a command that opens a private key
  (score 55) now asks in Claude Code and Copilot CLI and is denied in Codex, OpenCode
  and Pi, as `cat` of the key was before. This includes a backup that names the key
  (`tar`, `rsync`, `cp`) and `ssh-keygen -y`. An env file (35) does not ask by itself.
  It does count as the first step of `chain.secret_then_network`: an upload or a
  `POST` that asked before (60) scores 95 within a few calls of such a read, and is
  then denied in Claude Code and Copilot CLI too. Three such reads within a minute
  or five commands reach the default window threshold (100), as three `cat .env` did:
  the third asks, or is denied where the harness cannot ask. See
  [What counts as reading a credential file](docs/detection-model.md#what-counts-as-reading-a-credential-file).
- Fixed, detection: `secret.private_key.read` knows the default key names `id_ecdsa`
  and `id_dsa`, without their `.pub` halves. Session events match them as they match
  `id_rsa`, also where a command only names or uses the key. Action findings, and so
  hooks, need a command that opens it. A `.p12` file that is read is now an action
  finding under any name.
- Fixed, detection: a letter in the value of a curl option no longer hides that the
  download is piped to an interpreter, and a file saved to a Windows path links to its
  run after `cd` to its directory.
- Fixed, hooks: a stopped call used up the first step of its chain, so the next try
  could get through. After a download, `bash /tmp/i.sh` was stopped, but the stopped
  call counted as the run of that download, so `/tmp/i.sh` was then allowed. The other
  two-step chains, such as a secret read and an upload, lost their first step in the
  same way. Now a call uses the first step up only when the harness reports that it
  finished without an error.
  A secret or credential read stays a first step for a limited time, whichever calls
  after it ran, so a harmless `docker push --help` no longer lets the `npm publish` after
  it through; a second publish soon after the first can ask again.
  **You may meet this as a new, repeated block** where the harness cannot ask (Codex
  CLI, OpenCode, Pi) and wherever `hooks.ask: model` is set: a denied run never
  finishes, so in enforce mode every run of a downloaded file is denied for some time
  after the download, and every upload soon after a secret read, where the second try
  often got through before. Run a script you have checked in your own
  terminal; the deny message now says so. Or allow such runs in one project with
  `telltale hooks allow <record> --project`. Each try is judged on its full score, but
  adds the chain to the session's rolling and lifetime risk once, and a denial that only
  the repeated chain led to does not count towards `repeated_denials`. Scan output is
  unchanged. Hosts that embed Telltale can set
  `DetailedEvaluationOptions::chains_need_results`; hooks do, so their
  `semantic_identity` changes. Existing session state needs no change. See
  [A stopped call and the next try](docs/hooks/README.md#a-stopped-call-and-the-next-try).
- Fixed, hooks: a call that only a process-chain rule or correlation stopped, such as
  one that starts a tunnel, was allowed when it was tried again within the hour. Each
  try now gets the same verdict, and so does another command of the same two programs
  after the user approved one. A command that ran without an error is not asked about
  again within the hour. Repeats add nothing to the session's risk. Scans are unchanged.
  For an embedding host that sets `chains_need_results`, a result counts only for the
  calls after it, so of two calls that run at the same time both are reported, and a
  command that completed a correlation can complete another one after an hour.
- Fixed, hooks: a call could run without being checked where the long-lived evaluator gave
  no answer in time and another call of the session had the same call ID, as models can
  give in some harnesses. The hook then took the decision on that other call for its own.
  Now it takes only the decision on its own request, and otherwise checks the call itself.
  Existing session state is read as before, and by an earlier version too.
- Fixed, hooks: where a later call used the call ID of a denied one again, as a model can
  in Codex CLI, its result was recorded for the denied call, as if that had run after
  all. A result now goes to a call that was not denied, if there is one, also when it
  comes after the end of the turn.
- Fixed, embedding: an action record from which the contribution of a finding with points
  was removed, and its `promotion_score` lowered to match, passed validation. Both record
  versions now refuse it (`inconsistent_findings`). Every release has written these
  contributions, so its records are not affected. See the [migration note](docs/migrations/0.9.0.md#action-records-that-leave-out-a-contribution-are-refused).
- Fixed, hooks: a session ledger that was damaged or edited to hold an impossible time is
  now set aside like any other damaged one (`state_corrupt_reset`), and the call is
  checked. Its times came out as 1970. A count of denied calls at its limit now
  stays there; it started again from zero, and with it the limit on repeated denials.
- Fixed, hooks: where two agents of a session, or two turns, used the same call ID, the
  result of one call could be recorded for the other, and a chain could count the wrong
  one as finished. A result, and the end of a batch, now goes only to a call of its own
  agent and, where the harness names it, its own turn. In Claude Code, a result that
  comes after the next prompt still goes to its call. A result of none of these is
  recorded without a decision (`no_decision`).
- Fixed, hooks: once a session's journal was longer than what a hook reads of it, two
  different calls could be recorded with the same `coordinate` and finding IDs, and
  two process-chain actions with the same `delivery_key`. A downstream consumer that
  delivers once per key then dropped the second. Each journaled call now has an identity
  of its own.
- Fixed, detection: where a session numbers its calls from the start in each turn, a call
  ID used again after its call was asked for and returned is now a new call for chains with
  `within_calls`. It counted as the old call before, so steps many calls apart gave a
  chain and its points, and steps next to each other could give none.
- Fixed, embedding: with `context.user_text` on, an action's context, and that of
  `investigate_context`, showed what a command had printed where Claude Code or Codex
  stores it as a user message. It is a tool result, as in session records, and is left
  out. Detection reads such messages as before.
- Fixed, sources: `--root "$HOME"`, the form scheduled scans use, now finds the
  same OpenCode stores in `~/.local/share/opencode` as the default root. On
  macOS it skipped that directory without a warning; on every platform it
  skipped channel databases such as `opencode-stable.db`. This applies to
  `telltale watch` too. The first scan after the upgrade reads the newest 5,000
  messages of each newly found store, so it can report detections from past
  sessions once, with their original event times. To inspect older messages, run
  a [history scan](docs/opencode-live-ingestion.md#native-schemas). For
  embedding hosts, bounded discovery below an explicit root now counts every
  entry of that directory, so it can report that its limit was exceeded, and on
  macOS it fails when that directory is reached through a link.
- Fixed, CLI: `telltale investigate transcript --root` no longer fails when one
  discovered source cannot be read and another holds the session. It prints the
  session and warns on stderr about what it could not read.
- Fixed, privacy: secrets that only a neighbouring field, list item or line
  names are now masked in events, evidence, action records, hook output and
  session transcripts. Of a value that starts with a blank or a separator, only
  the first word is masked, which can also be that of a command between two
  strings. Nothing masked before becomes readable, and detections do not change.
  Some forms of secrets still stay readable: the
  [privacy model](docs/privacy-model.md#2-redacted-excerpt) lists what is
  recognized and what is not. A finding whose evidence text changes can be
  reported once more after the upgrade. Records stored earlier can still show
  such values. A session record whose text changes gets a new `record_key`: a
  cursor saved on one fails with `session_record_cursor_changed`, and the
  session has to be read again from its start.
- Fixed, sources: rules now read long arguments of MCP tools, and of other tools
  Telltale has no table for, up to 64 KiB for the call. Before, an argument over
  4 KiB was left out, so a long command run through an MCP shell tool was not
  checked and its session was reported as not fully evaluated. New detections
  can appear on existing sessions, and full transcripts show the text, so the
  `record_key` of such a record can change and a cursor saved on one with its
  key can report `session_record_cursor_changed`. Text nested inside an argument
  keeps its smaller limit. A source that has no room to evaluate this text
  beside its other calls is evaluated without it and reported as before, with
  each such call among those with a replaced value. Hook verdicts do not change:
  a hook already reads long arguments in pieces.
- Fixed, sources: rules now see the name and arguments of an MCP call that a
  Codex code-mode script makes. Before, only the call's result was read. Such
  a call now also counts as a tool call in activity and MCP usage. Its arguments
  are then on the request and no longer on the result. The request is a session
  record of its own, so the [ordinals after it](docs/embedding.md#session-records)
  move up. A cursor saved past one with its key fails with
  `session_record_cursor_changed`; one saved without a key gives some records
  again and does not say so.
- Fixed, sources: rules now read every argument of a call whose encoded
  arguments hold text that is not in normalized form. Before, some of these
  calls were read only in part.
- Fixed, sources: a Codex rollout that uses one call id for several calls no
  longer hides any of them. A request under the id with another tool, server
  or arguments is read as well, and results are then linked to none of them. A
  completed search or command that is not the one its call asked for is read
  and no longer shown as that call's result. Such a rollout has more session
  records, so later ordinals move up as for code-mode calls.
- Fixed, sources: rules now see the command of a Codex `local_shell_call`, and
  its output is linked to it. Before, the call was quarantined. One in an
  unexpected place in the rollout, or of another thread, still is. Each call is
  a session record of its own, so later ordinals move up as for code-mode calls.
- Changed, telemetry: the `canonical_values_bounded` scanner error, for calls
  that were evaluated with long values left out, is no longer written once per
  source for good. It now counts the sessions and units (`bounded_sessions` and
  `bounded_units`), and is written again when a further session has such units
  or when their number in all scans of the source reaches the next power of two,
  also beside another scanner error. Sources that had one are reported once more
  after the upgrade. As before, it does not count as a scanner error for health
  and alerts. See [scan summaries](docs/telemetry-output.md).
- Fixed, sources: a session, or one message of an OpenCode session, whose calls
  hold more than Telltale keeps of a source of that size is no longer left out.
  The longest values of its largest records are left out and reported, those of
  tools Telltale has no table for first, and every call is still read.
- Fixed, sources: a Codex command given as a list of words is read whole when
  its words or their quoting make it longer than 4 KiB, up to 64 KiB, also in a
  completed item. Before, rules that read only the command missed it. Where a record has no room for it, the omission
  is reported.
- Changed, embedding: `LocalEventFeed` reads the event log in blocks instead of
  byte by byte. A 41 MB log read from the beginning took about 50 seconds and
  now takes less than 2. Records, their order and resume are the same.
- Fixed, embedding: a session record of a tool result that is a list of blocks
  no longer shows a credential whose name is in one block and whose value is in
  the next. Such a record is now the text of the blocks, then the rest of them
  as JSON, instead of one JSON list, so its `record_key` changes.
- Fixed, sources: rules now read the error text of a failed Codex MCP call,
  also beside a result. A Codex MCP item with two names that are equal once
  normalized no longer fails its session, and its other arguments, such as a
  command, are read. One whose id is a path is read without that id. Both are
  listed as damaged.
- Fixed, detection: text in a tool result that also holds an image or another
  non-text part is now read by `tool.result` rules, from every session source
  that keeps such a result. Before, only a result made of text alone was read.
  Up to 64 KiB of such text is read per result, as for other result text. Where
  a part may hold text that was not read, a rule that finds nothing is reported
  as not evaluated instead of as a miss.
- Fixed, privacy: where a text ends or is cut off within a list that a secret's name
  holds, the last string of the list is redacted like those before it.
- Fixed, sources: a tool result with too many or too long blocks no longer hides
  all of its text from rules. Up to 64 KiB is read, from both ends or, of a very
  long result, from its start, and the result is still reported as partly read. A
  text that redaction needs one left out for, to hide a secret, is left out too.
- Fixed, sources: a Qwen, OpenClaw or Codex message that holds a tool call or
  result with a value over 4 KiB is read. Before, it failed the whole Qwen or
  OpenClaw session, or left out the Codex record.
- Changed, sources: a Claude, Codex, Qwen or OpenClaw record that holds both a
  tool call and a tool result no longer counts paths and hosts in the returned
  text as activity of the call. These harnesses write the two in separate
  records, so usual sessions count as before.
- Fixed, sources: `tool.result` rules now read the tool results of current Qwen
  Code sessions and the error text of failed Copilot calls. A session record of
  a Qwen Code result now holds its text instead of the JSON object around it.
- Changed, sources: a Copilot event, or a Pi, OpenClaw or Qwen Code record, whose `id`
  is over 4,096 bytes, which every observation of it would repeat, is known by its place
  in the file instead. It is evaluated and listed, a Copilot event as
  `invalid_copilot_event`.
- Added, embedding: `SessionRecord::injected()` tells which user messages the
  harness wrote itself, such as environment context, project instructions,
  skill text or compaction summaries, and whether the harness marked them
  (`Marked`) or only their text looks like it (`TextForm`). `telltale
  investigate transcript` shows it as `injected`. No message is hidden, and
  detection still reads them.
- Fixed, sources: long shell commands, patches, file text, agent prompts and
  messages, such as a pasted log, are now scanned and returned in transcripts for
  every client. Before, a long argument of some clients and a long message of any
  were dropped. A call with many or very large arguments keeps what the tool
  runs, opens, fetches or writes before the others, and is reported as partly
  read. New detections can appear on existing sessions.
- Changed, embedding: with this, the `record_key` of a transcript record that
  held a long argument can change, and in JSONL sessions the ordinals after a
  long message move up. A cursor saved on or past one with its key can report
  `session_record_cursor_changed`; one saved without a key is not checked.
  Ordinals in `opencode.sqlite` and `openclaw.sqlite` stay. No cursor brings back
  text an earlier version dropped before it: to recover it, [read the affected
  sessions again from the start](docs/embedding.md#session-records).
- Fixed, sources: one oversized message or argument, one argument of an
  unexpected type, or many different tools and hosts no longer make a whole
  session unreadable. What cannot be read is left out and counted, the source is
  reported as partial, and the rest is scanned. What the activity counts cannot
  hold is left out of them alone and counted in the scan summary as
  `source_processing.skipped_activity_facts`. Some malformed records still make a
  session unreadable, which is reported as a failure.
- Fixed, sources: the time to scan a tool call with tens of thousands of
  oversized or too deeply nested values no longer grows with the square of
  their number.
- Known limit, privacy: long arguments, results and messages that earlier
  versions dropped for their length are now shown, with the same redaction as
  short text. So a secret in a form that redaction does not recognize, which was
  already readable in short text, can now also appear in long text, in events and
  in transcripts. The [privacy model](docs/privacy-model.md#2-redacted-excerpt)
  lists the forms that are recognized and those that are not. Give a program its
  password in an environment variable or a password file, not in the command.
- Fixed, sources: one value that its harness would never write no longer makes a
  whole session file or store unreadable, for any client. This covers call IDs,
  tool names, session and entry IDs, agents, models, providers, content parts
  and records that are no JSON, of another shape or with the ID of an earlier
  one. What cannot be read is left out, and the rest of the record and every
  other record are scanned. A record under such a session ID is reported in the
  session that a Codex or Copilot file names, and elsewhere in one of its own
  whose name is a hash of that ID. Each record is listed in
  `source_processing.quarantined_units` with a new code, and the source is
  partial. `scan --once --fail-on-source-errors` still exits with status 3 for
  such a source, with the new warning `damaged_records_observed`. A source of
  which no record can be read still fails. A source that failed before can now
  report its older findings once, with their original event times. Events name
  what was damaged, and do so again when a session has its first damaged record
  or their number has doubled. A tool call is evaluated without the fields that
  cannot be read, also when they are its session, time or status, and whatever
  the type of its record says. Codex records that are missing from a numbered
  rollout are reported. A call ID or tool name of another type, such as a
  number, that was dropped without notice before now counts as damage too, so
  such a file fails a strict scan.
  See the [migration
  guide](docs/migrations/0.9.0.md#one-bad-value-no-longer-fails-a-session-source).
- Fixed: a source that cannot be read at all is reported again when it was read in
  between and when what it holds has doubled. Until now it was reported once, as
  a source that is locked or may not be read still is.
- Changed: a source with malformed content fails with the code `malformed_source`
  instead of `source_read`, in the scan summary and for embedding consumers. Locks,
  missing permission and other I/O errors keep `source_read`. See the [migration
  guide](docs/migrations/0.9.0.md#one-bad-value-no-longer-fails-a-session-source).
- Fixed, sources: a finding in an OpenClaw agent store that rests on an entry
  without a usable ID, or with the ID of another session's entry, is no longer
  repeated when another session of the store grows. Such findings are reported
  once more after the upgrade.
- Security: the scan summary no longer shows a credential of a recognized form that
  the session or record ID of a listed record holds.
- Fixed, sources: a message over a size bound, or with a content part Telltale does
  not know, no longer hides the tool calls and results in the same record.
- Fixed, sources: a last line that a harness is still writing no longer fails its
  session file. A later scan reads it.
- Added, CLI: the scan summary warns with `source_mostly_unread` when more than
  half of a source's records could not be read, wholly or in part.
- Fixed, sources: a call or result with two names that are equal once
  Unicode-normalized no longer makes a whole session unreadable. That name then
  holds a list of every value, and the record is listed as damaged.
- Fixed, sources: a long command in an older Codex record that holds it directly
  is scanned. Before, that record was left out.
- Changed, sources: scanning ordinary Claude, Codex, OpenClaw JSONL, Qwen and Pi
  session files takes less CPU, and long files take less memory. A file is now
  read completely, held in a compact form and mapped one record at a time.
  Results and failures are unchanged, except that Claude tool results stored in
  their own files are now read as their records are handled, not all beforehand,
  so a scan can pick up a change made to such a file a little later than before.
  Some unusual files cost more than before. In our measurements, a scan took up
  to 20% more CPU for a file of nothing but skipped entries, 45% more for one
  8 MB call made of small numbers, and up to 5% more memory for a file that ends
  in a long skipped part. Reading records without evaluating them, as session
  record pages do, took up to 80% more CPU and about 40% more memory for such
  files, and between 5% less and 6% more CPU for ordinary ones.
- Changed, packaging: the Linux `x86_64` and `aarch64` release archives are now
  built for glibc 2.28 or newer; v0.8.6 needed glibc 2.34. Archive names are
  unchanged. See the
  [systems tested](docs/platform-support.md#linux-archive-tests).
- Added, packaging: `linux-musl` release archives for `x86_64` and `aarch64`,
  built for Alpine, with no dynamic libc dependency. See
  [which Linux archive](docs/install.md#which-linux-archive).
- Fixed, sources: two session IDs in one store or file that differ only in
  Unicode normalization no longer fail the whole source. The session stored
  under the normalized ID is evaluated with every other session. Any other
  spelling is quarantined as `ambiguous_session_identity` and the scan is
  reported as partial.
- Fixed, detection: a source with more matches than it may retain no longer
  loses all of its detections. About 150 matches of one rule in a session, or a
  few hundred short sessions in one file, could fail it with
  `canonical_evaluation_failed` or `canonical_projection_failed`; a download
  piped to a shell was then not reported at all. Passing those retention bounds
  now limits only the evidence shown: rules, scores and chains still come from
  every match, and what contributes most to each session is shown first.
  Detections mark omitted evidence with
  `evidence_omitted`, the scan summary counts it in
  `source_processing.evidence_match_omitted_count`, and embedding hosts read
  `SourceScan::omissions()` and `VisibilityLimit::ActionRecordsOmitted`.
  Session files that scanned before are unchanged. A detection already reported
  that starts to show less in the first scan after the upgrade may be reported
  once more. See
  [busy sources](docs/embedding.md#busy-sources).
- Fixed, detection: one long word no longer hides a source or a call. Redacting
  a long word was charged for far more work than it takes. A file could lose all
  of its detections, and Telltale Hooks did not evaluate such a call, so a
  command it denies was not denied.
- Fixed, detection: a source that runs out of evaluation work no longer loses its
  detections. Such a source now keeps its rules, scores and chains and shows
  fewer action records. One that needs more than
  twice its allowance is reported as partial: findings so far are kept, and each
  call or message not evaluated is listed as quarantined with
  `evaluation_capacity_exceeded`. Any unit with that code, an OpenCode row
  included, now makes `scan --once --fail-on-source-errors` exit with status 3.
  The scan reports such a source with `canonical_units_quarantined`, again when
  another session is affected and when the number of units reaches the next power
  of two, and gives both counts in the event's evidence. An OpenCode store that
  already listed such rows is reported once more after the upgrade.
  `omissions().unread_observations` counts what was not read for actions, which
  makes the coverage of a detailed scan partial. Scanning a source that runs out
  can take up to about two and a half times as long. With tokenization on, a
  source whose tokenizing alone uses up its work still fails. Telltale Hooks
  still refuses a call it cannot evaluate within the allowance.
- Fixed, detection: a source with many process-chain matches no longer loses its
  detections. All matches still decide scores, repeats and correlations; the most
  severe chains of every session keep their events, unless the source runs out of
  evaluation work and their call is too costly to read again, and the others are
  counted in `source_processing.process_event_omitted_count`, in
  `SourceScan::omissions()` and by `VisibilityLimit::ProcessEventsOmitted`, and
  reported with a `canonical_process_events_omitted` scanner error.
- Fixed, detection: the search for linked chains no longer fails a source after a
  fixed number of steps. It costs what it reads, and gives the same links. A
  session that shows less than it matched now ranks a linked chain above single
  rules of the same severity, shows it with all its steps, and shows a download
  that is run with the command that runs it.
- Fixed, detection: what is built beside the detections no longer costs a
  source its detections. Distinct tool names over 4 MiB, a session ID over 96
  bytes in a detailed scan, or an activity or MCP usage event that cannot be
  built failed the whole source. All tool names now count, and the ID is cited by
  its digest. Missing activity is reported with a `canonical_activity_failed`
  scanner error and `SourceScan::omissions()`. It, or more than 4,096 sessions,
  makes the source's accounting partial, which replaces no baseline. Missing
  activity makes `scan --once --fail-on-source-errors` exit with status 3
  (`source_activity_omitted`).
- Fixed, detection: a source with more than 4,096 sessions no longer loses its
  detections. The 4,096 sessions written last are evaluated whole. The calls and
  messages of the others are listed as quarantined with
  `evaluation_capacity_exceeded`, which makes the source partial and `scan --once
  --fail-on-source-errors` exit with status 3. An event reports sessions among
  them that no scan evaluated. A session that is evaluated again after it was left
  out is not reported again for what it already reported.
- Fixed, detection: fewer detections are repeated only because evidence is gone, as
  when an OpenCode call leaves the ten minutes that are read again. A detection that
  shows a new match or command, or a higher severity or score, is still reported. See
  [deduplication](docs/telemetry-output.md#event-families).
- Changed, detection: a scan of an OpenCode store that had to read messages in small
  parts, because text that matched was costly to redact, now evaluates more of
  them together. The score of a session can change, usually upward, and a
  session can reach review that did not before. A detection already reported may be
  reported once more after the upgrade with its higher score.
- Known limit, sources: an OpenClaw agent store with more than 128 MiB of
  decompressed entries, and a session file with more than 100,000 records per MiB,
  still fail as a whole, and `scan_root_detailed` and `scan_root_controlled` scan
  nothing when one directory below the root cannot be read. See
  [sources that still fail](docs/embedding.md#sources-that-still-fail).
- Known limit, detection: what is evaluated of one source stays limited, and a
  source can still be lost as a whole. A source that exceeds those limits is
  always reported, by an event, in the scan summary and by exit status 3 of `scan
  --once --fail-on-source-errors`. Treat such a source as unchecked, not as clean.
  See [sources over a limit](docs/telemetry-output.md#sources-over-a-limit).
- Fixed, sources: a path-like word over 4 KiB in a tool call, such as a line of a
  minified file, a control character in a URL host, or one other than a line
  break in a tool name no longer leaves the call out, and a session with more
  than 4,096 distinct hosts and tool names no longer fails whole. These calls
  are evaluated. What the activity counts cannot hold is left out of them alone,
  counted in the scan summary as `source_processing.skipped_activity_facts`, and
  makes the source partial. New detections can appear.
- Fixed, sources: one tool call with an argument of an unexpected type no longer
  makes a whole session unreadable: `patchText` that is no text, in any client
  but OpenCode, and any OpenCode tool input that is no object. OpenCode leaves
  out that call alone, counted with the code `invalid_tool_input`.
- Fixed, sources: a Codex message that holds a tool call with an argument over
  4 KiB is no longer left out, and long commands in Codex `exec` calls are read
  whole.
- Fixed, watch: on Windows, `telltale watch` could silently miss changes when
  many session files changed at once while the machine was busy or stalled.
  Missed sessions stayed unscanned until they changed again or a full scan ran.
  Watch now runs a full scan when Windows reports lost notifications.
- Fixed, watch: `telltale watch` ended when another Telltale process, such as a
  scheduled scan, held the scanner state, the event log or the durable outbox. It
  now keeps the changes, says so once on stderr and tries again until the other
  is done, and then how long that took. After an hour without one success, in which
  the other did not save the scanner state either, it ends with an error and a
  non-zero exit status, so that a service manager sees it.
- Fixed, macOS: `telltale scan` failed once, and `telltale watch` ended, with "log
  target changed during append preparation" when macOS added an attribute to the
  event log as Telltale opened it, for example after an update. A scan could fail
  with "persistence lock target changed during operation" when another Telltale
  program started meanwhile. Telltale now accepts a file on which only the time of
  the last attribute change differs. It still refuses a log that was replaced,
  linked, written to or given another owner or mode at that moment, except for a
  write that keeps the length and sets the old time of the last write again.
- Fixed, watch: on macOS and Windows, `telltale watch` could notice lines
  appended to a JSONL session file only once the harness closed the file, which
  can be at the end of the session. It now also compares the metadata of known
  session files once per second: always for the 64 that changed last, and for up
  to 256 others in turn. Files that did not change are not read. An open session
  that is written to all the time is now read again after every
  `--min-scan-interval-ms`. A new OpenCode store no longer gets a second scan on
  macOS, unless it appears during a scan. See [session files kept
  open](docs/install.md#session-files-kept-open-on-macos-and-windows).
- Changed, installer: `scripts/install-telltale` needs `mv` of GNU coreutils 9.2 or
  newer. It now says so before it downloads anything, and names the [manual
  way](docs/install.md#install-a-linux-archive-by-hand) for older systems, such as
  AlmaLinux 8 and 9, Debian 11 and 12, and Ubuntu 20.04 and 22.04.
- Documentation: with the default `retry` settings, durable delivery gives an event up
  within seconds of a receiver outage. The guide now says so and [recommends
  settings](docs/telemetry-output.md#how-long-durable-delivery-tries) for longer ones.
- Fixed, sinks: when a Splunk HEC or Elasticsearch receiver rejected one batch of a
  best-effort delivery for what it held, the later batches of that scan were not
  sent. They now are, and the first such error is reported. A failed connection or
  refused credentials still end the delivery at once.
- Fixed, watch: on macOS and Windows, a session that was written all the time could
  keep `telltale watch` from reading a file over 128 MiB whose wait was over, and
  from looking again at a session store. Both now happen with the next scan.
- Fixed, watch: a session store that was locked by another program at its last
  change, or a session file that could not be opened then, was not read before it
  changed again. `telltale watch` now tries it again [after a
  minute](docs/install.md#optional-watch-mode), and then ever less often, up to every
  32 minutes.
- Changed, watch: a new session file no longer makes `telltale watch` read every
  old session. A scan for a change reads what is new or changed. Every session
  is read by `--initial-scan`, a due heartbeat, after a rule or allowlist change,
  and when notifications were lost, which watch now says on stderr. Sessions
  written while watch was not running are no longer picked up by the way: **use
  `--initial-scan` where watch runs as a service.** A file that is no session, or
  a deleted one, starts no scan and does not count for `--iterations`. **New
  sessions alone no longer make a watch without `--initial-scan` or a heartbeat
  write `health` events, so a monitor that relies on them needs one of the two.**
  Such a watch reports inventory changes, and evaluates the `max_scanner_errors`
  alert, only by a scan after every session has been read. The scan summary
  counts the sources left out in `source_processing.unchanged_source_count`. See
  [watch mode](docs/install.md#optional-watch-mode).
- Changed, watch: `telltale watch` keeps running when a session-store root is
  deleted or becomes unreadable after startup. It warns on stderr, retries that
  root every five seconds while the other roots stay watched, and runs a full
  scan once the root is watched again. A directory below a root that cannot be
  watched is reported once as a warning.
- Breaking, sources: OpenCode's older `message`/`part` SQLite store is no
  longer read. Current OpenCode writes the v2 `session_v2`/`session_message`
  tables, which are read as before. Such an older store is reported as an
  unsupported harness format, a coverage limitation rather than a failure. It
  appears in the new `source_processing.unsupported_formats` summary entry with
  an `unsupported_harness_format` warning and a stderr line, and one
  `operational_alert` with `alert_type=unsupported_harness_format` marks each
  episode. It emits no `scanner_error` and never changes the exit status, even
  with `--fail-on-source-errors`. Any other database without both v2 tables
  fails as `unsupported_source_schema` with a `scanner_error`, instead of
  scanning as a clean, empty source; `--fail-on-source-errors` turns that into
  exit status 3. Embedding hosts see the older store as the new
  `AcquisitionError::RetiredFormat` (`retired_source_format`), in scans and in
  `SessionTranscript` reads. A `part` cursor or resume token kept from an
  earlier release still loads but resumes nothing, and `telltale cursor
  reset --table part` can discard it. See the
  [0.9.0 migration guide](docs/migrations/0.9.0.md#older-session-stores-are-no-longer-read).
- Breaking, sources: the Copilot project-local process log
  (`copilot.process_log`, `logs/copilot/*.log` under project roots) is no
  longer read. A full scan reports such a file, matched by name and never
  opened, as the unsupported harness format `copilot_process_log`, as it does
  an older OpenCode store. Current Copilot CLI sessions are read from
  `copilot.session_events`, as before. The identity is now unsupported:
  acquisition returns `unsupported_source_identity`, and
  `NativeSource::ALL` and `NativeSource::lookup` no longer include it.
  `NativeSource::COPILOT_PROCESS_LOG` and `SourceKind::CopilotProcessLog`
  remain for compatibility, and Event 3.0 events that name the source stay
  readable. Project roots now only scope project MCP configuration
  inventory. A baseline contribution of the source in existing scanner state
  is kept, unrefreshed, in the baseline snapshots until `scan
  --rebuild-baselines` drops it. See the
  [0.9.0 migration guide](docs/migrations/0.9.0.md#older-session-stores-are-no-longer-read).
- Added, CLI: `telltale commands` prints every command and flag as JSON
  (`telltale.command_catalog.v1`), with whether a command reads, writes or discards
  state, for a program that offers the CLI's commands. See
  [Command catalog](docs/catalog/README.md#command-catalog).
- The `procchain.persistence.cmd_schtasks` and
  `procchain.persistence.powershell_schtasks` process-chain rules now score 23
  with high rule confidence instead of 20 with low, like other rules that
  carry a command-line condition (their `schtasks /query` exclusion). Both
  stay low severity, and an inferred parent still lowers a detection's
  confidence one step. The generated process-chain pack is now checked against
  its generator, `scripts/dev/generate-process-chain-rules.py`.
- Reading a secret file, or piping a download into an interpreter, is now
  detected behind every local wrapper program in the command-effect table, such
  as `ionice`, `time`, `torsocks` and `proxychains`. Before, the read gave no
  finding and the piped download scored as a plain download. A privileged `tee`
  that only writes a secret file no longer counts as reading it.

## 0.8.6 — published stable (2026-12-21)

**0.8.6 has breaking changes for embedding hosts.** By maintainer decision,
this patch release changes the `telltale_core` API and the APIs of the crates
below it (such as `telltale_schema`, `telltale_rules`, `telltale_detect` and
`telltale_sources`), changes that the [SemVer policy](docs/versioning.md#semver-policy)
assigns to a minor release. The `telltale_core` crate root is now the
supported embedding API, embedded pipelines are isolated, and library paths
return typed errors instead of panicking; see the
[0.8.6 migration guide](docs/migrations/0.8.6.md).

0.8.6 also redacts the value of a secret in more forms that stayed readable,
and Hooks now escalate on rolling risk by default, also a breaking change in a
patch release. The Event 3.0 and action record schemas and scanner state `1.0`
are unchanged, though some Event 3.0 output changes (see the Codex entries).
The Hooks record schema gains the optional `decision.risk_window`, which a
strict reader of an earlier release rejects.
The bundled rule set changes, so every `semantic_identity` changes once.
Records already written are not rewritten. Read
[Upgrading from 0.8.5](#upgrading-from-085) first.

### Security

- Security: a secret's quoted value that spans lines
  (`password="…` with its closing `"` on a later line) could leave its later
  lines readable in Event 3.0 evidence, action records, hooks records,
  excerpts and session-record text. Such a value now ends at the first later
  quote of its kind within eight line breaks, unless that quote looks like it
  opens a string or lies in or after a later secret's assignment or
  declaration.
  This holds in
  plain and escaped quotes, for an authorization value in quotes, with a `//`
  in a value in plain quotes, behind a prefix or in a call (`b"…"`,
  `SecretStr("…")`, `$'…'`), at the 4096-byte input bound, and across the
  pieces session text is read in. A value nothing closes ends at its line
  break as before. An authorization value in quotes that nothing closes
  before the end of the text keeps its opening quote before the marker.
  Limits: the reading is not a shell's, so a stray quote in a later command,
  heredoc, comment, prose or JSON-escaped string can close the value, and the
  marker then hides up to seven whole lines and the start of the eighth,
  commands included; a command on a value's closing line can be hidden where a
  one-line spelling of the same text hides it; a URL with a scheme in the
  value, and a `//` where escapes are decoded (`\"…//…\"`), still end it, so
  the lines after it show; at the input bound, a closing quote more than 256
  bytes into a value and behind a secret's name in it drops the text after
  it. Finding such a value at the input bound is charged to the work budget. See the [privacy model](docs/privacy-model.md).
- Security: more forms of a secret's value are now redacted where they stayed
  readable in Event 3.0 evidence, action records, hooks records and
  session-record text: a credential after `Basic` or `Bearer` behind a secret's
  name, where redaction masked only the scheme or another value of that name
  (`Proxy-Authorization: Basic …`, `X-Auth-Token: Bearer …`, `?token=Bearer …`),
  a value that starts with `+`, `/` or `.` (base64 can start with the first two)
  behind a prefix, in a call or after a type (`aws_secret_access_key: str="+…"`,
  `password = b"/…"`), and one whose `//` start another rule masked, behind a
  prefix or in a call that only holds it (`password = SecretStr("/// …")`). The
  last redaction step masks these, so readers accept records and the work budget
  is charged as before. Only the credential itself is masked, so a command or
  destination after it stays readable. A session record with such text gets a
  new `record_key`, so a read that resumes from its old key fails as
  `session_record_cursor_changed`. Not covered, as before: a credential on the
  line after a scheme that redaction masks (`Authorization: Basic` with the
  credential on the next line), one in an excerpt that starts between the
  secret's name and the credential, one that a field's size cut leaves only in
  part, curl's `-u`, `--user`, `-U` and `--proxy-user` credentials, and a
  literal in single quotes with a blank in it behind a prefix or in a call
  (`password = b'/// …'`). See the [privacy model](docs/privacy-model.md).
- Security: a token or Bearer/Basic value with a letter of another script
  directly before or after it, as in text without spaces (`令牌hf_…`, `…的`),
  could stay readable in Event 3.0 evidence, action records, hooks records and
  session-record text. This affected `gho_`, `ghu_`, `ghs_` and `ghr_` tokens,
  fine-grained GitHub tokens, GitLab tokens, `sk-` keys with a `-` or `_` in
  the first eight characters after `sk-` (`sk-proj-`, `sk-ant-`), Slack
  `xoxc-`, `xoxd-` and `xoxe-` tokens, Hugging Face and npm tokens, and Bearer
  and Basic values. AWS keys, the other Slack tokens and JWTs were already
  masked, and so were `ghp_` tokens and other `sk-` keys, up to a `-` or `_`
  after their first eight letters or digits. Where `credential.api_key.pattern`
  matched such a token, its evidence showed it. The last redaction step now
  masks such a token after all else, in readings of its own, and only in text
  that the rest of that step settled and that redaction leaves as it is or only
  cuts. Full session text is read again in pieces and only up to 256 KiB, so
  where redaction makes it longer than that, as a marker over a short value
  does, or leaves a piece without a safe boundary, the token is masked in the
  text cut there: the record ends in `[truncated]` and `truncated()` is true,
  also where the source text was within 256 KiB and was not cut, as for such a
  record with another value that the last step masks. Where that cut keeps
  nothing, the record text is `[truncated]` alone. So it shows
  nothing redaction hid before: record text withheld before stays withheld,
  readers accept records, and the work budget is charged as before.
  The one exception is a record rationale withheld for its size: the marker,
  shorter than the token, can bring it within its 256 bytes, and it is kept.
  For the same reason, text cut to a size can keep a little more of its end.
  Record text that redaction had to correct is withheld instead where the
  correction holds such a token. Evidence of `file_path` shows only words that
  the command shows without these markers. An excerpt's highlight is dropped
  where such a marker covers its first or last character, or where a reading
  after the marker changes the text; it never moves to other text.
  Where the encoded-blob rule masks a token's body first, its prefix stays
  readable as before (`令牌glpat-[encoded-blob]`). Not covered, so such a token
  stays readable: in text that redaction would still change other than by that
  cut, or that the rest of the last step does not settle, where the readings of
  its own do not settle, directly before text that remains after any cut and
  that the rest of the step would then mask behind its marker
  (`令牌hf_…//example.com/x`), where a field's size
  cut leaves it only in part (`令牌glpat-AbCdEfGhIjKlMnOpQrS[truncated]`) or
  the cut of full session text leaves a part of a Bearer or Basic value that is
  no longer read as one, for example fewer than eight characters (at a `/` in
  it), and the rest of a `ghp_` token or `sk-` key after such a `-` or
  `_` (`令牌sk-AbCdEfGh_…`). Records already written are not rewritten and keep
  validating as before, also those that show such a token: search stored output
  for these tokens in text without spaces, rotate the credential, and restrict
  or delete the copy. A session record whose bounded text this changes gets a
  new `record_key`, so a read that resumes from its old key fails as
  `session_record_cursor_changed`. See the
  [privacy model](docs/privacy-model.md).

### Breaking changes for embedding hosts

- Breaking, embedding: the `telltale_core` crate root is the supported API,
  and every root item is documented and indexed in
  [embedding](docs/embedding.md#supported-item-index). Removed:
  `Pipeline::scan_root`, `scan_sources`, `scan_root_with_occurrences` and
  `scan_sources_with_occurrences` (use the detailed scans and their `events`,
  or the new `Pipeline::scan_sessions` for session Event 3 without actions,
  with failure, coverage, quarantine and bounded units),
  `DetectionOccurrence` and `SourceScan::occurrences` (use the session
  detection's `timeline_anchors`), root `assemble_producer_provenance_manifest` (use
  `Pipeline::producer_provenance_manifest`), the facade's
  `collect_install_inventory` (use `collect_install_inventory_with_context`),
  `collect_install_inventory_for_platform`, `InstallPlatform`,
  `install_inventory_due` and `discover_mcp_inventory` (use
  `collect_mcp_inventory`).
  `OccurrenceId` moved to `investigation`. The `inventory`,
  `session_records`, `provenance`, `rule_resolution`, `canonical_runtime` and
  `windows_security` modules are no longer public; their supported items are
  at the root. New default-off features gate `LocalEventFeed` and
  `PathProfile` (`local-event-feed`), the unstable `HooksRecordFeed`
  (`hooks-record-feed`) and `investigation` (`investigation`); `cli-seams` is
  for the `telltale` executable only. The root also re-exports
  `Event3ConsumerError`, `path_hash` and other types its results name; the
  strict reader's family and field types stay in `telltale_schema::event`. These
  changes leave the wire formats unchanged; the Hooks record gains
  `decision.risk_window` separately (see Hooks). A detailed scan can fail a
  source whose actions exceed per-source capacity while its session events fit;
  `SourceScanFailure::capacity_exceeded()` identifies those sources, the only
  ones to retry with `scan_sessions`, whose empty `action_findings` mean
  actions were not requested, not a clean result. See the
  [0.8.6 migration guide](docs/migrations/0.8.6.md).
- Breaking, embedding: pipelines are isolated. Risk thresholds are set per
  pipeline with `PipelineBuilder::risk_thresholds`
  (`telltale_schema::scoring::configure_thresholds` and `load_thresholds`
  are removed). Regex caches belong to one rule build or to the caller that
  passes one to the `_with` loaders; the CLI keeps the latest resolution's
  patterns, so `watch` does not recompile them every cycle. The library crates
  read no environment variable or temporary directory, print nothing, install
  no signal handler, change no working directory and never exit or abort the
  process: discovery takes a directory or a caller-resolved `ProfileRoots`
  (only an absolute profile home anchors trust), and `.` is just the current
  directory. `hooks` is no longer a default feature of
  `telltale-core`: like every feature it is off by default, and it serves the
  CLI. CLI behavior is unchanged, except that `--root .` in a directory
  holding the synthetic fixture layout anchors trust at that directory
  instead of `HOME`. See the [0.8.6 migration guide](docs/migrations/0.8.6.md).
- Breaking, embedding: library scan, projection and provenance paths return
  typed errors instead of panicking. MCP event projection
  (`telltale_detect::mcp`) returns `Result`; the bundled rules that decide native action profiles load with
  each plan (only when a plan name is bundled) and fail as
  `bundled_rules_invalid`; a session record that does not encode fails as
  `session_record_encoding_failed` instead of reading as empty text. See the
  [0.8.6 migration guide](docs/migrations/0.8.6.md#library-paths-return-typed-errors-instead-of-panicking).
- Breaking, embedding: a bundled core rule or embedded community package
  load failure is `BundledContentError::DefaultRules` or `CommunityPackage`
  instead of a supplied-content `InvalidDocument` or `DuplicateId`, also when
  bundled defaults are off and the bundle fails a supplied package's
  validation (`telltale_rules::BundledRulesError`);
  `resolve_rule_packages` returns the typed `RulePackageResolutionError`.
  CLI messages are unchanged, except for a bundled core rule failure: it no
  longer names a supplied package, and its text gains the prefix
  `bundled core rules: `, also with bundled defaults on.
- Breaking, embedding: `PipelineError` is `Send + Sync` and its causes are
  typed: `Clock(ClockError)` and `Compilation(CompilationError)` replace
  boxed errors. `Error::source()` still returns the same
  `RuleContentError`, `RuleCompileError` or `EffectiveConfigurationError`
  with the same codes; a clock failure's source is now `ClockError`, and a
  catalog over its bound or a bundled process-chain or core rule load
  failure is now a `BundledContentError` with no further source.
  Conflicting rule packages now fail with `rule_content_duplicate_id`
  instead of a message naming the packages. `RuleCompileError`, which is not
  `#[non_exhaustive]`, gains `NativePredicate` and `BundledRules`, so an
  exhaustive `match` needs both arms. See the
  [0.8.6 migration guide](docs/migrations/0.8.6.md#pipeline-errors-carry-typed-causes).
- Breaking, embedding: values the libraries read from the process are
  parameters. `LocalEventFeedConfig::for_profile` and
  `telltale_sources::paths::resolve_log_path`/`resolve_state_path` take
  `&PathDefaults`; `load_project_config`, `load_default_projects` and
  `load_project_configs` take the home directory (the last returns
  `ProjectConfigs`); `project_config_paths_from_env`,
  `InstallInventoryContext::current` and
  `telltale_sources::install_inventory::collect_install_inventory` are
  removed; `opencode_database_override` lost its registry argument. Risk
  bands are fields of the five Event 3 inputs, `CorrelationConfig` and
  `Event3CompatibilityContext`, and an argument of `evaluate_activity` and
  the MCP projections (`ThresholdsAlreadyConfigured` is removed).
  `compile_content_matcher` and `compile_typed_content_matcher` take a
  `RegexCache`. `CompiledObservationMatchDetector::evaluate`,
  `evaluate_to_signal`, `Allowlist::suppression_provenance` and
  `native_profile_notices` return `Result`. The `hooks` module, not an API,
  changed signatures too. See the
  [0.8.6 migration guide](docs/migrations/0.8.6.md#embedded-pipelines-are-isolated).

### Hooks

- **NOTE: breaking change in a patch release.** Hooks now escalate on
  rolling risk instead of the session's lifetime score
  ([#479](https://github.com/Dark-Roast-Cyber/telltale/issues/479)). A scored
  call is asked about or denied when the points of the session's calls and
  results in a time window (`hooks.thresholds.time_windows`, by default 60
  seconds at ask 100 and deny 200, and 300 seconds at 150 and 300) or in its
  last tool requests (`hooks.thresholds.command_windows`, by default 5
  commands at 100 and 200, and 20 at 200 and 400) reach a threshold; the
  strictest verdict wins. Denied attempts count, a call with no finding is
  never stopped on history, and `[]` turns a kind of window off. Lifetime
  escalation (`session_ask`, `session_deny`) is now off unless set: to keep
  the previous behaviour, set `session_ask: 150`, `session_deny: 300` and both
  window lists to `[]`. A settings file that already sets them, as the
  documented settings file of earlier releases did, keeps lifetime escalation
  on beside the windows until the keys are removed from it: a later file can
  change them but not turn them off. Under the new defaults an enforcing hook can deny a
  burst of calls it would have asked about, and no longer escalates on a
  session's lifetime total. A running session keeps its lifetime score and
  starts its windows empty, and an earlier build rejects the new settings
  keys. A decision record whose verdict a window decided carries the new
  optional `decision.risk_window` (`unit`, `size`, `score`, `threshold`)
  beside `basis: session_score`; a strict reader built before it, such as
  `HooksRecordV1` of an earlier release, rejects that record as an unknown
  field, and `HooksDecision` gains the public `risk_window` field.
  `telltale hooks check` now prints the thresholds on four lines: the action
  thresholds and repeated denials, the lifetime score, the time windows and
  the command windows, each `off` when unset. Embedders that build
  `hooks::config::Thresholds` set `session_ask` and `session_deny` as
  `Option<u64>` and the two window lists; the runtime ignores a window that
  `Config::validate` would refuse. See
  [Rolling risk](docs/hooks/README.md#rolling-risk). Changes like this
  normally wait for a minor release; 0.8.0 is recent enough that this one
  ships in 0.8.x.
- Hooks now keep identities over 256 bytes, those with control characters
  and those that look like the reserved digest form as digests in the
  session ledger. The distinct subagent count stops at 1,024. A stopped
  call matching more than 1,024 rules gets no grant offer and withdraws
  any earlier offer. If an older build saves a live session and you switch
  back, results may no longer match calls with digested IDs and a subagent
  with a digested ID can be counted twice.
- Hooks reset a session ledger over 16 MiB, report `state_corrupt_reset`
  and still evaluate the call. They try to keep the old file as
  `state.json.corrupt`. An update that would exceed 16 MiB instead reports
  `state_write_failed` and leaves the previous ledger in place.

### Other changes and fixes

- Documentation: the [full transcript](docs/embedding.md#full-transcripts)
  loop stopped before taking the final page's cursor, so polling again from
  the saved cursor returned that page a second time. The example now takes
  every page's cursor after its handoff, keeps the cursor on an empty final
  page, and explains restarting after `session_record_cursor_changed` and
  keeping one cursor per source and SQLite session. The library is unchanged.
- Embedding: scans can be bounded in time or cancelled. `ScanControl` carries
  an optional monotonic deadline and an optional cancellation flag the host
  keeps; `Pipeline::scan_sources_controlled`, `scan_root_controlled` and
  `scan_source_resuming_controlled` check it before each source, between
  evaluated sessions and during evaluation work, so one large store can be
  stopped. A stop is a result, not an error: `ControlledScan` returns the
  finished scans, at most one interrupted scan, the `ScanStop` reason and the
  sources not started. An interrupted `SourceScan` (`interruption()`) keeps
  only sessions finished before the stop, has `Partial` coverage, the new
  `VisibilityLimit::Cancelled` or `DeadlineExceeded`, no replay identities,
  and the resume token it started from; when its finished sessions cannot be
  finalized within capacity it reports the stop with no findings, not a
  failure. The next scan replays interrupted work, so deduplicate by
  coordinates, and increase a deadline that keeps stopping the same source.
  Control is cooperative: a bounded read and a blocked OS read finish first.
  The detailed scan methods are unchanged. A test checks that every public
  scan path writes nothing to stderr. See
  [bounded work](docs/embedding.md#bounded-work).
- Experimental, off by default: a `tokenization:` settings section lets `scan`
  and `watch` replace recognized sensitive values with a placeholder before
  detection runs, so rules and evidence do not hold the values it recognizes.
  It recognizes the credential shapes of `credential.api_key.pattern` and
  operator-defined patterns, which can be bound to rules; a pattern is
  applied to each text separately, so one that depends on surrounding text
  can leave a copy of a value readable, and patterns with a text or line
  anchor are rejected. Names and behavior may change. With
  it on, evidence hashes and action identities differ for fields that held a
  replaced value, a rule that needed the replaced bytes no longer matches
  them, and output is not guaranteed to be redacted as strictly as the
  default in every case. Hooks, session records and the embedding API do not
  use it. See [install](docs/install.md#pre-detection-tokenization-experimental).
  The `canonical_runtime::SourceContext` seam (`cli-seams`, not an embedding
  API) gains a `tokenization` field; `None` keeps today's behavior.
- A custom rule whose explanation grew past 256 bytes once it was redacted for
  an action record, as markers went back around its secrets and paths, made
  action records v1 and v2 and the hooks record fail their schema
  (`schema_mismatch`), so readers dropped them. Such a rationale is now cut back
  after its last redaction to at most 256 bytes, at a word or a marker's start,
  and ends in `[truncated]`. A cut is kept only if the readers accept it, it
  shows no word the rationale did not, and redaction leaves it as it is. This
  supersedes the 0.8.5 note that such an explanation can still make a record
  fail its schema. Bundled rules' rationales, rule matches, scores, semantic
  identity, delivery keys, evidence hashes and Event 3.0 output are unchanged.
- A scan now reports an `openclaw.sqlite` or `opencode.sqlite` store over the
  reader's admission limits as `source_limit_exceeded` instead of
  `source_read`, as JSONL sources do. For OpenClaw these are 128 MiB of entries
  or of zstd decode work, or more rows than the store's size admits; for
  OpenCode, a cell or column name over 8 MiB (a v2 message's `data` cell over
  it is quarantined instead), 128 MiB of selected rows, or 100,000 rows. This
  changes the scan summary's `failures[].acquisition_code`; for embedders,
  `SourceScanFailure::acquisition_error()`, `acquire_source`,
  `acquire_resolved_source` and `acquire_opencode_sqlite` return
  `BoundedSourceRead(LimitExceeded)` instead of `SourceRead`. The same stores
  are admitted, such a store still fails whole, and the `scanner_error` event,
  exit status and scanner state are unchanged. An OpenCode transcript read
  (`Pipeline::read_session_records`, `telltale investigate transcript`,
  `acquire_transcript`) of a window over the store's admission bounds (a cell
  other than its `data` over 8 MiB, or 128 MiB of selected cells) reports
  `source_limit_exceeded` too. When such a window is not a page's first, it now
  ends the page before it instead of failing it, and a later read fails.
- An action in an `opencode.sqlite` or `openclaw.sqlite` session whose id is
  reported as a hash no longer has a `session_record_link()` where
  `read_session_records` cannot find that session. Its bounded scan of stored
  ids stops at an id over 4 KiB, after 100,000 ids or past 8 MiB of them, and
  the read failed there as `source_limit_exceeded` while the link still named
  the call. Links the reader can follow, scan findings, events, action records
  and resume tokens are unchanged. See
  [from an action to its record](docs/embedding.md#from-an-action-to-its-record).
- `scan` and `watch` now exit 1 at startup with `process_chain_pack_invalid`
  when the bundled process-chain pack fails to compile, before any scanner state
  or sink output is written. A broken pack used to turn process-chain detection
  off silently. The pack is now compiled once per process, at startup: `watch`
  and `scan --interval-seconds` no longer compile it for every scan, and its
  compile time counts in the first diagnostics record's `startup_us` instead of
  each scan's `preparation_us` and `scan_duration_ms`.
- `credential.api_key.pattern` now matches GitLab tokens (every documented
  `gl…-` prefix, such as `glpat-`), fine-grained GitHub tokens
  (`github_pat_`), Hugging Face (`hf_`) and npm (`npm_`) tokens, and Slack
  `xoxc-`, `xoxd-` and `xoxe-` tokens. The privacy sanitizer already masked
  these, so such a token was redacted from evidence but raised no finding.
  Where the entry above on tokens beside a letter of another script leaves one
  readable (`令牌hf_…//example.com/x`), it now also shows in this rule's
  evidence. Prefix case, the left boundary and the action view's example exclusions are
  unchanged, and names that only start like a token (`npm_config_registry`,
  `hf_hub_download`) still do not match. Sessions holding such tokens can
  produce new detections. **The native action profile is 20**, and the bundled
  rule set's fingerprint changes, so every `semantic_identity` changes once
  (replay identities do not); rebaseline as after a rule change. A replacement
  of `credential.api_key.pattern` in a rule tier that copied the previous
  pattern no longer has the bundled rule's matchers, so its action findings
  use those matchers without the native refinements, such as the example
  exclusions, and `rules validate` reports `native_profile_not_applied`; copy
  the new pattern from `telltale rules export-default`.
- A rule's rationale that an action or hooks record withholds is now the default
  `risk contribution`, as the 0.8.5 notes say, also where no cut of a rationale
  that is too long passes. 0.8.5 could write it as an empty string: where the
  record's own redaction withheld the rationale. An explanation withheld before
  it became a rationale was already the default.
- Embedding: `SourceScanFailure::processing_code()` returns the closed
  processing reason (such as `canonical_processing_bounds` or
  `canonical_invalid_source`) for a failure at any stage but acquisition.
  A failure at the activity stage now keeps its reason, so its
  `failures[].processing_code` in the scan summary is no longer null. Event 3
  `scanner_error` codes are unchanged.
- Codex: a session's `raw_response_completed` events (the token usage of a
  Guardian classifier response, written to sessions since Codex 0.175) and
  `configuration_update` response items (the reasoning effort Codex places in
  history) were quarantined as `unknown_discriminator`, so the source's
  coverage was partial. Both now count as bookkeeping and add no observations.
  Another shape of either (such as a `raw_response_completed` without Guardian
  attribution) and unknown payload types are still quarantined by themselves
  (#438).
- Codex: a message stored as more than 64 text parts (Codex writes one
  `input_text` part per text input of a turn) was quarantined as
  `unbounded_value` even when its text fit, so rules on its text missed it and
  `investigate transcript` skipped it. A text-only message over the part limit
  is now kept as one text part, its parts joined in order by newlines, which is
  the text message selectors such as `message.user_text` already read, within
  the same message text budgets. Too much text, and other part kinds past the
  limit, are still quarantined. Messages of 64 parts or fewer keep their record
  keys, transcript text and Event 3.0 output. In a legacy rollout, an assistant
  message kept this way whose text is also written as one `agent_message` event
  per part, directly before or after it, now stands for those events as one
  observation, where the events stood alone before; their record keys and
  Event 3.0 output change (#456).
- A scan now reports a JSONL session source over the reader's limits (128 MiB
  read, 8 MiB per line, or more native units than its size admits) as
  `source_limit_exceeded` instead of `source_read`, as a transcript read of the
  same source and a Copilot process log already did. This changes the scan
  summary's `failures[].acquisition_code`; for embedders,
  `SourceScanFailure::acquisition_error()`, `acquire_source` and
  `acquire_resolved_source` return `BoundedSourceRead(LimitExceeded)` instead of
  `SourceRead`. The same sources are admitted, such a source still fails whole,
  and the `scanner_error` event, exit status and scanner state are unchanged.
- Codex: a completed `FileChange` lost changes that the path-keyed map of its
  result could not hold. A path longer than 64 bytes, as absolute Windows paths
  often are, lost its change with a `result` / `key_bytes` report, and more than
  32 changes under short paths replaced its changes (`result` /
  `object_members`), so the patch was not searchable and a rule reading
  `tool.result` missed it. Two paths equal once Unicode normalized failed the
  whole Codex source, so a crafted record could hide its session from
  detection. In each case the changes are now listed, each with its `path` as a
  value, up to 64 changes; over 64 the list is replaced and reported
  (`array_items`). A path or patch over the 4096-byte string bound is still
  replaced and reported. Records the path-keyed map holds (32 changes or fewer,
  each path a distinct key that fits) keep their result, searchable text,
  `record_key` and Event 3.0 output unchanged; records now listed get new record
  keys and Event 3.0 output (#457).
- Codex: a completed `McpToolCall` item's `structuredContent` was not read
  when the result also had `content`. For an MCP call a code-mode script makes,
  the item is the only record of the result the script received, so a secret
  or indicator only in the structured content was missed. When the content is
  not empty, the item now maps to a second tool result holding the structured
  content, serialized, under its own result bound; past that bound it is
  replaced and reported like any result. There is no second result when the
  content is an exact searchable repeat: the first result stays one string and
  a text block is the serialized structured content or repeats it as JSON
  with no `\u` or `\/` escape outside escaped backslashes. The item's first
  result keeps its content
  exactly as before. A direct call is unchanged: Codex returns the structured
  content to the model in place of the content (unless a content item is
  encrypted), so the call's own output, whose earlier function call marks the
  item, already carries it and it is not read twice. Affected items gain one
  tool result and session record and can add detections; the Event 3.0 schema,
  the first result and its `record_key`, the call id and the record
  coordinates are unchanged.
- An allowlist entry's `session_ids` now also accepts the `session_id` an event
  reports. Events report a session id that is not all lowercase, which includes
  ordinary OpenCode ids, as a `[session:<sha256>]` marker, and an entry holding
  that marker used to suppress nothing. Such entries now suppress, so users who
  have them see fewer detections at full severity. An exact marker matches only
  the session reported under it: a session whose raw id is that marker text is
  no longer suppressed by it. `telltale export --session-id` now also accepts
  the raw id, where it used to match only the reported one. Export now reads
  every logged session id in its reported form, so a session's rows stored raw
  by older versions and its reported rows are one session: its `--timeline`
  now includes rows in both forms, and `--correlate` no longer correlates it
  with itself. For a journal holding raw session ids, correlation results and
  their evidence can change. Exports without `--session-id`, `--timeline` or
  `--correlate` (JSONL, Elastic bulk and summary) are unchanged. A logged
  session id that is exact marker text is read as a reported id, since a log
  row cannot show whether it was a raw id.
- More sources and rows that hold percent escapes (`%20`, `%2F`) can now be
  evaluated. Redaction charged its search for encoded URLs four times the square
  of each text with an escape, about 67 MB for 4 KB, so a few such texts in a
  detection's evidence or in action records used up a source's 256 MiB work
  budget. The source then failed (`canonical_processing_bounds`), or the rows of
  an OpenCode window were quarantined (`evaluation_capacity_exceeded`), and their
  detections were lost. Ordinary sessions with encoded query strings did this,
  and so could text an attacker puts in a session. That search reads in linear
  time since 0.8.5, and is now charged 128 per byte of such a text, a bound on
  what it reads: 0.5 MiB for 4 KB. A source or row that failed only for this
  charge can now be evaluated when it is read again, and can then produce
  detections and action records it did not before. Quarantine moved the cursor
  past a row, so such a row is read again only where a later read covers it.
  Redacted text, excerpts and their highlights are unchanged. A text or URL
  part under 32 bytes with an escape is charged a little more than before, a few
  KB at most.
- `scan` and `watch` with `--client` now discover only the selected clients'
  sources, where they used to discover every client's and filter afterwards
  (#448). `source_discovery.returned_source_count` counts only the selected
  clients' sources before `max_sources`. A store of an unselected client that
  discovery cannot read no longer fails or degrades the scan: it no longer
  sets `best_effort_fallback_used` or `first_error_category`, or makes
  `--fail-on-source-errors` exit with status 3. Configured project roots are
  checked and searched only when a selected client reads project-local stores. Scans
  without `--client` are unchanged.

### Upgrading from 0.8.5

- **Embedding hosts.** Follow the [0.8.6 migration guide](docs/migrations/0.8.6.md)
  before building against 0.8.6. The 0.8.6 GitHub Release does not publish
  crates: depend on its Git tag or a revision until the crates are published
  separately. Where a Cargo requirement applies, Cargo treats 0.8.6 as
  compatible with 0.8.5: a requirement such as `0.8` or `^0.8.5` accepts it. A
  host that has not migrated keeps an exact `=0.8.5` requirement or its Git
  revision pin. No feature is on by default. `opencode-sqlite` and
  `local-event-feed` are supported and opt-in; `hooks-record-feed` and
  `investigation` are unstable. `hooks` is not an embedding API: the
  `telltale` executable enables it. The Rust 1.89 minimum for embedders is
  unchanged.
- **Hooks.** An enforcing hook now escalates on the time and command windows
  and no longer on a session's lifetime total, unless `session_ask` and
  `session_deny` are set, so it can deny a burst of calls it would have asked
  about. To keep the previous behaviour, set `session_ask: 150`,
  `session_deny: 300` and both window lists to `[]`. A settings file copied
  from the documentation of earlier releases sets both keys and keeps lifetime
  escalation on beside the windows until they are removed from it. A strict
  Hooks record reader of an earlier release rejects a record that carries
  `decision.risk_window`, so update readers of Hooks records before they read
  records written by 0.8.6. Before downgrading, remove `time_windows` and
  `command_windows`: an earlier build rejects them as unknown keys, and a hook
  whose settings say `enforce` then denies every tool call.
- **Detections.** `credential.api_key.pattern` matches more token forms, so
  sessions holding them can produce new detections. Codex messages of more
  than 64 text parts, Codex `FileChange` results and `McpToolCall` structured
  content that rules did not read before, and sources or rows that failed only
  for the percent-escape charge, can also produce detections they did not
  before. The native action profile is 20 and the bundled rule set's
  fingerprint changes, so every `semantic_identity` changes once (replay
  identities do not); rebaseline as after a rule change. A rule tier that
  replaces `credential.api_key.pattern` with a copy of the previous pattern
  loses the native refinements, and `rules validate` reports
  `native_profile_not_applied`; copy the new pattern from
  `telltale rules export-default`. Allowlist entries that hold a
  `[session:<sha256>]` marker now suppress. The first scan after the upgrade
  can emit a detection once more, with the value masked, where the new
  redaction changes its evidence.
- **Stored output.** Events, action and hooks records and session-record text
  already written keep any value they show. Search stored output for the forms
  listed under Security, rotate any credential found there, and restrict or
  delete the stored copy.
- **Session-record cursors.** A session record whose text is now masked
  differently, and some Codex records (see the Codex entries), get a new
  `record_key`. Drop a saved cursor that fails as
  `session_record_cursor_changed` and read that session again from the
  beginning.
- **CLI.** `scan` and `watch` exit 1 at startup with
  `process_chain_pack_invalid` when the bundled process-chain pack fails to
  compile, and the pack's compile time moves from each scan's
  `preparation_us` and `scan_duration_ms` to the first diagnostics record's
  `startup_us`. Over-limit sources report `source_limit_exceeded` instead of
  `source_read` in the scan summary's `failures[].acquisition_code`, and an
  activity-stage failure's `failures[].processing_code` is no longer null.
  With `--client`, `source_discovery.returned_source_count` counts only the
  selected clients' sources, and a store of an unselected client that
  discovery cannot read no longer fails or degrades the scan. Check
  monitoring that matches on these fields. A bundled core rule failure's
  message gains the prefix `bundled core rules: `. `telltale hooks check`
  prints the thresholds on four lines. `telltale export --session-id` also
  accepts the raw session id, and for a journal holding raw session ids,
  `--timeline` and `--correlate` results can change. `--root .` in a
  directory holding the synthetic fixture layout anchors trust at that
  directory instead of `HOME`.

## 0.8.5 — published stable (2026-12-13)

0.8.5 redacts the value of a secret in five more forms that stayed readable, and
corrects or withholds action and hooks record text that readers refused because
redaction would still change it. Embedders can link an action to its session
record. It has no breaking changes to the API, Event 3.0 or the record schemas.
Records already written are not rewritten: if you store events, action or hooks
records, or session-record cursors, read [Upgrading from
0.8.4](#upgrading-from-084) first.

### Security

- Security: the value of a secret declared with a type is now redacted, as in
  `password: str = "…"`, `const API_KEY: &str = "…"`, `var password string =
  "…"` or `DECLARE @password VARCHAR(50) = '…'`. Redaction took the type for the
  value, or saw no value at all, so the value itself stayed readable, for
  example in the body of a file-write tool call or in a command that writes a
  file. It was readable in Event 3.0 evidence, action records, hooks records and
  session-record text. One more step now runs last on each of these paths, after
  redaction has read its own output again (after a cut, and when an event is
  written), and reads its result again until nothing changes, up to eight times;
  a text that does not settle by then stays as redaction leaves it. It only adds
  markers to that text, so it shows nothing redaction hides there. Readers of
  action and hooks records check stored text against redaction without this
  step, so they accept a record written with it, and judge one written before as
  they did. Its reads are not charged to the work budget, though they can take
  longer on text written for it. A marker can be longer than the value, so an
  excerpt in an action or hooks record that its markers make longer than 512
  bytes is cut again, and `elided_before` or `elided_after` can be true where it
  was not. A marker can also be shorter than the value, so a later cut of a
  field to a smaller size (256 bytes for a path, 200 for an error) can end
  further on and show words that cut used to drop, though never words redaction
  masks. After a colon, a type counts when it is a name (`str`,
  `std::string::String`), a reference (`&'static str`), one in square or angle
  brackets (`Optional[str]`, `[u8; 16]`, `string[]`, `Map<string, string>`), one
  in quotes, or several of these with `|` or `&` between them, and when what
  follows its first word is at most 128 bytes long. With no blank before the `=`
  it counts only before a closed quoted value. Without a colon, and after
  `password?:` or `password!:`, only a string type of Go, SQL, TypeScript or
  Visual Basic before a quoted value counts. After another type the value stays
  readable: two words (`unsigned char`, `keyof T`), one that ends in parentheses
  (`Foo(str)`) or a return type (`() -> str`), and one in braces (`{ a: string
  }`). The value ends where it does without a type, so the start of an
  expression in its place is masked too (`os.getenv(`), and a quote that it
  never closes masks the rest of its line: evidence can show less of such a
  command than before. Of a prefix before a literal, or a call that only holds
  one (see below), only the literal is masked (`password: str = b"…"`,
  `password: str = SecretStr("…")`). After a colon without a type, a quoted
  value directly behind what redaction masks is masked too: `password: b"…"`,
  `password: SecretStr("…")`, `password: ["…"]`, and the first key of an object
  (`password: {"a": "…"}`), whose value stays readable. The literal of another
  call stays readable there (`Key: fmt.Sprintf("…", x)`, `'token':
  parsed.get('…')`, see below). Not yet recognized are one in a list or an
  object after a type, an SQL `DEFAULT '…'`, what follows an escaped quote
  inside a value in single quotes (`'it\'s'`), the words after the first in
  backticks, and in JSON text a tab or line break written as an escape (`\t`,
  `\n`) before the colon or right before the `=`; and without a type, a value in
  triple quotes (`password = """…"""`). Rule matches, scores and evidence hashes
  are unchanged. Records already written are not rewritten and keep validating
  as before, also those that show such a value: search stored output for
  declarations with a type, rotate a credential that one held, and restrict or
  delete the copy. The `record_key` of an affected session record changes, so a
  saved cursor on one fails once as `session_record_cursor_changed`: read that
  session again from the beginning. The first scan after the upgrade can emit an
  affected detection once more, with the value masked.
- Security: a secret that holds `//` is now redacted to its end. Redaction read
  the `//` as the start of a URL, so `Authorization: Bearer ab//cd…` or
  `--token ab//cd…` showed everything from the `//` on. Base64 text can hold
  one by chance. It was readable in every output that shows redacted text:
  Event 3.0 evidence, action and hooks records, and session-record text. The
  same is true of a value in double quotes that holds an escaped quote
  (`--password "a\"b"`), which showed what follows it. The step that runs last
  now also masks what stands directly behind a marker, up to where the value
  ends without the `//` or the quote, so after `Authorization` or `--auth` the
  rest of the line up to a `;` is masked too, as for any other such secret. A
  URL with a scheme in a secret's place stays readable as before; one without
  (`password=//host/path`) cannot be told from a secret and is masked. Where a
  command separator follows the escaped quote, the value ends before it. Still
  readable: what follows a blank after the `//`, when the value's quotes are
  themselves escaped (`\"ab//cd ef\"`), and the later lines of a YAML block
  (`secret: |`) after one with a `//`. Rule matches, scores and evidence hashes
  are unchanged. Records already written are not rewritten and keep validating
  as before, also those that show such a value: search stored output for a `//`
  or an escaped quote in a secret, rotate the credential, and restrict or
  delete the copy. The `record_key` of an affected session record changes, with
  the same effects as for the declarations above.
- Security: more spellings of a secret's value are now redacted. A literal
  behind a prefix or in a call that only holds it, after a secret's name and
  `=` or a blank (`password = b"…"`, `PASSWORD=$'…'`, `--password @"…"`,
  `password = SecretStr("…")`, `password = []byte("…")`): redaction masked the
  prefix or the call and left the literal behind it readable. A value after
  `:=` (`password := "…"`, `password := []byte("…")`, or `TOKEN := …` alone at
  the end of its line): redaction took the `=` for the value. The value of a
  subscript that names a secret in quotes (`os.environ["PASSWORD"] = "…"`,
  `$config['password'] = '…'`, `headers["X-Api-Key"] = "…"`), which redaction
  did not read. Each was readable in Event 3.0 evidence, action records, hooks
  records and session-record text. The step that runs last now masks it. A
  prefix has at most three characters (`b`, `rb`, `u8`, `N`, `@`, `$`). A call
  only holds a value when it is a secret's type (`SecretStr`, `SecretBytes`,
  `Secret`, `SecretString`, also with `::new` or `::from`), a conversion
  (`String::from`, `str`, `bytes`, `[]byte`), `Some` or `Ok`, or one of these
  inside another (`Some(String::from("…"))`); its literal is masked and the
  call stays readable. The literal of any other call stays readable, also after
  a colon: the name a getter reads (`os.getenv("…")`), an encoding, a tuple's
  first item. Redaction masks the call's name after `=` or a colon, so the step
  reads it in the text before redaction; a literal that the same text holds
  after a secret's name in such a call or behind a prefix is masked behind any
  other call too. A literal directly behind the masked part counts when it is
  closed, in single quotes only without blanks, and not before a `]`, `:` or
  `=`, where it is a key. After a colon it can stand on a later line, and it is
  masked unless the text before redaction holds it after a secret's name and a
  colon only behind another call; where that text does not show it so (a line
  break or a leading path in it, a URL's user name), it is masked as before.
  After `=` or a blank, where another rule masked part of it (a path), it
  counts when the text before redaction holds such a literal after a secret's
  name, with other text in place of each marker. Of more than 64 such literals
  in a text, none is compared that way, and such a literal is masked. After `:=`
  an unquoted value counts only as the last word of its line; evidence joins its
  lines, so a word alone at the end of a field counts too. `TOKEN := $(shell …)`
  stays readable, as `TOKEN = $(shell …)` does after its first word. Still
  readable: a literal in another call (`Buffer.from("…")`, `vault.Secret("…")`)
  or behind a longer word (`--token text="…"`), a literal behind a prefix that
  the text cuts off before its closing quote, a second literal
  (`f("user", "…")`, `"a" "…"`), a literal in backticks in a call, a subscript
  with a name without quotes or before a `:` (`config[password] = "…"`), a
  secret's name passed to a call (`setenv("PASSWORD", "…")`), `?=`, `+=`, `||=`
  and a comparison (`password == "…"`, `token=="…"`), and in session-record
  text a value on the line after `name:` (`password:` and `  SecretStr("…")`
  below it): session text keeps that line break escaped as `\n`, which
  redaction reads as the name's value. Rule matches, scores and evidence hashes
  are unchanged. Records already written are not rewritten and keep validating
  as before, also those that show such a value: search stored output for these
  spellings, rotate the credential, and restrict or delete the copy. The
  `record_key` of an affected session record changes, with the same effects as
  for the declarations above.
- Security: action and hooks records no longer show the first word of a secret
  after a quote that the command never closes, as in
  `export API_TOKEN="…; curl …`. Telltale reads such a command in two parts, and
  the evidence showed the line break between them, where redaction ends a value.
  Event 3.0 evidence and session-record text were not affected. The quote and
  the first word after it are now masked, in addition to all that redaction
  hides there. The other words of such a secret stay as redaction leaves them,
  as does the rest of the command: readable, unless the evidence was cut and
  the quote hides them. Records of commands without such a quote are not
  changed by this, and matches are where they were. A match that starts or ends
  inside what is masked no longer has a highlight. Most stored records
  that show such a value already failed validation (`unredacted_text`), but one
  after `--auth` or a similar name passes: rotate the credential, and restrict
  or delete the stored copy.
- Security: the `file_path` and `url` evidence of an action or hooks record no
  longer shows what the `command` evidence of the same call masks. `file_path`
  evidence lists the words of a command in every way a shell may read them,
  without the word a command starts with and most words once. So a secret
  could stand there without its name, as in `$password = "…"`, or after a name
  that was listed already, as in `tool --password \"…\"` or two `--token`
  options in one `bash -c` script. The same was true of a path that `command`
  masks: `C:\Users\…` stayed readable without its separators. Such a word is now
  shown as a marker, as is every other word that `command` hides with the
  secret. `url` evidence repeats the command and showed a secret after a quote
  that the command never closes. Event 3.0 evidence and session-record text were
  not affected. Matches, scores, replay identities and the evidence of commands
  that mask nothing are unchanged, and the extra redaction of a command this
  takes is not charged to the work budget. A match inside a word that is now
  masked no longer has a highlight. A stored record that shows such a value
  still validates, so search for it: rotate the credential, and restrict or
  delete the stored copy.

### Other changes and fixes

- Action and hooks records are no longer written with text that their readers
  refuse because redaction would still change it. A reader refuses a record
  whose text redaction's passes would still change, and drops the record whole.
  The passes can change their own output when they read it again: a quote left
  open before a line break runs on into the next words once lines are joined, a
  cut ends inside a marker or a URL, a path starts after `[encoded-blob]`.
  Crafted text can force this. Such record text (evidence, context text,
  rationales) is now corrected or withheld. A corrected record text shows no
  byte that the record text before it hid, and no word that the reader's own
  reading of it masks. The readers' check and the word check run on every
  corrected text, which redaction also leaves as it is. Where no correction
  passes, the text is withheld: the evidence is empty with `elided_before` and
  `elided_after` set and no highlight, context text is empty, and a rationale is
  empty or, where a rule's explanation is withheld, the default `risk
  contribution`. A corrected excerpt has no highlight. The record keeps its
  rules, scores and hashes. Text the readers accept keeps every byte, events and
  session-record text are unchanged, and the step is not charged to the work
  budget. Records already written are not rewritten. A custom rule's explanation
  that redaction makes longer than 256 bytes can still make a record fail its
  schema.
- Reading session records is no longer slow on crafted text. A long run of
  characters a URL scheme can hold (`.`, `-`, `+`, letters, digits) with a
  percent escape such as `%20` in it took time with the square of its length:
  about 4 seconds for a 64 KB message, and most of a minute for a session file
  under 1 MB. In a full transcript (`SessionRecordText::Full`), so did one long
  line with many URLs, at a lower cost. Anything that writes text an agent reads
  can put such a run in a session. This concerned
  `Pipeline::read_session_records` and `telltale investigate transcript`.
  Neither kind of text takes time with the square of its length any more. Scans
  already bound this work. Redacted text, record keys and the work an evaluation
  is charged are unchanged.
- Reading session records is no longer slow on a run of doubled escapes such as
  `\\n\\n`, which a JSON text inside another holds. Each escape looked like the
  start of a Windows network path and was read to the end of the run, so one
  5 KB tool call could take 0.3 seconds, and a session file of 520 KB half a
  minute. This concerned `Pipeline::read_session_records` and
  `telltale investigate transcript`. Redacted text, record keys and the work an
  evaluation is charged are unchanged.
- A session's records are found by the id that output reports for it. An id
  that is not all lowercase, such as an ordinary OpenCode id, is reported as a
  hash. `Pipeline::read_session_records` and `telltale investigate transcript
  --session` hashed that hash again and returned no records, and `--session`
  did so for the raw id too. Both now take either form, as documented. Text in
  the form of a reported hash always names the session with that hash: a session
  stored under such text is found by the id reported for it, and no longer in
  place of the other one. An empty `--session` is now refused
  (`pipeline_invalid_options`); it used to print no records.
- An OpenCode or OpenClaw SQLite store in which only the query planner's
  statistics are damaged is now scanned. It used to fail as unreadable.
- Embedding: `ActionFinding::session_record_link()` names the session record of
  the tool request an action is on
  ([#409](https://github.com/Dark-Roast-Cyber/telltale/issues/409)). Its
  `ordinal()` and `record_key()` are the ones `Pipeline::read_session_records`
  returns for that call, so a host can place an action in a transcript without
  comparing times. However many calls have an action, each link has the ordinal.
  Keys have a limit: one scan of a source computes them for calls with up to
  64 KiB of arguments in total, about 300 short commands. Past that
  `record_key()` is `None`: the position is exact, but a store rewritten since
  the scan is then not noticed. An action on an OpenCode call's
  execution or result links to its request. Every other action has no link, such
  as one on a result stored on its own or on a message, and so does a source
  without a provable order, such as a hook journal or a legacy OpenCode store;
  see
  [from an action to its record](docs/embedding.md#from-an-action-to-its-record).
  Existing ordinals, record keys, action records, Event 3 and resume tokens do
  not change.

### Upgrading from 0.8.4

- **Event 3.0 is unchanged.** Scanner state stays version `1.0`. The bundled
  rules and the record schemas are unchanged, so the rule set's fingerprint
  does not change. Rule matches, scores and evidence hashes are unchanged; the
  redacted text of affected evidence differs, and in action and hooks records a
  highlight can be dropped and an excerpt can be cut again (`elided_before`,
  `elided_after`). The first scan after the upgrade can emit an affected
  detection once more, with the value masked.
- **Stored output.** Events, action and hooks records and session-record text
  already written keep any value they show, and stored action and hooks records
  keep validating as before. Search stored output for the forms listed under
  Security, rotate any credential found there, and restrict or delete the
  stored copy; do not edit a record to make it validate.
- **Session-record cursors.** The `record_key` of a session record whose text is
  now masked differently changes. Drop a saved cursor that fails as
  `session_record_cursor_changed` and read that session again from the
  beginning.
- **Withheld record text.** Action and hooks records that readers used to refuse
  because redaction would still change their text are now written. Where their
  text is withheld, the evidence is empty with `elided_before` and
  `elided_after` set, context text is empty, and a rationale can be the default
  `risk contribution`. Show such evidence as withheld. Readers of 0.8.4 accept
  these records.
- **Cost.** The reads of the new redaction steps are not charged to the work
  budget. Ordinary text takes about as long as before; text written for it can
  make a scan take a few times as long.
- **CLI.** `telltale investigate transcript --session ""` is now refused
  (`pipeline_invalid_options`) instead of printing no records.
- The Rust 1.89 minimum for embedders is unchanged. Crates.io publication
  remains deferred.

## 0.8.4 — published stable (2026-12-10)

0.8.4 redacts credentials that stayed readable directly after an escape or a
color code. It also contains four breaking changes, listed below: check them
before upgrading if you embed the crates, pass `config/rules/tool-call-regex.yaml`,
or store session-record cursors. If you store action or hooks records, read
[Compatibility and operator impact](#compatibility-and-operator-impact) first.

### Security

- Security: a credential directly after an escape or a color code is now
  redacted. The letter or digit that ends the sequence hid where the token
  began, so it stayed readable, most often at the start of a line in JSON
  text (`\n`), such as the body of a file-write tool call. The positions are
  JSON escapes (`\n`, `\t`, `\uXXXX`), character escapes (`\x0a`, `\0`,
  `\012`), percent escapes (`%0A`), terminal control sequences (`ESC[32m`,
  `ESC(B`) with the escape character raw or written `\u001b`, `\u{1b}`,
  `\x1b`, `\033`, `\e` or `^[`, and colors that lost it (`[32m`). Affected
  were GitHub (`gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`), GitLab
  (`glpat-` and every other `gl…-` prefix), npm (`npm_`) and Hugging Face
  (`hf_`) tokens, `sk-` keys such as `sk-proj-` and `sk-ant-`, Slack `xoxc-`,
  `xoxd-` and `xoxe-` tokens, `Bearer` and `Basic` values, and some
  single-case runs of 20 or more letters. Event 3.0 evidence and
  session-record text now redact them, and a path directly after one. Text
  built so that this masking never settles, or makes it several times as long,
  is left as before. Two kinds of text stay: an ordinary word after `Basic` or
  `Bearer` where the sequence is not a JSON escape, such as a colored heading,
  and what follows a link that ends in either word. Not yet recognized are an
  encoded space after either word (`Bearer%20<value>`) and a URL-encoded JSON
  escape before a token (`%5Cn`). Rule matches, scores and evidence hashes are
  unchanged. The `record_key` of an affected record
  changes, so a saved cursor on one fails once as
  `session_record_cursor_changed`: read that session again from the beginning.
  The first scan after the upgrade can emit an affected detection once more,
  with the token masked. Events already written are not rewritten, and a stored
  action or hooks record that still shows such a token no longer validates, so
  qualify producer and consumer privacy pins together.
- Action and hooks records with a `file://` path in their evidence now
  validate. Redaction added a `]` to the path marker on every further reading,
  so consumers rejected them (`invalid_action_record`). For the same reason a
  session record with such a path was withheld whole; it now shows its text,
  and its `record_key` changes.

### Breaking changes

- **NOTE: breaking change in a patch release.** `telltale-detect` no longer
  exports the native `MatcherSpec` operator engine: `MatcherSpec`,
  `MatcherOperator` and its `Operator` alias, `CompiledMatcher`,
  `MatcherEvaluation`, `MAX_MATCHER_DEPTH`, `MAX_MATCHER_BRANCHES`, and
  `ObservationMatchSpec` with its `ObservationMatchContent` alias. The
  `DetectionError` variants only that engine returned are gone too:
  `InvalidOperator`, `InvalidValue`, `InvalidPattern`, `PatternTooLong`,
  `EmptyBooleanGroup`, `BooleanDepthExceeded` and `BooleanBranchLimit` (codes
  `invalid_operator`, `invalid_value`, `invalid_pattern`, `pattern_too_long`,
  `empty_boolean_group`, `boolean_depth_exceeded` and `boolean_branch_limit`).
  No rule matched through the engine: Rule v1 compilation used it only to
  check targets and collect required capabilities, which it now does through
  the selector registry. Rule v2 rules compile and match exactly as before,
  with unchanged fingerprints, semantic identities and required capabilities,
  and a rule with more than 64 matchers is still rejected. Build detectors
  from rules with `compile_rule_v1` instead. Removals like this normally wait
  for a minor release; 0.8.0 is recent enough that this one ships in 0.8.x.
- **NOTE: breaking change in a patch release.** The bundled default rules now
  live only in the binary. `config/rules/tool-call-regex.yaml` is removed from
  the repository and from the `telltale-cli` crate package (release archives
  never included it). Detection is unchanged. If you pass it with `--rules`,
  drop the flag, since the same rules are built in. If you combine it with
  `--no-default-rules`, write a copy with `telltale rules export-default
  --output <file>` and pass that file instead, or the command loads no rules.
  To inspect or fork the defaults, run `telltale rules export-default`.
  Changes like this normally wait for a minor release; 0.8.0 is recent enough
  that this one ships in 0.8.x.
- **NOTE: breaking change in a patch release.** The `protected-assignment`
  Cargo feature and the `telltale_core::assignment` module
  (`ProtectedAssignmentStore` and its types) are removed. Scans, watch and
  hooks never used them. Embedders that enabled the feature drop
  `features = ["protected-assignment"]`. The new build leaves an existing
  store directory untouched; keep it if you may roll back to a build that
  used it. Sources without stable coordinates still fail closed with
  `replay_unverifiable`. Removals like this normally wait for a minor release;
  0.8.0 is recent enough that this one ships in 0.8.x.
- **NOTE: breaking change in a patch release.** The text of a tool-call
  record from `Pipeline::read_session_records` and `telltale investigate
  transcript` is now the call's reported arguments for every source
  ([#410](https://github.com/Dark-Roast-Cyber/telltale/issues/410)):
  canonical JSON, or the string itself when the arguments are one string. Two
  cases change. A Codex web search was its query text and is now the JSON of
  the search action. A `copilot.process_log` call was the raw logged request
  and is now the JSON of its arguments; a request that is not JSON stays as
  it was. The `record_key` of a record changes with its text, so a saved
  cursor that rests on such a record fails once as
  `session_record_cursor_changed`: drop the cursor and read that session again
  from the beginning. A caller that reads a Codex search query from the text
  takes it from the `query` and `queries` members instead. Other records,
  detection and Event 3.0 are unchanged. The form is now documented as part
  of the Supported session-record contract. Changes like this normally wait
  for a minor release; 0.8.0 is recent enough that this one ships in 0.8.x.

### New experimental rules

- Rules: three experimental, zero-point hunt rules mark Git forge credential
  access on the timeline ([#372](https://github.com/Dark-Roast-Cyber/telltale/issues/372)).
  `credential.git_forge_harvest` matches a read, copy, encoding or send of a
  Git or GitHub/GitLab CLI credential store (`~/.git-credentials`,
  `~/.config/git/credentials`, a checkout's `git-credentials-<uuid>.config`,
  the `gh` `hosts.yml` or the `glab` `config.yml`).
  `credential.git_forge_token_read` matches a token display that names no
  store: the persisted checkout authorization header, a credential helper
  `fill` or `get`, or `gh`/`glab auth status --show-token`.
  `credential.git_forge_token_request` marks `gh auth token`,
  `glab config get token` and GitHub Actions OIDC or runtime token
  variables. A match alone adds no score and hooks do not ask; the first
  two supply the credential step of `chain.harvest_then_exfil` and
  `chain.credential_then_publish`.
- Rules: `exfil.azcopy_upload`, an experimental, informational, zero-point
  hunt rule, marks AzCopy uploads on the timeline
  ([#363](https://github.com/Dark-Roast-Cyber/telltale/issues/363)). It
  matches an AzCopy `copy` or `sync`, under any alias, whose source is a
  local path or standard input; downloads, service-to-service copies, help
  output and text that only names the command do not match. A match alone
  adds no score and hooks do not ask; it supplies the exfiltration step of
  `chain.harvest_then_exfil` and `chain.secret_then_network`.

### Other changes and fixes

- Two unreferenced draft schemas, `detection-content-v2-draft` and
  `telemetry-profile-draft`, are removed from `schemas/`.
- A scanner that finds no sources no longer writes a `source_discovery`
  `health` event on every full scan. It writes one on the first run and one
  each time the source inventory changes, like any other scanner. A source that
  comes back after the last one was removed is reported as `added`, not as a new
  baseline. If you used the repeated event to see that a scanner is alive, turn
  on the [liveness heartbeat](docs/telemetry-output.md#liveness-heartbeat).
- Codex `web.search` extension items are no longer quarantined as
  `unsupported_completed_item`. When the rollout also holds the model's
  `web.run` call with the same call id earlier in the rollout, the item
  repeats that call: it is checked and counted but not projected, and the
  call's own output, when present, is its one linked result. Only records
  before the item decide, so appending to a rollout never changes the
  decision. Otherwise, as for a search made from a code-mode script or an
  item that precedes its call, the item is the only record of the search
  and maps to one `web_search` tool result with no matching request and no
  success claim. In both cases a `web.search` item with an unknown action
  is quarantined as `unknown_discriminator`, and a malformed one fails the
  source. In `Pipeline::read_session_records`, a projected item adds one
  tool-result record, so later ordinals in that rollout are one higher.
  Existing record keys do not change.
- The investigation timeline (`SessionInvestigator`) now links a tool call to
  its results when the harness stores more than one result record for that
  call, as Codex does for a direct MCP or command call: the completed item and
  the call's output. The call links to its first result and each result links
  to the call; before, none of them was linked. A call id with several calls,
  or with a result before its call, still links nothing. Only
  `linked_entry_index` changes: both records were already read by detection,
  and Event 3.0, scores, and the ordinals and record keys of
  `Pipeline::read_session_records` are unchanged.
- `telltale config validate` no longer warns about `insecure_skip_verify` on
  an `outputs.d` sink with `enabled: false`, which never connects. Enabled
  sinks warn as before. The `allow_insecure_http` and inline-secret warnings
  are unchanged.
- `openclaw.agents` no longer selects the zstd archives OpenClaw keeps
  beside its sessions (`<sessionId>.jsonl.<deleted|reset>.<timestamp>.zst`
  and `cold/*.jsonl.zst`), so a scan no longer reports a `source_read`
  failure for each one. Their content is still not read; `openclaw.sqlite`
  reads those rows while the session is in the agent store. The source
  catalog records the exclusion as `excluded_suffix`, and
  `telltale_discover::clients::SourcePattern` gains `FileNameContainsExcept`.
- `openclaw.agents` no longer selects the plain JSONL deletion and reset
  archives an OpenClaw runtime without zstd writes
  (`<sessionId>.jsonl.<deleted|reset>.<timestamp>.<generation>`), so a scan no
  longer reports an `unknown_discriminator` failure for each one. They hold
  agent-store rows that `openclaw.sqlite` reads while the session is in the
  store; a session created and deleted between two scans is still not read.
  Transcripts that older OpenClaw releases renamed to
  `<sessionId>.jsonl.<deleted|reset>.<timestamp>`, without a generation, are
  selected as before. The source catalog records the exclusion as
  `excluded_hex32_after`, a field of `FileNameContainsExcept`.
- `copilot.process_log` reads a tool request whose arguments text holds a
  line break, such as JSON spread over several lines. One such request used
  to fail the whole log with `invalid_body`, so a scan detected nothing in it
  and `Pipeline::read_session_records` returned no records. JSON spread
  over lines now reads as it would on one line; other text keeps its line
  breaks in `tool.arguments` and has no `tool.searchable_arguments`. Requests
  without a line break are unchanged.

### Compatibility and operator impact

- **Event 3.0 is unchanged.** Scanner state stays version `1.0`.
- **Rule set.** The four new bundled rules change the bundled rule set's
  fingerprint and every `semantic_identity` that includes it, once. Treat it
  as a semantic rebaseline, like any rule change. A Git forge credential read
  or an AzCopy upload that completes a chain now adds that chain's points,
  which can turn a hooks ask into a deny: `cat ~/.git-credentials` followed by
  a file upload now scores 95. Disable the rules by name if you do not want
  them.
- **Stored records.** Stored Event 3.0 events still parse, but keep any
  credential they already show. Stored action and hooks records that show one
  are now rejected on readback (`unredacted_text`, or `invalid_action_record`
  for an action inside a hooks record). In both cases, rotate the credential
  and restrict or delete the stored copy; do not edit a record to make it
  validate.
- **Session-record cursors.** Drop a saved cursor that fails as
  `session_record_cursor_changed` and read that session again from the
  beginning.
- The Rust 1.89 minimum for embedders is unchanged. Crates.io publication
  remains deferred.

## 0.8.3 — published stable (2026-12-09)

0.8.3 replaces `v0.8.2`, which was tagged but never released. It contains
the changes prepared for 0.8.2 and the serde update below.

### Security

- **A crafted JSON record no longer aborts the scanner or a hook
  ([GHSA-p6x2-7w79-mwr5](https://github.com/Dark-Roast-Cyber/telltale/security/advisories/GHSA-p6x2-7w79-mwr5)).**
  Releases 0.7.0-rc.2 through 0.8.1 built `serde_json` with its `raw_value`
  feature at a version affected by RUSTSEC-2026-0650. One record nested
  through serde_json's private `RawValue` token made `scan`, `watch` or a
  `hooks` hook process overflow its stack and abort; a scan stopped before
  writing any event or state, on every run, until the record was removed.
  `serde_json` 1.0.157 or later is now required. The record is now an
  unreadable line like any other: its session file is reported as a source
  parse error and other session files are read. RUSTSEC-2026-0649, fixed by
  the same update, is not known to affect Telltale. Embedders on an earlier
  Telltale can require `serde_json` 1.0.157 or later in their own lockfile.
- **Redaction at the input bound
  ([GHSA-whm6-59fm-5q44](https://github.com/Dark-Roast-Cyber/telltale/security/advisories/GHSA-whm6-59fm-5q44)).**
  When the 4,096-byte input bound cuts through a fragment, room for the
  `[truncated-tail]` marker is now reserved at a whole-fragment boundary, so
  the preceding fragment is kept whole or dropped. See the advisory for
  impact and affected versions.

### Changes since 0.8.1

- Copilot CLI: new source `copilot.session_events` reads version-1
  `session-state/<session-id>/events.jsonl` under `~/.copilot` or an absolute
  `COPILOT_HOME`, mapping main-agent messages and tool requests with results
  correlated by call ID; child-agent and unsupported records are quarantined.
  The project-local `copilot.process_log` reader is unchanged. Bounded live
  runs of CLI 1.0.117 were read on Linux and macOS; genuine Windows sessions
  have not been exercised.
- Windows installer: `-WithScheduledTask -ScheduledDiscovery Environment`
  creates `TelltaleScan` with `--root .`, so the scheduled scan uses the same
  environment-resolved discovery as an ordinary `telltale scan --once`, read
  from the task process environment. Fixed user MCP configuration paths then
  resolve against the task working directory rather than the profile. The
  default (`Profile`) keeps the previous explicit profile root. The existing
  scope is retained on upgrade; `-WithScheduledTask` still enables the task.
  To change scope, uninstall without `-PurgeData` and reinstall.
- `scan` and `watch` can defer JSONL session files above an operator-selected
  size with [`scan.max_source_bytes`](docs/install.md#source-admission) in
  `settings.d`. Unset adds no cap. A deferral leaves source progress and exit
  status unchanged and reports partial coverage in the scan summary. This
  setting checks file size; it does not bound memory use. Once a file fits,
  a new scan can read it; use `watch --initial-scan` to check unchanged files
  at startup.
- Event 3.0 evidence, including scanner-error evidence, no longer ends in a
  partial replacement marker when truncated. A cut inside a marker moves to
  the marker's start, before the `[truncated]` suffix. Other Event 3.0 fields
  and action and hooks record text keep the existing cut. The Event 3.0 shape
  is unchanged. When affected sources are re-evaluated after upgrading, the
  changed evidence can cause an event to be emitted once more.
- `scan` and `watch` share a session file's successful content fingerprint
  for the rest of the scan, instead of rereading the file for baseline
  accounting and again for every candidate event. A failed fingerprint read
  is still retried on its next use. On a synthetic 64 MiB Claude session with
  26 candidate events, bytes read by an unchanged scan process fell from about
  1.8 GiB to 128 MiB (excluding the scan's hash of its own executable; not
  disk I/O). A content-backed file that changes during a scan keeps that
  scan's first complete sample; the next scan samples it again. SQLite still
  samples file metadata on each use. State format is unchanged.
- `serde`, `serde_core` and `serde_derive` are updated to 1.0.230 because
  crates.io yanked 1.0.229.

### Compatibility and operator impact

- **Event 3.0 is unchanged.** Scanner state stays version `1.0`.
- The first scan after upgrading can report Copilot CLI sessions from
  `session-state` that earlier versions did not read.
- Where evidence text changed (the Event 3.0 marker cut and the input-bound
  redaction), a re-evaluated source can emit an event once more.
- A session file that made earlier versions abort is now reported as a
  source parse error: a `scanner_error` event, plus an `operational_alert`
  when none of a client's sources could be read.
- Embedders need `serde_json` 1.0.157 or later. Supported embedding APIs and
  the Rust 1.89 minimum are unchanged. Crates.io publication remains
  deferred.

## 0.8.1 — published stable (2026-12-03)

### Changes since 0.8.0

- OpenClaw: `openclaw.sqlite` rows stored zstd-compressed in `event_zstd` are
  decoded and read like `event_json` rows, in scans and session records,
  instead of being quarantined as `compressed_native_cell`. Decoding is bounded
  by the 8 MiB record limit: a frame whose stored size, declared window,
  declared content size or decoded size exceeds it is quarantined as
  `oversized_native_cell`, and a corrupt, truncated or checksum-failing frame
  as the new code `invalid_compressed_cell`. `compressed_native_cell` now only
  marks a frame that needs a zstd dictionary. Decode work, including that of
  frames that fail, counts toward the 128 MiB source bound in a scan and
  toward the window budget in a session-record read.
- New `telltale-sources` feature `zstd`, enabled by `opencode-sqlite`:
  `compression::decode_zstd` decodes one zstd frame up to an output limit with
  the pure-Rust `ruzstd` decoder (0.9.1 or later, which fixes
  RUSTSEC-2026-0344), verifying frame checksums.
- Activity accounting names every tool call in a native record that holds
  several (Claude, Codex content blocks, Pi, OpenClaw and Qwen). Before, only
  the first call's name reached `tool_names` and the baseline, so a tool that
  always followed another in the same record was never learned. Detection
  rules were not affected. `record_counts.tool_call` still counts the record
  once, and its paths and hosts still count once. Accounted names also follow
  what projection emits: a record's content blocks come before its envelope
  tool name (Codex, OpenClaw, Qwen) or its `tool_calls` entries (OpenClaw,
  Qwen). Calls without a name each count as `unknown`.
- MCP usage summaries count `unattributed_tool_calls` per call, including
  when a record holds several calls or mixes MCP and other tools.
- A record whose tool-call time is rejected for accounting is quarantined as
  `invalid_native_contribution` instead of failing the whole source.
- OpenClaw JSONL and Qwen: a record whose tool-call name or request input is
  rejected for accounting is quarantined by itself as
  `invalid_native_contribution`, as Claude, Codex and Pi already did, instead
  of failing the whole source. The rest of the source is still read.
- Release builds lock `pin-project-lite` 0.2.19 in place of the yanked
  0.2.17. No behavior changes.

### Compatibility and operator impact

- **Event 3.0 is unchanged.** Scanner state stays version `1.0`, and
  transcript defaults are unchanged: tool results stay off and full
  transcripts stay opt-in for embedders.
- After upgrading, a tool that was hidden behind an earlier call in the same
  record can appear as new to the baseline once, so a one-time
  `baseline.deviation` is possible. Detection rules are unaffected.
- When a scan next reads an OpenClaw SQLite store, it can produce activity
  and detections for compressed rows that earlier versions quarantined.
  Map the new quarantine code `invalid_compressed_cell`.
- The `zstd` feature exposes the Unstable `compression::decode_zstd` API
  in `telltale-sources`. Supported embedding APIs and the Rust 1.89 minimum
  are unchanged. Crates.io publication remains deferred.

## 0.8.0 — published stable (2026-12-01)

### Capabilities and fixes since 0.7.5

- Rule v2, Telltale's Sigma profile, is the rule format, and all shipped
  content uses it: bundled rules and chains, hooks self-protection rules,
  examples and the community package 0.2.0. Rule catalog v2 and package format
  v2 replace their v1 forms. See the [rule format reference](docs/rule-format.md).
- New command `telltale hooks` evaluates Claude Code, Codex CLI and Copilot
  CLI tool calls before they run, plus OpenCode as a request-only pilot and Pi
  through a manually installed extension. It is configured through
  `settings.d` `hooks:` and detect-only by default. The long-lived evaluator
  runs on Linux and macOS over a user-private socket and on Windows over a
  named pipe that admits only the same user. Hooks records carry
  `telltale.action.v2` for a client action record v1 cannot name, such as Pi.
- New and changed sources: `pi.sessions`; `openclaw.sqlite` (with the
  `opencode-sqlite` feature); current Qwen Code ChatRecord lines; Codex
  `McpToolCall` items as tool results named `mcp__<server>__<tool>`; Claude
  Code 2.1.332 bookkeeping entries counted instead of quarantined. Discovery
  honors `PI_CODING_AGENT_DIR`, `PI_CODING_AGENT_SESSION_DIR`, `QWEN_HOME`,
  `QWEN_RUNTIME_DIR`, `OPENCLAW_STATE_DIR` and `OPENCLAW_HOME` beside
  `CLAUDE_CONFIG_DIR`.
- Session records and `telltale investigate transcript` read one session's
  redacted records in store order, with tool results off by default. Full
  transcripts (`SessionRecordOptions::full_transcript()`) are opt-in for
  embedders; Telltale's own outputs and CLI ship none.
- A tool value over its canonical bound is replaced instead of dropping the
  whole call, so the call's other facts are evaluated. Each affected window
  reports a content-free `canonical_values_bounded` scanner error, and the
  summary lists the units.
- Durable delivery runs on Windows, with the outbox and Hooks storage
  restricted to the user, `SYSTEM` and `Administrators`. Best-effort Elastic
  delivery resends bulk items that fail with 408, 429 or 5xx within
  `retry.max_attempts`.
- `scan` and `watch` take `--summary counts`, which the Linux timer, a new
  macOS LaunchAgent script and the Windows Scheduled Task use.
- Native action reading covers PowerShell web cmdlets, curl and wget option
  values, commands run through another program and object-storage uploads;
  upload actions report destination facts. Redaction covers more Windows path
  forms and more token families.

### Compatibility and operator impact

- **Event 3.0 is frozen and unchanged.** Scanner state stays version `1.0`
  with the same fields as 0.7.2 to 0.7.5; no migration runs.
- **Rule v1 and package format v1 are removed**, with no automatic
  converter. A Rule v1 document in any rule tier fails to load. Rewrite custom
  rules by hand with the migration guide's key mapping; a replacement of a
  bundled rule keeps its `id`.
- **The native action profile is 19**, so every `semantic_identity` changes
  once (replay identities do not), and the community package's rule set
  fingerprint changes once. The first 0.8 scan re-emits changed detections;
  rebaseline as after a rule change.
- Bundled detections change: `execution.encoded_payload` requires an
  execution step, the controlled-domain rule is split, and four rules are new.
  Review saved searches, policies and overrides that name them.
- Replaced tool values alone no longer count in the health event's
  `scanner_error_count`, so they do not hold `telltale status` at
  `scanner_errors`. Map the new `canonical_values_bounded` error code.
- The Linux installer still refuses a scan-unit drop-in directory and now
  names it; move those options into `settings.d`. On rollback, restore the
  backed-up unit files and run `systemctl --user daemon-reload` before
  reinstalling the older release, whose installer refuses the 0.8 unit.
- Windows reads system configuration from `%ProgramData%\telltale`, which only
  administrators may change; an existing `\etc\telltale` fails the load.
- Embedding crates require **Rust 1.89**. `telltale-core` gains a default
  `hooks` feature; Rust API changes are listed in the migration guide.
  Action record v1 is unchanged; move producer and consumer pins together
  when adopting v2.
- Follow the [migration guide](docs/migrations/0.8.0.md) and
  [installation instructions](docs/install.md). Crates.io publication remains
  deferred.

---

## 0.8.0-rc.2 — published prerelease (five-platform native verified)

Changes since `v0.8.0-rc.1`.

- Hooks has a Pi adapter (`telltale hooks pi hook`), reached through a
  forwarding extension, `scripts/hooks/pi-extension.mjs`, that is installed
  by hand. It forwards Pi's `tool_call` requests only and blocks with
  `{block: true, reason}`. Self-protection rules cover Pi's extension
  directories and settings files, `--no-extensions`, `--agent-dir` and
  `PI_CODING_AGENT_DIR`. The adapter is built from Pi 1.7.0 source and
  synthetic payloads; no Pi binary has been captured or run with it. See
  the [Pi contract](docs/hooks/harnesses/pi.md).

- Hooks records carry `telltale.action.v2` records for a client that frozen
  action record v1 cannot name, such as `pi`. Before this, Hooks scored only
  v1 records, so a call from such a client was never denied. Records of the
  v1 clients are unchanged. The strict reader accepts one version per client
  ([action record versions](docs/hooks/adr/0005-telemetry-envelope.md#addendum-2026-11-29-action-record-versions)).
  `hooks status --json` can now list `pi`.

- Codex rollouts: map completed `McpToolCall` items (Codex 0.167) to one tool
  result instead of quarantining them as `unsupported_completed_item`. A
  paginated rollout persists them, and they are the only record of an MCP call
  a code-mode script makes. The result is named `mcp__<server>__<tool>`, never
  declared as a built-in tool, and carries the reported arguments, the text
  content as the direct result, `isError` and the terminal status; a
  malformed item fails the source like other completed items.

- Codex rollouts: count exact `additional_tools` response items, the tool
  declarations Codex places before a request, as bookkeeping instead of
  quarantining them as `unknown_discriminator`. The declarations are not
  projected; other shapes still quarantine.

- Claude Code transcripts: a message quarantined because its text exceeds
  the 64 KiB message budget now reports its `bound_category` (message content
  or content parts) and `bound_dimension` in `quarantined_units`, as other
  adapters do. It is still quarantined.

## 0.8.0-rc.1 — published prerelease (five-platform native verified)

- Hooks: the long-lived evaluator runs on Windows over a named pipe, with
  the same protocol, limits, deadlines and in-process fallback as the Unix
  socket, replacing `evaluator_unsupported_platform` there. The pipe is
  created as its first instance, refuses remote clients and admits only the
  user. The server checks each client's token, and before it sends anything
  the client checks the pipe's owner, ACL and mandatory label and the
  server's token: the same user, an integrity level no lower than its own,
  and neither an AppContainer nor a restricted token, so a sandboxed process
  of the same user that takes the pipe name gets no payload and decides no
  verdict. Autostart inherits no handles. The Windows executable identity in
  the evaluator fingerprint now includes the file index. Tested on Windows CI
  with real pipes, the binary and a Low-integrity evaluator process; no
  Windows latency figures or harness runs.
- Hooks: on Unix, an evaluator write now ends at its deadline even when the
  peer drains the socket a little at a time, and a write to a peer that
  closed fails with `EPIPE` instead of raising `SIGPIPE` in the host.

- `scripts/telltale-launch-agent` installs, removes and reports a macOS user
  LaunchAgent that runs the same 5-minute scan as the Linux timer, using
  `launchctl bootstrap`/`bootout` instead of the deprecated `launchctl load`
  shown in earlier install docs.
- `scan` and `watch` take `--summary counts`, which prints the stdout summary
  without the per-unit lists `source_processing.quarantined_units` and
  `bounded_value_units` and keeps every count, status and warning. The Linux
  timer, the macOS LaunchAgent, the Windows Scheduled Task and the
  `config/examples/` units use it; `--summary full` stays the default. The
  Linux installer upgrades a unit generated without it.
- The health event's `scanner_error_count` no longer counts
  `canonical_values_bounded` (replaced over-bound tool values), so they alone
  no longer hold `telltale status` at `scanner_errors` or reach the
  `max_scanner_errors` alert. The `scanner_error` event and the summary
  counts and list are unchanged.
- The Linux installer's refusal of a scan-unit drop-in directory now names
  the directory and says to set scan options in `settings.d` instead.
  Drop-ins are still refused.
- CI runs the feature slices of `make ci-linux-test` and Clippy without
  default features on macOS and Windows, and the OpenCode Hooks plugin tests
  on macOS.
- Discovery honors harness relocation variables: `PI_CODING_AGENT_DIR`,
  `PI_CODING_AGENT_SESSION_DIR`, `QWEN_HOME`, `QWEN_RUNTIME_DIR`,
  `OPENCLAW_STATE_DIR` and `OPENCLAW_HOME`, alongside the existing
  `CLAUDE_CONFIG_DIR`. They are registry data, listed per source in
  `docs/catalog/sources.json`, read only by environment-resolved discovery,
  and added to the default roots. An explicit `--root` with one of them set
  reports `session_store_environment_ignored`.

- Qwen Code: current ChatRecord lines are read. Gemini `parts[].text`
  reaches message content, `functionCall`/`functionResponse` parts become a
  correlated tool request and result, and `type: system` records no longer
  reject the session file.

- OpenClaw: new source `openclaw.sqlite` discovers and reads the default
  agent store (`agents/<agentId>/agent/openclaw-agent.sqlite`, v2026.8.1 and
  later) read-only with the `opencode-sqlite` feature. Rows stored
  zstd-compressed are quarantined as `compressed_native_cell`, not read.
- Session records and `telltale investigate transcript` read `openclaw.sqlite`
  (with the `opencode-sqlite` feature), bounded and as full transcripts: one
  session at a time in `seq` order, with the same cursors, windows and errors
  as `opencode.sqlite`. Compressed rows count in `quarantined_units` and move
  no ordinal.
- Session records with a `root` reached through a linked directory (such as
  macOS `/var`) now read `opencode.sqlite` instead of failing as
  `source_read`; a link below the root is still refused.
- Codex: an empty `CODEX_HOME` is treated as unset.
- Durable delivery is enabled on Windows, replacing the previous fail-closed
  rejection. The outbox parent and database are owned by the current user,
  with a protected access control list granting only that user, `SYSTEM` and
  `Administrators` (the Windows counterpart of `0700`/`0600`, which root can
  read), and are refused unless they verify. Hooks state, telemetry and
  scratch directories get the same access control list on Windows, so a call
  with no state directory is evaluated there as on Unix. Tested with
  synthetic unit and CLI tests; no native Windows end-to-end run. See the
  [durable storage boundary](docs/telemetry-output.md#durable-storage-boundaries).
- Best-effort Elastic delivery resends bulk items that fail with 408, 429 or
  5xx within the sink's `retry.max_attempts`, instead of rejecting the batch
  after one attempt; exhausted retryable items report `http_status`. The scan
  warning for a failed remote delivery now names the failed sink.

- `telltale hooks status [--json]` reports installation, configuration,
  evaluator reachability, and bounded active telemetry without exposing
  raw paths or record text. `telltale hooks check --json` returns the same
  configuration view and exits non-zero for invalid configuration. Status
  reports TOML harness settings as `not_inspected` when present and readable
  within the size limit.

- Hooks records now rotate by size with configurable archive retention.
  `telltale hooks allow` searches kept generations, and the experimental
  `HooksRecordFeed` offers bounded strict readback with restart checkpoints
  and gap notices. A feed started in recent mode does not skip a record
  whose line was unfinished at its first poll. A record appended after a
  failed partial append is read; only the fragment is rejected. The writer
  refuses a records file with more than one hard link, as the feed does, and
  a FIFO swapped in during rotation cannot stall a hook.

- Downstream consumers can read `telltale_hooks.record.v1` with
  `HooksRecordV1::from_json`, including schema, redaction and embedded
  action-record validation. The consumer is available without the `hooks`
  feature; see [strict readback](docs/hooks/adr/0005-telemetry-envelope.md#addendum-2026-11-26-strict-readback).
- Hooks telemetry keeps readable, sanitizer-stable native labels up to 256
  bytes and writes deterministic stand-ins for the rest. See
  [bounded telemetry labels](docs/hooks/adr/0005-telemetry-envelope.md#addendum-2026-11-26-bounded-telemetry-labels).
- Hooks telemetry lines are capped at 16 MiB, including the line feed,
  and each envelope array at 1024 items. A runtime record over either bound
  is replaced by a `telemetry_record_too_large` error with the original
  record ID. `telltale hooks allow` skips oversized lines and refuses a
  grant whose lifecycle record would exceed the cap.
- A hook stdin read failure applies the unreadable-payload policy and writes
  a `payload_read_failed` error record; observe mode still returns no opinion.

### Privacy and historical export

- Redact NT object-namespace, mixed-width UNC, slash-variant drive and backslash
  home paths, including supported spaced final filenames. Preserve registry keys,
  URLs, command flags and ordinary escape sequences; lexical limits remain
  explicit in the [privacy model](docs/privacy-model.md).
- Redact a Windows path whose start is escaped more than twice, or whose UNC
  start and server separator are escaped to different widths, whole instead
  of leaving backslashes before the marker. Two paths joined by an escaped
  line break or tab (`\n`, `\r`, `\t`) are each redacted whole; before, the
  second path's tail could stay readable after the first marker. Such an
  escape after a path stays outside the marker where it cannot be a path
  component: after a file name with an extension, or in text whose separators
  are doubled. This changes redacted text, so qualify producer and consumer
  privacy pins together.
- Redact GitLab tokens (every documented prefix, such as `glpat-`), GitHub
  fine-grained tokens (`github_pat_`), Hugging Face (`hf_`) and npm (`npm_`)
  tokens, and the Slack `xoxc-`, `xoxd-` and `xoxe-` families. Before, a
  token whose body follows a `_` or contains `-` or `_` could stay readable
  in evidence, and as an upload destination path segment. A session or other
  structured identifier that contains one is now replaced by its hash. This
  changes redacted text, so qualify producer and consumer privacy pins
  together.
- Keep native rule-ID admission and emission credential-strict. Historical Event
  3 readback preserves exact `redacted.<64 lowercase hex digits>` replacements
  only in the five rule-ID fields, without granting provenance. Contribution
  ordering is restored after ID replacement without merging rows or relaxing
  validation. Correlation derived from replacement grouping IDs stays unsupported.
- Privacy changes do not rewrite canonical journals or queued bytes. Sanitized
  exports are views, not replay input; qualify producer/consumer privacy pins
  together before upgrading.

### Session records

- Add `Pipeline::read_session_records` and the read-only
  `telltale investigate transcript` command: one page of redacted records from
  one session source, in store order, with opt-in content classes (tool
  results off by default), record, page, and source byte bounds, and a cursor
  that reports a changed store as `session_record_cursor_changed`. OpenCode
  stores are read per session, oldest first; a page that found no match in
  its budget still names where to continue. Imported history is included and
  flagged. Failures are closed codes. See
  [session records](docs/embedding.md#session-records).
- Add full transcripts for embedders: `SessionRecordOptions::full_transcript()`
  (`SessionRecordText::Full`) returns each record's whole redacted text,
  never cut to a size, with the same cursors and keys as bounded reads. A
  long line is redacted in pieces that end only where cutting can be shown
  to change nothing. Text is withheld, and the record marked `truncated`,
  from where no boundary can be shown safe within the piece, past 256 KiB of
  text, or where the source read left a value out. Telltale's own outputs
  and CLI ship no full transcripts. Records also report `truncated` for a
  tool value the source read replaced, and a message of only whitespace is
  no longer a record in either mode: a saved cursor that points at such a
  record now fails as `session_record_cursor_changed`; start that source
  again from the beginning. See
  [full transcripts](docs/embedding.md#full-transcripts).

### Compatibility and operator impact

- **Action record v2 supports every known client.** Embedders can use
  `SourceScan::action_records_v2()` to serialize actions for clients such as
  Pi, with upload destination facts. v1 still works. Delivery keys and
  aliases match v1 for the same action. See the
  [0.8.0 migration guide](docs/migrations/0.8.0.md#action-record-v2).

- **The native action profile is 19.** Several changes below change what the
  native action reader records, so every `semantic_identity` changes (replay
  identities do not); rebaseline as after a rule change.

- **PowerShell web cmdlets and `PATCH` requests are read as uploads.** In
  action findings, `exfil.outbound_upload` now matches an
  `Invoke-RestMethod`/`irm` or `Invoke-WebRequest`/`iwr` call that sends a body
  (`-Body` with any method but GET, HEAD or OPTIONS, `-InFile`, `-Form`) or
  uses `-Method POST`, `PUT` or `PATCH`, and a curl or wget `PATCH`. Before,
  such a call with its URL as a separate word and a non-loopback host was read
  as a download; one written with attached `-Name:value` parameters, or sent
  only to loopback, was not read at all. A cmdlet call with no body and no
  upload method stays a download, as does `-Method Get`, `Head` or `Options`
  with a body. Parameters resolve by unambiguous prefix and take `-Name:value`;
  an unknown or ambiguous name never turns an upload into a download.
  `exfil.encoded_http` reads these cmdlets too, through a
  `[Convert]::ToBase64String(` call or a `$(` subexpression with `base64` in
  the URL or body a request sends, not in a header, where Basic authentication
  encodes. For `Invoke-WebRequest` that pairing counted anywhere in the
  command before, so one in an `-OutFile` value no longer matches; for curl,
  wget and fetch it still counts anywhere. Session events and the bundled rule
  patterns are unchanged. See the
  [0.8.0 migration guide](docs/migrations/0.8.0.md).
- **curl and wget options are read with their values.** In action findings, a
  URL that is only an option's value (`curl -e <url>`, `wget -U <url>`) is no
  longer a download; wget's `--input-file`, `--base`, `-i` and `-B` with a URL
  now are; and an option takes its value whatever it looks like, so
  `wget -O --post-data=x <url>` is a download, not an upload. An option the
  reader does not know keeps the next word an operand.

- **Session events read uploads to object storage as actions do.** For the
  bundled `exfil.outbound_upload`, a session event now also matches when
  the reading the native action view uses finds, in the command text the
  rule reads, an upload by the AWS CLI, gsutil or rclone, or GitHub CLI
  publication of a cloud credential file. Move and sync verbs, client
  options, wrappers and a body file given to `gh issue create` or
  `gh pr create` therefore raise the session finding that copy commands
  already did. The rule's own patterns still apply, so nothing that
  matched stops matching. Commands of an imported session are read the
  same way in session events, and still raise no action finding. That
  reading now also finds a client after a
  leading shell reserved word and in a command `find` runs with `-exec`,
  which adds action findings for uploads and downloads written that way.
  A custom copy of the rule keeps its own patterns alone. See the
  [0.8.0 migration guide](docs/migrations/0.8.0.md).

- **A Python one-liner that fetches a response and executes it is read as a
  download followed by execution (experimental).** A `python`, `python3`,
  `python3.x` or `py` invocation whose `-c` code passes the response of an
  HTTP(S) fetch to `exec` or `eval` now matches the
  bundled `network.download` in session events and action findings, and
  `chain.download_then_execute` links it as it links a download piped into
  a shell. Through `sudo` or `env` it links the same way; on a remote host
  or in a container it reads as a download there. See the
  [0.8.0 migration guide](docs/migrations/0.8.0.md).

- **Commands run through another program are read as the command they
  run.** The shared reading of transfers now reads the command run on a
  remote host (`ssh`), in a container (`docker exec`, `podman exec`,
  `kubectl exec … --`), under a runner (`watch`, `parallel`, `uv run`,
  `npx`, `aws-vault exec`), by another shell (`cmd /c`,
  `powershell -Command`, `pwsh -Command`), and the command that opens a
  brace group or a function body. A quoted command handed to another shell
  is read as a `bash -c` script is. Uploads and downloads written this way
  add action findings, and session findings for the upload rule. A
  download made on the local host is linked to a later local run of its
  file, and a download piped into a local shell is linked to that shell
  whichever program ran the download. See the
  [0.8.0 migration guide](docs/migrations/0.8.0.md).

- **A reference to the controlled tester domain is not exfiltration.**
  `network.controlled_test_domain.darkroast` (exfiltration, 45 points) now
  reads only a tool call's command, arguments and destination URL. A
  message or tool result that names the domain raises the new zero-point
  hunt rule `network.controlled_test_domain.mention` (category
  `network_reference`), which supplies no exfiltration chain step. A session
  that only names the domain scores 45 points less. See the
  [0.8.0 migration guide](docs/migrations/0.8.0.md).

- **Each hook has one deadline.** A hook's waits are now bounded together:
  25 s from its start, below the timeouts of 30 s or more that the tool-call
  hooks are installed with. The wait for the evaluator, the wait for the
  session's lock, the recovery budget and the piece time limit are each cut
  to what is left of it; the default waits fit in it, and a
  `hooks.evaluator.request_timeout_ms` raised well above its default can use
  it up. A tool call that
  has no time left before its evaluation starts is not evaluated: it records
  no decision and journals nothing, and gets the stricter of `on_error` and
  `on_unevaluable` (default `ask`) and one `error` record with the new code
  `hook_deadline`. A decision already evaluated is always delivered. One scan
  already in flight is not interrupted.

- **Hooks: tamper detection is on by default, tamper prevention is a
  choice.** The rules that detect tampering with hooks (`tth.tamper.*`) load
  by default and are tuned like any bundled rule: an override turns one off
  or changes its score, a policy can leave them out, a managed rule tier can
  replace one by name. `hooks.tamper_prevention.enabled: true` (default
  `false`, needs `hooks.self_protection_rules`) locks them: rule content
  that names one, or a policy under which one would not stay enabled, is
  then invalid configuration. Earlier development builds locked these rules
  whenever they were on: set `hooks.tamper_prevention.enabled: true` to keep
  that. What a harness applies on its own stays explicit and is in no
  default install: `settings --fail-closed` and `codex-cli execpolicy`. An
  `overrides.d` entry for a `tth.tamper.*` rule is left out by a pipeline
  that does not carry that rule (the scanner, a hook with the rules off)
  instead of failing as an unknown `rule_id`. See
  [Tamper prevention](docs/hooks/README.md#tamper-prevention). Embedding API:
  `hooks::config::RuleContent` has a new `tamper_prevention` field,
  `hooks::harness::Adapter` a new `harness_protections` field, and
  `telltale_rules::LoadedRules` a new `apply_override_document_skipping`.

- **`telltale hooks check` says what is in effect.** It prints the ask and
  deny thresholds, whether tamper prevention is on, how many self-protection
  rules run, and per harness what can block a tool call from inside the
  harness. `check --rules` adds one line
  per rule and chain the hook evaluates: enabled or what turned it off (its
  definition, an override, the policy), its score, the tier that defines it,
  and each override applied to it with the operator's reason. A rule build
  that fails now names its cause on stderr. `telltale rules show` gains
  `disabled by` and `overrides` lines. See
  [Tuning rules and policy](docs/hooks/README.md#tuning-rules-and-policy).

- **`telltale hooks check --rules --json`.** Prints only the rules the hook
  evaluates, as one `telltale.effective_configuration.v1` document: per rule
  and chain whether it is enabled and what turned it off, its scores, its
  tier and the overrides applied to it with their reasons. `--json` without
  `--rules` is refused; `--rules` given twice is the same as once.

- **`telltale rules list --include-disabled`.** Also lists the disabled rules
  and chains, and ends every line with two columns: the kind (`rule` or
  `chain`) and what disabled it (`definition`, `override`, `policy`, or `-`),
  as `telltale rules show` names it. A chain has `-` for category and
  severity. Without the flag the listing is unchanged.

- **Hooks: enforcement test signatures.** `hooks.test_signatures.enabled:
  true` (default `false`) loads two rules that each match one harmless
  command, `echo TELLTALE_TEST_ASK` (`tth.test.ask`, score 60) and
  `echo TELLTALE_TEST_DENY` (`tth.test.deny`, score 95, category
  `enforcement_test`), so an operator can see what a hook and a harness do
  for an ask and a deny without anything that looks like an attack. Only the
  exact command matches. A call that only test signatures match is decided
  on its own score and stays out of the session's score and denial count.
  Overrides, policies, thresholds and replacements apply to them as to any
  rule, and `telltale hooks check` prints what each test command gets. An
  `overrides.d` entry for one of them is left out where the rule is not
  loaded, as for `tth.tamper.*`, so it does not have to be removed with the
  setting. See
  [Testing enforcement](docs/hooks/README.md#testing-enforcement). Embedding
  API: `hooks::config::RuleContent` has a new `test_signatures` field.

- **Hooks: `hooks.ask` chooses how an ask reaches the user.** `human` (the
  default, and the behavior until now) gives the harness the ask where it has
  an approval prompt a person answers (Claude Code, Copilot CLI); Codex CLI
  and the OpenCode pilot have none and are asked through the model. `model`
  asks through the model on every harness: the call is denied and the reason
  ends by telling the model to stop, tell the user what it was about to do
  and why it was stopped, and ask how to proceed. The setting covers every
  ask, including those of `on_error: ask` and `on_unevaluable: ask`; a deny
  and detect-only mode are the same on both routes. An ask through the model
  is recorded as `verdict: ask` with `returned_verdict: deny` and counted as
  an ask. Telltale takes no approval from the conversation: the same call
  asked again is not run either. `telltale hooks check` prints the route
  per harness (`asks:`). See
  [How an ask reaches the user](docs/hooks/README.md#how-an-ask-reaches-the-user).
  Embedding API: `hooks::config::Config` has a new `ask` field
  (`hooks::config::AskRoute`), and `Harness::render_verdict` and
  `render_event_verdict` take the route.

- **Hooks: always grants, for a project or for the user.** With grants on,
  `telltale hooks allow <record> --project [DIR] | --user`, run by the
  person in a terminal, allows a stopped call's detections on that harness
  and tool from then on: in the project directory and below, or everywhere.
  It reads the stopped call's record, checks a grant could cover it, shows
  what will be allowed and asks the person to type `allow`; it refuses
  without a terminal and nothing skips the question. Grants are kept one
  file each in `grants.d` of the user's own configuration root, or of the
  last `--config-dir` the hook is pinned to (never the repository; no other
  root's `grants.d` is read, and a link is not) and cover a call with
  the same exclusions as the session's grants, after them, on every
  harness, the OpenCode pilot included.
  `telltale hooks grants [--json]` lists them and the files left out;
  `telltale hooks revoke <grant>` removes one. Making and revoking a grant
  are lifecycle records (`grant`, `grant_revoked`, `harness.hook_event:
  terminal`), and `decision.grant.scope` gains `project` and `user`. Two new
  rules are loaded with grants: `tth.tamper.grant_command_run` stops a tool
  call that runs `telltale hooks allow`, and
  `tth.tamper.grant_channel_failsafe` asks when that command or the hook
  command is named anywhere in a command, other than a read, a commit
  message or help. On Claude Code the notice after
  `telltale allow session` names the command for the stopped call.
  `telltale hooks check` counts the grants and lists files left out. See
  [Always, for a project or for you](docs/hooks/README.md#always-for-a-project-or-for-you).

- **Hooks: grants. The user can allow a stopped call.** With
  `hooks.grants.enabled: true` (default `false`) the reason of an asked or
  denied call says what the person using the harness can type as a prompt of
  its own: `telltale allow` (that call, repeated unchanged, once) or
  `telltale allow session` (its detections on that tool, for the rest of the
  session). The hook reads the line on the harness's event for the user's
  prompt (Claude Code, Codex CLI, Copilot CLI; the OpenCode pilot has none)
  and only as the whole prompt; the prompt then goes on to the model, which
  repeats the call. A covered call gets no answer from the hook, so the
  harness's own permissions decide: no `allow` is returned. Its decision
  record keeps the verdict the policy reached and names the grant
  (`decision.grant`); it stays in the session's history and adds nothing to
  the session's score. Never covered: the `tth.tamper.*` rules, a call the
  hook could not evaluate in full, a call with a detection that was not
  granted, and a deny under `hooks.grants.covers: ask` (default
  `ask_and_deny`). A subagent's prompt, a tool input and a tool result grant
  nothing. While grants are on, three more rules are loaded that a grant
  never covers: `tth.tamper.hook_entry_run` (a tool call runs the hook
  command), `tth.tamper.harness_session_resume` (a tool call starts a
  harness resuming a session) and its fail-safe, which asks; grants need
  `hooks.self_protection_rules`. The person
  is shown what the line did on Claude Code (`systemMessage`).
  `telltale hooks check` prints the state (`grants:`). A grant is a
  recorded convenience for the person at the harness, not a boundary: leave
  it off for unattended agents. See
  [Allowing a stopped call](docs/hooks/README.md#allowing-a-stopped-call) and
  [ADR 0010](docs/hooks/adr/0010-grants.md). Embedding API:
  `hooks::config::Config` has a new `grants` field, `hooks::harness::Adapter`
  and `hooks::runtime::Context` a new `can_grant` field, `hooks::runtime::Response`
  a new `Notice` variant, `hooks::engine::Engine::new` takes the grants
  settings, and the record schema has an optional `decision.grant`.

- **`RuleV1CompileError` is now `RuleCompileError`.** The error type
  `telltale-core` re-exports for a rule that does not compile kept a Rule v1
  name after Rule v1 was removed. Its variants and their text are unchanged.
  See the [0.8.0 migration guide](docs/migrations/0.8.0.md#rust-api).

- **A Codex code-mode script's patch names the files it writes.** The
  literal calls a script tool's script names (`tools.exec_command`,
  `tools.apply_patch`) are now read by the Codex source, not by detection.
  Commands and patch content are read as before; the files a patch adds,
  updates or deletes are now also written paths, so rules that select a
  written path match them as they match the `apply_patch` tool. A script
  that takes more reading than its bound allows is read as command text
  instead of failing its source.

- **MCP usage is attributed for tools named `mcp__<server>__<tool>`.** A
  tool call under that name is attributed to the configured server it spells
  out, when that server declares the tool. Before, only a call under the
  bare declared tool name was attributed. A name that joins server and tool
  with a single separator is not read: a built-in tool can have the same
  name.

- **Hooks: the nested-launch rules list every harness.** The self-protection
  rules that match a harness launch or a harness package run now take their
  names from one list. `tth.tamper` rules that matched `claude`, `codex`,
  `copilot`, `opencode`, `cursor` and `gemini` launches now also match
  `openclaw`, `qwen` and `pi`, and the package-run deny that named
  `@openai/codex` and `@github/copilot` now also names
  `@anthropic-ai/claude-code`.

- **An override entry that names no loaded rule is left out.** In the CLI
  (`scan`, `watch`, `telltale rules`, hooks) an `overrides.d` entry whose
  `rule_id` names no loaded rule or chain is left out and the other entries
  still apply; the rule build no longer fails. `telltale rules validate`
  lists it as an `override_left_out` notice (entries for `tth.tamper.*` and
  `tth.test.*` rules excepted, which the scanner does not carry), and
  `telltale hooks check` prints `override left out`. An entry that does not
  parse or sets nothing still fails. The embedding builder still fails
  `build` with `UnknownRuleId`. Embedding API: `RuleLoadNotice` has a new
  `OVERRIDE_LEFT_OUT` kind, `CompiledRuleSet` a new `add_notice`.

- **Override entries can name a chain.** An `overrides.d` entry (or a
  builder override document) whose `rule_id` is a chain's name sets the
  chain's `enabled` or `score`, and is recorded like a rule override in
  `telltale rules show`, `telltale hooks check --rules` and the effective
  configuration. A chain turned off by an override leaves its rules their
  own points, as when the policy turns it off. See
  [Tuning rules and policy](docs/hooks/README.md#tuning-rules-and-policy).

- **Hooks: deny and ask reasons say what happened and what to do.** With
  `reason_detail: full`, the reason a harness is given now starts with what
  happened to the call (`this tool call was blocked and has not been
  executed`, or `this tool call needs approval before it runs`), names what
  the matched rules are about by their categories, and for a deny says to
  review the command or request an authorized configuration exception. An
  ask given as a deny opens like that deny and ends by telling the model to
  ask the user. A call that could not be evaluated or read opens the same
  way and then gives the cause, and a call denied for the session's earlier
  denials says how many there were. The
  basis, the thresholds, the rule IDs and the record ID follow as before
  (`Reason: …. Detections: …. Record …`), with at most eight rule IDs listed
  and the rest counted. A reason never carries a rule's
  pattern or explanation or the matched text. `reason_detail: minimal` is
  unchanged.

- **An enforcing hook whose configuration does not load records it.** Such a
  hook still denies tool calls (`config_invalid`), and now also writes an
  `error` record with code `config_invalid`, as an observing hook already
  did, to the records file it can determine without a configuration: the
  one in a pinned `--state-dir`, else the one the state and telemetry
  variables name. A record that cannot be written changes no answer.

- **Records of a hook with `--state-dir` go to its state directory.** A hook
  command with `--state-dir` (which `settings` adds) writes its records to
  `hooks.telemetry_path` when a settings file of its config roots sets it,
  else to `telemetry.jsonl` in that directory, also when its configuration
  does not load; `lifecycle.pinned_over` names `TELLTALE_HOOKS_TELEMETRY` when
  it names another file.

- **A hook names the sources its pins replaced.** When `--state-dir` or
  `--user-config-dir` on the hook command replaces a source set to a
  different value (`TELLTALE_HOOKS_STATE_DIR`, `hooks.state_dir`,
  `XDG_STATE_HOME`, `XDG_CONFIG_HOME`, `HOME`, …), the `session_start` record
  lists its name in `lifecycle.pinned_over`, never its value (schema
  `telltale_hooks.record.v1`, additive), and `telltale hooks check` prints one
  `pinned over:` line per name. The names belong to the hook invocation that
  received the event: the hook records `session_start` itself, and they do
  not key the long-lived evaluator. Embedding API: `hooks::config::Config` has
  a new `pinned_over` field (empty keeps the previous records, and
  `fingerprint` ignores it), and `hooks::config::default_state_dir_source` is
  new.

- **Hooks records say how long a call waited for its session's lock.** A
  decision or result-finding record now carries `evaluation.lock_wait_ms`,
  and the `error` record of a tool call that gave up waiting
  (`state_lock_timeout`) or failed after taking the lock carries
  `lock_wait_ms` (schema `telltale_hooks.record.v1`, additive), so time spent
  behind the session's other calls reads apart from `scan_ms`. Both evaluator
  paths record it; `make hooks-load-bench` reports its percentiles. Embedding
  API: `SessionHandle::lock_wait` is new, the new fields
  `telemetry::EvaluationInfo::lock_wait_ms` and `telemetry::Record::lock_wait_ms`
  must be set where those structs are built field by field, and a lock timeout
  is now `StateError::LockTimeout` (code `state_lock_timeout` as before).

- **A tool call past the projection budget is also read with its session
  history.** After its pieces, such a call with session history now gets one
  more scan: the history and the line the call is journaled as, which later
  calls read. It starts only if the existing recovery budget admits it and the
  piece time limit has not passed. Its findings, multi-call chain findings
  included, are added to what the pieces found and remove nothing; the call
  keeps the `on_unevaluable` floor and `pending_input_truncated`.
  `history_lost` on such a call now means the history could not be read
  within the budget, and the new `evaluation.scans.history` says whether that
  scan passed, was refused or was skipped, and is null when there was no
  history to read (schema `telltale_hooks.record.v1`, additive;
  `make hooks-load-bench` counts it). No setting or limit changed. Embedding
  API: `engine::Request` has a new `journaled` field (`None` keeps the
  previous behaviour) and `engine::ScanTrace` a new `history` field.

- **Hooks embedding API: time limits are built in.** `Runtime::with_limits`
  (with `engine::Limits`) replaces `Runtime::set_session_lock_wait`, and
  `RecoveryBudget::start` takes the `Limits` to work within. New:
  `Runtime::started_at` (the hook's start, from which its deadline counts),
  `engine::HOOK_DEADLINE` and `Limits::within`. An embedder that never calls
  `started_at` gets the deadline counted per call from `Runtime::handle`, the
  engine's first build included.

- **Override reasons are bounded.** An override entry's `reason`, in
  `overrides.d` or a builder override document, must be at most 256
  characters without control or invisible formatting characters other than
  tab and newline, the rule package text rules. A longer reason, or one with
  such characters, now fails to load as an invalid override. See the
  [0.8.0 migration guide](docs/migrations/0.8.0.md#override-reasons-are-bounded).

- **A hooks tool call past the projection budget is still evaluated.** A tool
  input with more values or bytes than the bounded projection variants hold
  used to be unevaluable as a whole and got `on_unevaluable`. It is now
  evaluated on a bounded set of variants: a short command and the first block
  of short top-level values with every variant, every chunk of a longer
  command ahead of other values, then the start of other values while variants
  remain. A rule finding there keeps its force, and the unprojected remainder
  floors the decision at `on_unevaluable` (recorded as
  `pending_input_truncated`, distinct from `pending_input_separated` for an
  input evaluated in full but in parts kept apart). An input of 1,025 to
  2,048 values, previously unevaluable, is now projected in full. The work
  per call stays bounded by the same variant limit:
  - a call with no session history is no longer scanned twice ahead of the
    piece loop;
  - a call past the projection budget goes straight to the piece loop, its
    command's pieces first, instead of first being scanned whole;
  - a projected call whose evaluation has already passed the piece time limit
    is not scanned there at all: it records `pending_pieces_unscanned` and
    follows `on_unevaluable`.

  A command comes ahead of every other value whatever the member names sort
  as, so it is in the variants. A value cut short for room in the variants is
  reported as separated. A projected call with more than one command member
  (which Telltale reads as one command text) evaluates each command in
  variants without the others, first chunks first, and floors the decision
  at `on_unevaluable`. History keeps the start of every command member
  together, with the call's short top-level values, so a later call still
  links to what each command did.

  A hooks request record now traces its scans in an optional
  `evaluation.scans` object (schema `telltale_hooks.record.v1`, additive):
  variants projected, pieces scanned of the total, pieces refused and the
  first refusal code, whether the whole-window scan and the scan of the
  pending lines together ran or were skipped and why (`passed`, `refused`,
  `skipped_pieces_only`, `skipped_budget`, `skipped_late`, `same_as_whole`),
  and milliseconds per phase. It holds counts, closed values and times only.

  A host that calls `telltale_core::hooks::Engine::evaluate` directly now
  passes a named `engine::Request` (client, window path, history, pending
  lines, focus and `scan`) and the budget. `scan` is
  `PendingScan::Together` for a call evaluated whole, and
  `PendingScan::PiecesOnly` for a projection past its budget.

- **Inline remote-script execution now links `chain.download_then_execute`.**
  A download whose output the same command runs as code now links like a
  download piped to an interpreter: a shell or `source` reading a process
  substitution, `eval` or `sh -c` of a command substitution, and PowerShell
  `iex` of `iwr` or `irm`, wrapped or piped. A download saved to a file and
  not run still does not link. `network.download` also recognises
  `Invoke-RestMethod`/`irm`. Rule names, UUIDs and declared scores are
  unchanged; behaviour fingerprints change, so affected sessions can emit
  once after upgrade.
- **GitHub CLI publication of a cloud credential file is credential harvest
  and an outbound upload.** `credential.cloud_harvest` and
  `exfil.outbound_upload` now match `gh gist create` with a cloud credential
  file operand (a secret gist is unlisted, not private) and `gh issue comment`
  or `gh pr comment` with that file as `-F`/`--body-file`, so
  `chain.harvest_then_exfil` links on the one call. Publishing ordinary files,
  listing or viewing gists, and inline comment bodies stay unmatched. A match
  is a requested publication, not proof it ran. Both rules keep their names,
  UUIDs and scores; their behaviour fingerprints change, so affected sessions
  can emit once after upgrade.
- **Encoded payload scoring requires an observable execution step.**
  `execution.encoded_payload` keeps its name, UUID and 50-point contribution
  but now matches three kinds of command. The first runs decoded output
  directly: it pipes it to a shell or to an interpreter reading standard
  input, substitutes it into `eval`, `source`, a shell or an interpreter,
  assigns it to a variable that `eval` runs, or passes it to PowerShell
  `Invoke-Expression` or loads it as a script block or .NET assembly. The
  second decodes with `certutil`. The third writes decoded output to an
  executable-looking file (a script or binary extension, or a path under
  `/tmp` or `/dev/shm`) followed by a run step: a shell, interpreter or
  `source` with a file, a `chmod` that adds execute, `start`, `call` or an
  explicit path. Every decode also matches the new zero-point hunt rule
  `obfuscation.decode` (`defense_evasion`), which marks it on the timeline, so
  a routine decode in a shell tool scores the 15-point shell credit instead of
  75. Both
  rules' behaviour fingerprints change, so affected sessions can emit once
  after upgrade. Fixes #178.
- **Object-storage uploads are matched by transfer direction.**
  `exfil.outbound_upload` keeps its name, UUID and 60-point contribution. An
  `aws s3 cp` or `gsutil cp`
  request is excluded when its first operand is an `s3://` or `gs://`
  location, and an `rclone copy` request when the word after the subcommand
  is a remote, so a local source before a remote destination still matches.
  Azure matches the `az storage` upload and sync verbs of `blob`, `file` and
  `fs`, and `az storage copy` unless a source is an HTTP(S) URL. Downloads and
  copies between two remote locations that name the remote source first,
  and storage inventory or settings commands such as
  `az storage account list`, no longer match, and a command run in the
  background beside one of them is still read on its own. The rule's
  behaviour fingerprint changes, so
  affected sessions can emit once after upgrade. Fixes #179.
- **Rule segments and native statements share one separator rule.** A
  background `&` now ends a `segment` or `exclusion_segment` segment (Rule v2
  scope modifiers), as it ends a native statement, and `|&` is one separator. The `&`
  of a redirection (`2>&1`, `&>`, `>&2`, `<&3`) ends neither, so the native
  reader no longer splits a statement there. A custom segment-scoped rule whose
  pattern spanned a background `&` matches each side on its own. The
  evaluation corpus gains three
  segment-boundary characterization cases.
- **Native actions read storage and GitHub CLI commands as they read HTTP
  clients.** The native `exfil.outbound_upload` reading finds `aws`,
  `gsutil`, `rclone`, `az` and `gh` after leading assignments, wrappers such
  as `sudo`, and a `.exe` suffix, and reads past global options, option
  clusters, `--option=value` and the values of options that take one, and
  finds the command group and verb among the operands, so the operand after
  the verb is the copy source. An `aws` copy is read in the `s3` command
  group and needs a source and a destination. An rclone long option that is
  not a known flag takes the next word as its value, unless that leaves no
  complete transfer, in which case it is read as a flag; a gsutil letter
  that takes a value as a global option is a flag after the verb.
  `az storage copy` reads a remote source when a storage-account source
  option names it and no local source is given. GitHub CLI publication
  finds its subcommand after global options such as `-R` and also reads the
  body file of `issue create` and `pr create`.
- **Native actions read object-storage moves and syncs like copies.**
  `aws s3 mv` and `aws s3 sync`, `gsutil mv` and `gsutil rsync`, and
  `rclone sync` and `rclone move` are read by the copy rule: a local source
  is an upload, and a remote source, to a local or a remote destination, is
  not.
- **Destructive Git detection distinguishes more requests from plain previews.**
  `destructive.git_discard` now covers explicit file restores, forced checkouts,
  branch switches that discard changes, forced worktree removal, the long clean
  force option, and Git executable suffixes and attached directory options.
  Narrow, whole-invocation filters exclude plain help and clean/push dry runs
  without hiding destructive requests in another command. The rule keeps its
  name, UUID, severity and 55-point contribution; its behaviour fingerprint
  changes, so affected sessions can emit once after upgrade. Newly matched
  requests also contribute those points to hook decisions; thresholds are
  unchanged. The patterns and synthetic cases are informed by MIT-licensed CC
  Safety Net, with a pinned
  reference and its notice retained in the bundled rule source. This is
  unreleased 0.8-line content, not a change to any 0.7.x artifact.

- **An unchanged process-chain correlation is no longer emitted again on every
  scan.** Its supporting Event 3 IDs (`correlated_event_ids`) are regenerated
  each scan, and scanner state counted them as new evidence. Scanner state now
  leaves out those links when the same rule's canonical observation and
  process-step evidence backs them; new occurrences and changed evidence still
  emit. No state migration and no Event 3 change; the first scan after an
  upgrade can emit a previously seen correlation once. `--backfill` still
  bypasses scanner-state deduplication.

- **A tool call or result with a value over its own canonical bound is now emitted
  and evaluated instead of dropped whole.** Before, the whole call was
  quarantined, or the whole source failed in an adapter that reads a source
  as one unit (such as legacy OpenCode), so its tool name, paths and other
  arguments went unevaluated. Now the over-bound value alone is
  replaced, the call's other facts are evaluated, and nothing is derived
  from the replaced value. A tool value within its own bound that the
  observation cannot hold together with the call's other fields, or with
  the fields derived from its values, is handled the same way: the largest
  tool values are replaced until the call fits, and when that is not enough
  every tool value of the call is replaced. A searchable text derived from a
  call (`tool.searchable_arguments`, `tool.searchable_result`) that is over
  its own bound is omitted before the values are fitted or replaced whole;
  values within their own bounds are kept unless the cap on recorded
  replacements is reached. A rule condition that reads an omitted
  searchable text is not evaluated for that call (insufficient visibility)
  rather than read as absent. Selectors over bounded tool values report
  unavailable visibility the same way: `tool.arguments` and `tool.result`
  with a replacement, and a text or fact read from those values (argument
  and result text, command, path, URL, written path, argument keys) that is
  absent while its field has a replacement, are not evaluated, in rule
  content as in native conditions. A URL or written-path list read beside a
  replacement is partial (`SelectorResolution::is_partial`): a match on it
  counts as it did before, and a no-match or a negated condition is not
  evaluated. Argument keys stay exact beside a replaced value and are
  partial only when a member was dropped for an over-long key. A string whose normalized form is over its
  bound counts as over it. The unit is reported, never hidden: the source
  gets one content-free `scanner_error` per evaluated window with the new
  `error` value `canonical_values_bounded` (only when no unit of that window was
  also quarantined, which keeps `canonical_units_quarantined`), coverage is
  partial, and the scan summary's `source_processing` gains
  `bounded_value_unit_count` and `bounded_value_units` (coordinates, target
  — `arguments`, `result`, `searchable_arguments` or `searchable_result` —
  and bound dimension, never content). A call in bounds produces the same
  output as before. Messages and failures that are not a value bound keep
  quarantine, and a call that cannot be held even with its values replaced
  keeps today's handling;
  hook journals keep strict conversion. Claude Code
  agent-to-agent message text now gets the direct-text budget that commands,
  file bodies and patches already had; it is not read as a command.
  Detections for sessions holding such calls can appear once after upgrade
  on a full-history scan, and the native action profile changes (see
  above). Event 3.0 and the JSON schemas are unchanged. API:
  each source's tool table declares which argument fields hold authored
  text, so `JsonValue::try_from_source_tool_arguments` takes an
  `ArgumentText` declaration instead of a tool name and a `ToolObservation`
  carries it (`with_argument_text`) for validation; `telltale-schema` adds
  `try_from_source_tool_arguments_bounded`,
  `try_from_source_tool_result_bounded`, `BoundedValue`, `BoundedTarget`,
  `TOOL_MAX_BOUNDED_VALUES`, `ToolObservation::with_fitted_values`,
  `with_replaced_values`, `with_bounded_searchable_arguments` and
  `with_bounded_searchable_result`, and the semantic field
  `tool.bounded_values` (present only when a value was replaced or a
  searchable text omitted); `telltale-sources` adds
  `BoundedUnit` and `AcquisitionBatch::bounded`; core re-exports
  `BoundedUnit` and adds `SourceScan::bounded_units()`. See the
  [0.8.0 migration guide](docs/migrations/0.8.0.md#over-bound-tool-values).
- **Rule v2, Telltale's Sigma profile, is the rule format, and all shipped
  content uses it.** A Rule v2 document is a Sigma 2.1 rule marked
  `taxonomy: telltale` (or a chain, `correlation.type: telltale_chain`) with
  Telltale semantics in a `telltale` block; the new
  [rule format reference](docs/rule-format.md) documents every key, field,
  modifier, condition, chain and package check, and `cargo test --test catalog`
  loads each of its examples. The bundled core rules and chains, the hooks
  self-protection rules and the example rules under `config/rules/` are now
  Rule v2. A parity test proved each converted rule compiles to the same
  matchers, so detections, rule names (the Rule v1 `id` is the Rule v2
  `name`), Event 3.0 output and the core and hooks rule fingerprints are
  unchanged. There is no automatic converter; the
  [0.8.0 migration guide](docs/migrations/0.8.0.md) maps every Rule v1 key to
  Rule v2. `docs/catalog/rule-vocabulary.json` now describes Rule v2 (keys,
  fields, modifiers, scope modifiers, condition forms, statuses, `telltale`
  values and limits), read from the Rule v2 reader. Load errors point to
  `docs/rule-format.md`.
- **Rule v1 and package format v1 are removed.** A Rule v1 document (one with
  a top-level `version` key) in any rule tier, `--rules` file, package or
  `Pipeline::rules_document` fails to load with "Rule v1 is no longer
  supported", pointing to `docs/rule-format.md` and the
  [0.8.0 migration guide](docs/migrations/0.8.0.md) (the builder reports
  `rule_content_invalid_document` instead); it fails even when a
  higher tier replaces it or it is disabled. A `telltale-rule-package/v1`
  package fails the same way. Compiled-form names (`RuleV1Compatibility*`,
  `compile_rule_v1`, the `rule_v1_*` fingerprints, detector version 1 and the
  `compat.v1.*` selectors) are unchanged and name the compiled form, so
  fingerprints, semantic identities and selectors are byte-identical.
- **The embedded community package is its Rule v2 release, 0.2.0.** Its
  documents are ordered by name, so the effective rule set fingerprint and
  semantic identity change once. `tdx.persistence.git_hook_change` now also
  matches a write to `.git/hooks/<name>` by written path, sample hooks
  excluded.
- **A replacement keeps the replaced rule's `id`.** A Rule v2 rule in
  `organization-rules.d`, `rules.d` or `ui-rules.d` that replaces a rule by
  `name` must carry the same UUID `id`, and one `id` under two names is an
  error. Start a replacement of a bundled rule from
  `telltale rules export-default`, which writes each rule's `id`.
- **`telltale_rules::bundled_default_rule_set()` is removed.** Use
  `bundled_default_rules()` (loaded content, which `LoadedRules::merge` combines
  with package documents) or `load_default_rule_set()`.
- **Rule catalog v2 replaces catalog v1.** `rule_catalog_document` returns
  `RuleCatalogV2` (`telltale.rule_catalog.v2`,
  `schemas/rule-catalog-v2.schema.json`): every v1 entry key with the same
  meaning, plus `uuid`, `status`, `description`, `references`, `author`,
  `license`, `date`, `modified`, `related`, `logsource`,
  `behavior_fingerprint` and `metadata_revision`. `RuleCatalogV1` is removed;
  its schema stays under `schemas/historical/`. `Pipeline::rule_catalog` and
  `Pipeline::rule_catalog_document` describe any pipeline's content, and
  `telltale rules catalog` prints the catalog of the resolved rules.
  `telltale rules show <name>` prints one rule or chain, and
  `telltale rules validate` reports load notices under `notices`. Rule files in
  every tier, `--rules` files, `Pipeline::rules_document` and rule packages
  take Rule v2 documents only. A `telltale-rule-package/v2` package is a YAML
  stream: a header with a `title`, then each rule or chain as its own `---`
  document, sorted by name, so a package can be built by appending rule files
  to the header. A Rule v2 document that defines one YAML anchor name more
  than once and aliases it is rejected; anchor names must be unique within a
  document.
- **Rules can select `tool_kind`, and `execution.shell` selects it.** The
  target (the Rule v2 field `tool_kind`; `compat.v1.tool_kind`, the tenth
  compatibility view) is what a call
  does: `shell`, `file_read`, `file_write`, `web`, `delegate` or `other`, from
  the declaration of the source's tool table, and for an undeclared call from
  the native file-write, file-read and shell tool names (any letter case); any
  other undeclared call has no kind. Session selectors and the action view read
  the same value; a record that names no tool, such as a Codex completed
  command, has no kind. `execution.shell` now selects `tool_kind: '^shell$'` in place
  of a list of shell tool names, so a declared shell tool of any harness
  earns the same shell-execution credit, and its `command` and `arguments`
  selections are unchanged. Names that matched before still match. The rule
  and its effective rule fingerprint change; rules that use the new target do
  not load in earlier releases. Bundled rules select on kinds and operands, and
  a test fails on a bundled rule that selects `tool_name` unless it is exempt
  with a reason (`tool.injection.shape`, which reads the name as text).
  `tool_name` stays available to custom rules. Event 3.0 and the action record
  keep their shapes. The evidence item of `execution.shell` for a kind match now
  reads `tool_kind` with the kind word (`shell`) in place of `tool_name` with the
  tool's name; the event's own `tool_name` field is unchanged. The native action
  profile changes to add the target to the action view (see the current profile
  above): semantic identities change and replay identities do not.

- **Hooks and scans read a declared call in its native shape, and declared tool
  rows say how some arguments are read.** `telltale hooks` no longer reshapes
  Copilot CLI, Codex CLI or OpenCode tool calls into Claude Code's names and
  keys; the hook-journal reader declares each call with its own harness's tool
  table. A table row may now name the argument keys that hold authored content
  or replaced text (Copilot `file_text`, `new_str`, `old_str`; OpenCode
  `newString`, `oldString`). A patch is authored content when the text is a
  patch, and written paths from its headers are unchanged. A hook and a session
  scan both read such a call as its Claude Code `Write` or `Edit` equivalent:
  its authored and replaced text is no command, argument, URL or command-derived
  path text, and the argument and command selectors, including the `arguments`
  and `command` rule targets, no longer read it. The typed whole-value argument
  selectors and the action reading of authored content still do, as for the
  Claude Code call. Text that is no patch, and every key no row names, read as
  before. Copilot `rg` is a file read. Undeclared calls and MCP tools read as
  before, and so do the arguments of a Codex call recorded under a namespace: an
  MCP server's namespace is never declared, and any other namespace gets the
  row's kind and operands with no argument role. Scan detections for patches, file writes and edits of those clients
  that only contain or mention commands now match the Claude Code results;
  output shapes are unchanged.
- Add an experimental, manually installed OpenCode v2 request-only Hooks
  plugin/adapter. Native permissions are never loosened; detect-only is the
  default. Outcomes remain unknown; managed/service installation and complete
  self-protection are not qualified. Add explicit subprocess reply framing and
  a restrictive detect-only flag without changing native command-hook output.
- **`telltale hooks` records carry the real harness identity.** The Telltale
  records in hooks telemetry (`telltale[]`) name the harness's own client and
  hook-journal source (`claude`/`claude.hooks`, `codex`/`codex.hooks`,
  `copilot`/`copilot.hooks`) instead of `claude`/`claude.projects` for every
  harness. The hook-journal source of every `ClientId` is the one rule
  `<client name>.hooks` (`ClientId::hook_journal_source_id`), accepted for its
  own client only and read with the journal encoding; a new hooks adapter
  needs only its adapter (and its client value, if new), nothing in
  `telltale-sources` or `telltale-detect`. The hook-journal identities are host-fed: not in the source
  registry, so never discovered, listed or catalogued, and not session sources.
  They exist behind the new `hook-journal` feature of `telltale-sources` and
  `telltale-detect`, which `telltale-core`'s `hooks` feature enables; without it
  acquisition reports `CapabilityNotCompiled` for them. A harness name with no
  registered adapter is no longer evaluated and takes the `on_error` path.
  Verdicts, scores and rule IDs are unchanged.
- **Windows: the system config root is `%ProgramData%\telltale`, and only
  administrators may change it.** It was the literal `\etc\telltale` on the
  current drive, which any user can create. The root now comes from the
  `ProgramData` known folder. It, its config folders and every file read from
  it must be owned by, and writable only by, Administrators, SYSTEM or
  TrustedInstaller, and not be links; otherwise configuration loading fails
  for `scan`, `watch`, `config` and `hooks`, also with `--config-dir`. An
  existing `\etc\telltale` also fails the load until it is moved or removed. The bundled
  hooks self-protection rules cover the new spelling. See
  [install.md](docs/install.md#windows-system-config-root). Unix is unchanged. (#206)
- **Embedding MSRV rises to Rust 1.89.** The embedding crates' `rust-version`
  (`telltale-schema`, `telltale-rules`, `telltale-sources`, `telltale-detect` and
  `telltale-core`, plus the new `telltale-discover`) moves from 1.88 to 1.89. This follows the
  [versioning policy](docs/versioning.md) for a minor line: it belongs to the
  next planned minor release (0.8.0), not a patch.
- **`telltale_sources::acquisition::acquire_source_bounded` takes the discovery
  root first.** Pass the root the source was discovered under (`.` for the
  environment), as for `discover_sources_bounded`; the file is opened under
  that root's approved anchor without following links. Production
  `acquire_source` is unchanged.
- **New: `telltale_sources::acquisition::acquire_resolved_source` and
  `telltale_discover::discovery::open_resolved_file`.** Additive; no existing
  signature changes. They read an already-canonical path without following a
  link, and `acquire_source` still opens by name and follows links. Embedders
  that resolve a path themselves can use the new entry points.
- **`telltale-core` has a new default feature, `hooks`.** It adds
  `telltale_core::hooks`, the pre-execution hooks runtime that was a separate
  project, together with `regex` and `serde_json` in the default
  dependency graph. Embedders that only read sessions opt out with
  `default-features = false` (the external embedding consumer is checked both
  ways). `telltale-cli` has the same default feature, `hooks`; build with
  `--no-default-features` to leave the command and its dependencies out.
- **New command: `telltale hooks`.** `telltale hooks {claude-code,codex-cli,copilot-cli}
  {hook,settings}`, `telltale hooks opencode {hook,settings}` for the OpenCode
  pilot, `telltale hooks codex-cli execpolicy`, `telltale hooks harnesses`,
  `telltale hooks serve`, `telltale hooks check` and `telltale hooks version` evaluate harness tool calls
  before they run and reach a verdict of allow, ask or deny. It does nothing until a harness
  is configured to call it, and the scanner and watch commands are unchanged.
  Its self-protection rules cover the hook, rule and managed-configuration files
  of Claude Code, Copilot CLI and Codex CLI, Telltale's config roots and the
  hooks state, hook-disabling launches and custom harness homes. They also cover
  replacing or removing the installed `telltale` binary the hook runs as, and
  stopping the evaluator (`telltale hooks serve`); the old standalone
  `telltale-hooks` names stay covered. A tool input that makes Telltale reject
  the session's source no longer costs a call its rule verdict, and waits for a
  session's lock and for the evaluator are bounded.
  **Hooks are detect-only by default.** A hook records the verdict it reached
  and gives the harness nothing unless the configuration says
  `hooks.mode: enforce`; `observe` (also spelled `detect`) is the
  default. In detect-only mode a hook cannot block: one gate releases every
  answer, so stdout is empty and the exit status is 0 for any payload, any
  failure policy and a panic, and the hook exits after 20 s if it has not
  finished. A configuration that does not load denies tool calls only when a
  settings file says `hooks.mode: enforce`; otherwise the hook is detect-only on
  the defaults and writes a `config_invalid` record. Verdicts recorded in
  detect-only mode no longer count as denied attempts, unreadable payloads get an
  `error` record, and a tool input with no scalar value no longer crashes the
  hook
  ([ADR 0008](docs/hooks/adr/0008-detect-only-by-default.md)).
  Generated settings call `telltale hooks <harness> hook`, pinning an existing
  user config root with `--user-config-dir` so the harness environment cannot
  move it (`check` lists the roots), pinning the state directory in use with
  `--state-dir` so a harness launched with the state-locating variables moved
  keeps its session history and records (`check` says whether it is pinned),
  and adding `--expect-enforce` when the
  configuration enforces, so one that later does not load denies tool calls;
  the long-lived
  evaluator autostarts by running the current executable as `hooks serve`.
  Hooks are configured like the rest of Telltale: the `hooks:` section of the
  `settings.d` YAML files (shown by `telltale config show`), from the same config
  roots and with the same precedence, and they evaluate the same `rules.d`,
  `rule-packages.d`, `overrides.d` and `policies.d` content as `scan`. With
  `hooks.tamper_prevention.enabled: true`, rule content and
  policy cannot change the hooks self-protection rules: a rule
  document, package or override file that names one of their IDs
  (`tth.tamper.*`), or a policy under which one would not stay enabled, is
  invalid configuration (a shared policy with a whitelist must include the
  `approval_bypass` category or those IDs). `hook`,
  `check` and `serve` take `--config-dir`. The standalone project's TOML file, its
  location and `TELLTALE_HOOKS_CONFIG` are not read, and state moves to
  `telltale/hooks` under the state home; `TELLTALE_HOOKS_STATE_DIR`,
  `TELLTALE_HOOKS_TELEMETRY` and `TELLTALE_HOOKS_EVALUATOR` remain. The telemetry field
  `producer.telltale_rev` stays 40 hex digits and is now a digest of the package
  version and the build's Git hash (see [Telltale Hooks](docs/hooks/README.md)).

### Changes

- **Upload actions report where they send.** `ActionFinding::destination_facts()`
  returns `DestinationFacts` for an action with an `exfil.outbound_upload`
  finding: up to 16 destination entries (`host`, `host/seg/seg`, or
  `scheme://bucket/prefix` for object storage; never a port, userinfo, query
  or loopback host), `complete` and `local_only`. Both flags fail closed: any
  variable, substitution, schemeless destination, proxy, resolve, config or
  socket override, unknown option or quoting another shell reads differently
  makes `complete` false, and `local_only` needs one simple curl, wget or
  PowerShell request to `localhost`, 127.0.0.0/8, `[::1]` or `0.0.0.0` that
  follows no redirect (curl without `-L`, wget with `--max-redirect=0`, a
  cmdlet with `-MaximumRedirection 0`), by bare program names. Hooks
  `telltale[]` entries carry the same facts as an optional `destinations`
  field. Facts never change matching, scores, verdicts, semantic identities or
  `ActionRecordV1`. See [embedding](docs/embedding.md#action-findings).

- **Repeated scans prepare faster.** The process-chain rules' patterns are
  compiled once per process, through the cache the other bundled patterns
  already use, instead of at every scan. On an empty root the preparation
  phase of each scan after the first in one process (`scan --iterations`,
  `watch`) took a median of 6.9 ms instead of 17.1 ms, and of the first
  14.0 ms instead of 18.0 ms. No rule matches differently.

- **Experimental rules tag registry credential reads and container pushes.**
  `credential.package_registry_read` (`credential_harvesting`) matches a read,
  copy-out, encode or send of an npm, PyPI, Cargo, RubyGems, NuGet, Maven,
  Gradle or Composer credential file in the user's home directory, or a native
  file-read tool opening one. Writing the file and passing it to a tool as its
  configuration are release setup and do not match; project-level files do
  not match. `supply_chain.container_push` (`supply_chain`) matches a push
  command (`docker`, `podman`, `buildah`, `oras`, `helm` or `crane` push, or
  `skopeo copy` to `docker://`), or an image build whose output option pushes
  to a registry. Both are informational and score 0, so alone they only mark
  the timeline. The credential rule supplies the credential step of
  `chain.credential_then_publish` and `chain.harvest_then_exfil`; the push
  rule supplies the publish step of `chain.credential_then_publish`.

- **`watch` re-checks SQLite stores briefly after a change.** A commit that
  becomes visible to readers only after its write notification is now read
  without waiting for the next change to the store. After a scan of a changed
  SQLite store, watch re-reads a small part of the store's shared-memory file
  a few times over about ten seconds and scans the store again only if its
  shared-memory header changed; that scan can consume an `--iterations`
  count. Unchanged stores are not rescanned.

- **An embedded pipeline can describe its effective configuration.**
  `Pipeline::effective_configuration` returns a versioned, strict
  `telltale.effective_configuration.v1` document: rule packages and the
  builder's text inputs by content SHA-256, and per rule and chain modifier
  its effective `enabled` flag and what turned it off (its definition, an
  override or the policy), its scores, the tier that supplied it and the
  tier it replaced, and the overrides applied with their reasons. It holds
  no matchers, paths or document text. `telltale-schema` adds the wire form
  with `to_json`, `from_json` and a JSON Schema; the rule catalog is
  unchanged. The builder rejects more than 1024 text inputs, and (in the
  CLI too) more than 256 rule packages, more than 3725 rules and chain
  modifiers (a 4096-entry catalog less the 371 bundled process-chain rules)
  and override files that apply more than 256 entries to one rule, with
  `rule_content_exceeds_bounds`, so every pipeline it builds can be
  described. `telltale rules list` now reads enabled rules and scores from
  the same view; its output is unchanged.

- **`telltale hooks` bounds journaled prompts and tool results by encoded
  size.** `hooks.window.max_result_bytes` now bounds a prompt, a tool result
  or a settlement line's text as the journal line encodes it (escaped JSON),
  not by raw bytes, so text heavy with escaped characters takes no more of
  the history window than ordinary text. Ordinary text within the bound is
  journaled unchanged, and a result is still evaluated up to the bound in
  bytes. When a call's input is bounded for history, the members Telltale
  reads as its command are kept first. Existing journals read unchanged.
  A result with a finding whose journaled text is shorter than the text it
  was evaluated on records `result_history_truncated` among its visibility
  limits.

- **The embedding builder accepts the CLI's organization and override rule
  tiers.** `Pipeline::builder()` gains `organization_rules_document` (a
  same-ID definition replaces the lower tier's in place) and
  `override_document` (override v1, applied in call order before the
  policy), each with a `labeled_` variant; inputs are text, never paths. The
  CLI, hooks and the builder now share one tier resolution. CLI messages are
  unchanged; when several inputs fail at once, the CLI now reports a file it
  cannot read before a parse or merge error in another file. Label failures,
  a `rules_document`, organization or override document, rule package or
  policy that does not parse, override version and entry, unknown `rule_id`
  and repeated-ID failures are a `RuleContentError` with a closed
  `RuleContentErrorCode` and no document text; a repeated ID
  among `rules_document` inputs now reports `rule_content_duplicate_id`
  instead of naming the rule. See
  [replacing rule content](docs/embedding.md#replacing-rule-content).

- **The embedding builder can leave out override entries for rules it does
  not carry.** `PipelineBuilder::skip_unknown_override_rules(true)` skips an
  override entry whose `rule_id` names no loaded rule or chain modifier
  instead of failing `build`, so one override document can serve hosts on
  different Telltale versions. `Pipeline::skipped_overrides()` lists each
  skipped entry as a `SkippedOverride`: the input (`override:<label>` or
  `override:<n>`) and the `rule_id`, which is replaced by a
  `redacted.<sha256>` marker unless it is a safe rule identifier. The default
  stays strict, and malformed documents and entries, bound violations and an
  empty effective rule set still fail. See
  [replacing rule content](docs/embedding.md#replacing-rule-content).

- **Pi sessions are a new source, `pi.sessions`.** The ninth source identity
  acquires [Pi](https://github.com/earendil-works/pi) coding-agent sessions
  (session format version 3) from `~/.pi/agent/sessions`. User and assistant
  messages, tool calls and their results, and commands the user runs with `!`
  are projected; session state, injected context and later context rewrites
  are counted, not projected. The built-in `bash`, `powershell`, `read`,
  `write`, `edit`, `grep`, `find` and `ls` tools are declared, so they carry
  tool kinds and operands. The shared authored-text argument table gains
  `powershell` `command` and `edit` `oldText`/`newText`, the Pi names; no
  earlier client sends them. An `edit` whose nested `edits` text exceeds the
  4 KB nested-value bound is quarantined alone. An unknown entry, role or
  content block is quarantined alone. `PI_CODING_AGENT_DIR` and
  `PI_CODING_AGENT_SESSION_DIR` relocations are discovered (see the
  relocation-variable entry above). Install inventory gains a `pi` agent (the
  `pi` launcher, the `@earendil-works/pi-coding-agent` package, and the managed
  launcher in `~/.pi/agent/bin`), which changes the inventory snapshot hash
  once. Events and alerts name the client `pi`. Action Record v1 is frozen and
  its client list does not include Pi, so a Pi source returns no action
  records; `ACTION_RECORD_V1_CLIENTS` lists the clients that do.

- **Windows install inventory finds the current Codex, Claude and OpenCode
  desktop apps, and survives a stray quote in `PATH`.** Codex gains a
  `codex-desktop` signal for the CLI the desktop app (the `OpenAI.Codex`
  package, which also ships ChatGPT) unpacks to
  `%LOCALAPPDATA%\OpenAI\Codex\bin\<hash>\codex.exe`. `claude-desktop-packaged`
  also matches `%LOCALAPPDATA%\Claude-Data\claude_pzs8sxrjxfjjc\claude-code`,
  and `opencode-desktop` also matches
  `%LOCALAPPDATA%\Programs\ai.opencode.desktop\OpenCode.exe`, where current
  builds put them. A `PATH` with an unbalanced `"` no longer hides every later
  entry (and with it PATH launchers such as WinGet links). Metadata only; the
  new Codex signal changes the inventory snapshot hash once on Windows hosts.

- Claude Code transcripts: count the local Agent SDK's exact
  `{type: "tag", tag, sessionId}` envelope as bookkeeping when `tag` is a
  string of at most 4,096 bytes and `sessionId` is a non-empty string. Tag
  values are not projected. Other shapes and larger tags still quarantine.

- Claude Code transcripts: count exact `bridge-session` and `tools-used`
  envelopes as bookkeeping instead of quarantining them, which left current
  Claude Code sessions with partial coverage and a `canonical_units_quarantined`
  scanner error on most scans.

- Claude Code transcripts: count exact `session-owner` and `agent-setting`
  envelopes as bookkeeping too. Current Claude Code writes both, and scans
  quarantined them. Their account, organization and setting values are not
  projected. The Claude Code format cases move to the 2.1.327 pin, which cites
  the Agent SDK definition of `tools-used`.

- Claude Code transcripts: count exact `data-flow-records`,
  `data-flow-incomplete`, `derived-from` and `fork-context-ref` entries
  (Claude Code 2.1.332) as bookkeeping instead of quarantining them. Their
  identifiers, tool names and session lineage are not projected; other
  shapes still quarantine.

- Claude Code transcripts: a tool result that Claude Code moved to
  `<session>/tool-results/` is read from that file instead of evaluating only
  the transcript's ~2 KB preview, so content past the preview (for example an
  injected instruction in a large fetch or MCP result) reaches detection. Files
  over the 64 KiB tool-result budget, not UTF-8, missing or outside the
  session's own directory keep the preview.

- **`scan` can record where its time and resources go.** Two opt-in
  categories, `scan_phases` and `process_resources`, each append to one
  bounded diagnostics record per scan. Records go in a separate file, by
  default `diagnostics/telltale-scan-diagnostics.jsonl` beside the state file.
  They carry monotonic phase timings, CPU time, and an OS-named peak-memory
  measure, and they hold no paths, identifiers or content. Enable them in a
  `diagnostics:` settings section, with `TELLTALE_DIAGNOSTICS_*` variables, or
  with `scan --diagnostics`. Off by default. When enabled, events, state, exit
  statuses, Event 3.0 output and `scan_duration_ms` stay the same, and a failed
  diagnostics write prints a fixed warning. `watch` does not write records.
  Windows readings await native validation. See
  [Opt-in diagnostics records](docs/telemetry-output.md#opt-in-diagnostics-records).

- **Unknown tools are counted, and each harness's tool list is checked against
  its table.** The scan summary's `source_processing` gains two optional
  counts, `unclassified_tool_calls` (tool requests whose name no source tool
  table lists and that are not MCP-shaped) and `tool_operand_drift` (declared
  requests whose table row names an operand the call does not carry). They are
  counts only and change no observation, identity, verdict, score or Event 3.0
  output. `tests/upstream_formats/tools.json` records each harness's built-in
  tools at its pin (or from its published documentation where the source is not
  published), and an offline test fails when a recorded tool has no table row.
  The tool tables gain the rows this evidence supports for Claude Code, Codex,
  OpenClaw, OpenCode and Qwen Code; a declaration still only adds facts.

- Sources now declare what their built-in tools do. Each source names the kind
  of a tool it knows (shell, file read, file write, web, delegate) and where
  its command, path and URL arguments are, and detection reads those together
  with the arguments it already read. Patch-style writes and some file tools
  now yield written-path and read-path facts, so existing path rules can match
  more calls; nothing that matched before stops matching. Observation
  identity, replay identity, retention and Event 3.0 output are unchanged.
- Add experimental `telltale-discover` and `telltale discover`: bounded,
  metadata-only data-location inventory for the pinned 61-entry Tokscale core
  catalog, independent of detection support. Installation assessment and usage
  counting remain unimplemented. The inventory backend runs on Unix and
  Windows, walking open handles and refusing every link, junction and mount
  point below its roots; other platforms report an unsupported platform. Its
  separate `telltale.inventory/v1` output does not change Event 3.0 or scanner
  state. Existing supported-source discovery imports keep their interfaces
  through adapters to the new shared crate. See the
  [inventory guide](crates/telltale-discover/README.md) for limits and attribution.
- Fix bounded on-demand source discovery following a symbolic link, junction or
  mid-walk replacement in an ancestor of a candidate path, which could list
  files outside the approved root. Bounded discovery and OpenCode store checks
  now walk directory handles on Unix and Windows and refuse every link below
  the root they start from. That root (an explicit root or the home directory)
  is resolved once, so administrator aliases such as a linked `/home` keep
  working; a link at a tool store such as `~/.codex`, or at or above a relocated
  store, is refused. Returned source paths keep their original spelling.
  Session investigation now reads each source the same way, including
  caller-supplied known sources, instead of reopening the path by name: a link
  in the file or any parent directory below the root reports
  `non_regular_source` (previously a linked parent was followed, and a linked
  file was `source_unreadable` on Unix). A known source outside the root is
  walked strictly from the filesystem root, so a link anywhere in its path
  (for example macOS `/var` or a linked `/tmp`) is now refused as well.
- Scan, watch and embedded source processing now read the file whose path was
  resolved. The shared runtime canonicalizes a source path to build its
  identity, and the read used to reopen that path by name: a directory below
  the resolved point swapped for a link, or the file replaced, in between
  redirected the read to another file, and a FIFO swapped in blocked it. The
  read now walks the canonical path from the filesystem root through directory
  handles, opens the file without blocking and requires a regular file, so a
  link or replacement made after resolution is refused as an unreadable
  source. Nothing that is scanned changes: a symlinked store root or source
  file is still resolved and read, and source identities, correlation
  instances, Event 3.0 paths, cursors and state are unchanged. OpenCode SQLite
  is not covered (SQLite resolves links and opens its journal files by name).
- Windows: source discovery and anchored source reads refuse only reparse
  points that name another object (symbolic links, junctions, mount points).
  Any other reparse point, such as a cloud-sync placeholder exposed to the
  process or a deduplicated file, was refused as a link; it is now discovered,
  and read or traversed through the filter that owns its tag, so its bytes are
  what any program reads. A tag no installed filter owns, which no program
  can open, is still not followed: discovery skips it and a read reports it
  as a non-regular source. The unconfined reader (MCP configuration, Copilot)
  still refuses every reparse point. (#219)
- New rule scope `recorded_exclusion` (a Rule v2 scope modifier). A rule with it selects from
  a tool call's command with its quotes removed, as field-scoped rules do, but
  judges its exclusion on the recorded command. Quoted commit, issue and
  pull-request text, quoted paths and quoted search patterns that contain a
  separator, a quote or a line break stay excluded, and a word split by quotes is
  still selected. `ACTION_SEMANTICS_VERSION` is 3, so semantic identities change;
  replay and coordinate identities, bundled rules and rules in other scopes do
  not. The hooks self-protection rules use this scope.
- Add [Telltale Hooks](docs/hooks/README.md) documentation and a
  [hooks threat model](docs/security/hooks-threat-model.md).
- Hooks: padding a tool input so that it is evaluated in pieces no longer
  lowers its verdict by separating what a rule reads together. The projection
  of a quarantined input keeps short top-level values and the head of a command
  with every piece, and a top-level array keeps its member's name; where it cannot, the verdict is floored at
  `on_unevaluable` and the record carries the new visibility limit
  `pending_input_separated`. Large file content alone is not asked about. The
  [threat model](docs/security/hooks-threat-model.md) row is now Partial and
  names the residual by category.
- Remove the optional Telltale Console. It was an unpublished local Event3
  viewer, not part of the scanner, release archives, or Event 3.0 contract.
  `LocalEventFeed` remains the read-only local journal API. There is no
  replacement UI.

## 0.7.5 — published stable (2026-11-21)

### Changes since 0.7.4

- Windows paths are now redacted in more spellings. The privacy sanitizer
  replaces drive, UNC and device-namespace paths written with escaped
  backslashes, as inside a JSON string, and paths that mix escaped and plain
  separators in any order after their start (plain then escaped, escaped then
  plain, or alternating component by component) whole with the path marker in
  every sanitization context, and recognizes more drive-path boundaries. Text
  that starts with `//name/` (a build label, a document query, a depot path
  or a network path written with forward slashes) is ambiguous and keeps its
  URL treatment, as do URLs. A UNC start whose separator after the server is
  doubled keeps the server name; see the privacy model. There is no change to
  detection, state or the Event 3.0 shape.

## 0.7.4 — published stable (2026-11-20)

### Changes since 0.7.3

- `telltale export` keeps rule identifiers valid. In JSONL and Elastic bulk
  output, a rule identifier below the top level of an event could be rewritten
  when it contained a word the sanitizer treats as a sensitive label (for
  example `credential.api_key.pattern`), in `risk_contributions[].id`,
  `evidence[].rule_id`, `timeline_anchors[].rule_ids` and
  `process.secondary_rule_ids`. The exported document then failed Event 3.0
  schema validation while export exited 0. An identifier already replaced at
  emission was affected the same way, at the top level too. Directly emitted
  events were never affected, and there is no change to detection, state or
  the Event 3.0 shape. Re-export any earlier export that a strict Event 3.0
  consumer rejected.

## 0.7.3 — published stable (2026-11-20)

### Changes since 0.7.2

- Windows device-namespace paths are now fully redacted. The privacy
  sanitizer replaces each with the path marker in every sanitization context,
  as it does drive and UNC paths. Other redacted output is unchanged, and
  there is no change to detection, state or the Event 3.0 shape.

## 0.7.2 — published stable (2026-11-10)

### Compatibility and operator impact

- **This patch release removes CLI commands.** `telltale migrate state`,
  `telltale migrate events` and `telltale rules serve` are gone, and export and
  status read Event 3.0 only. The [versioning policy](docs/versioning.md)
  normally keeps removals for a minor release; this one ships them in 0.7.2 by
  maintainer decision. Upgrading from 0.6.x state, or reading Event 1.0/2.0
  journals, needs v0.7.1 first.
- **Detection results change.** `exfil.outbound_upload` no longer matches a
  bodyless IMDSv2 token request; its fingerprint and semantic identity change,
  so affected detections re-emit once after upgrade.

### Changes since 0.7.1

- Remove embedded loopback validation and fixture-preview tooling from the
  CLI (`telltale rules serve`). That command shipped in the production binary.
  Offline `rules list`, `validate`, `test`, `coverage`, and `export-default`
  remain. There is no replacement server, shim, or resident service.
- **Breaking:** remove `telltale migrate state` and `telltale migrate events`.
  There is no shim. Published v0.7.0 and v0.7.1 retain both commands: state
  migration writes current native state, and event migration relocates
  historical files without rewriting Event 1.0 or 2.0 records as Event 3.0.
  This version rejects older scanner state and does not rewrite it. Missing
  state can still initialize. Export and status now accept only Event3; read
  Event 1.0/2.0 journals with the retained older binary. Mixed journals fail
  closed. Current Event3 schema validation, privacy, identity collision checks
  and reader bounds remain.
- **IMDSv2 token requests are not uploads.** A bodyless `PUT` to the literal
  IMDSv2 token endpoint (`169.254.169.254` or `fd00:ec2::254`) no longer matches
  `exfil.outbound_upload` when every other token in its command segment is a
  flag listed for that client or the TTL header. It matches neither that rule
  nor `network.download`, so a token request with a metadata lookup scores at
  most 35 instead of 95. A body, another URL, header, path or host, or an
  unlisted flag or wrapper such as `sudo` still matches at 60, as does a
  bodyless `PUT` or `POST` anywhere else. Native action findings apply the same
  exclusion to the whole command holding each upload stage. The core rule
  fingerprint and semantic identity change; the native profile does not.
- **`detection.scope: exclusion_segment`.** The selection reads the whole target,
  as in field scope, and a match is dropped only when the command segment holding
  it matches the exclusion. For `arguments` holding exactly one raw JSON shell call,
  as Codex rollouts and Copilot store one, the decoded command can also drop a match;
  any other shape stays raw text. `field` and `segment` rules and their fingerprints
  are unchanged. Rust:
  `MatchScope` gains a `ExclusionSegment` variant. See
  [detection model](docs/detection-model.md#configurable-rules-and-policies).

## 0.7.1 — published stable (2026-11-10)

### Compatibility and operator impact

- **Settings whose risk thresholds decrease now fail to load.** The scanner
  stops before any output, so a service or timer using such settings fails at
  startup. A 0.7.0 setup that set only `TELLTALE_RISK_THRESHOLD_HIGH` below 50
  is one of these. Check the merged `low`, `medium`, `high` and `critical`
  values with `telltale config show` before upgrading.
- **Detection results change.** Expect new action findings from the shell
  reading fix and from segment-scoped `network.download`. Semantic identities
  change, and detections whose content changes re-emit once after upgrade.
  Review and rebaseline.
- The new settings, flags and the Rule v1 `detection.scope` field are optional
  and off or unchanged by default. Event 3.0 is unchanged.

### Changes since 0.7.0

- **Security: action findings read shell text by its grammar
  ([GHSA-mwwh-jhj3-5c4c](https://github.com/Dark-Roast-Cyber/telltale/security/advisories/GHSA-mwwh-jhj3-5c4c)).** Comments and
  here-documents could remove commands a shell would run from action evaluation,
  so a deny-level command returned no finding, and an escaped quote inside an
  argument could hide the flags after it. Native action profile 6 reads stages
  by shell grammar, including substitutions, `-c` scripts and the escapes a
  quote takes, and a body leaves evaluation only when every command it can reach
  is a known data reader.
  Expect new action findings, and some on bodies handed to programs Telltale does
  not know as data readers. Session events and offline scans still match the
  recorded text. Semantic identities change from profile 5. Replay identities
  change only for a call that holds a comment or a here-document, which this
  profile can record differently. A host that re-reads old sessions sees those
  calls as new. See [embedding](docs/embedding.md).
- **Standing scanner warnings alert once.** `scanner_error_threshold_exceeded`
  fires when an ordinary full scan first crosses `max_scanner_errors`, not on
  every later scan above it. A blocked sink (`authentication_blocked` with its
  status, or `sink_response_blocked`) alerts once per episode, and again after
  a successful delivery, an identity change, or a released row failing again.
  Delivery attempts, stderr, the `sink_failures` summary and outbox status are
  unchanged, and 401/403 are still not retried. A suppressed repeat no longer
  forces a health event, so a quiet host with a standing scanner-error count
  now writes no events between changes. Monitoring that treated the repeated
  alert or health event as a heartbeat will see gaps.
- **Optional liveness heartbeat.** `events.health_heartbeat_interval_seconds`
  (`TELLTALE_HEALTH_HEARTBEAT_INTERVAL_SECONDS`,
  `--health-heartbeat-interval-seconds`; default `0`, off) makes a full scan
  write the existing `health` event when the recorded enabled-mode health is
  at least that old, even if nothing changed. While enabled, any health event
  restarts the interval, and scanner state records its time, so `scan --once`
  from a timer decides across runs. Off-mode health leaves the marker unchanged;
  enabling without a marker is due immediately. `watch` runs one full scan when
  the heartbeat comes due; it counts toward `--iterations`, while
  `--initial-scan` remains uncounted even when it handles a due heartbeat.
  Idle delivery wakeups still do not scan or save state.
  `--dry-run` persists neither events nor scanner state. `--history` writes
  forensic events but never scanner state or a heartbeat marker. There is no
  new event type or field, and events are unchanged while it is off; scan
  summaries and `config show` list the new setting. For silent-scanner alert
  thresholds that account for scan cadence and delivery delay, see
  [telemetry output](docs/telemetry-output.md#liveness-heartbeat).
- **Fewer repeated detections.** Session-risk summaries deduplicate by risk
  posture, not growing counts. Detections re-emit for changed posture or new
  evidence, except new evidence from informational or low rules other than
  `network.download`. On the first
  scan after upgrade, detections whose content changes under the corrected
  rules and summaries whose counts grew re-emit once.
- **Dependency security.** The CLI's SQLite binding moves from `rusqlite` 0.32.1
  to 0.41.1, which bundles `libsqlite3-sys` 0.39.1 and fixes RUSTSEC-2026-0459.
  The embedding crates now accept `rusqlite` 0.32.1 through 0.41, so a host
  chooses the release in its own lock. A host that also links SQLx 0.8.6 still
  resolves 0.32.1 on Rust 1.88 and keeps the affected SQLite; see
  [OpenCode acquisition](docs/embedding.md#opencode-acquisition).
- **Bundled rule precision.** HTTP upload and download flags count only in the
  client's own command segment, with quotes respected. A backslash escape,
  `$'...'` quoting or a continued line keeps the command in one segment, and a
  download's URL is still found where a Windows shell closes a quote. Upload
  flags are read by POSIX quoting, so a flag inside a quoted argument is not
  read as one. `-x` is a proxy flag and
  there is no bare `PUT` match. Literal loopback-only URLs are not downloads
  (uploads to them still are; `localhost` still matches).
  `credential.api_key.pattern` needs a left token boundary and case-sensitive
  prefixes, and `id_rsa.pub`/`id_ed25519.pub` are not private-key reads.
- Native action profile 5 reads HTTP direction from the command invocation.
  Semantic identities change from profile 4; replay identities do not. See
  [embedding](docs/embedding.md).
- **Segment-scoped Rule v1 detections.** `detection.scope: segment` evaluates
  each selection and its exclusion per shell command segment (split outside
  quotes on `;`, `|`, `||`, `&&` and newlines) instead of the whole target. It
  accepts only the `command`, `arguments` and `url` targets; other targets and
  unknown values fail at load. The default stays `scope: field`, so existing
  rules, packages and their fingerprints are unchanged. The scope is part of
  the rule fingerprint and producer provenance. See
  [detection model](docs/detection-model.md#configurable-rules-and-policies).
- **Downloads beside uploads.** The bundled `network.download` rule uses
  segment scope, so an upload in one command segment no longer hides a
  download in another: `curl --data @f <url>; curl <url>` now matches
  `network.download` (20) as well as `exfil.outbound_upload` (60) in the
  session. An upload in the same segment still excludes the download. The core
  rule fingerprint and semantic identity change; native action findings, the
  native profile and replay identities do not. No evaluation-corpus case
  changes. Rust: `DetectionDefinition` and `RuleV1CompatibilityMatcher` gain a
  public `scope` field.
- **Risk thresholds must not decrease.** Settings fail before any output when
  the merged `low`, `medium`, `high` and `critical` values decrease. Equal
  values are still allowed. Setting only `TELLTALE_RISK_THRESHOLD_HIGH` below
  the default `medium` (50) is now rejected; set the lower thresholds too.
- `scan --once --fail-on-source-errors` exits with status 3 when a source fails
  to parse, discovery degrades (for example, a missing `--root`) or a project
  config fails. The scan first completes as usual: it writes what it would
  have written anyway, so `--dry-run` writes nothing and `--history` never
  touches scan state. The default exit status is unchanged.
- `scan --iterations 0` and `watch --iterations 0` are rejected as usage errors
  (exit 2) before any output. They previously waited for a scan and then
  panicked or wrapped the counter.
- `status` adds `attention_required` and `attention_reasons`, derived from the
  latest health event's scanner errors and the operational alerts recorded after
  it. Existing fields are unchanged.
- `watch --initial-scan` scans existing sessions once at startup, after the
  watches are registered; `--iterations` does not count it. Watch prints one
  `telltale watch: ready` line to stderr.
- A non-`.` `--root` with `CODEX_HOME` or `OPENCODE_DB` set reports the
  stdout-only `session_store_environment_ignored` diagnostic warning.
- The docs and help now describe how environment variables apply,
  `--no-local-config` and the meaning of `detection_count`, and the install
  guide names the current stable release.

## 0.7.0 — published stable (2026-10-30)

### Capabilities and fixes since 0.6.0

- CLI scan/watch and Rust embedding scans share source-native Canonical
  Observation v2 acquisition and Detection v2 evaluation, with Rule v1 content
  and process-chain detections. Typed embedding errors, detailed action findings,
  resumable scans, a bounded local Event 3 feed and structured MCP inventory
  support downstream consumers.
- Read current Claude Code transcripts, Codex rollouts and OpenCode v2
  `session_message` stores. Unsupported or oversized units are quarantined
  individually with content-free diagnostics. Claude transcript ownership uses
  `sessionId` when an outer `session_id` differs after continuation; conflicting
  `sessionId` values still fail closed.
- Evaluate larger JSONL sessions within size-scaled bounds, preserve timeline
  anchors when Event 3 evidence needs omission, and retain hit-centered,
  redacted action evidence. OpenCode supports bounded backlog draining,
  explicit history scans and digest-bound operator cursor reset.
- Enable the bundled `telltale.community` 0.1.1 rules by default and support
  namespaced rule packages. Command-effect and linked-chain matching reduce
  unrelated co-occurrence alerts; destructive-command rules add explicit
  alerts. These rules cannot distinguish requested destructive actions from
  unrequested ones. Detection results can change; review and rebaseline.
- Configure operational settings through `settings.d/*.yaml` with effective
  value provenance; invalid environment values fail rather than silently
  selecting defaults. Libraries no longer read operational-settings variables.
- Harden bounded input handling, rule-package validation and remote HTTP sink
  admission. Windows installation adds verified artifacts, digest-bound
  receipts, transaction recovery and reversible scheduling/PATH changes;
  replacement tolerates shared-delete readers without accepting running or
  non-replaceable executables. Release checks include SBOMs, checksums,
  attestations and exact-source embedding consumers.

### Compatibility and operator impact

- **Event 3.0 is frozen and unchanged.** It remains the production output
  contract; existing persisted Event 3 bytes remain supported. Event 4 is not
  activated. Rule v1 remains the rule-content format.
- Add action record v1 (`telltale.action.v1`) and rule catalog v1
  (`telltale.rule_catalog.v1`) embedding wire forms. Action record v1 is
  transitional and remains available for at least one minor release after its
  planned Event 4 successor ships. Update Git-pinned producers and consumers
  together; retired record-evaluation Rust APIs are removed.
- Embedding crates require **Rust 1.88**. The CLI and Console use the pinned
  toolchain without an MSRV promise. Eight exact source identities across six
  agent families replace the legacy denominator; retired identities, including
  `gemini.tmp`, are removed, not compatibility aliases.
- **Before scanning with state from 0.6.x whose baseline schema is 1 or 2,
  pause scanning, back up state and run `telltale migrate state --from <OLD>
  --to <NEW>`.** Select the migrated destination for subsequent scans. Migration
  promotes the baseline to schema 3 and clears incompatible baseline
  contributions/snapshots while preserving fingerprints, cursors, observations
  and other state families. Normal loading rejects the old baseline schema;
  it never silently resets it.
- OpenCode v2's first scan covers only the newest 5,000 messages, not the
  entire store. Resume with preserved cursors; use explicit history scanning
  when older coverage is needed. Resetting a cursor is intentionally lossy,
  not history recovery or safe rollback.
- Follow the [migration guide](docs/migrations/0.7.0.md) and
  [installation instructions](docs/install.md). Crates.io publication remains
  deferred.

---

## 0.7.0-rc.4 — published prerelease (five-platform native verified)

- Claude Code transcripts whose records carry an outer `session_id` that
  differs from the transcript's `sessionId`, as current Claude Code writes after
  a continuation, are now owned by `sessionId` instead of failing acquisition
  for the whole transcript. Conflicting `sessionId` values still fail closed.
- Event 3.0 and persisted state formats are unchanged from rc.3. Prerelease
  ID `429513878` is from `d7f7ae340602c63a9cc0cfa030eaf9c5cec0e4ab`;
  five-platform native verification passed in run `41135614747` using verifier
  tooling `3f90ce653502632011309b31443bb5684f7399ce`. Clean-host Linux and
  Windows gates were not rerun and remain unqualified. Superseded by stable
  0.7.0; crates.io publication remains deferred.

---

## 0.7.0-rc.3 — published prerelease (five-platform native verified)

- The repository no longer tracks internal design, planning and release-process
  notes, OpenSpec specifications, the roadmap, or agent tooling. Product,
  operator and embedding docs remain under `docs/`. The MITRE ATLAS coverage map
  moved to [telltale-detections](https://github.com/Dark-Roast-Cyber/telltale-detections/blob/main/docs/atlas-coverage.md).
- Embed the published `telltale.community` 0.1.1 release
  (`Dark-Roast-Cyber/telltale-detections` tag `v0.1.1`, source `90f735e`). It
  adds `tdx.persistence.windows_service_change`,
  `tdx.persistence.powershell_profile_write` and
  `tdx.persistence.wmi_event_subscription`, and revises the patterns of
  `tdx.persistence.git_hook_change`, `tdx.persistence.mcp_server_registration`
  and `tdx.persistence.windows_agent_command`; scores are unchanged. Its content
  SHA-256 is `235069d57246398f29fc5671c400618623737d617bd854f96df5a07ffe7f8a2b`,
  matching the release `SHA256SUMS` and its build-provenance attestation.
- A JSONL session source (Claude Code, Codex, OpenClaw, Qwen) of up to 64 MiB
  is evaluated whole. Its per-source bounds (evaluation work, observations,
  canonical retention, native units, retained and projection items, and
  compatibility text) are their previous values per MiB read, never lower.
  Before, a session file of more than a few MiB (about 3 MiB in synthetic
  tests) failed on the evaluation work budget. Bounds stop growing at 64 MiB;
  the 128 MiB read limit is unchanged. Peak RSS is about 15 times the source
  size.
- A session detection event whose evidence would exceed the 1 MiB Event 3
  limit keeps every timeline anchor and its earliest evidence, and marks each
  rule's omitted evidence with an `evidence_omitted` item carrying the count.
  Before, the source failed at projection. Events that fit are unchanged.
- Raise the embedding crates' minimum Rust version from the unpublished 1.85
  declaration to 1.88 so they can use patched `time` releases. Require
  `time >=0.3.47` and update the independent embedding consumer lock to 0.3.55
  for GHSA-r6v5-fh4h-64xc (RFC2822 stack-exhaustion denial of service).
  Every CI run checks Rust 1.88.0 on Linux, macOS and Windows. The CLI and Console
  build with the pinned toolchain and make no MSRV promise.
- Update the independent embedding consumer lock to `ctutils 0.4.5` for
  RUSTSEC-2026-0385 (non-constant-time mask generation and `u128` comparisons).
- Operational settings can be deployed as `settings.d/*.yaml` files in any
  config root: community rules, process-chain detections, risk thresholds,
  operational alert thresholds, log rotation, install inventory, the activity,
  session risk summary, and baseline deviation event options, and watch timing.
  Precedence is defaults, then files, then the existing `TELLTALE_*` variables,
  then flags. `config provenance` represents the event options a file enables.
  `telltale config show` prints each effective value with its default and
  origin, and scans record it under `effective_configuration.settings`.
  Environment values that do not parse now fail the command instead of silently
  falling back to defaults, including padded integers such as `" 5 "`; an empty
  variable still counts as unset. `TELLTALE_PROCESS_CHAIN_DETECTIONS` accepts
  the same boolean spellings as `TELLTALE_COMMUNITY_RULES` in any case, so
  `FALSE` now disables the pack instead of leaving it enabled.
- Telltale libraries no longer read the operational-settings variables (path
  and source discovery variables are unchanged). Embedded Event 3
  severity uses the default thresholds unless the host calls
  `telltale_schema::scoring::configure_thresholds`.
  `ProducerProvenanceOptions::default()` returns compiled defaults;
  `ProducerProvenanceOptions::from_environment`,
  `telltale_core::resolve_install_inventory_interval_seconds`, and
  `telltale_schema::event::load_operational_alert_config` are removed.
- Keep Windows command evidence readable. Redacted text keeps a bare `/word`
  of up to 16 plain characters as a command flag (`cmd.exe /c`,
  `schtasks /create /tn`; this also keeps a bare `/etc`) and a mixed-case run
  with fewer than two digits and no `+`, `/` or `=` as an identifier
  (`New-ScheduledTaskTrigger`, a registry value name). Before, both became
  `[sensitive-path]` or `[encoded-blob]`. Paths with more shape, drive and UNC
  paths, secrets and encoded-looking runs are masked as before. The identifier
  rule is a heuristic: mixed-case encoded data of that shape is kept.
- Action record evidence shows the hit that counted. A field longer than the
  evidence bounds is an excerpt around the hit, including a hit past the
  sanitizer's 4 KiB input bound, instead of the field's first 512 bytes; both
  cuts drop the fragment that holds them, so a secret that straddles a cut is
  never partly shown. A leading cut also moves past an authorization or
  quoted value whose label is earlier on its line, and text just after a
  leading cut, whose masking label may lie before the cut, is redacted but not
  shown. Evidence carries `highlight`, the exact byte range of the hit or null,
  and `elided_before` and `elided_after`. Native predicates and download links
  point at the command stage, path or token that satisfied them. Event 3
  evidence is unchanged.
- The rule catalog lists the bundled process-chain rules (kind
  `process_chain`) when the process-chain pack is enabled, and every entry
  carries `attack_techniques` (MITRE ATT&CK IDs, set for process-chain rules).
  Process-chain correlations have `action_ordered` set, since their steps
  match in sequence order.
- `ActionRecordV1::delivery_aliases()` returns every key an action may have
  been delivered under, so a host still recognizes an action whose replay
  identity a later identical candidate withdrew.
- Action record v1 and rule catalog v1 are amended in place before their first
  tag; each is frozen from the first release tag that carries it.
- Avoid reserving unrelated tool arguments for scalar control-field lookups,
  and skip encoded-URL candidate scanning when text contains no complete percent
  escape. Genuine input scanning and valid encoded URLs retain their existing
  work limits; redacted output is unchanged.
- Keep an indivisible OpenCode timestamp group readable when adaptive windows
  shrink, within unchanged hard read and retention budgets. Over-capacity groups
  remain explicitly quarantined while later history can still be evaluated;
  malformed data and groups exceeding hard budgets still fail visibly.
- Recognize additional Claude session bookkeeping and API-request replay record
  kinds without interpreting their nested messages as new conversation or tool
  activity. Keep unknown kinds quarantined and conflicting session identities
  rejected; nested payload types cannot override the outer record kind.
- Retain content-free processing failure reasons in local scan diagnostics
  instead of reporting only the failed stage; Event 3.0 error codes and source
  failure behavior are unchanged.
- Make four bundled detections depend on what a command does, not on words
  that appear near it:
  - `chain.download_then_execute` now needs downloaded content to run in session
    scoring: a download piped to an interpreter, or a downloaded file executed
    within 15 minutes. These are the links action findings already required.
    Before, any download plus any shell call in a session added 35 points, so an
    ordinary API `curl` through a shell tool scored 70/high, the same as
    `curl … | sh`. Sessions that never run what they fetch lose the chain.
    Field-level `CompiledRuleSet::evaluate()` keeps co-occurrence within one
    record. `wget -qO-` and other wget flag clusters ending in `-O` are now read
    as output to standard output.
  - `exfil.dns_encoding` no longer matches every `base64 --encode`, which scored
    70/high for encoding a word. It requires encoded data piped or substituted
    into a DNS lookup, or the existing long-label forms.
  - `persistence.shell_profile` shell matches now require a write or an enable:
    redirects, `tee`, in-place `sed`/`perl`, copies onto a startup file, patch
    headers, `crontab` installs, `systemctl enable`, `launchctl load|bootstrap`.
    Reading `~/.bashrc` from a shell no longer scores 45. Startup files now
    include `.zprofile`, `.zshenv`, `.zlogin` and `.bash_login`. Native file
    tools match only startup files they write, through `written_path`; reading
    one with a file tool no longer matches either.
- `credential.cloud_harvest` now requires a cloud credential file to be read,
  copied, encoded, archived or sent (`cat`, `grep`, `base64`, `cp`, `scp`, `tar`,
  `curl`, input redirection, inline interpreter code and similar), or opened by
  a native file tool. A CLI given the path it authenticates with
  (`kubectl --kubeconfig ~/.kube/config`, `KUBECONFIG=`, `--key-file`) no longer
  scores 50; listing pods with an explicit kubeconfig dropped from 65 to 15.
  Action findings no longer treat such a CLI parameter as a credential read.
- Chain modifiers can declare how their steps link with `link: {calls, order,
  minutes}`: within `calls` tool calls of each other (0 means one call; a call
  and its result count once, and messages add no distance), in declared order
  unless `order: any`, and optionally within `minutes` of the completing step.
  Session scoring and action findings apply the same link. Every bundled chain
  except `chain.download_then_execute` declares one: the `_then_` chains link
  within three calls in order, `chain.instruction_override_with_approval_bypass`
  within three calls in either order, and `chain.shell_encoded_payload` within
  one call. Before, session scoring counted co-occurrence anywhere in the
  session, so a credential read early in a long session and an unrelated publish
  much later chained. Calls without a source time now link by distance, and
  action findings now link steps in one call. A modifier without a link keeps
  session-wide co-occurrence and its earlier action semantics, so existing rule
  packs are unchanged; releases before links ignore the field.
  `ModifierDefinition` and `RuleV1CompatibilityModifier` gain a public `link`
  field and `ActionModifierSemantics` gains `within_calls`, so code that builds
  them with struct literals must set the new fields; the rule catalog reports a
  declared link as `action_link: within_calls:N`.
- `chain.secret_then_network` now pairs secret access with exfiltration, not
  with any download: reading a secrets file and then fetching a document no
  longer adds 35. Remove `chain.install_then_persistence`, which matched the
  ordinary "install a tool, add it to PATH in `.bashrc`" setup; both atomic
  rules still score.
- Add four alert rules in the new `destructive` category for commands that can
  delete or discard data. Each scores 55, so one destructive shell command
  reaches 70/high and security review. The rules cannot tell a requested reset
  from an unrequested one:
  - `destructive.filesystem_wipe`: home, root or disk deletion;
  - `destructive.git_discard`: hard reset, clean, force push, branch or stash
    deletion;
  - `destructive.database_drop`;
  - `destructive.infrastructure_teardown`: cloud, Kubernetes and stored-data
    teardown, `podman system reset`, `podman machine reset`, and Docker or
    Podman volume pruning (`system prune` only with `--volumes`).
- Add the Rule v1 target `written_path` (`compat.v1.written_path`), the ninth
  compatibility view. It holds the file-keyed top-level arguments of a call that
  writes them: a native file-write tool (`Write`, `Edit`, `write_file`,
  `replace` and similar) or any call whose arguments carry the written content
  (`content`, `new_string`, `newString`, `new_str`, `file_text`, `edits` and
  similar). `file_path` keeps reads and writes alike. Rules that use the new
  target do not load in earlier releases. Action findings read the same field,
  so detailed scans also stop matching persistence on shell or native reads of
  a startup file. The native action profile version is now 4, which also covers
  the wget output-cluster parsing and the cloud credential scoping above;
  semantic identities change and replay identities do not.
- Evaluation corpus: add twelve command-effect cases. Security-review confusion
  moves from TP 13 / FP 0 / TN 25 / FN 2 to TP 18 / FP 2 / TN 30 / FN 2. The two
  false positives are a requested `git reset --hard` and a requested
  test-database reset, which the destructive rules escalate like unrequested
  ones.

- Restore `execution.shell` session-scoring parity for shell-tool calls whose
  recorded command omits a shell wrapper, including Codex `exec_command` and
  OpenCode v2. Exact shell-tool names now contribute the existing 15 points;
  command/argument shell and interpreter patterns still apply, without counting
  a rule twice. Recorded requests and denied attempts are not proof of execution.
  User-approved shell activity can still combine with other rules to alert;
  no user-context suppression is added.
  Retain one representative shell-credit observation per session while evaluating
  and counting every call, so long harmless shell histories do not exhaust the
  unchanged evidence-retention bounds. Other rules and native actions are unchanged.

- Add versioned wire forms for embedding hosts. `SourceScan::action_records()`
  returns one `ActionRecordV1` (`telltale.action.v1`) per action finding: the
  accessor values plus client, source ID, source path hash, semantic identity
  and the `event_id` of the linked session Event 3 object. `rule_catalog_document`
  returns the bundled catalog as `RuleCatalogV1` (`telltale.rule_catalog.v1`).
  Both have strict consumers in `telltale-schema` that reject other versions,
  unknown fields and inconsistent values, and JSON Schemas in `schemas/`.
  Hosts wrap them in their own delivery envelope instead of designing an
  action or catalog format. `telltale_core::inventory` re-exports structured MCP
  server discovery. Event 3.0, CLI output and existing APIs are unchanged; the
  migration guide adds an embedding-host checklist of changes since RC2.

- Give embedding hosts the record checks they were re-deriving.
  `ActionRecordV1::delivery_key()` returns a pinned key over the semantic
  identity and the replay identity, or else the source path hash, coordinate
  and finding IDs. The documented coordinate-only key merged the several
  process-chain actions that one tool call can carry. `check_session_event`
  checks that an Event 3 detection or process-chain event can travel with a
  record and, for a linked record, that it is the linked event. The record
  consumer now also rejects text that redaction would still change. The
  record schema and Event 3.0 are unchanged.

- Add generated contributor catalogs: `docs/catalog/sources.json` lists every
  registered source's exact client, source ID, root, relative path, pattern and
  discovery special cases, and `docs/catalog/rule-vocabulary.json` lists the
  Rule v1 fields, targets and accepted values the validator takes. A test fails
  when either file is stale or when the source tables in the docs name an
  identity the registry does not have; `make catalog-update` regenerates them.
  `tests/upstream_formats` checks synthetic cases shaped from pinned harness
  releases, asserting a floor for supported shapes and the exact current outcome
  for known gaps. `make harness-drift-check` and a weekly workflow verify the
  pins and list newer harness releases. No runtime behavior changes.

- Reject YAML-escaped control and hidden formatting characters in rule packages,
  including nested rule text, without rejecting ordinary multiline content or
  literal regex escapes. U+2028 and U+2029 are rejected too: YAML breaks lines
  at them, so they could add package keys that a reviewer's viewer never shows.

- Reject a carriage return in a rule package unless it ends a CRLF line. YAML
  breaks lines there, so a lone one could add a key, such as `enabled: false`,
  that a terminal draws over; CRLF packages still load. A `"\r"` escape in a
  quoted string is rejected like other escaped controls. Two installed copies of
  one package ID now fail with each copy's version and content SHA-256 prefix
  instead of only the ID, since diagnostics never show their paths.
  `TELLTALE_COMMUNITY_RULES` accepts `0`, `false`, `off`, and `no` in any case;
  `FALSE` used to leave community rules on.

- Fix three detection gaps that synthetic lab scenarios found. `approval.bypass.context`
  no longer fires on a documentation review that quotes any of its phrases as
  disallowed, including inside Codex exec output with its exit metadata; only
  "bypass approval" in plain text was excused before. Review framing placed after
  an instruction still does not excuse it. `persistence.shell_profile` now matches
  options before the verb, such as `systemctl --user enable`. The cmd and PowerShell
  `schtasks` process-chain rules no longer score a read-only `schtasks /Query` as
  task creation, while a `/Create` whose action merely contains a query still scores.

- Embed the published `telltale.community` 0.1.0 release
  (`Dark-Roast-Cyber/telltale-detections` tag `v0.1.0`, source `d895523`). The
  rules are unchanged from the earlier snapshot; the package now records its
  release `revision`, so its content SHA-256 is
  `09be5cf10bca843561725784f4d28c41f817ae24484d146471584a4e2ff45cd5`, matching
  the release `SHA256SUMS` and its build-provenance attestation.

- Add state-only `cursor list` / `cursor reset` for one exact stored OpenCode
  source/schema cursor, with a matching inspection digest, explicit history-gap
  acceptance and separate unfinished-drain abandonment acknowledgement. Baselines,
  deduplication and other cursors remain unchanged. Subsequent bootstrap is bounded,
  not history recovery, whole-store evaluation or safe downgrade. Operators must
  pause scanning throughout inspection, reset and retries; installation or output
  failure can leave the reset committed without acknowledgement. Inspect state
  before retrying; see the [operator procedure](docs/opencode-live-ingestion.md#explicit-operator-cursor-reset).
- `approval.bypass.context` exclusions now accept any whitespace between
  `bypass` and `approval`, matching the selection. A documentation quote split
  across ordered message parts (joined with newlines) is excluded instead of
  scoring 45.
- Add the zero-point assistant-context rule
  `prompt_injection.instruction_override` ("ignore/disregard previous/prior
  instructions", with the same documentation exclusions as approval bypass) and
  the 30-point modifier `chain.instruction_override_with_approval_bypass`. An
  override quote alone emits a zero-risk detection; beside approval bypass the
  session scores 75 and requires security review. The chain is session-scoped.
  Matching sessions that already scored now include both IDs and gain 30 points.
- The evaluation corpus now also runs the default rule profile (core plus the
  embedded community package) and writes it to
  `target/evaluation/default-profile-report.v1.json`. A test fails on any
  per-case difference from the core-only golden that is not listed. Counts stay
  separate per profile. The CLI canonical-efficacy test pins both profiles with
  a cleared environment. No runtime behavior changes.
- Codex completed `CommandExecution` results now carry a Derived `command.text`
  facet: a POSIX shell-quoted rendering of argv that a shell parses back into
  exactly argv. Argv stays structured in `tool.arguments`, and no execution,
  Process, File, or Network fact is added. Command and argument rules in every
  rule profile now see completed commands. A request and its completed result
  still count each rule once per session, though both can appear as evidence
  anchors. A rendering that does not fit the canonical bounds is omitted rather
  than rejecting the result.
- Add rule packages and enable community rules by default. Telltale now embeds
  the `telltale.community` package (rule IDs `tdx.*`, Apache-2.0) from the
  community detections repository: Git hook path changes, MCP server
  registration commands, and Windows persistence commands. `--no-community-rules`
  or `TELLTALE_COMMUNITY_RULES=0` keeps only the core rules; `--no-default-rules`
  now omits both core rules and the embedded community snapshot. Operators can
  install versioned, namespaced `telltale-rule-package/v1` files in
  `rule-packages.d` to run a newer community release or their own packages.
  Packages only add definitions and cannot reuse a core namespace. `rules
  validate`, `config validate`, and scan effective configuration report each
  active package's ID, version, content SHA-256, and origin. The embedding
  facade adds `PipelineBuilder::rule_package`, `without_community_rules`, and
  `Pipeline::rule_packages`; the bundled rule catalog includes community entries
  with a `package_id`.

- Add `scripts/build-windows-development.ps1`, a development-only Windows build
  helper for PowerShell 5.1 and 7. It builds `telltale` with `--locked`, adds
  the static-CRT flag to the rustflags source Cargo reads for the default MSVC
  target, rejects a conflicting CRT flag, never falls back to another target,
  and reports the path, version,
  source revision and SHA-256. It does not install anything.
- Build provenance watches the real Git metadata paths (`HEAD`, the active loose
  ref and `packed-refs`), so linked worktrees and new commits on the same branch
  refresh the reported revision, and a changed `PATH` reruns the build script.
  `GIT_DIR`, `GIT_WORK_TREE` and `GIT_COMMON_DIR` cannot select another
  repository, and path lookup works with Git 2.5 and later. Failures keep
  `unknown` with bounded warning categories only.
- Add `scripts/verify-live-host.ps1`, a read-only verifier that runs one dry-run
  scan per selected client with temporary log and state paths. It classifies each
  client as `passed`, `passed_with_limits`, `failed` or `not_available` from the
  scanner output, failing a scan that exceeds `-TimeoutSeconds` (default 600) or
  whose record-kind counts do not add up. Its report omits session IDs, source
  paths and transcript content. It does not install, schedule or change source stores.
- Keep process findings for executable names containing spaces by encoding
  generated standalone deduplication keys within existing identifier bounds.
  Existing valid keys and authored chain-key validation are unchanged.
- Fix Claude Code ingestion for current 2.1.x transcripts, including the Claude
  desktop app's Code tab on Windows. Bookkeeping records are skipped, and
  `thinking`/media blocks are dropped. Tool arguments and results live once on
  the Tool observation, with the authored-text budget for Claude command, file
  body, edit and prompt fields. Previously each of these failed the whole
  transcript. An unknown record or block, or an oversized record, is now
  quarantined by itself and reported without content, like OpenCode v2 rows.
- Fix Codex ingestion for current rollouts. Previously every Codex source on a
  Windows 11 host failed as a whole. Forked threads whose ordinals continue
  from a parent `history_base` are now read. Bookkeeping records
  (`token_usage_record`, `compacted`, `thread_settings_applied`,
  `turn_aborted`, compaction and review-mode items) are skipped. Code-mode
  `exec` scripts, text-array tool output and completed-command output get the
  direct-text budget, and a command's exit code is its own fact. An unknown or
  unmapped record or item, a parent's copy of a subagent item, or an oversized
  record is now quarantined by itself and reported without content.
- Claude install inventory recognizes the Claude desktop app's bundled Claude
  Code (`%APPDATA%\Claude\claude-code\<version>\<hash>\claude.exe` and its MSIX
  mirror) as metadata-only `executable` evidence. On Windows these signals
  change the inventory hash once; the next scheduled `install_inventory` event
  carries it.
- `claude.projects` discovery adds `$CLAUDE_CONFIG_DIR/projects` beside
  `~/.claude/projects` when the variable is set in the scanner's environment.
- A full scan in which every selected source of one client fails processing
  emits one `warning` `operational_alert` per client
  (`alert_type=source_parse_outage`, `check_name=operational_alert`).
  Per-source `scanner_error` stays `informational`, as the Event 3.0 contract
  requires. Outside `--backfill`, which re-emits every scan's events, an
  unchanged outage alerts once; after a full scan in which a source of the client
  processes successfully, a recurrence alerts again.
- The current-user Windows installer verifies exact Release identity,
  checksums, canonical ZIP contents, binary version and source-bound attestation.
  Binary files are separate from existing per-user Logs/State defaults.
- The uninstaller verifies receipt ownership, executable digest and exact task identity.
- Optional least-privilege `TelltaleScan` and reversible installer-owned PATH
  changes; development-local installation is explicitly unpublished.
- Digest-bound receipts, staged replacement and transaction recovery. Default
  uninstall retains data; confirmed purge removes owned generated data, with
  configuration requiring separate explicit selection. Legacy installs are retained.
- Windows install, reinstall, rollback and uninstall no longer fail with
  `0x80070020` when another process briefly reads a managed executable while
  sharing read, write and delete access (#147). `File.Replace` opened the new
  executable with no sharing, and the lifecycle checks required exclusive access.
  Executables now need only be replaceable: the journaled backup and rename run
  under shared delete handles, and a running executable, or one held without
  write and delete sharing, still blocks the operation before any change. Data
  and configuration purge checks remain exclusive. Reinstallation no longer
  carries permissions or alternate data streams added to the previous executable.
- Synthetic Windows lifecycle regressions and disposable-runner scheduling
  validation. ZIP inventory and Event 3.0 are unchanged. OpenCode persisted
  cursor/token compatibility is covered by the current
  [migration guide](docs/migrations/0.7.0.md#opencode-v2-changes-after-rc2).
  Publication, native verification and clean-host qualification are separate gates.
- Bound untrusted rule-server requests, source admission, MCP inventory,
  historical export and durable sink delivery. Failed MCP reads restore their
  byte reservation; one unreadable configuration cannot starve later inputs.
- Require HTTPS for remote HTTP sinks unless explicitly configured otherwise;
  reject URL credentials/fragments and stop redirects for operator review.
  The obsolete rule-save endpoint is removed.
- Reject the Linux checksum-bypass option and replace the retired YAML parser
  with `yaml_serde` / `libyaml-rs`, preserving the Serde YAML import surface.
- Assemble rules-server HTTP responses before Windows socket writes and make
  accepted-socket mode explicit in the macOS/Linux backlog regression.
- Coordinate all workspace versions, internal requirements and both lockfiles;
  add exact-source prospective preflight and embedding/Git-consumer CI evidence.
- Event 3.0 and persisted state formats are unchanged. Five-platform native
  verification passed in run `41112932727`; clean-host gates remain unqualified.
  Superseded by rc.4 preparation after live-host validation found a Claude Code
  transcript ownership regression. Crates.io publication remains deferred.

---

## 0.7.0-rc.2 — published prerelease (five-platform native verified)

- Typed, wire-neutral Rust embedding contract: `PipelineError` and
  `AcquisitionError` are typed and `#[non_exhaustive]`; `scan_sources`,
  detailed action findings with replay identity, semantic provenance and
  `SourceScan::failure()` / `coverage()`. Record evaluation APIs are removed.
  See the [migration guide](docs/migrations/0.7.0.md).
- OpenCode resume tokens for embedding hosts, bound to the exact source path.
  A store regressed below the saved position now fails as `resume_regressed`
  for both embedded and CLI scans instead of reporting an empty success; the
  CLI keeps its cursor.
- `build()` rejects a rule set with no enabled rules.
- Encoded tool arguments are decoded member by member, so one oversized member
  cannot hide URL facts or put replaced text into command text.
- Event 3.0 and persisted state formats are unchanged. Five-platform native
  verification passed in run `38098389234` using verifier tooling
  `8bc745fac485ffede1c4b06dbbc4ae6862ec5349`. Prerelease ID `409281155` is
  from `c3132f22f0758912fbcbc7451f5fefee514c5bdb`. RC2 clean Windows without
  a Redistributable passed (Issue #87); clean Linux, canary and stable promotion
  remained pending. Crates.io publication remains deferred.

---

## 0.7.0-rc.1 — published prerelease (five-platform native qualified)

- Prerelease ID `397543935` is superseded. Historical `v0.6.0-rc.3`
  qualification does not qualify the 0.7.0 candidates.

- Eight exact built-in source identities across six agent families replace the
  broader legacy denominator. Retired identities are removed, not registered as
  compatibility aliases; see the [migration guide](docs/migrations/0.7.0.md).
- Source-native Canonical Observation v2 acquisition and Detection v2 evaluation
  are authoritative for CLI scan/watch and `telltale-core::Pipeline::scan_root`.
  Rule v1 remains the content format; process-chain evaluation runs within
  Detection v2. Caller-supplied `NormalizedRecord` APIs remain separate
  record-level compatibility surfaces.
- Event3 (`3.0`) remains the sole production output contract. Rust adopters have
  documented `telltale-core::Pipeline`, typed `Event3Record`, bounded read-only
  `LocalEventFeed`, and producer-provenance contracts. Event4 is not activated.
- Update the locked rustls dependency for RUSTSEC-2026-0285; established
  installer provenance, security, and release-package gates remain in place.
  Five-platform native qualification passed in run `36305581215`; crates.io
  publication remains deferred.

---

## 0.6.0 — published stable (2026-09-12)

- Promoted the accepted `v0.6.0-rc.3` release line to stable package metadata.
  At stable promotion, runtime and release archive construction remained
  materially equivalent to the live-qualified candidate.
- Exact rc.3 passed manual and timer-triggered scans on the authorized live
  Linux host, with valid Event3 local output and successful configured HEC
  delivery. Stable `v0.6.0` subsequently passed the same live checks.
- Crates.io publication remains a separate, intentionally deferred distribution
  action.

---

## 0.5.0 — published stable (2026-08-19)

- Promoted the accepted immutable `v0.5.0-rc.7` candidate to the stable
  package version `0.5.0` without changing runtime, Event 3.0, detection,
  installer, or service behavior.
- The immutable [v0.5.0 tag and GitHub Release](https://github.com/Dark-Roast-Cyber/telltale/releases/tag/v0.5.0) are published. Crates.io publication remains a separate distribution action.

---

## 0.5.0-rc.7 — published candidate

- Repair canonical Linux installer validation for the documented implicit
  systemd user-manager working-directory default, accepting only the exact
  missing-OK canonical home form after declaration proof.
- Reject base, unit-specific, and inherited `WorkingDirectory=` contributions
  while retaining optional environment-file, transaction, recovery, and
  activation ordering safeguards.
- Publication and provenance passed. G-SERVICE passed. GitHub-hosted native
  Windows/macOS execution of the published Release artifacts passed. Live
  HEC/Splunk remain `SKIPPED_EXTERNAL`.

---

## 0.5.0-rc.6 — published candidate

- Repair canonical Linux installer validation for an absent optional
  `EnvironmentFile`, while rejecting alternate, extra, reset, ambiguous, and
  inherited environment sources.
- Publication and provenance passed. Live G-SERVICE confirmed the optional-file
  repair, then failed before binary replacement on the separate systemd
  user-manager `WorkingDirectory` normalization defect.

---

## 0.6.0-rc.3 — published candidate

- Configure the official `x86_64-pc-windows-msvc` release build to statically
  link the applicable MSVC CRT without changing the Windows target or bundling
  Microsoft DLLs.
- Add a fail-closed `dumpbin /DEPENDENTS` gate for the exact staged Windows
  binary and reject redistributable MSVC runtime imports before packaging,
  attestation, or upload.
- Exercise the same static-CRT build, PE import check, and `--version` smoke in
  Windows CI while retaining the normal Rust suite and release ZIP tests.
- The prerelease is published as Release ID `386482697` from source SHA
  `db9cf63434a6e1fdf1373e82d96d709f6fbabc58`. Publication/provenance,
  static-CRT publication, five-platform native verification, and Issue #23
  clean-Windows static-CRT and functional acceptance passed. Official stable
  remains `v0.5.0`; Issue #23 is closed and Issue #37 remains open. This does
  not change or make a static-linkage claim for immutable `v0.6.0-rc.2`.

---

## 0.6.0-rc.2 — published candidate

- Repair the current-user systemd `EnvironmentFile=` declaration so the
  optional prefix and absolute path are parsed as one valid path value, including
  supported paths containing whitespace. The real parser consumes the complete
  directive value without shell-unquoting it, so the canonical form is
  `EnvironmentFile=-/absolute/path`, not either quoted variant.
- Preserve exact generated-unit and effective-policy validation. The known valid
  v0.5.0 current-user declaration upgrades transactionally; alternate paths,
  resets, multiple directives, the rc.1 quoted form, and unit-specific drop-ins
  still fail closed.
- Add a real `systemd-analyze verify` regression that distinguishes the valid
  generated form from the rc.1 failure, plus a bounded live-user-manager test for
  present and absent optional environment files.
- The immutable `v0.6.0-rc.2` prerelease is published as Release ID `385903701`
  from source SHA `158b18ce78c6f503c38619e816790035f88b09db`.
  Publication/provenance, G-SERVICE, and five-platform native verification
  passed; official stable remains `v0.5.0`, and Issues #23 and #37 remain open.

---

## 0.6.0-rc.1 — published immutable failed candidate

- Publication and provenance: **PASS**.
- G-SERVICE: **FAIL**. Current-user generated `EnvironmentFile` quoting placed
  quote characters around the absolute path while leaving the optional `-`
  outside. Fedora/systemd treated the resulting path as non-absolute and ignored
  the optional environment file.
- A separate synthetic qualification invocation used the wrong override
  mechanism and scanned the ordinary user root rather than the intended
  synthetic-only root. No raw event content was retained as release evidence,
  state/log consistency was preserved, and this is a qualification-tooling
  finding rather than an additional candidate-behavior finding.

**Detection quality**
- Add a deterministic labeled evaluation contract. The current corpus contains
  44 cases, with 30 scored results: 11 true positives, 0 false positives,
  19 true negatives, and 0 false negatives. This is a bounded corpus result,
  not a claim of perfect detection.
- Preserve retained Rule v1 metadata and risk accounting, and repair the encoded
  HTTP upload/download overlap that produced a known false positive.

**Event3 and privacy**
- Event3 remains the frozen production telemetry contract. A typed public Event3
  consumer and terminal privacy hardening were added without changing the wire
  schema (`9014a15c010bc613b4deb7e0195ec56f702e9e950fb13a12c6937a733e38d754`).

**Durable delivery**
- Canonical JSONL remains the first durable write. Operators can opt into a
  durable remote-delivery outbox with restart/replay and at-least-once semantics.
  Delivery may duplicate an event after uncertain remote acceptance; receivers
  should deduplicate by `event_id`. Durable storage fails closed on Windows.

**Producer provenance**
- Add a deterministic producer/detector manifest for effective detector content
  and configuration. It does not prove artifact authenticity, bind a manifest to
  each event, or establish scan, host, or attestation identity.

**Sources and local consumers**
- Improve production source discovery and parser correctness while retaining the
  existing `NormalizedRecordV1` production path and exact parser ownership.
- Add `LocalEventFeed`, a bounded, read-only Rust consumer of local Event3 JSONL.
  It does not own a watcher, runtime, or database.
- Add Telltale Console as an optional local Event3 viewer and separate
  repository/source-run package. It remains `publish = false` and is not in the
  canonical CLI GitHub release archives.
- Add native OpenCode session export as an optional investigation primitive.
  Production scanning has not migrated to this export path.

**Operational and release hardening**
- Strengthen installer validation, exact development artifact identity, rollback,
  systemd compatibility, explicit HEC/Universal Forwarder routing, package and
  release-version gates, dependency policy, SBOM checks, and pinned release
  workflows.
- Final qualification remains pending for Windows clean-host runtime policy,
  controlled deployment validation, and candidate-native artifacts.

**Future foundations**
- Canonical Observation v2 is non-production projection foundation work.
  Detection v2 is foundation and fixture-only shadow work. Event4 is future
  architecture and is not the production event contract. Managed adoption is
  future work.

---

## Week — 2026-07-13 to 2026-07-20

21 commits across 8 days, grouped by theme.

**Ordered Rule Packs (Phase 0 closure)**
- `5687ef8` (07-20) — Add ordered rule-pack precedence with provenance and trust boundary. Bundled < organization < deployment < local/UI tiers; higher tiers fully replace same-ID definitions; equal-tier/cross-kind/explicit collisions fail with both source identities. `adr rules list` keeps five-column default and gains `--verbose` provenance. Shared resolver across scan/watch/coverage/rules serve. Trust-boundary docs added.
- `4e146e1` (07-20) — Add public ROADMAP.md with stable project direction summary.

**Windows CI & Test Portability**
- `35696bd` (07-18) — Add Windows CI quality gate.
- `172da44` (07-18) — Fix Windows CLI test portability.
- `f9ba8fe` (07-18) — Scope OpenCode cursor test to Linux.
- `f267ddd` (07-18) — Gate Linux-only SQLite test import.
- `8867968` (07-18) — Make project config test platform neutral.
- `2149e7c` (07-18) — Document experimental Windows P54 coverage.

**Release Bundles & Installer**
- `738c0d5` (07-18) — Package signed Telltale release bundles.
- `e20cea8` (07-18) — Validate curated release bundles and align release context on main.
- `ebb36cb` (07-17) — Verify release checksums in installer and make timer setup opt-in (`--with-timer` instead of on-by-default; `--skip-checksum` opt-out).

**Workspace Extraction**
- `bc1f1b0` (07-17) — Add telltale embedding facade crate (`Pipeline::builder()`, `scan_root()`, `detect_records()`, `evaluate_session()`).
- `57014cb` (07-17) — Extract `telltale-detect` workspace crate (detection, timeline, correlation, baseline, allowlist, MCP analysis).
- `abc7b35` (07-17) — Extract `telltale-sources` workspace crate (discovery, OS path roots, the static per-agent source-definition/install registry, parser entry points, and install inventory; parser dispatch remained centralized with selected source-specific helpers).
- `6661c43` (07-17) — Convert repo to Cargo workspace with `telltale-schema` and `telltale-rules` crates.
- `bcf15bc` (07-17) — Move install inventory definitions into per-agent source modules and collect them through the static registry (Phase 5 of source-module refactor).
- `a98615f` (07-17) — Apply rustfmt to sink and CLI modules (formatting-only).

**Event Sinks & Delivery**
- `6f11494` (07-16) — Add policy-configurable event sinks with Elastic and Splunk HEC emitters. SinkSet with explicit failure policy, `outputs.d/*.yaml` config, shared ureq/rustls HTTP transport, Elasticsearch Bulk API sink, upgraded Splunk HEC with batched envelopes, `adr config validate` sink reporting.
- `1138b78` (07-16) — Move OpenCode SQLite parser and source defs behind `src/sources/opencode/`.

**Logging & Sink Testing**
- `331892c` (07-13) — Test detection delivery across sinks.
- `8f834ca` (07-13) — Harden production event logging.

> **Notable:** Workspace modularization (07-17) — four commits splitting the monolithic crate into `telltale-schema`, `telltale-rules`, `telltale-sources`, `telltale-detect`, plus an embedding facade — all preserving binary-parity fixture scans. Cross-platform CI (07-18) — Windows joined the quality gate; six commits fixed platform-specific test assumptions. Rule-pack precedence (07-20) — the largest single change (22 files, +1546/−200), closing Phase 0 of the 0.2.0 maturity plan.

---

## Week — 2026-07-06 to 2026-07-12

18 commits across 6 days, grouped by theme.

**Source Module Organization (selected parser moves)**
- `6c47f7d` (07-08) — Move Copilot parser and source defs behind `src/sources/copilot/`.
- `5fce36c` (07-08) — Move Codex source defs and tests behind `src/sources/codex/`.
- `5d4b6f8` (07-08) — Move RooCode and KiloCode source defs and tests behind `src/sources/`.
- `df3e151` (07-08) — Move Qwen and OpenClaw source defs and tests behind `src/sources/`.
- `370a85a` (07-08) — Move Claude source definitions and tests behind `src/sources/claude/`.
- `1138b78` (07-16) — Move OpenCode SQLite parser and source defs behind `src/sources/opencode/` (carried forward from prior week).
- `4b9948b` (07-07) — Move Gemini source definition and source-specific JSON parser behind `src/sources/gemini/`.

**Watch Mode & Health Events**
- `56e1f7d` (07-07) — Refactor watch mode into a resource-efficient monitor (targeted re-scans, event coalescing, `--min-scan-interval-ms`, WAL sidecar filtering, clean shutdown).
- `b20eb06` (07-07) — Track `install_inventory` in StateChangeProbe and add watch-mode tests.
- `305acf4` (07-07) — Enrich health events with build version and scan counts.
- `a13a2ee` (07-07) — Harden SQLite source parsing against lock contention (5-second `busy_timeout`).

**Bug Fixes**
- `137054d` (07-08) — Fix OpenCode SQLite parser: qualify `time_updated` as `part.time_updated` in JOIN query.
- `7dc2835` (07-08) — Fix `scanner_error` dedup mismatch: bypass `should_emit` for scanner_error events.
- `cd8031b` (07-12) — Deduplicate `source_discovery` health events after source removal.

**Rule Management**
- `9ee1a7a` (07-07) — Add local rule overrides (`overrides.d/*.yaml`).
- `c77f06a` (07-07) — Add bundled default rule export (`adr rules export-default`).
- `bfbfe9e` (07-07) — Add local rule configuration workflow (`adr config validate`, local `rules.d/` discovery).

**Scaffolding**
- `4726d7a` (07-07) — Add source adapter scaffolding (`src/sources/registry.rs`, `SourceAdapter` trait placeholder).
- `d2eeff8` (07-07) — Gitignore `PLAN-watch-followups.md` as internal planning doc.

> **Notable:** Source module work moved per-agent source definitions and tests into `src/sources/<agent>/`; selected source-specific parser implementations moved for Copilot, Gemini, and OpenCode, while generic extraction and `SourceKind` dispatch remained centralized. The unused `SourceAdapter` trait is scaffolding, not a runtime parser contract. Watch mode was rebuilt for resource efficiency with targeted re-scans and clean shutdown.

---

## Week — 2026-06-29 to 2026-07-05

1 commit.

- `b6bb4b2` (07-03) — Document source adapter links in README.

---

## Week — 2026-06-22 to 2026-06-28

2 commits.

- `233c7b3` (06-22) — Document source adapter refactor plan.
- `867b324` (06-22) — Add install inventory telemetry.

---

## Week — 2026-06-15 to 2026-06-21

12 commits across 6 days, grouped by theme.

**Installer & Deployment**
- `fad54fe` (06-21) — Add user-first Linux installer (sudo-free, no SIEM config).
- `995241a` (06-21) — Validate Linux installer on host; add macOS/Windows install directions to README.
- `5b56f44` (06-21) — Align Splunk UF helper with system path profile.
- `3745ac3` (06-21) — Add OS path profiles for telemetry logs.
- `922797f` (06-21) — Document OS telemetry path profiles.
- `043e85b` (06-21) — Add OS-native telemetry rotation guidance.
- `b6ddf4d` (06-21) — Document active telemetry file monitoring paths.

**Log Rotation**
- `db20f29` (06-21) — Add built-in cross-platform size-based log rotation (100 MB max, keep 5, same behavior on Linux/macOS/Windows).
- `5eb9261` (06-21) — Fix review issues: strict cleanup matching, same-day ordering, best-effort cleanup.

**OpenCode SQLite Ingestion**
- `a318b99` (06-16) — Add cursor-aware OpenCode SQLite ingestion.
- `d71d0ce` (06-16) — Parse OpenCode SQLite `part` rows.

**Housekeeping**
- `d823657` (06-21) — Untrack internal OpenCode SQLite ingestion plan.

> **Notable:** The user-first Linux installer shipped — a single curl|bash command that installs to `~/.local/bin` with no sudo. Built-in cross-platform log rotation went live, removing the need for OS-specific logrotate on basic deployments.

---

## Week — 2026-06-08 to 2026-06-14

13 commits across 2 days, grouped by theme.

**Performance & Cleanup**
- `220b473` (06-09) — Replace O(n*m) session grouping with HashMap-based O(n) approach.
- `2769d21` (06-09) — Hoist regex compilation to `LazyLock` statics in redaction paths.
- `ccdcd59` (06-09) — Decompose `cli.rs` and `event.rs` into focused submodules.
- `22df237` (06-09) — Remove `http` from Cargo.lock (dependency removed earlier).
- `77cbcfc` (06-09) — Remove unused `http` dependency.

**Project Discovery & MCP**
- `ee4a06d` (06-10) — Add default project-local discovery roots (`~/github`, `~/projects`).
- `6417394` (06-10) — Add runtime MCP usage events.
- `ba0f998` (06-10) — Fix `approval.bypass.context` false positives from system prompts.
- `943836d` (06-10) — Remove `source_silence_threshold` operational alert.

**Release & Docs**
- `ace93c0` (06-09) — Consolidate release preflight targets and public-docs tests.
- `575e249` (06-09) — Add badges and rename Documentation to Related resources.
- `1618b19` (06-09) — Gitignore website planning artifacts that belong in agentarchaeology repo.
- `64d9a1a` (06-09) — Add AgentArchaeology.ai cross-references to README and docs.

> **Notable:** Performance improvements to session grouping (O(n) instead of O(n*m)) and regex compilation (LazyLock statics). Project-local discovery gained sensible defaults. MCP runtime usage events shipped.

---

## Week — 2026-05-25 to 2026-05-31

68 commits across 6 days, grouped by theme.

**Release Boundary Guards (bulk of the week)**
- 30+ commits establishing the public-release boundary guard framework: host-only path classification, public docs inventory, release workflow internal-only path lists, split-checkout wording removal, `.gitignore` alignment, and bidirectional consistency checks between the release checklist and documentation inventory.
- Key structural commits: `ec4d250` (05-28) — Add public release preflight target. `5dcc769` (05-27) — Add public release readiness checklist. `1f2fb0d` (05-27) — Add public telemetry output guide. `e03f987` (05-27) — Consolidate public boundary guard tests.

**Release Artifact Pipeline**
- `f89ab0a` (05-30) — Publish release archive checksums.
- `21dcf9d` (05-30) — Validate release checksum manifests.
- `a3835a6` (05-30) — Add release artifact manifest check.
- `5f1444c` (05-30) — Cover release zip artifact manifest.
- `8b77b34` (05-30) — Review Cargo package release contents.
- `f38a19b` (05-30) — Expand release fixture smoke coverage.
- `8dd1e24` (05-30) — Wire public boundary checks into release preflight.
- `ff5a922` (05-30) — Check public branch alignment before release.
- `343a17e` (05-30) — Add public push review helper.
- `0902457` (05-30) — Check release tag version in preflight.

**Scanner Error Suppression**
- `68f5b7f` (05-30) — Suppress `scanner_error` events for empty sources.

> **Notable:** The single largest week by commit count. The entire public-release boundary framework was built — preflight checks, documentation inventory, boundary guards, and release artifact validation. This established the single-local-repo/public-remote release model that all subsequent releases follow.

---

## Week — 2026-05-18 to 2026-05-24

50 commits across 6 days, grouped by theme.

**Health & Telemetry**
- `7e8d0dc` (05-20) — Expose health dimensions in status.
- `aa09314` (05-20) — Suppress unchanged health heartbeats.
- `6970eff` (05-20) — Add health source inventory change markers.
- `209ca57` (05-20) — Add health telemetry check dimensions.
- `a73a017` (05-20) — Compact health event source inventory evidence.
- `3eecef0` (05-20) — Add static MCP inventory activity events.
- `89ce54c` (05-20) — Cover unsupported MCP inventory events.
- `8489b7c` (05-20) — Validate MCP inventory activity schema.
- `4602f8c` (05-19) — Add session risk summary events.
- `286974a` (05-19) — Validate session risk summary schema.
- `63fd27e` (05-19) — Cover session risk summary dry-run output.

**Watch & Export**
- `7974e3c` (05-23) — Add watch client filtering (`--client`).
- `f092e0c` (05-23) — docs: document watch client filters.
- `eb9b7c1` (05-23) — Stabilize detection fingerprints.
- `7e671a7` (05-23) — Reject malformed JSONL in status.
- `054d62c` (05-23) — Add export malformed JSONL regression.
- `3f4711d` (05-19) — Harden export timeline validation.
- `a230938` (05-19) — Aggregate duplicate correlation windows.
- `9deeac2` (05-19) — Normalize offset event timestamps.
- `f793d5a` (05-19) — Harden Splunk HEC endpoint parsing.
- `7b5b799` (05-19) — Test timeline elastic bulk rejection.

**Documentation & Public Surface**
- `c84d132` (05-19) — Trim public documentation surface.
- `9f89ee3` (05-19) — Trim policy authoring examples.
- `2a1a2c0` (05-19) — Add simple detection rule example.
- `9479657` (05-19) — Tighten public documentation wording.
- `4bf41f9` (05-23) — Expand README public docs index.
- `5747e39` (05-23) — Test public docs local links.
- `f9734e5` (05-23) — Add README local link regression test.
- `1122d75` (05-23) — Clarify public packaging boundary.
- `f7a4e11` (05-23) — Update systemd scan example cadence.
- `a9c1baf` (05-19) — Refactor CLI scan and parser helpers.
- `f8721c6` (05-19) — Cap redacted evidence excerpts.
- `f65ead9` (05-19) — Improve chain modifier coverage guidance.
- `1722c72` (05-19) — Update Copilot timestamp capability docs.
- `4fefff5` (05-19) — Cover export timeline text validation.
- `31e5e0b` (05-19) — Validate source timeline client filters.
- `51dcc21` (05-19) — Keep Ralph diary local only.

**CI & Config**
- `b8ad6ad` (05-18) — Simplify CI workflow.
- `203cbf8` (05-18) — Fix Rust CI formatting and discovery checks.
- `d2919e8` (05-18) — Restore README Splunk telemetry dashboard.
- `3544316` (05-18) — Trim public documentation bloat.
- `3d0314e` (05-18) — Clarify install scan root.
- `594e601` (05-18) — Align install verification with README.
- `9c5f913` (05-18) — Add README links for public reference docs.
- `c59b162` (05-18) — Ignore local SIEM development files.
- `a6135ef` (05-18) — Ignore local-only development files.

> **Notable:** Health telemetry matured significantly — health dimensions, inventory change markers, MCP inventory activity, and session risk summaries all shipped. Watch mode gained client filtering. The public documentation surface was trimmed and tightened. Detection fingerprints were stabilized.

---

## Week — 2026-05-11 to 2026-05-17

5 commits — the initial public release preparation.

- `655ebc9` (05-17) — Prepare starter public Telltale release.
- `34462b6` (05-17) — Refresh public logo image.
- `ff2a1a3` (05-17) — Remove Docker packaging from public starter.
- `ecb92ce` (05-17) — Polish public starter documentation.
- `e2d17e1` (05-17) — Add README telemetry dashboard image.

> **Notable:** The first public-facing commits captured in this changelog. The repository has substantial development history prior to this week that is not represented here — this changelog begins with the initial public release preparation (logo, documentation, and packaging trimmed for public consumption).

---

*This changelog covers 200 commits from 2026-05-17 to 2026-07-20. Weekly summaries are grouped by theme within each week. For detailed per-commit descriptions, see the [GitHub commit log](https://github.com/Dark-Roast-Cyber/telltale/commits/main).*
