# Policy Modes

Telltale uses policy YAML to select which rules stay active. The names below
are configuration outcomes, not selectable scanner modes. There is no
policy-mode flag and no `policy_mode` event field.

`telltale scan` and `telltale watch` are batch log review. They discover agent
session stores, parse transcripts, apply deterministic rules, and emit JSONL.
They do not intercept tool calls or terminate sessions. Policy YAML selects
active rule categories and rule IDs. Emitted response metadata is a review
artifact, not an enforcement decision.

[`telltale hooks`](hooks/README.md) is a separate, experimental, opt-in
integration. It records verdicts and, unless
[`hooks.mode: enforce`](hooks/README.md#detect-only-and-enforce), returns
nothing to the harness. Enforcement can ask or deny a tool call. It does not
terminate a session or wait on an external approval ticket.

`simulate-block` is not a mode. Review `response.recommended_action` on
detection events instead.

## Configuration outcomes

### `observe`

Suppress policy-controlled rule detections while retaining conditional health
events and activity with `--emit-activity`. Health events are emitted for dry-run
or backfill, inventory changes, scanner errors, outages, or operational alerts;
an unchanged routine scan need not emit one. Process-chain detections are independently
enabled by default; also set `detections.process_chain: false` in `settings.d`
(or `TELLTALE_PROCESS_CHAIN_DETECTIONS=0`) for a detection-free baseline scan.

| Behavior | Setting |
| --- | --- |
| Activity events | emitted only with `--emit-activity` |
| Health events | conditional on the changes, errors, execution settings, or alerts described above |
| Detection events | Rule candidates disabled by policy; process-chain events require the separate setting above |
| Review metadata | absent only when neither detection path emits |
| Operational alerts | emitted |

Use this configuration when onboarding a host or source to confirm discovery,
parsing, and schema compliance without detection noise.

For the bundled rule pack, disable all of its categories as follows. Custom
packs need their own categories or rule IDs disabled too; the policy name alone
does not select any behavior. A policy that only turns categories or rules off may
leave no rule active, as this one does. If a policy lists what to keep and nothing is
left, that is taken for a mistake: see [names that nothing
has](#names-that-nothing-has).

```yaml
# observe-policy.yaml
name: observe
disabled_categories:
  - secret_access
  - credential_access
  - credential_pattern
  - execution
  - download
  - install
  - exfiltration
  - persistence
  - approval_bypass
  - tool_injection
  - mcp_prompt_injection
  - credential_harvesting
  - supply_chain
  - mcp_enumeration
  - instruction_override
  - defense_evasion
  - destructive
  - network_reference
```

```sh
TELLTALE_PROCESS_CHAIN_DETECTIONS=0 telltale scan --once --emit-activity --policy observe-policy.yaml --root "$HOME"
```

### `alert`

Emit detections with deterministic response metadata for analyst review. This is
the default scan behavior, not a named mode or flag.

| Behavior | Setting |
| --- | --- |
| Activity events | emitted (with `--emit-activity`) |
| Health events | conditional, as described under `observe` |
| Detection events | emitted |
| Review metadata | Native Event 3.0 uses deterministic response metadata and optional `timeline_anchors`; no embedded triage verdict |
| Operational alerts | emitted |

Detections follow this severity mapping (the current convention; the adopted
principles treat response selection as a future policy responsibility rather
than a fixed severity table):

| Score | Severity | Review metadata | Emission |
| ---: | --- | --- | --- |
| 0–19 | informational | deterministic response metadata | informational native detection/process-chain event; activity is separate |
| 20–49 | low | deterministic response metadata | detection event with response metadata |
| 50–69 | medium | deterministic response metadata | detection event with expanded context and response metadata |
| 70–89 | high | deterministic response metadata | detection event with deterministic response metadata |
| 90+ | critical | deterministic response metadata | detection event with deterministic response metadata |

Without an effective policy, policy filtering is not applied; rule packs and
overrides still determine the active definitions. An explicit `--policy` selects
the policy file; omitting it can still load an auto-discovered `policies.d` file.
`--no-local-config` disables that discovery, not an explicit policy. An effective
policy filters rules; process-chain enablement is independent.

## Policy YAML

Telltale uses policy YAML to select active rule categories (`telltale.category`) and rule names:

```yaml
# config/policy.yaml
name: strict-workstation
enabled_categories:
  - secret_access
  - credential_pattern
  - exfiltration
  - mcp_prompt_injection
disabled_rules:
  - network.controlled_test_domain.darkroast
```

Load a policy at scan time:

```sh
telltale scan --once --policy config/policy.yaml --root "$HOME"
```

Policy YAML controls which rules remain active, not an enforcement
response or scanner mode. Matching active rules emit deterministic review
metadata. To ask or deny a tool call, use
[hooks enforcement](hooks/README.md#detect-only-and-enforce).

### Names that nothing has

A category or rule name that no loaded rule or chain has selects nothing. The policy
still loads, and each such name is a notice with the name of the policy file in
`telltale rules validate` (`notices`), `telltale config validate` (`rules.notices`),
the scan summary (`rule_notices`) and `telltale status` (`configuration.notices`).

Names that start with `tth.tamper.` or `tth.test.` give no notice, not even a
misspelt one: they belong to the rules of `telltale hooks`, which only a hook loads.
The same holds for a rule override. `telltale hooks check` names each override that a
hook leaves out, and `telltale hooks check --rules` shows whether your policy turned a
hook rule off.

If no rule is active at all, that is a `no_active_rules` notice, a warning in the scan
summary and an attention reason in `telltale status`. There is one exception: a policy
without `enabled_categories` and `enabled_rules` that turns off every rule that would
be active. It says what it does, as the [`observe`](#observe) policy.

`version` may be left out. If it is there it must be 1, as in
settings and allowlists. A policy, allowlist, override, outputs or project file is at
most 1 MiB, and `[` and `{` nest at most 128 levels deep in any configuration file.

## Relationship to Other Features

| Feature | Configuration interaction |
| --- | --- |
| Allowlists | A detection that the entries cover whole is logged at `informational` with the `suppressed` tag. One with a rule or chain that no entry names is reported unchanged; see [what an allowlist entry covers](install.md#what-an-allowlist-entry-covers). |
| Analyst review | Above-threshold events carry deterministic response metadata and optional anchors; suppressed detections remain informational. |
| Response contract | Non-suppressed emitted detections carry response metadata. Allowlist suppression clears `response`. There is no simulation mode. |
| Operational alerts | Independent of rule category/name selection. |
| Correlation | Cross-session correlation operates on emitted detection events. |

## Configuration Guidance

| Scenario | Current configuration |
| --- | --- |
| First deployment on a new host | Disable all active rule categories/rules and set `TELLTALE_PROCESS_CHAIN_DETECTIONS=0`; add `--emit-activity` for activity telemetry |
| Tuning rules on a developer workstation | Keep relevant detections active and use `--policy` to select them |
| Production SIEM ingestion | Normal scan with reviewed policy and sink configuration |
| Evaluating a recommended response | Review `response.recommended_action`; no simulation mode is implemented |
| Deny a tool call | Opt-in [hooks enforcement](hooks/README.md#detect-only-and-enforce). Scan and watch do not block or terminate sessions |
