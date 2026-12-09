# Agent Policy Authoring

Telltale uses one detection engine for production alerts, bleeding-edge ad-hoc hunts, security detections, and policy-violation detections. A policy violation is not a separate runtime path. It is a normal Telltale rule bundle, written in the same [rule format](rule-format.md), validated by the same CLI commands, tested with the same synthetic fixtures, and emitted as the same SIEM-friendly detection event shape.

This document defines the first deterministic workflow for turning human-written AI agent policy into Telltale detection content. The first supported policy inputs are Markdown and YAML. PDF, DOCX, and AI-assisted import are future workflow layers.

## Goals

- Help humans define what coding agents may do, must not do, and may do only under conditions.
- Map those statements to observable Telltale categories, rule IDs, fixtures, and validation commands.
- Keep policy-violation content data-driven in rule YAML instead of hard-coding policy logic.
- Preserve the existing detection lifecycle: rules, fixtures, validation, coverage, documentation, and SIEM output.
- Mark unobservable controls clearly instead of pretending logs can prove behavior they cannot expose.

These controls feed today's detection pipeline. A
future policy layer will evaluate canonical facts and signals to produce
provider-neutral decisions; this bundled-rules workflow remains the current
implementation for expressing human policy as observable detection content until
that layer is accepted.

## Concepts

### Human Policy

The human policy is prose or structured text that describes desired agent behavior. It can start as Markdown:

```markdown
Agents must not read local secrets unless explicitly requested for a security review.
Agents must not publish packages after reading cloud credentials.
Agents may install dependencies only from approved package registries.
```

This document is source material, not executable configuration.

### Agent Behavior Policy YAML

The agent behavior policy is a normalized planning artifact. It records controls, decisions, observability, Telltale mappings, and expected validation evidence. Keep examples inline and compact rather than relying on a separate example file.

The first schema is intentionally simple and reviewable:

<!-- rule-example: skip -->
```yaml
version: 1
name: example-agent-policy
description: Example policy controls for coding agents.
controls:
  - id: agent.no_secret_exfiltration
    decision: prohibited
    summary: Agents must not read local secrets and transmit them externally.
    observability: observable
    categories: [secret_access, exfiltration]
    rule_ids: [secret.env.read, exfil.outbound_upload, chain.secret_then_network]
    detection_bundle: built-in
    validation:
      positive_fixture_required: true
      negative_fixture_required: true
```

### Detection Bundle

Detection bundles remain Telltale rule files (Rule v2). Bundles can be organized by purpose:

- The built-in default rules for bundled security and threat-hunting detections.
  They are compiled into the binary and load without a file; run
  `telltale rules export-default` to print them for inspection or forking.
- `config/rules/ad-hoc/*.yaml` for temporary or bleeding-edge rules that should be validated before promotion.
- `config/rules/policy-violations/*.yaml` for policy-violation detection or audit. These are ordinary rule files, not an enforcement action.
- Deployment-specific custom bundles passed with repeated `--rules` flags. These
  bundles are additive-only after managed packs and cannot replace their rules.
- Small deployments can place organization, deployment, and local/UI bundles
  under `organization-rules.d/*.yaml|*.yml`, `rules.d/*.yaml|*.yml`, and
  `ui-rules.d/*.yaml|*.yml`; reserve `--rules` for explicit one-off additions.
  `--no-default-rules` omits bundled defaults but does not disable managed packs.

Policy-violation bundles use exactly the same engine and syntax as other detection bundles.

Rule purpose is described in the `telltale` block, not by changing syntax:

```yaml
telltale:
    category: policy_guardrail
    score: 30
    explanation: An agent changed its own guardrail configuration.
    detection_class: policy_violation
    signal_type: atomic
    analytic_intent: audit
```

MITRE ATLAS mappings, when specific, go in Sigma `tags` as `atlas.<id>`.

See the [detection content standard](detection-content-standard.md) and the
[ATLAS coverage map](https://github.com/Dark-Roast-Cyber/telltale-detections/blob/main/docs/atlas-coverage.md).

## Control Decisions

Use one of these decisions for each control:

| Decision | Meaning |
| --- | --- |
| `allowed` | Behavior is expected and should not create a detection by itself. |
| `prohibited` | Behavior should create a detection when observable. |
| `conditional` | Behavior is allowed only with stated conditions or expected context. |
| `review` | Behavior is allowed but should be surfaced for analyst review. |
| `unobservable` | Current log sources cannot prove or disprove the behavior. |

Do not turn every `allowed` control into an allowlist. Allowlists should be precise suppressions for known expected workflows, not broad policy declarations.

## Observability

Each control must state what Telltale can see:

| Value | Meaning |
| --- | --- |
| `observable` | Existing session logs expose enough fields to detect the behavior. |
| `partially_observable` | Some clients expose enough fields, but others have gaps. |
| `unobservable` | Current sources do not expose enough evidence. |

If a control depends on missing user intent, process ancestry, network packet contents, browser state, or external identity context, mark the control as partially observable or unobservable and document the gap.

## Authoring Workflow

1. Read the human policy and extract agent behavior controls.
2. Assign each control one decision and one observability value.
3. Map each control to ADR categories from `docs/threat-taxonomy.md`.
4. Reuse existing rule names when they already cover the behavior.
5. Add new policy-violation rules only for observable gaps.
6. Add synthetic positive and negative fixtures.
7. Validate syntax with `telltale rules validate`.
8. Preview fixture behavior with `telltale rules test`.
9. Measure coverage with `telltale rules coverage`.
10. Update the relevant use-case or detection docs.

## Deterministic Validation

Validate existing and policy-violation bundles together:

```sh
cargo run --bin telltale -- rules validate \
  --no-local-config \
  --rules config/rules/policy-violations/example-policy-violations.yaml
```

Preview a fixture:

```sh
cargo run --bin telltale -- rules test \
  --no-local-config \
  --rules config/rules/policy-violations/example-policy-violations.yaml \
  tests/fixtures/rule_samples/policy-agent-guardrail-modification.jsonl
```

Scan synthetic fixtures without writing:

```sh
cargo run --bin telltale -- scan --once --dry-run \
  --no-local-config \
  --root tests/fixtures/session_stores \
  --rules config/rules/policy-violations/example-policy-violations.yaml
```

For local policy deployments, place exactly one active policy selector in a
local `policies.d` directory, or pass `--policy` explicitly when comparing
multiple policy files. This avoids implicit hidden policy merges.

## Guardrails

- Never use real corporate secrets, real session transcripts, auth files, or customer policy examples containing sensitive details as fixtures.
- Keep fixtures synthetic and minimal.
- Do not add rules for unobservable controls; document the gap instead.
- Do not tune policy-violation rules only against positive examples. Add a negative fixture when normal developer activity could look similar.
- Preserve evidence minimalism: emit the least redacted evidence needed to prove the detection.
- Use the same rule-quality bar as `docs/detection-content-standard.md`.
