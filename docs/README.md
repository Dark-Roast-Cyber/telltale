# Documentation map

Use this index to find the owning document, not as a second specification.
[AgentArchaeology.ai](https://agentarchaeology.ai/) owns practitioner explanations;
this repository owns versioned product contracts.

| Question | Owner |
| --- | --- |
| Install, configure, schedule, or verify? | [Install](install.md) |
| What works on Linux, macOS and Windows, and how is it verified? | [Platform support](platform-support.md) |
| Upgrade or roll back? | [Controlled deployment](controlled-deployment.md), [migration contract](migration-contract.md), [0.7 migration](migrations/0.7.0.md), [0.8 migration](migrations/0.8.0.md), [0.8.6 migration](migrations/0.8.6.md), [0.9 migration (release candidate)](migrations/0.9.0.md) |
| Source identities and validation depth? | [Source validation matrix](source-validation-matrix.md) |
| Discovery paths and per-source visibility? | [Session sources](session-sources.md), [agent capability profiles](agent-capability-profiles.md) |
| Inventory tools outside detection support, without token collection? | [Independent tool inventory](../crates/telltale-discover/README.md) (experimental) |
| Exact source identities, roots, paths, and patterns as data? | [Source catalog](catalog/sources.json), generated from the registry; see the [catalog notes](catalog/README.md) |
| What current harness releases write, and what Telltale reads of it? | [Upstream format cases](../tests/upstream_formats/README.md) and their pinned [harness manifest](../tests/upstream_formats/harnesses.json) |
| OpenCode admission, cursor behavior, or recovery limits? | [OpenCode live ingestion](opencode-live-ingestion.md) |
| Scoring and process chains? | [Detection model](detection-model.md), [process-chain detections](process-chain-detections.md) |
| How should live hooks and native session scans share detections? | [Proposed collection contract](hook-and-session-collection.md) |
| Rule quality and categories? | [Detection content standard](detection-content-standard.md), [threat taxonomy](threat-taxonomy.md) |
| Write, validate, or package a rule? | [Rule format](rule-format.md) (Rule v2, a Sigma profile) |
| Rule v2 keys, fields, modifiers, and accepted values as data? | [Rule vocabulary](catalog/rule-vocabulary.json), generated from the reader |
| CLI commands and flags as data, for a program that offers them? | [Command catalog](catalog/README.md#command-catalog), printed by `telltale commands` |
| Community rules, rule packages, or opting out? | [Install: community rules and rule packages](install.md#community-rules-and-rule-packages) |
| Which rules stay active? | [Policy modes](policy-modes.md), [policy authoring](agent-policy-authoring.md) |
| Event 3.0 schema, local output, and sinks? | [Telemetry output](telemetry-output.md) |
| Rust embedding, action findings, and investigation? | [Embedding](embedding.md), [core package](../crates/telltale/README.md) |
| Static MCP inventory? | [MCP inventory](mcp-tool-inventory.md) |
| Optional desktop app? | [Desktop app](gui.md) (alpha) |
| Pre-execution hooks or enforcement? | [Telltale Hooks](hooks/README.md#detect-only-and-enforce), [hooks threat model](security/hooks-threat-model.md) |
| Experimental pre-detection tokenization? | [Install](install.md#pre-detection-tokenization-experimental) |
| Privacy and untrusted evidence? | [Privacy model](privacy-model.md), [threat model](security/threat-model.md) |
| Measure detection behavior? | [Evaluation corpus](../tests/evaluation/README.md) |
| Release integrity and reporting? | [Security operations](security/operations.md), [SECURITY.md](../SECURITY.md) |
| Version, license, and packaging policy? | [Versioning](versioning.md), [license and packaging](license-and-packaging.md) |

[Releases](https://github.com/Dark-Roast-Cyber/telltale/releases) identify
published artifacts; the [changelog](../CHANGELOG.md) records changes.
[Historical schemas](../schemas/historical/README.md) retain Event 3.0; Event
1.0/2.0 are no longer packaged. See the [inference crate](../crates/telltale-inference/README.md)
for its experimental profiles.
