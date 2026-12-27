# Telltale - Agent Detection and Response
# Build and install without root. Logs default to the repo's logs/ dir.

PREFIX ?= $(HOME)/.local
BINDIR = $(PREFIX)/bin
CONFIG_ROOT ?= $(if $(XDG_CONFIG_HOME),$(XDG_CONFIG_HOME),$(HOME)/.config)
SYSTEMD_USER_DIR = $(CONFIG_ROOT)/systemd/user
TELLTALE_ENV_PATH = $(CONFIG_ROOT)/telltale/telltale.env
PROJECT_DIR = $(shell pwd)
LOG_DIR = $(PROJECT_DIR)/logs
STATE_DIR = $(PROJECT_DIR)/state
LOG_PATH = $(LOG_DIR)/telltale-events.jsonl
STATE_PATH = $(STATE_DIR)/telltale-state.json
SCAN_ROOT = $(HOME)
PUBLIC_RELEASE_BRANCH ?= main
PUBLIC_RELEASE_REMOTE ?= git@github.com:Dark-Roast-Cyber/telltale.git
PUBLIC_RELEASE_UPSTREAM ?= origin/$(PUBLIC_RELEASE_BRANCH)
RELEASE_ARTIFACT_DIR ?= release-downloads
CARGO_LOCKED ?=
CARGO_AUDIT_VERSION ?= 0.22.2
CARGO_DENY_VERSION ?= 0.20.2
CARGO_SEMVER_CHECKS_VERSION ?= 0.52.0
RUST_TOOLCHAIN_VERSION ?= 1.99.1
GUI_MANIFEST = apps/telltale-gui/Cargo.toml
PACKAGE_ORDER = telltale-schema telltale-rules telltale-discover telltale-sources telltale-detect telltale-core telltale-cli

.PHONY: build install uninstall clean test fmt clippy check check-fast ci-local ci-linux-test ci-linux-test-default ci-linux-test-features ci-version-consistency-check event3-contract-check producer-provenance-check local-event-feed-check upstream-formats-check catalog-update harness-drift-check evaluation-check evaluation-report security-tools security-tool-versions security-audit security-deny security-sbom-test workflow-pins-check security-check release-sbom public-push-review release-context-check release-tag-review release-crate-manifest release-artifact-manifest release-canonical-identity-check release-public-docs-check release-fixture-smoke release-preflight release-preflight-ci package-manifest package-verify status logs scan-dry scan help

.PHONY: version-consistency-check
.PHONY: session-investigation-check
.PHONY: hooks-plugin-check
.PHONY: hooks-progress-update hooks-load-bench hooks-tui-test
.PHONY: gui-check gui-contract gui-security gui-package
.PHONY: embedding-contract-check embedding-msrv-check embedding-lock-update
.PHONY: semver-tools semver-check semver-self-test package-publish-dry-run

## Check read-only session investigation using only synthetic source fixtures
session-investigation-check:
	cargo test --locked -p telltale-core investigation --lib
	cargo test --locked -p telltale-sources acquisition --lib
	cargo test --locked -p telltale-sources --features opencode-sqlite acquisition --lib
	git diff --check

## Focused subprocess-plugin and qualification regressions (no live models)
hooks-plugin-check:
	uv run --no-project python tests/hooks_qualification_test.py
	uv run --no-project python tests/hooks_load_bench_test.py
	node --test tests/hooks_opencode_plugin.test.mjs tests/hooks_pi_extension.test.mjs

## Show this help
help:
	@echo "Telltale - Agent Detection and Response"
	@echo ""
	@echo "Targets:"
	@awk '/^## /{desc=substr($$0, 4); next} /^[A-Za-z0-9_.-]+:/ && desc != "" {split($$0, t, ":"); printf "  %-34s %s\n", t[1], desc} {desc=""}' $(MAKEFILE_LIST) | sort

## Verify workspace versions, immutable release floor, and version gate regressions
version-consistency-check:
	@python3 scripts/version-consistency-check
	@python3 tests/version_consistency_test.py

## Build release binaries
build:
	cargo build $(CARGO_LOCKED) --release
	@echo "Binary: target/release/telltale"

## Install the canonical developer binary without activating schedules
install: build
	@echo "Installing telltale to $(BINDIR)..."
	mkdir -p "$(BINDIR)"
	install -m 0755 target/release/telltale "$(BINDIR)/telltale"
	@echo ""
	@echo "Installed canonical developer binary: $(BINDIR)/telltale"
	@echo "This target does not install or activate a user schedule."
	@echo "Use scripts/install-telltale --with-timer for canonical schedule setup."
	@echo ""
	@echo "To view logs:"
	@echo "  journalctl --user -u telltale-scan.service -f"

## Uninstall systemd units (binary stays in BINDIR)
uninstall:
	-systemctl --user stop telltale-scan.timer 2>/dev/null
	-systemctl --user disable telltale-scan.timer 2>/dev/null
	rm -f $(SYSTEMD_USER_DIR)/telltale-scan.service
	rm -f $(SYSTEMD_USER_DIR)/telltale-scan.timer
	systemctl --user daemon-reload
	@echo "Uninstalled units. Binary remains at $(BINDIR)/telltale"

## Run tests
test:
	cargo test $(CARGO_LOCKED)
	cargo test $(CARGO_LOCKED) -p telltale-core --features hooks --lib
	cargo test $(CARGO_LOCKED) -p telltale-sources --lib
	cargo test $(CARGO_LOCKED) --no-default-features

## Format check
fmt:
	cargo fmt --all --check

## Lint, with the default `hooks` feature and without it; the embedding
## library also alone without defaults and with every feature
clippy:
	cargo clippy $(CARGO_LOCKED) --all-targets -- -D warnings
	cargo clippy $(CARGO_LOCKED) --all-targets --no-default-features -- -D warnings
	cargo clippy $(CARGO_LOCKED) -p telltale-core --all-targets --no-default-features -- -D warnings
	cargo clippy $(CARGO_LOCKED) -p telltale-core --all-targets --all-features -- -D warnings

## Fast local feedback: format, strict Clippy, CLI and embedding library tests
check-fast: fmt clippy
	@echo "Running CLI and embedding library tests (integration/package/release gates are excluded)."
	cargo test $(CARGO_LOCKED) --lib --quiet
	cargo test $(CARGO_LOCKED) -p telltale-discover --quiet
	cargo test $(CARGO_LOCKED) -p telltale-core --features hooks --lib --quiet
	cargo test $(CARGO_LOCKED) -p telltale-sources --lib --quiet

## Full verification
check: fmt clippy test
	@echo "All checks passed."

## Verify the Linux CI test and contract slice used by local CI and GitHub CI
ci-linux-test: ci-linux-test-default ci-linux-test-features

## The default workspace suite and the contract checks
ci-linux-test-default: ci-version-consistency-check
	cargo test $(CARGO_LOCKED) --quiet
	@scripts/event3-contract-check --checks-only
	@scripts/producer-provenance-check --checks-only
	@scripts/local-event-feed-check --checks-only

## Feature sets the default suite does not build. Crates and features it already
## tests are left out: telltale-discover, telltale-inference, telltale-rules and
## telltale-schema have no features.
ci-linux-test-features:
	cargo test $(CARGO_LOCKED) -p telltale-core --features hooks --lib --quiet
	cargo test $(CARGO_LOCKED) -p telltale-sources --lib --quiet
	@echo "Building and testing without the default hooks feature."
	cargo test $(CARGO_LOCKED) --quiet -p telltale-cli -p telltale-core -p telltale-detect -p telltale-sources --no-default-features --lib --test cli --test ci_gates
	cargo test $(CARGO_LOCKED) -p telltale-core --no-default-features --lib --quiet

## Verify package metadata without release-tag or public-branch preflight semantics
ci-version-consistency-check:
	@python3 scripts/version-consistency-check --publication-order
	@python3 scripts/version-consistency-check --embedding-msrv
	@python3 tests/version_consistency_test.py

## Run the canonical locked Linux pre-push CI gate with uv-managed validator dependencies
ci-local:
	@uv run --no-project --no-config --with 'jsonschema[format-nongpl]>=4.18,<5' -- scripts/ci-local

## Verify the frozen Event 3.0 consumer contract
event3-contract-check:
	@scripts/event3-contract-check

## Verify the deterministic producer and detector provenance manifest
producer-provenance-check:
	@scripts/producer-provenance-check

## Verify the bounded, read-only LocalEventFeed consumer
local-event-feed-check:
	@scripts/local-event-feed-check

## External supported-facade contracts, independently locked from CLI/package checks
embedding-contract-check:
	@scripts/embedding-contract-check

## The same contracts on the embedding crates' declared rust-version (installed toolchain)
embedding-msrv-check:
	@scripts/embedding-contract-check --msrv

## Re-resolve the external consumer lock to the newest releases its rust-version allows
embedding-lock-update:
	cargo update --manifest-path tests/embedding-consumer/Cargo.toml --config 'resolver.incompatible-rust-versions="fallback"'

## Install the exact cargo-semver-checks version the API gates expect
semver-tools:
	cargo install cargo-semver-checks --version "=$(CARGO_SEMVER_CHECKS_VERSION)" --locked

## Check telltale-core's API against the reviewed baseline in scripts/semver-baseline (patch rules)
semver-check:
	@CARGO_SEMVER_CHECKS_VERSION="$(CARGO_SEMVER_CHECKS_VERSION)" scripts/semver-check

## Prove the API check fails when a supported method is removed
semver-self-test:
	@CARGO_SEMVER_CHECKS_VERSION="$(CARGO_SEMVER_CHECKS_VERSION)" scripts/semver-check --self-test

## Install the exact security gate tool versions
security-tools:
	cargo install cargo-audit --version "$(CARGO_AUDIT_VERSION)" --locked
	cargo install cargo-deny --version "$(CARGO_DENY_VERSION)" --locked

## Verify the installed security gate tool versions
security-tool-versions:
	@test "$$(rustc --version | awk '{print $$2}')" = "$(RUST_TOOLCHAIN_VERSION)" || { echo "Rust toolchain version mismatch; expected $(RUST_TOOLCHAIN_VERSION)" >&2; exit 1; }
	@test "$$(cargo audit --version)" = "cargo-audit-audit $(CARGO_AUDIT_VERSION)" || { echo "cargo-audit version mismatch; run make security-tools" >&2; exit 1; }
	@test "$$(cargo deny --version)" = "cargo-deny $(CARGO_DENY_VERSION)" || { echo "cargo-deny version mismatch; run make security-tools" >&2; exit 1; }
	@echo "Toolchain: rust $(RUST_TOOLCHAIN_VERSION); security tools: cargo-audit $(CARGO_AUDIT_VERSION), cargo-deny $(CARGO_DENY_VERSION)"

## Run the RustSec advisory gate with warnings denied
security-audit: security-tool-versions
	cargo audit -D warnings

## Run the locked-graph source, license, wildcard, duplicate, and advisory gates
security-deny: security-tool-versions
	cargo deny check all

## Run the deterministic SBOM generator and CycloneDX subset tests
security-sbom-test:
	@python3 tests/test_generate_sbom.py

## Verify every external GitHub Action is immutably pinned
workflow-pins-check:
	@python3 scripts/check-workflow-pins

## Run all repository-owned security and supply-chain gates
security-check: security-audit security-deny security-sbom-test workflow-pins-check
	@echo "Security and supply-chain checks passed."

## Desktop app: format, strict Clippy and tests, always against its own lock file
gui-check:
	cargo fmt --manifest-path $(GUI_MANIFEST) --check
	cargo clippy --locked --manifest-path $(GUI_MANIFEST) --all-targets -- -D warnings
	cargo test --locked --manifest-path $(GUI_MANIFEST)

## Desktop app: its tests against the telltale CLI built here, in a throwaway home
gui-contract:
	cargo build --locked --bin telltale
	python3 scripts/gui-contract

## Desktop app: advisory, license, source and duplicate gates with its own deny.toml
gui-security: security-tool-versions
	cargo audit -D warnings --file apps/telltale-gui/Cargo.lock
	cargo deny --locked --manifest-path $(GUI_MANIFEST) check all

## Desktop app: build this host's alpha archive in target/gui-package (publishes nothing)
gui-package:
	python3 scripts/package-gui $(ARGS)

## Generate and repeat-verify the deterministic release SBOM
release-sbom:
	@python3 scripts/generate-sbom.py --output target/release/telltale-sbom.cdx.json

## Check upstream harness format cases and the generated source and rule catalog
upstream-formats-check:
	cargo test $(CARGO_LOCKED) --quiet --test upstream_formats --test catalog
	cargo test $(CARGO_LOCKED) --quiet -p telltale-discover --lib inventory::tests::tool_location_catalog_matches_inventory -- --exact

## Regenerate docs/catalog from the source registry, the Rule v2 reader, and the discover inventory
catalog-update:
	TELLTALE_UPDATE_CATALOG=1 cargo test $(CARGO_LOCKED) --quiet --test catalog
	TELLTALE_UPDATE_CATALOG=1 cargo test $(CARGO_LOCKED) --quiet -p telltale-discover --lib inventory::tests::tool_location_catalog_matches_inventory -- --exact

## Regenerate docs/hooks/progress.html from docs/hooks/harness-tracker.md
hooks-progress-update:
	TELLTALE_UPDATE_HOOKS_PROGRESS=1 cargo test $(CARGO_LOCKED) --quiet --test hooks_progress

## Local only: scripted interactive hook checks (tmux; ARGS="codex -k enforce --json FILE")
hooks-tui-test:
	uv run --offline --no-project python -B scripts/hooks/harness/tui-test.py $(ARGS)

## Time hooks under parallel load in a temporary hooks home (docs/hooks/architecture.md "Load benchmark")
hooks-load-bench:
	cargo build $(CARGO_LOCKED) --release --bin telltale
	python3 scripts/hooks/load-bench.py --binary target/release/telltale $(ARGS)

## Verify upstream harness pins and list newer upstream releases (uses the GitHub API)
harness-drift-check:
	@python3 scripts/check-harness-drift

## Validate and compare the synthetic evaluation baseline
evaluation-check:
	cargo test $(CARGO_LOCKED) --test evaluation_corpus

## Write the current synthetic evaluation report under target only
evaluation-report:
	mkdir -p target/evaluation
	TELLTALE_EVAL_REPORT=report.v1.json cargo test $(CARGO_LOCKED) --test evaluation_corpus -- --nocapture

## Show public push review context
public-push-review:
	@echo "Public branch: $$(git branch --show-current)"
	@echo "Origin fetch: $$(git remote get-url origin 2>/dev/null || echo '(none)')"
	@echo "Origin push: $$(git remote get-url --push origin 2>/dev/null || echo '(none)')"
	@echo ""
	@echo "Working tree status:"
	@status="$$(git status --short)"; \
	if [ -n "$$status" ]; then printf '%s\n' "$$status" | sed 's/^/  /'; else echo "  clean"; fi
	@echo ""
	@echo "Staged paths:"
	@staged="$$(git diff --cached --name-only)"; \
	if [ -n "$$staged" ]; then printf '%s\n' "$$staged" | sed 's/^/  /'; else echo "  none"; fi
	@echo ""
	@echo "Before tagging a release, run make release-preflight."

## Verify release context: clean tree, correct branch/remote, upstream alignment, staged paths
release-context-check:
	@echo "=== Release context check ==="
	@echo ""
	@echo "-- 1. Working tree clean --"
	@test -z "$$(git status --short)" || { git status --short; echo "Working tree must be clean before release preflight."; exit 1; }
	@echo ""
	@echo "-- 2. Release branch and remote --"
	@test -n "$(strip $(PUBLIC_RELEASE_BRANCH))" || { echo "PUBLIC_RELEASE_BRANCH must be set."; exit 1; }
	@test -n "$(strip $(PUBLIC_RELEASE_REMOTE))" || { echo "PUBLIC_RELEASE_REMOTE must be set."; exit 1; }
	@branch="$$(git branch --show-current)"; \
	if [ "$$branch" != "$(PUBLIC_RELEASE_BRANCH)" ]; then \
		echo "Expected release branch $(PUBLIC_RELEASE_BRANCH), got $$branch."; \
		exit 1; \
	fi
	@fetch_url="$$(git remote get-url origin 2>/dev/null || true)"; \
	push_url="$$(git remote get-url --push origin 2>/dev/null || true)"; \
	if [ "$$fetch_url" != "$(PUBLIC_RELEASE_REMOTE)" ] || [ "$$push_url" != "$(PUBLIC_RELEASE_REMOTE)" ]; then \
		echo "Expected origin fetch/push URL $(PUBLIC_RELEASE_REMOTE)."; \
		git remote -v; \
		exit 1; \
	fi
	@echo "Release context: branch $(PUBLIC_RELEASE_BRANCH), origin $(PUBLIC_RELEASE_REMOTE)"
	@echo ""
	@echo "-- 3. Public branch alignment --"
	@test -n "$(strip $(PUBLIC_RELEASE_BRANCH))" || { echo "PUBLIC_RELEASE_BRANCH must be set."; exit 1; }
	@test -n "$(strip $(PUBLIC_RELEASE_UPSTREAM))" || { echo "PUBLIC_RELEASE_UPSTREAM must be set."; exit 1; }
	@git rev-parse --verify --quiet "$(PUBLIC_RELEASE_UPSTREAM)^{commit}" >/dev/null || { \
		echo "Missing public upstream $(PUBLIC_RELEASE_UPSTREAM). Run git fetch before release preflight."; \
		exit 1; \
	}
	@set -- $$(git rev-list --left-right --count "$(PUBLIC_RELEASE_UPSTREAM)...HEAD"); \
	behind="$$1"; ahead="$$2"; \
	if [ "$$behind" -gt 0 ]; then \
		echo "Public branch alignment: HEAD is behind $(PUBLIC_RELEASE_UPSTREAM) by $$behind commit(s). Fetch and reconcile before release."; \
		exit 1; \
	fi; \
	if [ "$$ahead" -gt 0 ]; then \
		echo "Public branch alignment: HEAD is ahead of $(PUBLIC_RELEASE_UPSTREAM) by $$ahead commit(s); review before pushing."; \
	else \
		echo "Public branch alignment: $(PUBLIC_RELEASE_UPSTREAM) matches HEAD."; \
	fi
	@echo ""
	@echo "-- 4. Staged paths --"
	@staged="$$(git diff --cached --name-only)"; \
	if [ -n "$$staged" ]; then \
		echo "$$staged"; \
	else \
		echo "Staged paths: none"; \
	fi

## Verify the public release tag matches the Cargo package version
release-tag-review:
	@python3 scripts/version-consistency-check --pre-tag $(if $(PUBLIC_RELEASE_TAG),--tag "$(PUBLIC_RELEASE_TAG)")

## List and validate Cargo source package contents
release-crate-manifest:
	@$(MAKE) --no-print-directory package-manifest

## List and validate Cargo package inventories
package-manifest:
	@python3 scripts/version-consistency-check --check-publication-order $(PACKAGE_ORDER)
	@set -eu; \
	for package in $(PACKAGE_ORDER); do \
		echo "=== $$package ==="; \
		manifest="$$(cargo package $(CARGO_LOCKED) --list --allow-dirty -p "$$package")"; \
		printf '%s\n' "$$manifest"; \
		case "$$manifest" in *"Cargo.toml"*) ;; *) echo "$$package is missing Cargo.toml"; exit 1 ;; esac; \
		case "$$manifest" in *"README.md"*) ;; *) echo "$$package is missing README.md"; exit 1 ;; esac; \
		case "$$package" in \
			telltale-rules) case "$$manifest" in *"data/tool-call-regex.yaml"*) ;; *) echo "$$package is missing packaged rules data"; exit 1 ;; esac ;; \
			telltale-discover) \
			for path in $$manifest; do \
				case "$$path" in \
					.cargo_vcs_info.json|Cargo.lock|Cargo.toml|Cargo.toml.orig|README.md|LICENSE|src/*|data/*|tests/*.rs) ;; \
					*) echo "$$package includes unexpected path: $$path"; exit 1 ;; \
				esac; \
			done ;; \
		telltale-schema|telltale-rules|telltale-sources|telltale-detect|telltale-core) \
			for path in $$manifest; do \
				case "$$path" in \
					.cargo_vcs_info.json|Cargo.lock|Cargo.toml|Cargo.toml.orig|README.md|LICENSE|build.rs|src/*|examples/*|data/*|tests/fixtures/*) ;; \
					*) echo "$$package includes unexpected path: $$path"; exit 1 ;; \
				 esac; \
			done ;; \
			telltale-cli) \
			for path in $$manifest; do \
				case "$$path" in \
					.cargo_vcs_info.json|Cargo.lock|Cargo.toml|Cargo.toml.orig|crates/telltale-cli/README.md|LICENSE|build.rs|benches/benchmarks.rs|src/*|schemas/event.schema.json|schemas/telltale-hooks-status-v1.schema.json|schemas/historical/*|tests/fixtures/*) ;; \
					*) echo "$$package includes unexpected path: $$path"; exit 1 ;; \
				 esac; \
			done; \
			case "$$manifest" in *"crates/telltale-cli/README.md"*) ;; *) echo "$$package is missing its package README"; exit 1 ;; esac; \
			case "$$manifest" in *"src/main.rs"*) ;; *) echo "$$package is missing the telltale binary source"; exit 1 ;; esac; \
			case "$$manifest" in *"benches/benchmarks.rs"*) ;; *) echo "$$package is missing the declared benchmark source"; exit 1 ;; esac ;; \
		esac; \
		done

## Package the published crates together in Cargo's staging registry, then dry-run their publication (no upload, fresh target under TMPDIR)
package-publish-dry-run:
	@python3 scripts/version-consistency-check --check-publication-order $(PACKAGE_ORDER)
	@scripts/publish-dry-run $(CARGO_LOCKED) $(PACKAGE_ORDER)

## Verify normalized packages, an external consumer, and the packaged CLI
package-verify:
	@scripts/package-verify

## List and validate downloaded public release archives
release-artifact-manifest:
	@RELEASE_ARTIFACT_DIR="$(RELEASE_ARTIFACT_DIR)" python3 scripts/release-artifact-manifest

## Run every release and public documentation boundary check in the CLI test target
release-public-docs-check:
	cargo test $(CARGO_LOCKED) --quiet --test cli release_public_boundary::

## Run fixture-safe release smoke checks
release-fixture-smoke:
	@set -eu; \
	 smoke_dir="$$(mktemp -d "$${TMPDIR:-/tmp}/telltale-fixture-smoke.XXXXXX")"; \
	 trap 'rm -rf "$$smoke_dir"' 0 INT TERM; \
		 cargo run $(CARGO_LOCKED) --bin telltale -- scan --once --dry-run --no-local-config --emit-activity --emit-session-risk-summary --root tests/fixtures/session_stores --state-path "$$smoke_dir/state.json" --log-path "$$smoke_dir/events.jsonl"; \
		 cargo run $(CARGO_LOCKED) --bin telltale -- rules validate --no-local-config; \
		 scripts/smoke-detection tests/fixtures/session_stores cargo run $(CARGO_LOCKED) --bin telltale --

## Verify active release surfaces use only canonical Telltale identities
release-canonical-identity-check:
	@for expected in config/examples/telltale-scan.service config/examples/telltale-scan.timer config/examples/telltale-scan-task.xml; do test -f "$$expected" || { echo "missing canonical release example: $$expected"; exit 1; }; done
	@grep -Eq 'target/.*/release/telltale|telltale-[^[:space:]]+\.(tar\.gz|zip)' .github/workflows/release.yml
	@grep -Fxq "$$(printf 'config/examples/telltale-scan.service\tconfig/examples/telltale-scan.service\t0644')" release/bundle.tsv

## Public release preflight
release-preflight: release-context-check release-tag-review release-crate-manifest release-canonical-identity-check event3-contract-check producer-provenance-check local-event-feed-check package-verify package-publish-dry-run semver-check semver-self-test release-public-docs-check release-artifact-manifest check release-fixture-smoke

## Release-only preflight gates for pull requests; CI's fmt, clippy, test and package jobs cover the rest
release-preflight-ci: release-context-check release-tag-review release-crate-manifest release-canonical-identity-check release-public-docs-check release-artifact-manifest release-fixture-smoke

## Show timer status
status:
	@systemctl --user status telltale-scan.timer 2>/dev/null || echo "Timer not installed"
	@echo ""
	@echo "Log: $(LOG_PATH)"
	@echo "State: $(STATE_PATH)"
	@echo "Scan root: $(SCAN_ROOT)"
	@ls -lh $(LOG_PATH) 2>/dev/null || echo "No log file yet"

## Tail the Telltale event log
logs:
	@tail -f $(LOG_PATH) 2>/dev/null || echo "No log file yet"

## One-shot scan (dry run, fixture-safe)
scan-dry:
	$(BINDIR)/telltale scan --once --dry-run --root tests/fixtures/session_stores

## One-shot scan (real, writes to log)
scan:
	$(BINDIR)/telltale scan --once --emit-activity --root $(SCAN_ROOT) --log-path $(LOG_PATH) --state-path $(STATE_PATH)

## Clean build artifacts
clean:
	cargo clean
