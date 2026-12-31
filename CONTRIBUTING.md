# Contributing

Working rules for people and coding agents. A local AGENTS.md (gitignored)
can point here. Read this first, then the issue you are working on.

## Before you start

- Search open issues before filing a new one. Claim an issue before you work
  on it: assign it or add the `agent:claimed` label with your run id.
- One issue, one branch, one pull request. Branch names use a type prefix:
  `feat/`, `fix/`, `refactor/`, `test/`, `docs/`, `chore/`, `design/`.
- Read `docs/embedding.md` before touching any public item of
  `telltale-core`, and `docs/versioning.md` before any breaking change.

## Architecture rules

- Crate ownership: `telltale-schema` (data, redaction, scoring),
  `telltale-rules` (Rule v2, packages), `telltale-discover` (finding stores),
  `telltale-sources` (acquisition), `telltale-detect` (evaluation),
  `telltale-core` in `crates/telltale` (facade, Hooks), root package (CLI).
  Dependencies point down this list; do not add an upward edge.
- Library crates do not read environment variables, print to stdout or
  stderr, call `std::process::exit`, or keep new process-global state. Take
  inputs as values and return diagnostics as values.
- No new `unsafe` outside the modules that already isolate it. Crates that
  have none forbid it.
- No new public item in `telltale-core` without a row in the surface table of
  `docs/embedding.md`.
- This repository is vendor-neutral. Do not name downstream products,
  customers or internal projects in code, comments, docs, commit messages,
  branch names or issues. Say "a downstream embedding host".
- Keep files under about 1,500 lines. Split before adding to a larger file.

## Fixes and tests

- A fix changes code, tests and, if behavior changes, the contract in docs.
  It does not add edge-case prose to docs; edge cases belong in tests.
- Prefer property tests and table-driven tests over one pinned example per
  spelling.
- Do not skip, ignore or weaken a test to get green.

## Checks before you open a pull request

```sh
make check-fast            # fmt and clippy -D warnings
make test                  # unit and integration tests
make embedding-contract-check   # when the public facade changes
```

Run `make ci-local` for the full local gate when you change schemas,
redaction or the release path.

## Changelog and releases

- Add one short entry under `## Unreleased` in `CHANGELOG.md` per user-visible
  change. Keep it to what changed and what a user must do.
- Breaking changes go to the next minor line (see `docs/versioning.md`) and
  into its migration guide.
