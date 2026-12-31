# Generated catalog

[`tests/catalog.rs`](../../tests/catalog.rs) generates these files.

| File | Generated from |
| --- | --- |
| [`sources.json`](sources.json) | [Supported-source registry](../../crates/telltale-sources/src/sources/registry.rs): identities, paths, patterns, relocation variables, and fixtures. |
| [Tool locations](tool-locations.md) | [Discover inventory](../../crates/telltale-discover/src/inventory.rs): default metadata candidates, including locations outside acquisition support. |
| [Tokscale attribution](tokscale-license.md) | Source, revision, and MIT license for the adopted tool-location metadata. |
| [`rule-vocabulary.json`](rule-vocabulary.json) | [Rule v2 reader](../../crates/telltale-rules/src/rule_v2/): accepted fields, values, defaults, and limits. Event 3.0 levels are listed separately. |

`cargo test --locked --test catalog` fails when a file is stale, and when the
source tables in [session sources](../session-sources.md) or the
[source validation matrix](../source-validation-matrix.md) name a different set
of identities than the registry. Regenerate with `make catalog-update` in the
same change as the code.

In `sources.json`, a source's `pattern` object names one file match:
`extension`, `exact_file`, `nested_file`, `nested_path` or `file_name_contains`. An
`extension` pattern can also carry `directories`: it then matches only below a directory
whose path in the store is listed, where `*` is any one name. A
`file_name_contains` pattern can also carry `excluded_suffix` and
`excluded_hex32_after`. Discovery does not select a file whose name ends with
the suffix, or one whose name has a listed marker followed by a `.`-separated
part of exactly 32 lowercase hexadecimal digits.

`path_roots`, `relocations` and `source_specific_discovery` are handwritten descriptions
of the [discovery code](../../crates/telltale-discover/src/discovery.rs).
The catalog test checks their text; [upstream format cases](../../tests/upstream_formats/README.md)
check behavior where coverage exists.

The [tool inventory](../../crates/telltale-discover/README.md) is separate from
acquisition support.

## Command catalog

`telltale commands` prints the commands of the binary that runs it as one line of
JSON (`telltale.command_catalog.v1`), so a program can offer them without a list
of its own. It reads no file and no setting. There is no copy in this directory:
ask the binary you will run.

Each entry of `commands` is a command you can run: its `path`, one-line `about`,
`args`, and

- `effect`: `read`, `write` (creates or changes files or stored state, if only
  with some flags) or `discard` (drops state that cannot be recovered);
- `run`: `once`, or `long_running` for a command that runs until it is stopped.
  `scan` is `once`, but repeats when given `--interval-seconds`;
- `terminal_only`: the command needs a person at a terminal. Show it; do not run it.

An argument is a `flag` or takes a `value`. `long` is its name without the dashes,
or null for a positional. `value_hint` is `file`, `directory` or null; `choices` is
empty when any value may be given. Do not show, store or log the value of a
`sensitive` argument. `conflicts_with` names the `id` of each argument that cannot be
given with it.

The catalog does not say when one argument needs another, or when one of several is
required (`scan` needs `--once` or `--interval-seconds`). The command refuses such a
call and says why.

`telltale hooks` commands are listed in a build with the `hooks` feature, without
`hook` and `serve`, which harnesses and hooks run themselves.
