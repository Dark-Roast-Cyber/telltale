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
`extension`, `exact_file`, `nested_file` or `file_name_contains`. A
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
