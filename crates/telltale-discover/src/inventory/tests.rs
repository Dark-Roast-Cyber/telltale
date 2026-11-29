use super::*;
use std::fmt::Write;
use std::fs;

fn artifact_label(kind: ArtifactKind) -> &'static str {
    match kind {
        ArtifactKind::NativeData => "Native data",
        ArtifactKind::LegacyNativeData => "Legacy data",
        ArtifactKind::SharedNativeData => "Shared data",
        ArtifactKind::TokscaleCache => "Tokscale cache",
        ArtifactKind::TokscaleCapture => "Tokscale capture",
        ArtifactKind::SyncedUsageMirror => "Synced usage data",
    }
}

#[test]
fn tool_location_catalog_matches_inventory() {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let docs = repo.join("docs/catalog");
    // Published crates do not include repository documentation.
    if !repo.join("tests/catalog.rs").is_file() {
        return;
    }

    let mut entries = catalog().iter().collect::<Vec<_>>();
    entries.sort_by_key(|entry| entry.display_name.to_ascii_lowercase());
    let candidate_count: usize = entries
        .iter()
        .map(|entry| metadata_candidates(entry).count())
        .sum();
    let mut generated = format!(
        "# Tool locations\n\n\
         This generated reference lists {candidate_count} metadata candidates for {} tools from the\n\
         [Telltale inventory](../../crates/telltale-discover/README.md), based on the\n\
         [pinned Tokscale catalog](https://github.com/junhoyeo/tokscale/tree/{TOKSCALE_REVISION}); \
         see [attribution and license](tokscale-license.md).\n\
         Use these locations without running Telltale. `~` means the user's home directory;\n\
         Windows paths use `/`. “All” means Linux, macOS, and Windows. Check the\n\
         installed version and any configured relocations.\n\n\
         A candidate may be a store, cache, capture, or usage mirror. Its presence does\n\
         not prove installation, activity, or support for reading its records. See the\n\
         [source validation matrix](../source-validation-matrix.md) for acquisition coverage.\n\n\
         | Tool | Default location | Indicator | Platform |\n\
         | --- | --- | --- | --- |\n",
        entries.len()
    );

    let platforms = [
        ("Linux", Platform::Linux),
        ("macOS", Platform::MacOs),
        ("Windows", Platform::Windows),
    ];
    for entry in entries {
        for candidate in metadata_candidates(entry) {
            let mut locations: Vec<(String, Vec<&str>)> = Vec::new();
            for (label, platform) in platforms {
                if !platform_matches(entry.platform, platform) {
                    continue;
                }
                let context = InventoryContext::from_home(PathBuf::new(), platform);
                let (base, relative) = candidate.location(&context);
                assert_eq!(base, RootKind::Home, "default candidate escapes home");
                let relative = relative
                    .components()
                    .map(|part| part.as_os_str().to_str().expect("catalog path is UTF-8"))
                    .collect::<Vec<_>>()
                    .join("/");
                if let Some((_, labels)) = locations.iter_mut().find(|(path, _)| *path == relative)
                {
                    labels.push(label);
                } else {
                    locations.push((relative, vec![label]));
                }
            }
            assert!(!locations.is_empty(), "no platform for {}", entry.id);
            let kind = match candidate.kind {
                CandidateType::Directory => "directory",
                CandidateType::File => "file",
            };
            for (path, labels) in locations {
                assert!(!path.contains(['|', '`', '\n', '\r']));
                assert!(!entry.display_name.contains(['|', '\n', '\r']));
                let platforms = if labels.len() == platforms.len() {
                    "All".to_owned()
                } else {
                    labels.join(", ")
                };
                writeln!(
                    generated,
                    "| {} | `~/{path}` | {} {kind} | {platforms} |",
                    entry.display_name,
                    artifact_label(candidate.artifact),
                )
                .unwrap();
            }
        }
    }

    let attribution = format!(
        "# Tokscale attribution\n\n\
         Tool locations adopt metadata from [Tokscale](https://github.com/junhoyeo/tokscale) \
         at revision `{TOKSCALE_REVISION}`, under the MIT license. Telltale transcribes the \
         metadata in [tool locations](tool-locations.md) and adopts no upstream code, assets, \
         or usage calculations. See the [provenance note](../../crates/telltale-discover/data/TOKSCALE-PROVENANCE.md).\n\n\
         ## License\n\n```text\n{}\n```\n",
        // A Windows checkout may convert the vendored license to CRLF.
        include_str!("../../data/TOKSCALE-LICENSE-MIT")
            .replace("\r\n", "\n")
            .trim_end()
    );

    let update = std::env::var_os("TELLTALE_UPDATE_CATALOG").is_some();
    for (name, text) in [
        ("tool-locations.md", generated),
        ("tokscale-license.md", attribution),
    ] {
        let file = docs.join(name);
        if update {
            fs::write(&file, text).expect("write catalog page");
        } else {
            let committed = fs::read_to_string(&file)
                .unwrap_or_default()
                .replace("\r\n", "\n");
            assert_eq!(committed, text, "regenerate with make catalog-update");
        }
    }
}
