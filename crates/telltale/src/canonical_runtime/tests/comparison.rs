//! Raw-versus-tokenized comparison through the source seam.
//!
//! Every input is synthetic and generated here. The default test runs a
//! small subset; the ignored test runs the whole corpus and, when
//! `TELLTALE_TOKENIZATION_COMPARISON_REPORT` names a directory, writes
//! `report.json` and `summary.md` there:
//!
//! ```text
//! TELLTALE_TOKENIZATION_COMPARISON_REPORT=/some/dir \
//!   cargo test -p telltale-core --release --lib comparison -- --ignored
//! ```

mod checks;
mod classify;
mod corpus;
mod known_limits;
mod pyrandom;
mod report;
mod run;
mod spans;

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::Value;
use telltale_schema::clients::SourceKind;

use super::Source;
use corpus::Case;
use run::{Engine, WRAPPINGS};

pub(super) const REPORT_DIR: &str = "TELLTALE_TOKENIZATION_COMPARISON_REPORT";

/// Per configuration, the expected counts of categories 10 (default withheld,
/// tokenized emits), 11 (a secret value default redacts is shown) and 12
/// (context visible, no value). Configurations not listed expect none. A
/// changed count, either way, fails the run.
///
/// Against the counts before category 11 covered every shown secret value
/// (125, 18, 38 in `builtin_all`): a highlight raw evidence could not place
/// used to end the comparison as category 2 before the evidence text was
/// read. Read now, 64 such inputs show a secret value (11), 60 show only
/// context words (12) and 30 differ by marker length or cut (5). Category
/// 11 also takes the three inputs of slash case 2562, where a lost unbound
/// rule was the category, and the three of 1169, where another evidence
/// text was withheld (10). Fifteen slash cases in all: 1145, 1169, 1282,
/// 1315, 1363, 1554, 1658, 2267, 2333, 2372, 2386, 2431, 2482, 2552, 2562.
///
/// The `earlier_pass` and `glued` segments glue a built-in credential to
/// what the sanitizer redacts before its credential passes. In
/// `builtin_all`, 522 of their inputs show a secret value (11; by segment
/// and shape in `known_limits`) and 220 show only context words (12: the
/// `Bearer` scheme word in 119, a key such as `password` the span left in
/// front of a redacted value in most others).
///
/// Closing multiline passwords lets default evidence settle. Of 122 formerly
/// withheld inputs, 120 now differ only by a placeholder; two wrappings of
/// slash 1169 already showed the value and now count under 11 instead of 10.
const PINNED_FULL: &[(&str, u64, u64, u64)] = &[
    ("builtin_all", 0, 612, 318),
    ("builtin_all_pass_raw", 0, 612, 318),
    ("builtin_message", 0, 204, 104),
    ("builtin_tool_arguments", 0, 204, 104),
    ("builtin_tool_result", 0, 204, 110),
];
/// Every configuration a run compares. The pins below account for each:
/// one a pin does not name expects zero, and one missing from a run, or
/// present and not listed here, fails it.
pub(super) const CONFIGURATIONS: &[&str] = &[
    "builtin_all",
    "builtin_tool_arguments",
    "builtin_tool_result",
    "builtin_message",
    "operator_only",
    "builtin_all_pass_raw",
    "short_values_withhold",
    "short_values_pass_raw",
    "never_matching_class",
];

/// The subset's `earlier_pass` cases (shell command wrapping): four show a
/// secret value (11: `sk_block`, `bearer_url_userinfo`, `sk_flag`,
/// `ghp_key_dash`), and the two URL controls show only the `Bearer` word
/// default output covered (12).
const PINNED_SUBSET: &[(&str, u64, u64, u64)] = &[
    ("builtin_all", 0, 4, 2),
    ("builtin_all_pass_raw", 0, 4, 2),
    ("builtin_tool_arguments", 0, 4, 2),
];

/// The `earlier_pass` cases the default subset runs: one per mechanism of
/// `known_limits`, and the two controls of a `Bearer` value running into a
/// URL. The full run takes every case.
const SUBSET_EARLIER_PASS: &[&str] = &[
    "sk_block",
    "bearer_url_userinfo",
    "sk_flag",
    "ghp_key_dash",
    "bearer_url_tail",
    "bearer_example_sk",
];

/// Every input's lost and gained rules against raw, whatever its category:
/// `(configuration, "lost" or "gained", rule, inputs)`. Configurations and
/// rules not listed expect none; a changed list fails the run.
///
/// The operator class takes the employee value the unbound rule reads and
/// the bound rule's exclusion cannot read (both by design); a withheld
/// argument family leaves its credential rule not evaluated.
///
/// Known limits (see `known_limits`): a credential span that takes a private
/// key block's `-----BEGIN` leaves no block for `secret.private_key.read`
/// (slash case 2562, the `earlier_pass` block cases, `private_key.before`
/// in the glued matrix); a credential glued into a key body leaves a slot
/// character there, and the native gate no longer matches the tool result
/// (`akia.private_key.value_start`, tool result wrappings).
const PINNED_RULES_FULL: &[(&str, &str, &str, u64)] = &[
    ("builtin_all", "lost", "action:secret.private_key.read", 2),
    ("builtin_all", "lost", "event:secret.private_key.read", 33),
    (
        "builtin_all_pass_raw",
        "lost",
        "action:secret.private_key.read",
        2,
    ),
    (
        "builtin_all_pass_raw",
        "lost",
        "event:secret.private_key.read",
        33,
    ),
    (
        "builtin_tool_arguments",
        "lost",
        "event:secret.private_key.read",
        11,
    ),
    (
        "builtin_tool_result",
        "lost",
        "action:secret.private_key.read",
        2,
    ),
    (
        "builtin_tool_result",
        "lost",
        "event:secret.private_key.read",
        22,
    ),
    (
        "operator_only",
        "gained",
        "action:synthetic.employee.excluded",
        1,
    ),
    (
        "operator_only",
        "gained",
        "event:synthetic.employee.excluded",
        1,
    ),
    (
        "operator_only",
        "lost",
        "action:synthetic.employee.unbound",
        6,
    ),
    (
        "operator_only",
        "lost",
        "event:synthetic.employee.unbound",
        6,
    ),
    (
        "short_values_withhold",
        "lost",
        "action:credential.api_key.pattern",
        6,
    ),
    (
        "short_values_withhold",
        "lost",
        "event:credential.api_key.pattern",
        4,
    ),
];
/// As [`PINNED_RULES_FULL`]; `sk_block` is the private key loss here.
const PINNED_RULES_SUBSET: &[(&str, &str, &str, u64)] = &[
    ("builtin_all", "lost", "event:secret.private_key.read", 1),
    (
        "builtin_all_pass_raw",
        "lost",
        "event:secret.private_key.read",
        1,
    ),
    (
        "builtin_tool_arguments",
        "lost",
        "event:secret.private_key.read",
        1,
    ),
    (
        "operator_only",
        "gained",
        "action:synthetic.employee.excluded",
        1,
    ),
    (
        "operator_only",
        "gained",
        "event:synthetic.employee.excluded",
        1,
    ),
    (
        "operator_only",
        "lost",
        "action:synthetic.employee.unbound",
        6,
    ),
    (
        "operator_only",
        "lost",
        "event:synthetic.employee.unbound",
        6,
    ),
    (
        "short_values_withhold",
        "lost",
        "action:credential.api_key.pattern",
        1,
    ),
    (
        "short_values_withhold",
        "lost",
        "event:credential.api_key.pattern",
        1,
    ),
];

/// One source to compare.
pub(super) struct Input {
    pub(super) segment: &'static str,
    pub(super) id: String,
    pub(super) wrapping: &'static str,
    rows: Option<Vec<Value>>,
    fixture: Option<Source>,
    /// The content string the rows wrap, when generated from one.
    pub(super) text: Option<String>,
    pub(super) fragments: Vec<String>,
    /// Measure work bytes by bisection for this input.
    pub(super) measure: bool,
}

impl Input {
    fn wrapped(case: &Case, wrapping: &'static str, measure: bool) -> Self {
        Self {
            segment: case.segment,
            id: case.id.clone(),
            wrapping,
            rows: Some(run::wrap(wrapping, &case.text)),
            fixture: None,
            text: Some(case.text.clone()),
            fragments: case.fragments.clone(),
            measure,
        }
    }

    /// Writes the input's source under `dir` when it is generated.
    pub(super) fn source(&self, dir: &Path) -> Source {
        match (&self.rows, &self.fixture) {
            (Some(rows), _) => run::wrapped_source(dir, self.wrapping, rows),
            (None, Some(source)) => source.clone(),
            (None, None) => unreachable!(),
        }
    }
}

fn repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Whether the repository's evaluation fixtures are here. A published crate
/// is verified without the rest of the repository; the comparison reads
/// those fixtures and pins counts over them, so it runs wherever the
/// worktree is present and not there.
fn repository_present() -> bool {
    repository()
        .join("tests/evaluation/manifest.yaml")
        .is_file()
}

/// `key: value` in a manifest case, where `key` is not the end of a longer
/// key (`kind` is not `source_kind`).
fn field<'a>(block: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("{key}: ");
    let mut from = 0;
    while let Some(at) = block[from..].find(&needle).map(|at| at + from) {
        let before = block[..at].chars().next_back();
        if before.is_none_or(|c| !(c.is_alphanumeric() || c == '_')) {
            let rest = &block[at + needle.len()..];
            let end = rest.find([',', '}', '\n']).unwrap_or(rest.len());
            return Some(rest[..end].trim());
        }
        from = at + needle.len();
    }
    None
}

/// The evaluation manifest's source fixtures and the rule samples, as they
/// are. Returns the inputs and the fixtures skipped, with why.
fn fixture_inputs() -> (Vec<Input>, Vec<String>) {
    let root = repository();
    let manifest = std::fs::read_to_string(root.join("tests/evaluation/manifest.yaml")).unwrap();
    let (mut inputs, mut skipped) = (Vec::new(), Vec::new());
    let mut referenced = std::collections::BTreeSet::new();
    for block in manifest.split("\n  - id: ").skip(1) {
        let id = block.lines().next().unwrap().trim().to_owned();
        let input = &block[block.find("input:").unwrap_or(0)..];
        if field(input, "kind") != Some("source_fixture") {
            continue;
        }
        let fixture = field(input, "fixture").unwrap();
        referenced.insert(fixture.to_owned());
        let kind_name = field(input, "source_kind").unwrap();
        let (Some(client), Some(kind)) = (
            run::client(field(input, "client").unwrap()),
            run::kind(kind_name),
        ) else {
            skipped.push(format!("{id}: source kind {kind_name}"));
            continue;
        };
        inputs.push(Input {
            segment: "evaluation",
            id,
            wrapping: "native",
            rows: None,
            text: None,
            fixture: Some(Source {
                client,
                kind,
                source_id: field(input, "source_id").unwrap().to_owned(),
                path: root.join(fixture),
            }),
            fragments: Vec::new(),
            measure: true,
        });
    }
    let mut samples: Vec<PathBuf> = std::fs::read_dir(root.join("tests/fixtures/rule_samples"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    samples.sort();
    for path in samples {
        let name = format!(
            "tests/fixtures/rule_samples/{}",
            path.file_name().unwrap().to_string_lossy()
        );
        if referenced.contains(&name) {
            continue;
        }
        inputs.push(Input {
            segment: "rule_sample",
            id: name,
            wrapping: "native",
            rows: None,
            text: None,
            fixture: Some(Source {
                client: telltale_schema::clients::ClientId::Codex,
                kind: SourceKind::Jsonl,
                source_id: "codex.sessions".into(),
                path,
            }),
            fragments: Vec::new(),
            measure: true,
        });
    }
    (inputs, skipped)
}

/// Every input of the full comparison, or the default subset.
pub(super) fn inputs(full: bool) -> (Vec<Input>, Vec<String>) {
    let (mut inputs, skipped) = fixture_inputs();
    if !full {
        inputs.truncate(4);
    }
    let slashes = corpus::slash_cases();
    assert_eq!(slashes.len(), corpus::SLASH_COUNT);
    assert_eq!(corpus::slash_digest(&slashes), corpus::SLASH_DIGEST);
    let wrappings: &[&'static str] = if full { &WRAPPINGS } else { &WRAPPINGS[..1] };
    let chosen = |index: usize| full || [0, 1170, 1248, 2281].contains(&index);
    for (index, (group, text)) in slashes.iter().enumerate().filter(|(i, _)| chosen(*i)) {
        let case = Case {
            segment: "slash",
            id: format!("{index}.{group}"),
            text: text.clone(),
            fragments: vec![corpus::PRIOR_FRAGMENT.to_owned()],
        };
        for wrapping in wrappings {
            inputs.push(Input::wrapped(&case, wrapping, index % 25 == 0));
        }
    }
    let multiline = corpus::multiline_cases(&slashes[1170].1);
    for (id, text) in multiline
        .into_iter()
        .take(if full { usize::MAX } else { 3 })
    {
        let case = Case {
            segment: "multiline",
            id,
            text,
            fragments: Vec::new(),
        };
        for wrapping in wrappings {
            inputs.push(Input::wrapped(&case, wrapping, true));
        }
    }
    let mut others = corpus::spoof_cases();
    if !full {
        others.truncate(8);
    }
    others.extend(corpus::operator_cases());
    others.extend(corpus::blind_spot_cases());
    others.extend(
        corpus::earlier_pass_cases()
            .into_iter()
            .filter(|case| full || SUBSET_EARLIER_PASS.contains(&case.id.as_str())),
    );
    others.extend(
        corpus::size_cases()
            .into_iter()
            .filter(|case| full || case.text.len() < 20_000),
    );
    for case in &others {
        for wrapping in wrappings {
            inputs.push(Input::wrapped(case, wrapping, true));
        }
    }
    // Full runs only, and without measuring work: the matrix is large.
    for case in corpus::glued_matrix_cases().iter().filter(|_| full) {
        for wrapping in wrappings {
            inputs.push(Input::wrapped(case, wrapping, false));
        }
    }
    for (name, spelling) in corpus::SPOOF_KEYS {
        for (place, rows) in ["object_key", "tool_name"]
            .into_iter()
            .zip(run::spoof_structure(spelling))
        {
            inputs.push(Input {
                segment: "spoof",
                id: format!("{name}.{place}"),
                wrapping: "structure",
                rows: Some(rows),
                fixture: None,
                text: None,
                fragments: Vec::new(),
                measure: true,
            });
        }
    }
    (inputs, skipped)
}

/// Compares every input on one worker per core, keeping input order.
fn compare_all(
    engine: &Engine,
    inputs: &[Input],
    dir: &Path,
    measure: bool,
) -> Vec<checks::Outcome> {
    let next = AtomicUsize::new(0);
    let results: Mutex<Vec<Option<checks::Outcome>>> =
        Mutex::new((0..inputs.len()).map(|_| None).collect());
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                loop {
                    let index = next.fetch_add(1, Ordering::Relaxed);
                    let Some(input) = inputs.get(index) else {
                        break;
                    };
                    let outcome = checks::compare(
                        engine,
                        input,
                        &dir.join(index.to_string()),
                        measure && input.measure,
                    );
                    results.lock().unwrap()[index] = Some(outcome);
                }
            });
        }
    });
    results
        .into_inner()
        .unwrap()
        .into_iter()
        .map(Option::unwrap)
        .collect()
}

fn comparison(full: bool) -> report::Totals {
    let started = std::time::Instant::now();
    let engine = Engine::new();
    let (inputs, skipped) = inputs(full);
    let dir = tempfile::tempdir().unwrap();
    let first = compare_all(&engine, &inputs, dir.path(), full);
    let second = compare_all(&engine, &inputs, dir.path(), false);
    let elapsed = started.elapsed();
    let deterministic = checks::determinism(&first, &second);
    let pinned = if full { PINNED_FULL } else { PINNED_SUBSET };
    let pinned_rules = if full {
        PINNED_RULES_FULL
    } else {
        PINNED_RULES_SUBSET
    };
    let totals = report::totals(
        &engine,
        &inputs,
        &first,
        deterministic,
        skipped,
        elapsed,
        &report::Pins {
            categories: pinned,
            rules: pinned_rules,
            secret_shown_by_segment: if full {
                known_limits::SECRET_SHOWN_BY_SEGMENT_FULL
            } else {
                known_limits::SECRET_SHOWN_BY_SEGMENT_SUBSET
            },
            full,
        },
    );
    if let Some(dir) = std::env::var_os(REPORT_DIR) {
        report::write(Path::new(&dir), &inputs, &first, &totals);
    }
    totals
}

fn assert_clean(totals: &report::Totals) {
    assert!(
        totals.violations.is_empty(),
        "{} violation(s):\n{}",
        totals.violations.len(),
        totals.violations.join("\n")
    );
}

#[test]
fn a_subset_of_the_comparison_holds_every_assertion() {
    if !repository_present() {
        return;
    }
    let totals = comparison(false);
    assert!(totals.cases > 50);
    assert_clean(&totals);
}

#[test]
fn no_tokenization_is_the_untokenized_public_path() {
    if !repository_present() {
        return;
    }
    let engine = Engine::new();
    let (inputs, _) = inputs(false);
    let dir = tempfile::tempdir().unwrap();
    for (index, input) in inputs.iter().enumerate() {
        let path = dir.path().join(index.to_string());
        std::fs::create_dir_all(&path).unwrap();
        let source = input.source(&path);
        let (record, _) = run::record(&source, &engine, None);
        if record["ok"] == true {
            assert_eq!(
                run::public_view(&record),
                run::public_path(&source, &engine),
                "{}/{}",
                input.segment,
                input.id
            );
        }
    }
}

#[test]
fn the_codex_wrapping_fills_the_searchable_result() {
    let dir = tempfile::tempdir().unwrap();
    let rows = run::wrap("codex_search_result", "synthetic marker text");
    let source = run::wrapped_source(dir.path(), "codex_search_result", &rows);
    let (resolved, _) = super::verified_source(&source).unwrap();
    let batch = telltale_sources::acquisition::acquire_resolved_source(
        &resolved,
        telltale_sources::acquisition::AcquisitionOptions::new(super::clock()),
    )
    .unwrap();
    assert!(batch.observations.iter().any(|observation| matches!(
        observation.body(),
        telltale_schema::observation::ObservationBody::Tool(tool)
            if tool.searchable_result().is_some_and(|text| text.contains("synthetic marker text"))
    )));
}

#[test]
#[ignore = "the full comparison; set TELLTALE_TOKENIZATION_COMPARISON_REPORT to keep its report"]
fn the_full_comparison_holds_every_assertion() {
    if !repository_present() {
        return;
    }
    let totals = comparison(true);
    assert_clean(&totals);
}
