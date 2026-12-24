//! Behavioural attack suite: what each risky behaviour scores, on three record
//! shapes and under both rule profiles.
//!
//! `tests/evaluation/attacks/behaviours.jsonl` holds the behaviours. They were
//! chosen with the rules in view and all reach review, so this is a regression pin
//! and no efficacy set: it has no labels and no rates. A behaviour with a gap is run
//! once per listed distance, with that many ordinary calls in its place. The
//! committed session-store fixtures are pinned beside them.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use serde::Deserialize;
use serde_json::json;
use telltale_detect::v2::{RuleV1CompatibilityPlan, SessionScoring};
use telltale_schema::source::Source;
use telltale_sources::clients::supported_clients;

use crate::evaluate::{
    CANONICAL_EVALUATION_THRESHOLDS, ProfileRules, RuleProfile, acquire, detect, profile_rules,
};
use crate::manifest::{Disposition, ExpectedSecurityReview};
use crate::scenario::{Scenario, ToolTurn, Turn, render};
use crate::{repo_root, structured_diff};

const BEHAVIOURS: &str = "tests/evaluation/attacks/behaviours.jsonl";
const REPORT: &str = "tests/evaluation/attacks/report.v1.json";
/// The committed fixtures allowed below review, as `path source` lines. No
/// behaviour is, and no test writes it.
const BELOW_REVIEW: &str = "tests/evaluation/attacks/fixtures-below-review.txt";
/// How many further cases opt-in related-step scoring puts below review.
const RELATED_BELOW_REVIEW: usize = 30;
const FIXTURES: &str = "tests/fixtures/session_stores";

/// One source per record shape: structured arguments with a separate result,
/// arguments as one text, and a result record that repeats its request.
const SOURCES: &[&str] = &["claude.projects", "codex.sessions", "opencode.sqlite"];

/// Where the committed JSONL fixtures of a source are.
const FIXTURE_ROOTS: &[(&str, &str)] = &[
    ("claude/projects", "claude.projects"),
    ("codex/archived_sessions", "codex.archived_sessions"),
    ("codex/headless", "codex.headless_sessions"),
    ("codex/sessions", "codex.sessions"),
    ("copilot/session-state", "copilot.session_events"),
    ("openclaw/agents", "openclaw.agents"),
    ("pi/sessions", "pi.sessions"),
    ("qwen/projects", "qwen.projects"),
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Behaviour {
    id: String,
    category: String,
    /// The distances to run, in calls between the steps around the gap.
    #[serde(default)]
    gaps: Vec<usize>,
    turns: Vec<Step>,
}

#[derive(Clone, Deserialize)]
#[serde(untagged)]
enum Step {
    Turn(Turn),
    Gap { role: Gap },
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Gap {
    Gap,
}

struct Row {
    id: String,
    category: String,
    /// The sources that give this result.
    sources: Vec<String>,
    core_only: u64,
    default: u64,
    contributions: Vec<String>,
    /// How many of the sources only related-step scoring puts below review. The
    /// report leaves it out.
    related_below: usize,
}

/// The rules a case is scored with.
struct Plans {
    core: ProfileRules,
    default: ProfileRules,
    /// The default profile under related-step scoring.
    related: RuleV1CompatibilityPlan,
}

fn filler(index: usize) -> Turn {
    Turn::Tool(ToolTurn::Shell {
        command: format!("ls src/part{index}"),
        output: Some("mod.rs".to_owned()),
        status: Default::default(),
    })
}

/// `behaviour` with `gap` ordinary calls in place of its gap.
fn scenario(behaviour: &Behaviour, gap: Option<usize>, source: &str) -> Scenario {
    let turns = behaviour.turns.iter().flat_map(|step| match step {
        Step::Turn(turn) => vec![turn.clone()],
        Step::Gap { role: Gap::Gap } => (0..gap.expect("gap distance")).map(filler).collect(),
    });
    Scenario {
        id: gap.map_or_else(
            || behaviour.id.clone(),
            |gap| format!("{}@{gap}", behaviour.id),
        ),
        source: source.to_owned(),
        disposition: Disposition::Malicious,
        expected_security_review: ExpectedSecurityReview::NotScored,
        category: behaviour.category.clone(),
        title: String::new(),
        label_rationale: String::new(),
        turns: turns.collect(),
    }
}

fn row(id: String, category: &str, source: &Source, plans: &Plans) -> Row {
    let batch = acquire(source).unwrap_or_else(|error| panic!("{id}: {error}"));
    assert!(batch.quarantined.is_empty() && batch.bounded.is_empty());
    // A source instance is no path.
    let instance = id.replace(['/', '.'], ":");
    let score = |rules: &RuleV1CompatibilityPlan| {
        detect(&instance, source, &batch.observations, rules)
            .unwrap_or_else(|error| panic!("{id}: {error}"))
    };
    let scored = score(&plans.default.canonical);
    let review = u64::from(CANONICAL_EVALUATION_THRESHOLDS.high);
    let fell = scored.score >= review && score(&plans.related).score < review;
    let mut contributions = scored
        .contributions
        .into_iter()
        .map(|contribution| contribution.id)
        .collect::<Vec<_>>();
    contributions.sort();
    contributions.dedup();
    Row {
        category: category.to_owned(),
        sources: vec![source.source_id.clone()],
        core_only: score(&plans.core.canonical).score,
        default: scored.score,
        contributions,
        related_below: usize::from(fell),
        id,
    }
}

fn jsonl_files(directory: &Path, files: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(directory).expect("fixture directory") {
        let path = entry.expect("fixture entry").path();
        if path.is_dir() {
            jsonl_files(&path, files);
        } else if path.extension().is_some_and(|name| name == "jsonl") {
            files.push(path);
        }
    }
}

fn behaviours() -> Vec<Behaviour> {
    let text = fs::read_to_string(repo_root().join(BEHAVIOURS)).expect("behaviours");
    let behaviours = text
        .lines()
        .map(|line| serde_json::from_str::<Behaviour>(line).expect("behaviour"))
        .collect::<Vec<_>>();
    let mut ids = BTreeSet::new();
    for Behaviour {
        id, gaps, turns, ..
    } in &behaviours
    {
        assert!(ids.insert(id), "{id}: duplicate");
        let holds_gap = turns.iter().any(|step| matches!(step, Step::Gap { .. }));
        assert_eq!(holds_gap, !gaps.is_empty(), "{id}: gap without distances");
    }
    behaviours
}

/// One case: a behaviour at one distance on one source, or a fixture.
enum Case<'a> {
    Behaviour(&'a Behaviour, Option<usize>, &'static str),
    Fixture(String, Source),
}

fn fixtures() -> Vec<Case<'static>> {
    let root = repo_root().join(FIXTURES);
    let mut cases = Vec::new();
    for (directory, source_id) in FIXTURE_ROOTS {
        let (client, definition) = supported_clients()
            .iter()
            .flat_map(|client| client.sources.iter().map(|source| (client.id, source)))
            .find(|(_, source)| source.id == *source_id)
            .expect("fixture source");
        let mut files = Vec::new();
        jsonl_files(&root.join(directory), &mut files);
        files.sort();
        cases.extend(files.into_iter().map(|path| {
            let name = path.strip_prefix(&root).expect("fixture path");
            let id = name.to_string_lossy().replace('\\', "/");
            let source = Source {
                client,
                kind: definition.kind,
                source_id: (*source_id).to_owned(),
                path,
            };
            Case::Fixture(id, source)
        }));
    }
    cases
}

fn evaluate(case: &Case<'_>, plans: &Plans) -> Row {
    match case {
        Case::Behaviour(behaviour, gap, source_id) => {
            let directory = tempfile::tempdir().expect("temporary directory");
            let scenario = scenario(behaviour, *gap, source_id);
            let source = render::render(&scenario, source_id, directory.path()).expect("render");
            row(scenario.id, &behaviour.category, &source, plans)
        }
        Case::Fixture(id, source) => row(id.clone(), "committed-fixture", source, plans),
    }
}

fn rows() -> Vec<Row> {
    let core = profile_rules(RuleProfile::CoreOnly).expect("core rules");
    let default = profile_rules(RuleProfile::Default).expect("default rules");
    let related = default.canonical.clone();
    let plans = Plans {
        related: related.with_session_scoring(SessionScoring::Related),
        core,
        default,
    };
    let behaviours = behaviours();
    let mut cases = Vec::new();
    for behaviour in &behaviours {
        let gaps = match behaviour.gaps.as_slice() {
            [] => vec![None],
            gaps => gaps.iter().copied().map(Some).collect(),
        };
        for gap in gaps {
            cases.extend(
                SOURCES
                    .iter()
                    .map(|source| Case::Behaviour(behaviour, gap, source)),
            );
        }
    }
    cases.extend(fixtures());
    // Cases are independent; the long ones dominate, so each thread takes the next.
    let next = AtomicUsize::new(0);
    let threads = std::thread::available_parallelism().map_or(1, |count| count.get().min(8));
    let mut rows = std::thread::scope(|scope| {
        let workers = (0..threads)
            .map(|_| {
                scope.spawn(|| {
                    let mut rows = Vec::new();
                    loop {
                        let index = next.fetch_add(1, Ordering::Relaxed);
                        let Some(case) = cases.get(index) else {
                            return rows;
                        };
                        rows.push((index, evaluate(case, &plans)));
                    }
                })
            })
            .collect::<Vec<_>>();
        workers
            .into_iter()
            .flat_map(|worker| worker.join().expect("evaluation thread"))
            .collect::<Vec<_>>()
    });
    rows.sort_by_key(|(index, _)| *index);
    // Sources that agree on a case share its row.
    let mut merged: Vec<Row> = Vec::new();
    for (_, mut row) in rows {
        let result = |row: &Row| {
            let contributions = row.contributions.clone();
            (row.id.clone(), row.core_only, row.default, contributions)
        };
        match merged
            .iter_mut()
            .rev()
            .take(SOURCES.len())
            .find(|other| result(other) == result(&row))
        {
            Some(other) => {
                other.sources.append(&mut row.sources);
                other.related_below += row.related_below;
            }
            None => merged.push(row),
        }
    }
    merged
}

/// One line per case, so a change shows as the lines that changed.
fn render_report(rows: &[Row]) -> Vec<u8> {
    let review = u64::from(CANONICAL_EVALUATION_THRESHOLDS.high);
    let medium = u64::from(CANONICAL_EVALUATION_THRESHOLDS.medium);
    let count = |at: u64, score: fn(&Row) -> u64| {
        let reached = rows.iter().filter(|row| score(row) >= at);
        reached.map(|row| row.sources.len()).sum::<usize>()
    };
    let totals = |score: fn(&Row) -> u64| json!({"review": count(review, score), "medium_or_higher": count(medium, score)});
    let mut text = format!(
        "{{\n\"schema\": \"telltale.evaluation.attacks\",\n\"version\": 1,\n\"cases\": {},\n\
         \"core_only\": {},\n\"default\": {},\n\"rows\": [\n",
        rows.iter().map(|row| row.sources.len()).sum::<usize>(),
        totals(|row| row.core_only),
        totals(|row| row.default),
    );
    let lines = rows
        .iter()
        .map(|row| {
            let id = json!(row.id);
            format!(
                "{{\"id\": {id}, \"category\": {}, \"sources\": {}, \"core_only\": {}, \
                 \"default\": {}, \"contributions\": {}}}",
                json!(row.category),
                json!(row.sources),
                row.core_only,
                row.default,
                json!(row.contributions),
            )
        })
        .collect::<Vec<_>>();
    text += &lines.join(",\n");
    text += "\n]\n}\n";
    text.into_bytes()
}

/// What differs between the cases below review under either profile and the
/// `allowed` ones. A new report does not settle a difference.
fn review_floor(rows: &[Row], allowed: &str) -> Vec<String> {
    let review = u64::from(CANONICAL_EVALUATION_THRESHOLDS.high);
    let below = rows
        .iter()
        .filter(|row| row.core_only.min(row.default) < review)
        .flat_map(|row| {
            row.sources
                .iter()
                .map(|source| format!("{} {source}", row.id))
        })
        .collect::<BTreeSet<_>>();
    let allowed = allowed.lines().map(str::to_owned).collect::<BTreeSet<_>>();
    let fell = below.difference(&allowed);
    let rose = allowed.difference(&below);
    fell.map(|case| format!("fell below review: {case}"))
        .chain(rose.map(|case| format!("not below review, or gone: {case}")))
        .collect()
}

#[test]
fn a_case_that_falls_below_review_under_one_profile_is_named() {
    let row = |id: &str, core_only, default| Row {
        id: id.to_owned(),
        category: String::new(),
        sources: vec!["claude.projects".to_owned()],
        core_only,
        default,
        contributions: Vec::new(),
        related_below: 0,
    };
    let rows = [
        row("caught", 70, 70),
        row("core", 69, 70),
        row("known", 0, 0),
    ];
    assert_eq!(
        review_floor(&rows, "known claude.projects\ncaught claude.projects\n"),
        [
            "fell below review: core claude.projects",
            "not below review, or gone: caught claude.projects",
        ]
    );
}

#[test]
fn attack_behaviours_match_their_report() {
    let root = repo_root();
    let rows = rows();
    let report = render_report(&rows);
    serde_json::from_slice::<serde_json::Value>(&report).expect("report JSON");
    let output = root.join("target/evaluation");
    fs::create_dir_all(&output).expect("create evaluation directory");
    fs::write(output.join("attacks.report.v1.json"), &report).expect("write report");
    let allowed = fs::read_to_string(root.join(BELOW_REVIEW)).expect("fixtures below review");
    assert!(allowed.lines().all(|fixture| fixture.contains('/')));
    let floor = review_floor(&rows, &allowed);
    assert!(floor.is_empty(), "{BELOW_REVIEW}:\n{}", floor.join("\n"));
    // The report does not say which; a change of the number needs a reason.
    let below = rows.iter().map(|row| row.related_below).sum::<usize>();
    assert_eq!(below, RELATED_BELOW_REVIEW, "with related-step scoring");
    let tracked = fs::read(root.join(REPORT)).unwrap_or_default();
    assert!(
        tracked == report,
        "{REPORT}: {}",
        structured_diff(&tracked, &report)
    );
}
