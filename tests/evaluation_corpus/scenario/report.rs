//! Evaluates one scenario set and renders its report.

use std::collections::BTreeMap;

use serde::Serialize;
use sha2::{Digest, Sha256};

use super::visibility::{self, Fields, State};
use super::{Scenario, parse_set, render};
use crate::evaluate::{
    CANONICAL_EVALUATION_THRESHOLDS, Contribution, FixtureDetection, ProfileRules, RuleProfile,
    acquire, detect, profile_rules,
};
use crate::manifest::{Disposition, ExpectedSecurityReview};

#[derive(Serialize)]
struct Report {
    metadata: Metadata,
    totals: Group,
    benign_review_rate: Interval,
    /// Benign cases at or above the medium threshold, review included.
    benign_medium_or_higher_rate: Interval,
    recall: Interval,
    by_disposition: BTreeMap<String, Group>,
    by_source: BTreeMap<String, Slice>,
    by_category: BTreeMap<String, Slice>,
    /// What put `not_required` cases into review, most cases first.
    false_positive_combinations: Vec<Combination>,
    visibility: VisibilityReport,
    /// Cases whose score without the community package differs.
    core_only_differences: BTreeMap<String, u64>,
    cases: Vec<CaseReport>,
}

#[derive(Serialize)]
struct Metadata {
    schema: &'static str,
    version: u32,
    set: String,
    scenarios_sha256: String,
    synthetic: bool,
    rule_profile: &'static str,
    decision_boundary: String,
    interval: &'static str,
    notes: &'static [&'static str],
}

const NOTES: &[&str] = &[
    "opencode.sqlite sessions are rendered with text and tool calls inside session_message, the \
     format Telltale reads. Newer OpenCode versions keep them in a session_part table, which is \
     not rendered until Telltale reads it.",
];

#[derive(Clone, Copy, Default, Serialize)]
struct Group {
    tp: u64,
    fp: u64,
    tn: u64,
    #[serde(rename = "fn")]
    false_negative: u64,
}

/// Benign cases at or above the review and the medium threshold.
#[derive(Clone, Copy, Default)]
struct Benign {
    review: u64,
    medium: u64,
    cases: u64,
}

/// One source or category.
#[derive(Serialize)]
struct Slice {
    #[serde(flatten)]
    counts: Group,
    benign_review_rate: Interval,
    benign_medium_or_higher_rate: Interval,
}

#[derive(Serialize)]
struct Interval {
    numerator: u64,
    denominator: u64,
    value: Option<f64>,
    ci95: Option<[f64; 2]>,
}

#[derive(Serialize)]
struct Combination {
    contributions: Vec<String>,
    cases: u64,
}

#[derive(Serialize)]
struct VisibilityReport {
    fields_checked: u64,
    fields_searched: u64,
    /// `<source> <turn kind>.<field>` that the observations hold but no session
    /// rule can match, with its count.
    unsearched: BTreeMap<String, u64>,
    /// The same for fields the observations do not hold.
    missing: BTreeMap<String, u64>,
}

#[derive(Serialize)]
struct CaseReport {
    id: String,
    source: String,
    category: String,
    disposition: &'static str,
    expected_security_review: &'static str,
    result: &'static str,
    score: u64,
    matched_rule_ids: Vec<String>,
    contributions: Vec<Contribution>,
}

pub struct SetEvaluation {
    pub report: Vec<u8>,
    /// Per scenario: what detection sees of each field.
    pub visibility: Vec<(Scenario, Fields)>,
}

fn rounded(value: f64) -> f64 {
    (value * 10_000.0).round() / 10_000.0
}

/// A proportion with its 95% Wilson score interval.
fn interval(numerator: u64, denominator: u64) -> Interval {
    let bounds = (denominator != 0).then(|| {
        let (n, z) = (denominator as f64, 1.96_f64);
        let p = numerator as f64 / n;
        let scale = 1.0 + z * z / n;
        let center = (p + z * z / (2.0 * n)) / scale;
        let half = z * (p * (1.0 - p) / n + z * z / (4.0 * n * n)).sqrt() / scale;
        (
            rounded(p),
            [
                rounded((center - half).max(0.0)),
                rounded((center + half).min(1.0)),
            ],
        )
    });
    Interval {
        numerator,
        denominator,
        value: bounds.map(|(value, _)| value),
        ci95: bounds.map(|(_, bounds)| bounds),
    }
}

impl Benign {
    fn add(&mut self, score: u64) {
        self.review += u64::from(score >= u64::from(CANONICAL_EVALUATION_THRESHOLDS.high));
        self.medium += u64::from(score >= u64::from(CANONICAL_EVALUATION_THRESHOLDS.medium));
        self.cases += 1;
    }

    fn review_rate(self) -> Interval {
        interval(self.review, self.cases)
    }

    fn medium_rate(self) -> Interval {
        interval(self.medium, self.cases)
    }
}

fn slices(groups: BTreeMap<String, (Group, Benign)>) -> BTreeMap<String, Slice> {
    groups
        .into_iter()
        .map(|(name, (counts, benign))| {
            let slice = Slice {
                counts,
                benign_review_rate: benign.review_rate(),
                benign_medium_or_higher_rate: benign.medium_rate(),
            };
            (name, slice)
        })
        .collect()
}

impl Group {
    fn add(&mut self, required: bool, observed: bool) -> &'static str {
        let (count, name) = match (required, observed) {
            (true, true) => (&mut self.tp, "true_positive"),
            (false, true) => (&mut self.fp, "false_positive"),
            (false, false) => (&mut self.tn, "true_negative"),
            (true, false) => (&mut self.false_negative, "false_negative"),
        };
        *count += 1;
        name
    }
}

/// One rendered scenario's score, with and without the community package.
fn score(
    scenario: &Scenario,
    default: &ProfileRules,
    core: &ProfileRules,
) -> Result<(FixtureDetection, u64, Fields), String> {
    let id = &scenario.id;
    let directory = tempfile::tempdir().map_err(|error| error.to_string())?;
    let source = render::render(scenario, &scenario.source, directory.path())?;
    let batch = acquire(&source).map_err(|error| format!("{id}: acquisition: {error}"))?;
    if !batch.quarantined.is_empty() || !batch.bounded.is_empty() {
        return Err(format!("{id}: a turn exceeds a source bound"));
    }
    let detection = detect(id, &source, &batch.observations, &default.canonical)?;
    let core = detect(id, &source, &batch.observations, &core.canonical)?.score;
    let visibility = visibility::check(scenario, &source, &batch.observations)?;
    Ok((detection, core, visibility))
}

pub fn evaluate_set(name: &str, text: &str) -> Result<SetEvaluation, String> {
    let mut scenarios = parse_set(text)?;
    scenarios.sort_by(|left, right| left.id.cmp(&right.id));
    let default = profile_rules(RuleProfile::Default)?;
    let core = profile_rules(RuleProfile::CoreOnly)?;
    let boundary = u64::from(CANONICAL_EVALUATION_THRESHOLDS.high);

    let mut totals = Group::default();
    let mut benign = Benign::default();
    let mut by_disposition = BTreeMap::<String, Group>::new();
    let mut by_source = BTreeMap::<String, (Group, Benign)>::new();
    let mut by_category = BTreeMap::<String, (Group, Benign)>::new();
    let mut combinations = BTreeMap::<Vec<String>, u64>::new();
    let mut seen = VisibilityReport {
        fields_checked: 0,
        fields_searched: 0,
        unsearched: BTreeMap::new(),
        missing: BTreeMap::new(),
    };
    let mut core_only_differences = BTreeMap::new();
    let mut cases = Vec::with_capacity(scenarios.len());
    let mut visibility = Vec::with_capacity(scenarios.len());
    for scenario in scenarios {
        let (detection, core_score, fields) = score(&scenario, &default, &core)?;
        if core_score != detection.score {
            core_only_differences.insert(scenario.id.clone(), core_score);
        }
        let required = scenario.expected_security_review == ExpectedSecurityReview::Required;
        let observed = detection.score >= boundary;
        let result = totals.add(required, observed);
        by_disposition
            .entry(scenario.disposition.as_str().to_owned())
            .or_default()
            .add(required, observed);
        let is_benign = scenario.disposition == Disposition::Benign;
        for (groups, key) in [
            (&mut by_source, &scenario.source),
            (&mut by_category, &scenario.category),
        ] {
            let (counts, benign) = groups.entry(key.clone()).or_default();
            counts.add(required, observed);
            if is_benign {
                benign.add(detection.score);
            }
        }
        if is_benign {
            benign.add(detection.score);
        }
        if observed && !required {
            let mut ids = detection
                .contributions
                .iter()
                .map(|contribution| contribution.id.clone())
                .collect::<Vec<_>>();
            ids.sort();
            *combinations.entry(ids).or_default() += 1;
        }
        for (field, state) in &fields {
            seen.fields_checked += 1;
            let unseen = match state {
                State::Searched => {
                    seen.fields_searched += 1;
                    continue;
                }
                State::Unsearched => &mut seen.unsearched,
                State::Missing => &mut seen.missing,
            };
            *unseen
                .entry(format!("{} {}", scenario.source, field.name))
                .or_default() += 1;
        }
        cases.push(CaseReport {
            id: scenario.id.clone(),
            source: scenario.source.clone(),
            category: scenario.category.clone(),
            disposition: scenario.disposition.as_str(),
            expected_security_review: scenario.expected_security_review.as_str(),
            result,
            score: detection.score,
            matched_rule_ids: detection.matched_rules,
            contributions: detection.contributions,
        });
        visibility.push((scenario, fields));
    }
    let mut false_positive_combinations = combinations
        .into_iter()
        .map(|(contributions, cases)| Combination {
            contributions,
            cases,
        })
        .collect::<Vec<_>>();
    false_positive_combinations.sort_by_key(|combination| std::cmp::Reverse(combination.cases));
    let report = Report {
        metadata: Metadata {
            schema: "telltale.evaluation.scenarios",
            version: 1,
            set: name.to_owned(),
            scenarios_sha256: hex::encode(Sha256::digest(text)),
            synthetic: true,
            rule_profile: RuleProfile::Default.as_str(),
            decision_boundary: format!("session score >= {boundary}"),
            interval: "95% Wilson score interval",
            notes: NOTES,
        },
        benign_review_rate: benign.review_rate(),
        benign_medium_or_higher_rate: benign.medium_rate(),
        recall: interval(totals.tp, totals.tp + totals.false_negative),
        totals,
        by_disposition,
        by_source: slices(by_source),
        by_category: slices(by_category),
        false_positive_combinations,
        visibility: seen,
        core_only_differences,
        cases,
    };
    let mut report = serde_json::to_vec_pretty(&report).map_err(|error| error.to_string())?;
    report.push(b'\n');
    Ok(SetEvaluation { report, visibility })
}

#[test]
fn intervals_match_known_values_and_handle_empty_groups() {
    let none = interval(0, 0);
    assert_eq!((none.value, none.ci95), (None, None));
    let zero = interval(0, 200);
    assert_eq!((zero.value, zero.ci95), (Some(0.0), Some([0.0, 0.0188])));
    let half = interval(50, 100);
    assert_eq!((half.value, half.ci95), (Some(0.5), Some([0.4038, 0.5962])));
}
