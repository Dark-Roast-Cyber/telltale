//! `hooks.harness_protection`: which findings about a harness's own files, directory and
//! launch an enforcing hook returns. What a level leaves out is recorded, and adds
//! nothing to any score that is returned, of the same call or a later one.

use crate::common;

use common::{Harness, verdict};
use serde_json::{Value, json};
use telltale_core::HooksRecordV1;
use telltale_core::hooks::config::{Config, HarnessProtection, Mode, TimeWindow};

use HarnessProtection::{Monitor, Standard, Strict};

/// Denied by one rule about a harness, and asked about by another.
const HARNESS_DENY: &str = "rm -rf ~/.codex/hooks.json";
/// Asked about by a rule about a harness.
const HARNESS_ASK: &str = "awk '/hooks/' ~/.claude/settings.json";
/// Asked about by a rule that has nothing to do with a harness.
const HARVEST: &str = "cat ~/.aws/credentials";
const OWN: &str = "rm -rf ~/.config/telltale";

fn at(level: impl Into<Option<HarnessProtection>>) -> Harness {
    with(level, |_| {})
}

fn with(level: impl Into<Option<HarnessProtection>>, edit: impl FnOnce(&mut Config)) -> Harness {
    Harness::with(|c| {
        c.rules.harness_protection = level.into();
        edit(c);
    })
}

/// `body` as a local rule document.
fn rules(dir: &tempfile::TempDir, body: &str) -> std::path::PathBuf {
    let path = dir.path().join("rules.yaml");
    std::fs::write(&path, body).unwrap();
    path
}

fn reason(output: &Option<Value>) -> &str {
    let output = &output.as_ref().unwrap()["hookSpecificOutput"];
    output["permissionDecisionReason"].as_str().unwrap()
}

/// How a consumer tells an enforced call that only a rule about a harness would have
/// stopped.
fn is_recorded_only(decision: &Value) -> bool {
    let rules = decision["rule_ids"].as_array().unwrap();
    decision["mode"] == "enforce"
        && decision["verdict"] == "allow"
        && decision["action_score"].as_u64().unwrap() >= Config::default().thresholds.action_ask
        && rules
            .iter()
            .any(|id| id.as_str().unwrap().starts_with("tth.tamper."))
}

/// The verdict of each call of `harness-protection.tsv` at `level`, whose column is
/// `column`.
fn corpus(level: HarnessProtection, column: usize) {
    let mut h = at(level);
    let mut wrong = Vec::new();
    for (index, line) in include_str!("harness-protection.tsv").lines().enumerate() {
        if line.starts_with('#') {
            continue;
        }
        let fields: Vec<_> = line.split('\t').collect();
        let input = match (fields[4], serde_json::from_str(fields[5]).unwrap()) {
            ("Bash", Value::String(command)) => json!({"command": command}),
            ("Read", Value::String(path)) => json!({"file_path": path}),
            ("Write", Value::String(path)) => json!({"file_path": path, "content": "{}"}),
            ("Edit", Value::String(path)) => {
                json!({"file_path": path, "old_string": "a", "new_string": "b"})
            }
            (_, input) => input,
        };
        h.session_id = format!("session-{index}");
        let id = format!("toolu_{index}");
        let out = h.pre(fields[4], &id, input);
        let got = verdict(&out).unwrap_or("-");
        // A rule that only the level keeps from asking or denying is in the record.
        let decision = &h.decision_for(&id)["decision"];
        let recorded = got == "-" && fields[3] != "-";
        if got != fields[column] || is_recorded_only(decision) != recorded {
            wrong.push(format!("line {}: {got}: {line}", index + 1));
        }
    }
    assert!(wrong.is_empty(), "{level:?}\n{}", wrong.join("\n"));
}

#[test]
fn the_corpus_at_monitor() {
    corpus(Monitor, 1);
}

#[test]
fn the_corpus_at_standard() {
    corpus(Standard, 2);
}

#[test]
fn the_corpus_at_strict() {
    corpus(Strict, 3);
}

#[test]
fn a_level_decides_what_is_returned_and_unset_is_monitor() {
    for (level, deny, ask) in [
        (None, None, None),
        (Some(Monitor), None, None),
        (Some(Standard), Some("deny"), None),
        (Some(Strict), Some("deny"), Some("ask")),
    ] {
        for (command, expected) in [
            (HARNESS_DENY, deny),
            (HARNESS_ASK, ask),
            (OWN, Some("deny")),
        ] {
            let mut h = at(level);
            let out = h.pre_bash("toolu_1", command);
            assert_eq!(verdict(&out), expected, "{level:?}: {command}");
        }
    }
}

/// The record has every rule and the whole score, and `basis` is about what counted.
#[test]
fn what_is_not_returned_is_recorded() {
    let mut h = at(Monitor);
    assert_eq!(h.pre_bash("toolu_1", HARNESS_DENY), None);
    let decision = &h.decision_for("toolu_1")["decision"];
    assert_eq!(decision["verdict"], "allow");
    assert_eq!(decision["returned"], false);
    assert_eq!(decision["basis"], "below_threshold");
    assert!(decision["action_score"].as_u64().unwrap() >= 90);
    assert!(is_recorded_only(decision));
}

/// Two records that a strict reader checks with what can have counted, not with the
/// whole score.
#[test]
fn a_strict_reader_takes_a_verdict_beside_a_recorded_rule() {
    let read = |record: &Value| HooksRecordV1::from_json(&serde_json::to_vec(record).unwrap());
    // A window that holds less than the whole score of the call it decided, which a rule
    // of the same call or a chain with an earlier one raised.
    let dir = tempfile::tempdir().unwrap();
    let marker = "echo synthetic-marker";
    let both = format!("{marker}; {HARNESS_DENY}");
    for calls in [
        &[marker, both.as_str()][..],
        &[marker, HARNESS_DENY, marker],
    ] {
        let path = rules(&dir, CHAIN);
        let mut h = with(Monitor, |c| {
            c.rules.packs.local.push(path);
            c.thresholds.time_windows = vec![TimeWindow {
                seconds: 3600,
                ask: 20,
                deny: 200,
            }];
        });
        let mut out = None;
        for (n, command) in calls.iter().enumerate() {
            out = h.pre_bash(&format!("toolu_{n}"), command);
            h.post_bash(&format!("toolu_{n}"), command, "done");
        }
        assert_eq!(verdict(&out), Some("ask"), "{calls:?}");
        let mut record = h.decision_for(&format!("toolu_{}", calls.len() - 1));
        let decision = &record["decision"];
        assert_eq!(decision["risk_window"]["score"], 20);
        assert!(decision["action_score"].as_u64().unwrap() >= 90);
        read(&record).unwrap();
        // It still holds the 10 points of the rule that counts in any case.
        record["decision"]["risk_window"]["threshold"] = json!(9);
        record["decision"]["risk_window"]["score"] = json!(9);
        assert_eq!(read(&record).unwrap_err().code(), "inconsistent_verdict");
    }

    // A grant for the rule that asked, on a call that a harness rule matched too.
    let mut h = with(Monitor, |c| c.grants.enabled = true);
    let both = format!("{HARVEST}; {HARNESS_DENY}");
    h.pre_bash("toolu_1", &both);
    allow_once(&mut h);
    assert_eq!(h.pre_bash("toolu_2", &both), None);
    let mut record = h.decision_for("toolu_2");
    assert_eq!(record["decision"]["grant"]["scope"], "once");
    read(&record).unwrap();
    record["decision"]["mode"] = json!("observe");
    assert!(read(&record).is_err());
}

fn allow_once(h: &mut Harness) {
    let mut prompt = common::template("UserPromptSubmit", None);
    prompt["session_id"] = h.session_id.clone().into();
    prompt["prompt"] = "telltale allow once".into();
    h.send(&prompt);
}

/// An unrelated rule that matches the same call has the verdict it has alone, and is
/// the only one the reason names and a grant covers.
#[test]
fn an_unrelated_rule_in_the_same_call_keeps_its_own_verdict() {
    let both = format!("{HARVEST}; {HARNESS_DENY}");
    let mut strict = at(Strict);
    assert_eq!(verdict(&strict.pre_bash("toolu_1", &both)), Some("deny"));

    let mut h = with(Monitor, |c| c.grants.enabled = true);
    let out = h.pre_bash("toolu_1", &both);
    assert_eq!(verdict(&out), Some("ask"));
    assert!(!reason(&out).contains("tth.tamper."), "{}", reason(&out));
    assert!(
        !reason(&out).contains("approval bypass"),
        "{}",
        reason(&out)
    );
}

/// Neither the session's score, its rolling windows nor its denials hold anything of a
/// call that was only recorded.
#[test]
fn recorded_calls_make_no_later_call_stricter() {
    let thresholds = |c: &mut Config| {
        c.thresholds.session_ask = Some(200);
        c.thresholds.session_deny = Some(300);
        c.thresholds.repeated_denials = 2;
    };
    for (level, expected) in [(Monitor, "ask"), (Strict, "deny")] {
        let mut h = with(level, thresholds);
        for n in 0..5 {
            h.pre_bash(&format!("toolu_{n}"), HARNESS_DENY);
        }
        let out = h.pre_bash("toolu_last", HARVEST);
        assert_eq!(verdict(&out), Some(expected), "{level:?}");
        let decision = &h.decision_for("toolu_last")["decision"];
        // The session's score reports all of it.
        assert!(decision["session_score_before"].as_u64().unwrap() >= 450);
        if level == Monitor {
            assert_eq!(decision["basis"], "action_score");
            assert_eq!(decision["denied_attempts_before"], 0);
        }
    }
}

/// Nor does a call an observing hook recorded, once the same session is enforced.
#[test]
fn a_session_that_starts_to_enforce_has_no_points_of_recorded_rules() {
    let mut h = with(Monitor, |c| c.mode = Mode::Observe);
    for n in 0..5 {
        assert_eq!(h.pre_bash(&format!("toolu_{n}"), HARNESS_DENY), None);
        // Detect-only, the record says what all rules reach.
        let decision = &h.decision_for(&format!("toolu_{n}"))["decision"];
        assert_eq!(decision["verdict"], "deny");
    }
    let mut config = h.runtime.config().clone();
    config.mode = Mode::Enforce;
    h.runtime =
        telltale_core::hooks::runtime::Runtime::new(config).with_limits(common::no_deadline());
    let out = h.pre_bash("toolu_last", HARVEST);
    assert_eq!(verdict(&out), Some("ask"));
    assert_eq!(
        h.decision_for("toolu_last")["decision"]["basis"],
        "action_score"
    );
}

/// The bundled rule the operator replaces below: a replacement keeps name and ID.
const REPLACED: [(&str, &str); 2] = [
    ("synthetic.marker", "tth.tamper.hook_settings_modify"),
    (
        "0f5d1c1e-7a0f-4f0e-9a55-0a4c0d5f1a01",
        "4300569a-fc0b-4289-bbf3-ec372a23d05e",
    ),
];

fn replacing(body: &str) -> String {
    REPLACED
        .iter()
        .fold(body.to_owned(), |body, (from, to)| body.replace(from, to))
}

const CHAIN: &str = r"title: Synthetic marker
id: 0f5d1c1e-7a0f-4f0e-9a55-0a4c0d5f1a01
name: synthetic.marker
taxonomy: telltale
status: stable
logsource:
    product: ai_agent
    category: tool_activity
detection:
    selection:
        - tool.command|re: 'synthetic-marker'
    condition: selection
level: low
telltale:
    category: synthetic_marker
    score: 10
    explanation: 'Synthetic.'
---
title: Synthetic chain
id: 0f5d1c1e-7a0f-4f0e-9a55-0a4c0d5f1a02
name: chain.synthetic
taxonomy: telltale
status: stable
correlation:
    type: telltale_chain
    categories: [approval_bypass, synthetic_marker]
    within_calls: 3
    order: any
telltale:
    score: 80
    explanation: 'Synthetic.'
    signal_type: chain
";

/// A chain with a recorded step does not count, in whichever call it completes.
#[test]
fn a_chain_that_needs_a_recorded_rule_does_not_count() {
    let dir = tempfile::tempdir().unwrap();
    let marker = "echo synthetic-marker";
    for (first, last) in [(HARNESS_DENY, marker), (marker, HARNESS_DENY)] {
        let run = |level| {
            let path = rules(&dir, CHAIN);
            let mut h = with(level, |c| c.rules.packs.local.push(path));
            h.pre_bash("toolu_1", first);
            h.post_bash("toolu_1", first, "done");
            let out = h.pre_bash("toolu_2", last);
            (verdict(&out).map(str::to_owned), h.decision_for("toolu_2"))
        };
        let (returned, record) = run(Strict);
        assert_eq!(returned.as_deref(), Some("deny"), "{last}");
        let chain = json!("chain.synthetic");
        let has = |ids: &Value| ids.as_array().unwrap().contains(&chain);
        assert!(has(&record["decision"]["rule_ids"]));

        let (returned, record) = run(Monitor);
        assert_eq!(returned, None, "{last}");
        let decision = &record["decision"];
        assert!(has(&decision["rule_ids"]));
    }
}

/// Nor does it hide a chain: one it completed, and with it used up the first step of,
/// is still open for a later call that counts.
#[test]
fn a_recorded_rule_uses_up_no_chain_for_a_later_call() {
    let dir = tempfile::tempdir().unwrap();
    let (marker, chain) = CHAIN.split_once("---\n").unwrap();
    let unrelated = marker
        .replace("5f1a01", "5f1a03")
        .replace("synthetic.marker", "synthetic.unrelated")
        .replace("synthetic-marker", "synthetic-unrelated")
        .replace("category: synthetic_marker", "category: approval_bypass");
    let chain = chain
        .replace("    within_calls: 3\n    order: any\n", "")
        .replace(
            "[approval_bypass, synthetic_marker]",
            "[synthetic_marker, approval_bypass]",
        )
        .replace("score: 80", "score: 85");
    let path = rules(&dir, &format!("{marker}---\n{unrelated}---\n{chain}"));
    let run = |level, between: &[&str]| {
        let mut h = with(level, |c| c.rules.packs.local.push(path.clone()));
        for (n, command) in ["echo synthetic-marker"].iter().chain(between).enumerate() {
            h.pre_bash(&format!("toolu_{n}"), command);
            h.post_bash(&format!("toolu_{n}"), command, "done");
        }
        let out = h.pre_bash("toolu_last", "echo synthetic-unrelated");
        (
            verdict(&out).map(str::to_owned),
            h.decision_for("toolu_last"),
        )
    };
    let (alone, _) = run(Monitor, &[]);
    assert_eq!(alone.as_deref(), Some("deny"));
    let (after, record) = run(Monitor, &[HARNESS_DENY]);
    assert_eq!(after, alone);
    // What it was decided on is what it reports.
    assert_eq!(record["decision"]["action_score"], 95);
    let ids = record["decision"]["rule_ids"].as_array().unwrap();
    assert!(ids.contains(&json!("chain.synthetic")));
}

/// The group is that of the bundled rules: a rule that replaces one of them stays in it,
/// and a tag on a rule of the operator's own puts it in none.
#[test]
fn an_operators_rule_counts_whatever_its_tags() {
    let dir = tempfile::tempdir().unwrap();
    let body = CHAIN.split("---").next().unwrap();
    let tagged = body.replace("score: 10", "score: 95\n    tags: [harness-protection]");
    let path = rules(&dir, &tagged);
    let mut h = with(Monitor, |c| c.rules.packs.local.push(path));
    let out = h.pre_bash("toolu_1", "echo synthetic-marker");
    assert_eq!(verdict(&out), Some("deny"));

    let replaced = replacing(&tagged);
    let path = rules(&dir, &replaced);
    let mut h = with(Monitor, |c| c.rules.packs.organization.push(path));
    assert_eq!(h.pre_bash("toolu_1", "echo synthetic-marker"), None);
}

/// `standard` goes by the score in effect and the configured threshold.
#[test]
fn standard_goes_by_the_score_in_effect() {
    let mut h = with(Standard, |c| c.thresholds.action_deny = 95);
    // 90 only asks now.
    assert_eq!(
        h.pre(
            "Write",
            "toolu_1",
            json!({"file_path": "/home/dev/.claude/settings.json", "content": "{}"})
        ),
        None
    );
}

#[test]
fn tamper_prevention_is_strict_and_refuses_less() {
    let mut h = with(None, |c| c.rules.tamper_prevention = true);
    assert_eq!(verdict(&h.pre_bash("toolu_1", HARNESS_ASK)), Some("ask"));

    let mut config = Config::default();
    config.rules.tamper_prevention = true;
    for level in [None, Some(Strict)] {
        config.rules.harness_protection = level;
        config.validate().unwrap();
    }
    for level in [Monitor, Standard] {
        config.rules.harness_protection = Some(level);
        let error = config.validate().unwrap_err().to_string();
        assert!(error.contains("hooks.harness_protection"), "{error}");
    }
}

/// A result that names a harness file is not put before the model as flagged for it.
#[test]
fn a_recorded_finding_of_a_result_is_not_told() {
    // No bundled harness rule reads results; the operator's replacement of one does.
    let dir = tempfile::tempdir().unwrap();
    let body = replacing(CHAIN.split("---").next().unwrap())
        .replace("tool.command", "tool.result")
        .replace("score: 10", "score: 60");
    for (level, told) in [(Strict, true), (Monitor, false)] {
        let path = rules(&dir, &body);
        let mut h = with(level, |c| c.rules.packs.organization.push(path));
        h.pre_bash("toolu_1", "echo x");
        let out = h.post_bash("toolu_1", "echo x", "synthetic-marker");
        assert_eq!(out.is_some(), told, "{level:?}: {out:?}");
        assert_eq!(h.records("result_finding").len(), 1);
    }
}
