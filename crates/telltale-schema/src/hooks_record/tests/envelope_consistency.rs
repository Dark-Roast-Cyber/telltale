use super::*;

/// `value`'s decision as detect-only records it: not returned.
fn observed_of(value: &Value) -> Value {
    let mut observed = value.clone();
    observed["decision"]["mode"] = json!("observe");
    observed["decision"]["returned"] = json!(false);
    observed["decision"]
        .as_object_mut()
        .unwrap()
        .remove("returned_verdict");
    observed
}

/// A window that decided a verdict reached its threshold on a score that
/// counts the call (10 points) and at most the 3 the session counted before.
#[test]
fn a_triggering_window_must_explain_a_session_verdict() {
    let window = |value: &mut Value, unit: &str, size: u64, score: u64, threshold: u64| {
        value["decision"]["basis"] = json!("session_score");
        value["decision"]["risk_window"] =
            json!({"unit": unit, "size": size, "score": score, "threshold": threshold});
    };
    let mut accepted = Vec::new();
    for (unit, size, score, threshold) in [
        ("seconds", 60, 13, 12),
        ("commands", 5, 10, 10),
        ("seconds", 1, 13, 13),
    ] {
        let mut value = record();
        window(&mut value, unit, size, score, threshold);
        accepted.push(value);
    }
    // Recorded but not returned (detect-only), a deny, and a covered call,
    // whose session score stays where it was.
    let observed = observed_of(&accepted[0]);
    let mut denied = accepted[0].clone();
    denied["decision"]["verdict"] = json!("deny");
    denied["decision"]
        .as_object_mut()
        .unwrap()
        .remove("returned_verdict");
    let mut covered = granted("exfil.outbound_upload");
    window(&mut covered, "commands", 5, 13, 12);
    accepted.extend([observed, denied, covered]);
    for value in &accepted {
        HooksRecordV1::from_json(&bytes(value)).unwrap_or_else(|error| panic!("{error}: {value}"));
    }

    let base = &accepted[0];
    let mut rejected = Vec::new();
    for (field, invalid, code) in [
        ("size", json!(0), "schema_mismatch"),
        ("threshold", json!(0), "schema_mismatch"),
        ("unit", json!("minutes"), "schema_mismatch"),
        // Short of its threshold.
        ("threshold", json!(14), "inconsistent_verdict"),
        // More than the session's 3 points before the call and its own 10.
        ("score", json!(14), "inconsistent_verdict"),
    ] {
        let mut value = base.clone();
        value["decision"]["risk_window"][field] = invalid;
        rejected.push((value, code));
    }
    // Fewer points than the call's own 10, though at its threshold.
    let mut short = base.clone();
    short["decision"]["risk_window"]["score"] = json!(9);
    short["decision"]["risk_window"]["threshold"] = json!(9);
    rejected.push((short, "inconsistent_verdict"));
    // Another basis, or an allow, which is never returned.
    let mut other = base.clone();
    other["decision"]["basis"] = json!("action_score");
    rejected.push((other, "inconsistent_verdict"));
    let mut allowed = observed_of(base);
    allowed["decision"]["verdict"] = json!("allow");
    rejected.push((allowed, "inconsistent_verdict"));
    let mut null = base.clone();
    null["decision"]["risk_window"] = Value::Null;
    rejected.push((null, "schema_mismatch"));
    // A call no rule scored has nothing for a window to decide on, even
    // when the session's score alone would explain the window's.
    let mut unscored = base.clone();
    unscored["telltale"] = json!([]);
    unscored["decision"]["action_score"] = json!(0);
    unscored["decision"]["session_score_before"] = json!(13);
    unscored["decision"]["rule_ids"] = json!([]);
    unscored["decision"]["categories"] = json!([]);
    rejected.push((unscored, "inconsistent_verdict"));
    for (value, code) in rejected {
        let Err(error) = HooksRecordV1::from_json(&bytes(&value)) else {
            panic!("accepted: {}", value["decision"]);
        };
        assert_eq!(error.code(), code, "{}", value["decision"]);
    }
}

#[test]
fn rejects_inconsistent_envelope_and_invalid_actions() {
    let base = record();
    for (field, value, code, category) in [
        ("/kind", json!("lifecycle"), "inconsistent_kind", Semantic),
        (
            "/telltale/0/record/promotion_score",
            json!(11),
            "invalid_action_record",
            Semantic,
        ),
        (
            "/telltale/0/delivery_key",
            json!(MARKER),
            "delivery_key_mismatch",
            Identity,
        ),
        (
            "/telltale/0/record/source_id",
            json!("claude.projects"),
            "action_source_mismatch",
            Identity,
        ),
        (
            "/telltale/0/destinations/local_only",
            json!(true),
            "invalid_destinations",
            Semantic,
        ),
        (
            "/telltale/0/destinations/destinations/0",
            json!("example.invalid/akiaiosfodnn7example"),
            "invalid_destinations",
            Semantic,
        ),
        (
            "/evaluation/scans/pieces_scanned",
            json!(1),
            "inconsistent_evaluation",
            Semantic,
        ),
        (
            "/decision/session_score_after",
            json!(14),
            "score_mismatch",
            Semantic,
        ),
        (
            "/decision/session_score_after",
            json!(3),
            "score_mismatch",
            Semantic,
        ),
        (
            "/decision/returned",
            json!(false),
            "inconsistent_verdict",
            Semantic,
        ),
        (
            "/decision/rule_ids",
            json!(["synthetic.other"]),
            "finding_summary_mismatch",
            Semantic,
        ),
    ] {
        let mut changed = base.clone();
        *changed.pointer_mut(field).unwrap() = value;
        check_rejection(&bytes(&changed), code, category);
    }

    let mut grant = base.clone();
    grant["decision"]["returned"] = json!(false);
    grant["decision"]
        .as_object_mut()
        .unwrap()
        .remove("returned_verdict");
    grant["decision"]["session_score_after"] = json!(3);
    grant["decision"]["grant"] = json!({"scope": "session", "granted_by": MARKER});
    check_rejection(&bytes(&grant), "inconsistent_grant", Semantic);

    let mut typed = HooksRecordV1::from_json(&bytes(&base)).unwrap();
    typed.decision.as_mut().unwrap().session_score_after = 14;
    assert_eq!(typed.validate().unwrap_err().code(), "score_mismatch");
}

#[test]
fn a_grant_never_covers_a_host_self_protection_rule() {
    HooksRecordV1::from_json(&bytes(&granted("exfil.outbound_upload"))).unwrap();
    // The same record is consistent in every other respect, so the rule ID
    // alone decides.
    let mut ungranted = granted("tth.tamper.synthetic");
    let decision = ungranted["decision"].as_object_mut().unwrap();
    decision.remove("grant");
    decision.insert("returned".into(), json!(true));
    decision.insert("returned_verdict".into(), json!("deny"));
    decision.insert("session_score_after".into(), json!(13));
    HooksRecordV1::from_json(&bytes(&ungranted)).unwrap();
    check_rejection(
        &bytes(&granted("tth.tamper.synthetic")),
        "inconsistent_grant",
        Semantic,
    );
}

#[test]
fn outcome_accounting_uses_the_returned_verdict() {
    let base = record();
    let mut outcome = with_kind(
        &base,
        "outcome",
        "outcome",
        json!({
            "result": "not_executed", "established_by": "PreToolUse", "decision_record_id": base["record_id"],
            "prior_verdict": "ask", "prior_returned": true, "prior_returned_verdict": "deny",
            "enforcement": "honored", "duration_ms": null, "supersedes": null
        }),
    );
    outcome["action"] = base["action"].clone();
    outcome["action"]["input_sha256"] = Value::Null;
    HooksRecordV1::from_json(&bytes(&outcome)).unwrap();
    outcome["outcome"]["enforcement"] = json!("declined");
    check_rejection(&bytes(&outcome), "inconsistent_outcome", Semantic);
}

#[test]
fn non_upload_action_cannot_carry_destinations() {
    let mut changed = record();
    let action = &mut changed["telltale"][0]["record"];
    action["rule_ids"][0] = json!("synthetic.other");
    action["contributions"][0]["id"] = json!("synthetic.other");
    action["canonical_findings"][0]["detector_id"] = json!("synthetic.other");
    changed["decision"]["rule_ids"][0] = json!("synthetic.other");
    check_rejection(&bytes(&changed), "invalid_destinations", Semantic);
}

#[test]
fn local_only_requires_complete_and_no_listed_destination() {
    let mut local = record();
    local["telltale"][0]["destinations"] = json!({
        "destinations": [], "complete": true, "local_only": true
    });
    HooksRecordV1::from_json(&bytes(&local)).unwrap();

    let mut incomplete = local.clone();
    incomplete["telltale"][0]["destinations"]["complete"] = json!(false);
    check_rejection(&bytes(&incomplete), "invalid_destinations", Semantic);
    local["telltale"][0]["destinations"]["destinations"] = json!(["example.invalid"]);
    check_rejection(&bytes(&local), "invalid_destinations", Semantic);
    // The same code applies even when the wire validator also rejects the entry.
    local["telltale"][0]["destinations"]["unexpected"] = json!(true);
    check_rejection(&bytes(&local), "invalid_destinations", Semantic);
}

#[test]
fn lifecycle_rejects_unknown_content_and_enforces_grant_scope() {
    let mut lifecycle = with_kind(
        &record(),
        "lifecycle",
        "lifecycle",
        json!({
            "event": "grant", "scope": "session", "tool": "Bash", "rule_ids": ["exfil.outbound_upload"],
            "offer_record_id": format!("tth:{}", "a".repeat(32))
        }),
    );
    HooksRecordV1::from_json(&bytes(&lifecycle)).unwrap();
    lifecycle["lifecycle"]["scope"] = json!("project");
    check_rejection(&bytes(&lifecycle), "inconsistent_lifecycle", Semantic);
    lifecycle["lifecycle"]["raw_payload"] = json!(MARKER);
    check_rejection(&bytes(&lifecycle), "schema_mismatch", Structure);
}

/// Rules that were only recorded: a part of the matched ones, under enforcement, with
/// the score the verdict was reached on. A grant covers the rest.
#[test]
fn recorded_only_rules_are_part_of_an_enforced_decision() {
    let with = |mut value: Value, rule_ids: Value, counted_score: u64| {
        value["decision"]["harness_protection"] = json!({
            "level": "monitor", "verdict": "deny",
            "counted_score": counted_score, "rule_ids": rule_ids,
        });
        value
    };
    let host = "tth.tamper.synthetic";
    let mut unscored = with(granted(host), json!([host]), 0);
    let decision = unscored["decision"].as_object_mut().unwrap();
    decision.remove("grant");
    decision.insert("verdict".into(), json!("allow"));
    decision.insert("basis".into(), json!("below_threshold"));
    decision.insert("session_score_after".into(), json!(13));
    HooksRecordV1::from_json(&bytes(&unscored)).unwrap();

    let mut empty = unscored.clone();
    empty["decision"]["harness_protection"]["rule_ids"] = json!([]);
    let mut null = unscored.clone();
    null["decision"]["harness_protection"] = Value::Null;
    for value in [empty, null] {
        check_rejection(&bytes(&value), "schema_mismatch", Structure);
    }
    let mut more = unscored.clone();
    more["decision"]["harness_protection"]["counted_score"] = json!(11);
    let mut unmatched = unscored.clone();
    unmatched["decision"]["harness_protection"]["rule_ids"] = json!(["tth.tamper.other"]);
    for value in [more, unmatched, observed_of(&unscored)] {
        check_rejection(&bytes(&value), "inconsistent_verdict", Semantic);
    }
    // All of a covered call's rules were only recorded: there is nothing to cover.
    let covered = with(
        granted("exfil.outbound_upload"),
        json!(["exfil.outbound_upload"]),
        0,
    );
    check_rejection(&bytes(&covered), "inconsistent_grant", Semantic);
}
