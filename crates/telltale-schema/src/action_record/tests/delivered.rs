//! What a host stored for an action against what a later record says of it.
use super::*;

type Known = std::collections::BTreeMap<String, String>;

/// Checks one record as a host does, and stores what the check gives.
fn hand_over(known: &mut Known, record: &ActionRecordV1) -> DeliveryNews {
    let lookup = |key: &str| Ok::<_, ()>(known.get(key).cloned());
    let check = record.check_delivered(lookup).unwrap();
    known.extend(
        check
            .entries()
            .map(|(key, value)| (key.into(), value.into())),
    );
    check.news().clone()
}

fn saying(rule_ids: &[&str], severity: &str) -> ActionRecordV1 {
    let mut record = record();
    record.rule_ids = rule_ids.iter().map(|id| (*id).to_owned()).collect();
    record.severity = severity.into();
    record
}

fn more(rule_ids: &[&str], severity_raised: bool) -> DeliveryNews {
    let rule_ids = rule_ids.iter().map(|id| (*id).to_owned()).collect();
    DeliveryNews::More {
        rule_ids,
        severity_raised,
    }
}

#[test]
fn an_action_is_news_when_it_says_more_than_all_before_it() {
    let mut known = Known::new();
    for (record, expected) in [
        (saying(&["exfil.upload"], "medium"), DeliveryNews::New),
        (saying(&["exfil.upload"], "medium"), DeliveryNews::Known),
        (
            saying(&["chain.found", "exfil.upload"], "high"),
            more(&["chain.found"], true),
        ),
        // Less than before is no news, and is not forgotten either.
        (saying(&["exfil.upload"], "medium"), DeliveryNews::Known),
        (saying(&["file.read"], "low"), more(&["file.read"], false)),
        // All of it came before, in parts.
        (
            saying(&["chain.found", "file.read", "exfil.upload"], "high"),
            DeliveryNews::Known,
        ),
        (saying(&["exfil.upload"], "critical"), more(&[], true)),
    ] {
        assert_eq!(
            hand_over(&mut known, &record),
            expected,
            "{:?}",
            record.rule_ids
        );
    }
}

#[test]
fn a_known_action_is_compared_under_every_alias() {
    let mut known = Known::new();
    let mut withdrawn = saying(&["exfil.upload"], "medium");
    withdrawn.replay_identity = None;
    assert_eq!(hand_over(&mut known, &withdrawn), DeliveryNews::New);
    assert_eq!(
        hand_over(&mut known, &saying(&["exfil.upload"], "medium")),
        DeliveryNews::Known
    );
    // The identity's alias now holds it too, for a copy in another source.
    let mut copy = saying(&["chain.found", "exfil.upload"], "medium");
    copy.source_path_hash = digest("", '7');
    assert_eq!(hand_over(&mut known, &copy), more(&["chain.found"], false));
    assert_eq!(
        hand_over(
            &mut known,
            &saying(&["chain.found", "exfil.upload"], "medium")
        ),
        DeliveryNews::Known
    );
    // Other rules are another action.
    let mut other = saying(&["exfil.upload"], "medium");
    other.semantic_identity = digest("semantic:v1:sha256:", 'c');
    assert_eq!(hand_over(&mut known, &other), DeliveryNews::New);
}

/// A host that kept keys alone, a damaged value and a later version: said to be so
/// once, never as an error and never as known.
#[test]
fn a_key_without_a_readable_value_never_hides_an_action() {
    let record = saying(&["exfil.upload"], "medium");
    let long = format!(
        r#"{{"version":1,"severity":"low","rule_ids":["{}"]}}"#,
        "x".repeat(2_000_000)
    );
    let later = r#"{"version":2,"severity":"critical","rule_ids":["exfil.upload"]}"#;
    // Each could hide the record if it counted: by its severity, by its rules or by
    // saying that there were more rules.
    let damaged = [
        r#"{"version":1,"severity":"severe","rule_ids":["exfil.upload"]}"#,
        r#"{"version":1,"severity":null,"rule_ids":["exfil.upload"]}"#,
        r#"{"version":1,"rule_ids":["exfil.upload"]}"#,
        r#"{"version":1,"severity":"critical","rule_ids":[]}"#,
        r#"{"version":1,"severity":"critical","rule_ids":["exfil.upload",""]}"#,
        r#"{"version":1,"severity":"critical","rule_ids":["exfil.upload","exfil.upload"]}"#,
        r#"{"version":1,"severity":"critical","rule_ids":["file.read","exfil.upload"]}"#,
        r#"{"version":1,"severity":"critical","rule_ids":["file.read"],"more_rules":true}"#,
        r#"{"version":1,"severity":"critical","rule_ids":["exfil.upload"],"other":1}"#,
    ];
    for stored in ["", "{", later, &long].into_iter().chain(damaged) {
        let mut known = Known::new();
        let mut withdrawn = record.clone();
        withdrawn.replay_identity = None;
        known.insert(withdrawn.delivery_key(), stored.to_owned());
        assert_eq!(hand_over(&mut known, &record), DeliveryNews::ContentUnknown);
        assert_eq!(hand_over(&mut known, &record), DeliveryNews::Known);
        // One value that can be read says what is known.
        known.insert(record.delivery_key(), stored.to_owned());
        assert_eq!(hand_over(&mut known, &record), DeliveryNews::Known);
    }
    assert_eq!(record.check_delivered(|_| Err("store")), Err("store"));
}

#[test]
fn only_what_changes_is_to_be_written() {
    let mut known = Known::new();
    let written = |known: &Known, record: &ActionRecordV1| {
        let lookup = |key: &str| Ok::<_, ()>(known.get(key).cloned());
        record.check_delivered(lookup).unwrap().entries().count()
    };
    let record = saying(&["exfil.upload"], "medium");
    assert_eq!(written(&known, &record), 2);
    hand_over(&mut known, &record);
    assert_eq!(written(&known, &record), 0);
    // A known action in another source has one key more.
    let mut copy = record.clone();
    copy.source_path_hash = digest("", '7');
    assert_eq!(written(&known, &copy), 1);
    assert_eq!(hand_over(&mut known, &copy), DeliveryNews::Known);
    assert_eq!(written(&known, &copy), 0);
    assert_eq!(
        written(&known, &saying(&["chain.found", "exfil.upload"], "medium")),
        2
    );
}

/// Copies of one call share what was said of it. A chain that only one of them
/// completes is news once, also where the call has no replay identity any more.
#[test]
fn what_a_copy_said_hides_no_chain_of_another_call() {
    let mut known = Known::new();
    let first = saying(&["chain.a", "exfil.upload"], "high");
    assert_eq!(hand_over(&mut known, &first), DeliveryNews::New);
    let mut fork = saying(&["exfil.upload"], "medium");
    fork.source_path_hash = digest("", '7');
    assert_eq!(hand_over(&mut known, &fork), DeliveryNews::Known);
    fork.rule_ids.push("chain.b".into());
    assert_eq!(hand_over(&mut known, &fork), more(&["chain.b"], false));
    // Without the identity the key holds what was found, so the values that the fork's
    // own key took over from the other file do not answer for a new chain.
    fork.replay_identity = None;
    fork.rule_ids.push("chain.a".into());
    fork.canonical_findings[0].finding_id = digest("fnd:v2:sha256:", '9');
    assert_eq!(hand_over(&mut known, &fork), DeliveryNews::New);
    // Calls without a replay identity share nothing between sources.
    let mut alone = first;
    alone.replay_identity = None;
    alone.source_path_hash = digest("", '6');
    assert_eq!(hand_over(&mut known, &alone), DeliveryNews::New);
}

/// Records of `count` rules with IDs of the greatest length.
fn with_rules(from: usize, count: usize) -> ActionRecordV1 {
    let mut record = saying(&[], "low");
    let rules = (from..from + count).map(|n| format!("rule.{}{n:0>5}", "a_".repeat(43)));
    record.rule_ids = rules.collect();
    record
}

/// A build holds at most 4,096 definitions, so no action has more under one key.
#[test]
fn a_chain_is_news_after_every_other_rule_of_a_build() {
    let mut known = Known::new();
    assert_eq!(
        hand_over(&mut known, &with_rules(0, 256)),
        DeliveryNews::New
    );
    for from in (256..4_095).step_by(256) {
        let next = with_rules(from, 256.min(4_095 - from));
        let news = hand_over(&mut known, &next);
        assert!(matches!(news, DeliveryNews::More { rule_ids, .. } if rule_ids == next.rule_ids));
    }
    let mut chain = with_rules(0, 255);
    chain.rule_ids.push("chain.found".into());
    assert_eq!(hand_over(&mut known, &chain), more(&["chain.found"], false));
    assert_eq!(hand_over(&mut known, &chain), DeliveryNews::Known);
}

#[test]
fn a_stored_value_is_bounded_and_keeps_what_the_record_says() {
    let of = |from| with_rules(from, 4_096);
    for (first, second) in [(of(0), of(200)), (of(200), of(0))] {
        let mut known = Known::new();
        assert_eq!(hand_over(&mut known, &first), DeliveryNews::New);
        let news = hand_over(&mut known, &second);
        assert!(matches!(news, DeliveryNews::More { rule_ids, .. } if rule_ids.len() == 200));
        // Not every rule has room any more. It is quiet then, whichever comes.
        for record in [&first, &second, &first, &second] {
            assert_eq!(hand_over(&mut known, record), DeliveryNews::Known);
        }
        let mut raised = first.clone();
        raised.severity = "high".into();
        assert_eq!(hand_over(&mut known, &raised), more(&[], true));
        assert!(known.values().all(|value| value.len() < 512 * 1024));
    }
}
