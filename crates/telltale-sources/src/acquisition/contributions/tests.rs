use super::*;

#[test]
fn counts_preserve_multiplicity_and_facts_past_the_capacity_are_skipped() {
    let mut facts = ActivityContributions::default();
    let mut budget = ContributionBudget::default();
    facts
        .text(
            "https://same.example/x https://same.example/y /tmp/a /tmp/b",
            &mut budget,
        )
        .unwrap();
    assert_eq!(facts.network_hosts["same.example"], 2);
    assert_eq!(facts.path_classes[&PathClass::Temp], 2);
    facts.network_hosts.insert("same.example".into(), u64::MAX);
    assert_eq!(
        facts.text("https://same.example/z", &mut budget),
        Err(AcquisitionError::AccountingOverflow)
    );
    let mut facts = ActivityContributions::default();
    let mut budget = ContributionBudget::default();
    for index in 0..MAX_CONTRIBUTION_KEYS {
        facts
            .text(&format!("https://synthetic-{index}.example/"), &mut budget)
            .unwrap();
    }
    assert_eq!(budget.skipped, 0);
    // A known fact still counts; a new one is left out, and counted so.
    facts
        .text(
            "https://PRIVATE.example/ https://synthetic-0.example/",
            &mut budget,
        )
        .unwrap();
    assert_eq!(budget.skipped, 1);
    assert_eq!(facts.network_hosts.len(), MAX_CONTRIBUTION_KEYS);
    assert_eq!(facts.network_hosts["synthetic-0.example"], 2);
    assert!(!format!("{budget:?} {facts:?}").contains("PRIVATE"));
}

#[test]
fn a_word_or_name_no_fact_is_read_from_is_skipped_alone() {
    let long = "x".repeat(LOCAL_MAX_STRING_BYTES);
    let mut facts = ActivityContributions::default();
    let mut budget = ContributionBudget::default();
    facts
        .observe(
            Some("sh\u{7}ell"),
            None,
            [
                format!("/srv/{long} https://h.example/{long} {long}. {long}x").as_str(),
                "https://bad\u{1}host.example/ /tmp/a",
            ],
            &mut budget,
        )
        .unwrap();
    // The name, three long words and the host; long prose is no fact.
    assert_eq!(budget.skipped, 5);
    assert!(facts.tool_calls.is_empty() && facts.network_hosts.is_empty());
    assert_eq!(facts.path_classes[&PathClass::Temp], 1);
}
