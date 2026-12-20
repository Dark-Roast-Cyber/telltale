use super::*;

#[test]
fn regex_cache_matches_a_fresh_compile_and_keeps_no_failure() {
    let pattern = r"(?i:shared-regex-test\s+(\d+))";
    let mut cache = super::super::RegexCache::default();
    let (first, again) = (
        cache.compile(pattern).unwrap(),
        cache.compile(pattern).unwrap(),
    );
    assert_eq!(cache.len(), 1);
    let fresh = regex::Regex::new(pattern).unwrap();
    for text in ["Shared-Regex-Test 42", "shared-regex-test", ""] {
        let expected = fresh.find(text).map(|found| found.range());
        assert_eq!(first.find(text).map(|found| found.range()), expected);
        assert_eq!(again.find(text).map(|found| found.range()), expected);
    }
    // An invalid pattern fails every time, with the compiler's own error.
    let invalid = String::from("(unclosed");
    let expected = regex::Regex::new(&invalid).unwrap_err().to_string();
    for _ in 0..2 {
        assert_eq!(cache.compile(&invalid).unwrap_err().to_string(), expected);
    }
    assert_eq!(cache.len(), 1);
}

#[test]
fn regex_caches_are_independent_values() {
    let mut first = super::super::RegexCache::default();
    first.compile("independent-cache-a").unwrap();
    let second = super::super::RegexCache::default();
    assert!(second.is_empty());
    // A rule set seeds its export's cache with the patterns it compiled.
    let rules = super::super::load_default_rule_set().unwrap();
    let export = rules.compatibility_export();
    let seeded = export.regex_cache();
    assert!(!seeded.is_empty());
    let rule = &export.rules()[0];
    let mut plan_cache = seeded.clone();
    rule.compile_content_matcher(&mut plan_cache).unwrap();
    assert_eq!(
        plan_cache.len(),
        seeded.len(),
        "a plan reuses the load's patterns"
    );
}

#[test]
fn rule_v1_documents_fail_with_a_pointer_to_rule_v2() {
    let v1 = "version: 1\ndescription: synthetic\ndefaults: {case_insensitive: false, enabled: true}\nrules: []\nmodifiers: []\n";
    let expected = format!(
        "rule document 1: {}",
        super::super::rule_v2::RULE_V1_UNSUPPORTED
    );
    assert!(expected.contains("docs/rule-format.md"));
    assert!(expected.contains("docs/migrations/0.8.0.md"));
    for version in [0, 1, 2] {
        let raw = v1.replacen("version: 1", &format!("version: {version}"), 1);
        for raw in [raw.clone(), raw.replace('\n', "\r\n")] {
            assert_eq!(
                load_rule_set_from_documents(&[&raw], None)
                    .unwrap_err()
                    .to_string(),
                expected
            );
            assert_eq!(LoadedRules::parse(&raw).unwrap_err().to_string(), expected);
        }
    }
    // A Rule v1 document after a Rule v2 one is named by its position.
    let v2 = rule(
        "synthetic.v2",
        "execution",
        "selection:\n    - tool.command|re: a\ncondition: selection",
        "",
    );
    assert_eq!(
        compile_error(&[v2, v1.to_owned()]),
        format!(
            "rule document 2: {}",
            super::super::rule_v2::RULE_V1_UNSUPPORTED
        )
    );
}

#[test]
fn rule_yaml_preserves_aliases_and_rejects_ambiguous_documents() {
    let document = rule(
        "synthetic.yaml",
        "execution",
        "selection:\n    - tool.command|re: &pattern '^needle$'\ncondition: selection",
        "",
    )
    .replace(
        "explanation: Synthetic explanation.",
        "explanation: *pattern",
    );
    let compiled = load_rule_set_from_documents(&[&document], None)
        .expect("offline rules support YAML anchors and aliases");
    let export = compiled.compatibility_export();
    assert_eq!(export.rules()[0].explanation, "^needle$");
    let matcher = export.rules()[0]
        .compile_content_matcher(&mut Default::default())
        .unwrap();
    assert_eq!(
        matcher.matching_fields(&[("command", "needle"), ("command", "not needle")]),
        [("command", "needle")]
    );
    assert!(matcher.matching_fields(&[("command", "NEEDLE")]).is_empty());

    for (case, invalid) in [
        document.replacen("level: high", "level: high\nlevel: low", 1),
        document.replacen("level: high", "level: high\nunknown_field: true", 1),
        format!("{document}---\n{document}"),
        document.replace("explanation: *pattern", "explanation: *missing"),
        document.replace("level: high", "level: [high"),
    ]
    .into_iter()
    .enumerate()
    {
        assert!(
            load_rule_set_from_documents(&[&invalid], None).is_err(),
            "invalid YAML case {case} was accepted"
        );
    }
}

#[test]
fn supports_sigma_selection_rules() {
    let rule_set = compile(&[rule(
        "custom.agent_behavior",
        "custom",
        "selection_arguments:\n    tool.arguments|re|i: 'evil-action'\ncondition: selection_arguments",
        "",
    )]);

    let result = rule_set
        .evaluate(&[("arguments", "run evil-action now")])
        .expect("evaluate")
        .expect("match");

    assert_eq!(result.rule_ids, vec!["custom.agent_behavior"]);
    assert_eq!(result.categories, vec!["custom"]);
}
