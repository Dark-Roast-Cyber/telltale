use super::super::Unevaluated;
use super::*;
use telltale_sources::acquisition::QuarantinedUnit;

#[test]
fn fingerprints_stream_valid_bytes_and_do_not_read_oversized_sources() {
    use sha2::{Digest, Sha256};
    let dir = tempfile::tempdir().unwrap();
    let source = telltale_schema::source::Source {
        client: telltale_schema::clients::ClientId::Copilot,
        kind: telltale_schema::clients::SourceKind::Jsonl,
        source_id: "copilot.session_events".into(),
        path: dir.path().join("events.jsonl"),
    };
    let bytes = vec![b'x'; 8193];
    std::fs::write(&source.path, &bytes).unwrap();
    let mut expected = Sha256::new();
    expected.update(source.path.to_string_lossy().as_bytes());
    let path_hash = hex::encode(expected.clone().finalize());
    expected.update(&bytes);
    let valid_hash = hex::encode(expected.finalize());
    assert_eq!(super::super::source_fingerprint(&source), valid_hash);
    std::fs::File::create(&source.path)
        .unwrap()
        .set_len(128 * 1024 * 1024 + 1)
        .unwrap();
    let mut scan = ScanSourceFingerprints::default();
    assert_eq!(scan.get(&source), path_hash);
    // An oversized file must not cache the path-only fallback.
    std::fs::write(&source.path, bytes).unwrap();
    assert_eq!(scan.get(&source), valid_hash);

    #[cfg(unix)]
    {
        let target = dir.path().join("target.log");
        std::fs::rename(&source.path, &target).unwrap();
        std::os::unix::fs::symlink(&target, &source.path).unwrap();
        let mut next_scan = ScanSourceFingerprints::default();
        assert_eq!(next_scan.get(&source), path_hash);
        std::fs::remove_file(&source.path).unwrap();
        std::fs::rename(target, &source.path).unwrap();
        assert_eq!(next_scan.get(&source), valid_hash);
    }
}

/// A session over 128 MiB is evaluated, so a change to it is a change of its
/// fingerprint.
#[test]
fn a_large_session_is_fingerprinted_by_its_content() {
    use std::io::{Seek, SeekFrom, Write};
    let dir = tempfile::tempdir().unwrap();
    let source = telltale_schema::source::Source {
        client: telltale_schema::clients::ClientId::Claude,
        kind: telltale_schema::clients::SourceKind::Jsonl,
        source_id: "claude.projects".into(),
        path: dir.path().join("session.jsonl"),
    };
    let mut file = std::fs::File::create(&source.path).unwrap();
    file.set_len(128 * 1024 * 1024 + 1).unwrap();
    let before = super::super::source_fingerprint(&source);
    file.seek(SeekFrom::End(-1)).unwrap();
    file.write_all(b"x").unwrap();
    assert_ne!(super::super::source_fingerprint(&source), before);
}

#[test]
fn scan_fingerprints_reuse_only_a_complete_sample_within_one_scan() {
    use sha2::{Digest, Sha256};
    use std::io::Write;
    let dir = tempfile::tempdir().unwrap();
    let source = Source {
        client: ClientId::Codex,
        kind: SourceKind::Jsonl,
        source_id: "codex.sessions".into(),
        path: dir.path().join("synthetic.jsonl"),
    };
    let digest = |bytes: &[u8]| {
        let mut hasher = Sha256::new();
        hasher.update(source.path.to_string_lossy().as_bytes());
        hasher.update(bytes);
        hex::encode(hasher.finalize())
    };
    let path_only = digest(b"");

    // A failed sample falls back to the path and is retried on the next use.
    let mut scan = ScanSourceFingerprints::default();
    assert_eq!(scan.get(&source), path_only);
    std::fs::write(&source.path, b"first\n").unwrap();
    assert_eq!(scan.get(&source), digest(b"first\n"));

    // The scan keeps its first complete sample through append and replacement.
    std::fs::OpenOptions::new()
        .append(true)
        .open(&source.path)
        .unwrap()
        .write_all(b"second\n")
        .unwrap();
    assert_eq!(scan.get(&source), digest(b"first\n"));
    let replacement = dir.path().join("replacement.jsonl");
    std::fs::write(&replacement, b"replaced\n").unwrap();
    std::fs::rename(&replacement, &source.path).unwrap();
    assert_eq!(scan.get(&source), digest(b"first\n"));

    // An independent scan samples afresh; identity includes path and kind.
    assert_eq!(
        ScanSourceFingerprints::default().get(&source),
        digest(b"replaced\n")
    );
    let archived = Source {
        kind: SourceKind::ArchivedJsonl,
        ..source.clone()
    };
    assert_eq!(scan.get(&archived), digest(b"replaced\n"));
    let other = Source {
        path: dir.path().join("other.jsonl"),
        ..source.clone()
    };
    std::fs::write(&other.path, b"first\n").unwrap();
    assert_ne!(scan.get(&other), digest(b"first\n"));

    // Path equality ignores `.`; the digest hashes the exact spelling.
    let alias = Source {
        path: dir.path().join(".").join("synthetic.jsonl"),
        ..source.clone()
    };
    assert_eq!(alias.path, source.path);
    let mut aliased = ScanSourceFingerprints::default();
    assert_eq!(aliased.get(&source), source_fingerprint(&source));
    assert_eq!(aliased.get(&alias), source_fingerprint(&alias));
    assert_ne!(aliased.get(&alias), aliased.get(&source));

    // SQLite metadata fingerprints are never reused.
    let sqlite = Source {
        client: ClientId::OpenCode,
        kind: SourceKind::Sqlite,
        source_id: "opencode.db".into(),
        path: dir.path().join("synthetic.db"),
    };
    std::fs::write(&sqlite.path, b"one").unwrap();
    let sampled = scan.get(&sqlite);
    std::fs::write(&sqlite.path, b"longer").unwrap();
    assert_ne!(scan.get(&sqlite), sampled);
    assert_eq!(scan.get(&sqlite), source_fingerprint(&sqlite));
}

#[test]
fn emission_fingerprints_preserve_classification_changes_and_migrate_exact_legacy_events() {
    let source = Source {
        client: ClientId::Codex,
        kind: SourceKind::Jsonl,
        source_id: "codex.sessions".into(),
        path: "synthetic-fingerprint.jsonl".into(),
    };
    let mut event = detection_event(DetectionEventInput {
        risk_thresholds: Default::default(),
        client: ClientId::Codex,
        agent: None,
        model: None,
        provider: None,
        session_id: "synthetic-fingerprint".into(),
        source_path_hash: "synthetic-path".into(),
        tool_name: Some("shell".into()),
        rule_ids: vec!["synthetic.medium".into()],
        categories: vec!["execution".into()],
        detection_classes: vec!["security_detection".into()],
        signal_types: vec!["atomic".into()],
        analytic_intents: vec!["alert".into()],
        atlas_tags: Vec::new(),
        tags: Vec::new(),
        evidence: vec![Evidence {
            field: "command".into(),
            redacted_value: "synthetic-one".into(),
            hash: None,
            rule_id: Some("synthetic.medium".into()),
        }],
        risk_contributions: Vec::new(),
        event_time: None,
    })
    .unwrap();
    for kind in ["detection", "session_risk_summary"] {
        event.event_type = kind.into();
        if kind == "session_risk_summary" {
            // Persisted before posture hashing was shared. The summary omits "shell".
            assert_eq!(
                super::super::session_risk_summary_fingerprint(&event, "source"),
                "2f30044f1d7a5842ecba181c06a275667d696b916774b76702f2c3676665cf8d"
            );
        }
        let mut state = ScanState::default();
        state
            .seen_detection_fingerprints
            .insert(detection_fingerprint(&event, &source_fingerprint(&source)));
        let mut historical_evidence = event.clone();
        historical_evidence.evidence[0].redacted_value = "synthetic-previously-seen".into();
        state
            .seen_detection_fingerprints
            .insert(detection_fingerprint(
                &historical_evidence,
                &source_fingerprint(&source),
            ));
        assert!(
            !state.should_emit(source_fingerprint(&source), &event, &BTreeSet::new()),
            "{kind}: legacy replay"
        );
        // Reloaded state has learned the new key, not just a transient suppression.
        let mut state =
            ScanState::validate_native_bytes(&state.canonical_bytes().unwrap()).unwrap();
        assert!(!state.should_emit(source_fingerprint(&source), &event, &BTreeSet::new()));
        let mut still_unchanged =
            ScanState::validate_native_bytes(&state.canonical_bytes().unwrap()).unwrap();
        assert!(!still_unchanged.should_emit(
            source_fingerprint(&source),
            &historical_evidence,
            &BTreeSet::new()
        ));
        for field in [
            "detection_classes",
            "signal_types",
            "analytic_intents",
            "atlas_tags",
        ] {
            let mut changed = event.clone();
            changed.evidence = historical_evidence.evidence.clone();
            match field {
                "detection_classes" => changed.detection_classes.push("policy_violation".into()),
                "signal_types" => changed.signal_types.push("correlation".into()),
                "analytic_intents" => changed.analytic_intents.push("audit".into()),
                _ => changed.atlas_tags.push("atlas:AML.T0000".into()),
            }
            assert!(
                state.should_emit(source_fingerprint(&source), &changed, &BTreeSet::new()),
                "{kind}: {field}"
            );
            assert!(!state.should_emit(source_fingerprint(&source), &changed, &BTreeSet::new()));
        }
        let mut changed = event.clone();
        changed.evidence[0].redacted_value = "synthetic-two".into();
        changed.timestamp = "2026-05-02T00:00:00Z".into();
        assert_eq!(
            state.should_emit(source_fingerprint(&source), &changed, &BTreeSet::new()),
            kind == "detection"
        );
    }
}

#[test]
fn suppresses_duplicate_detections_for_same_source_content() {
    let source = Source {
        client: ClientId::Codex,
        kind: SourceKind::Jsonl,
        source_id: "source".to_string(),
        path: Path::new(
            "tests/fixtures/session_stores/codex/sessions/2026/04/uc001-positive.jsonl",
        )
        .to_path_buf(),
    };
    let event = detection_event(DetectionEventInput {
        risk_thresholds: Default::default(),
        client: ClientId::Codex,
        agent: None,
        model: None,
        provider: None,
        session_id: "session".to_string(),
        source_path_hash: "hash".to_string(),
        tool_name: Some("repo_status".to_string()),
        rule_ids: vec!["rule.test".to_string()],
        categories: vec!["category".to_string()],
        detection_classes: vec!["security_detection".to_string()],
        signal_types: vec!["atomic".to_string()],
        analytic_intents: vec!["alert".to_string()],
        atlas_tags: Vec::new(),
        tags: vec!["tag".to_string()],
        evidence: vec![Evidence {
            field: "field".to_string(),
            redacted_value: "value".to_string(),
            hash: Some("abc".to_string()),
            rule_id: None,
        }],
        risk_contributions: Vec::new(),
        event_time: Some("2026-05-01T00:00:00.000Z".to_string()),
    })
    .expect("build detection event");

    let mut state = ScanState::default();
    let no_medium_rules = BTreeSet::new();
    assert!(state.should_emit(source_fingerprint(&source), &event, &no_medium_rules));
    assert!(!state.should_emit(source_fingerprint(&source), &event, &no_medium_rules));
    assert_eq!(state.seen_source_fingerprints.len(), 1);
    assert_eq!(state.seen_detection_fingerprints.len(), 1);
    assert_eq!(
        detection_fingerprint(&event, &source_fingerprint(&source)),
        detection_fingerprint(&event, &source_fingerprint(&source))
    );
    let mut wide_score = event.clone();
    wide_score.risk_score = u64::from(u32::MAX) + 1;
    assert_ne!(
        detection_fingerprint(&event, &source_fingerprint(&source)),
        detection_fingerprint(&wide_score, &source_fingerprint(&source))
    );
}

#[test]
fn stable_event_source_hash_dedup_ignores_container_fingerprint_churn() {
    let event = detection_event(DetectionEventInput {
        risk_thresholds: Default::default(),
        client: ClientId::OpenCode,
        agent: Some("build".to_string()),
        model: Some("gpt-5.4".to_string()),
        provider: Some("github-copilot".to_string()),
        session_id: "ses_stable".to_string(),
        source_path_hash: "stable-source-hash".to_string(),
        tool_name: None,
        rule_ids: vec!["rule.test".to_string()],
        categories: vec!["category".to_string()],
        detection_classes: vec!["security_detection".to_string()],
        signal_types: vec!["atomic".to_string()],
        analytic_intents: vec!["alert".to_string()],
        atlas_tags: Vec::new(),
        tags: vec!["activity".to_string(), "session".to_string()],
        evidence: vec![Evidence {
            field: "record_counts".to_string(),
            redacted_value: r#"{"assistant_message":2,"user_message":1}"#.to_string(),
            hash: Some("abc".to_string()),
            rule_id: None,
        }],
        risk_contributions: Vec::new(),
        event_time: Some("2026-05-01T00:00:00.000Z".to_string()),
    })
    .expect("build detection event");

    assert_eq!(
        detection_fingerprint(&event, "container-fingerprint-a"),
        detection_fingerprint(&event, "container-fingerprint-b")
    );
}

/// An event trimmed to its size limit does not show a changed match it hides,
/// so the change is still new once the detection is identified by every match.
#[test]
fn a_match_hidden_by_the_event_size_is_not_recorded_as_shown() {
    let source = Source {
        client: ClientId::Codex,
        kind: SourceKind::Jsonl,
        source_id: "codex.sessions".into(),
        path: "synthetic.jsonl".into(),
    };
    let rule = "synthetic.high";
    let item = |field: &str, value: &str| Evidence {
        field: field.into(),
        redacted_value: value.into(),
        hash: None,
        rule_id: Some(rule.into()),
    };
    let detection = |evidence: Vec<Evidence>| {
        detection_event(DetectionEventInput {
            risk_thresholds: Default::default(),
            client: ClientId::Codex,
            agent: None,
            model: None,
            provider: None,
            session_id: "synthetic".into(),
            source_path_hash: "synthetic".into(),
            tool_name: None,
            rule_ids: vec![rule.into()],
            categories: vec!["test".into()],
            detection_classes: vec!["security_detection".into()],
            signal_types: vec!["atomic".into()],
            analytic_intents: vec!["alert".into()],
            atlas_tags: Vec::new(),
            tags: Vec::new(),
            evidence,
            risk_contributions: Vec::new(),
            event_time: None,
        })
        .unwrap()
    };
    let whole = detection(vec![item("command", "one"), item("command", "two")]);
    let trimmed = detection(vec![item("command", "one"), item("evidence_omitted", "1")]);
    let matches = |limited: bool, digest: &str| {
        let mut matches = telltale_detect::v2::DetectionMatches::default();
        matches.limited = limited;
        matches.rule_digests.insert(rule.into(), digest.into());
        matches
    };
    let emits =
        |state: &mut ScanState, event: &crate::event::Event, limited: bool, digest: &str| {
            let matches = matches(limited, digest);
            state.should_emit_detection(
                source_fingerprint(&source),
                event,
                &BTreeSet::new(),
                Some(&matches),
            )
        };

    let mut state = ScanState::default();
    assert!(emits(&mut state, &trimmed, false, "first"));
    // The change is hidden: the event is the same.
    assert!(!emits(&mut state, &trimmed, false, "changed"));
    assert!(emits(&mut state, &trimmed, true, "changed"));
    assert!(!emits(&mut state, &trimmed, true, "changed"));

    // An event that shows every match has shown them all.
    let mut state = ScanState::default();
    assert!(emits(&mut state, &whole, false, "first"));
    assert!(!emits(&mut state, &trimmed, true, "first"));
}

fn quarantined_source() -> Source {
    Source {
        client: telltale_schema::clients::ClientId::Claude,
        kind: telltale_schema::clients::SourceKind::Jsonl,
        source_id: "claude.projects".into(),
        path: "synthetic.jsonl".into(),
    }
}

/// Of a source over 128 MiB each further unit is news, and that its end is missing
/// is news whatever else was reported of it before.
#[test]
fn a_large_source_reports_each_growth_and_a_missing_end() {
    let unit = |code| {
        let unit = QuarantinedUnit {
            session_id: None,
            native_id: String::new(),
            source_sequence: 7,
            code,
            bound: None,
        };
        ("claude.projects".to_owned(), unit)
    };
    let mut state = ScanState::default();
    let mut news = |codes: &[&'static str], unlisted: usize| {
        let units = codes.iter().map(|code| unit(*code)).collect::<Vec<_>>();
        let quarantined = units.iter().map(|(_, unit)| unit.clone());
        let mut event = telltale_core::canonical_runtime::quarantine_event(
            &quarantined_source(),
            &quarantined.collect::<Vec<_>>(),
        );
        let source = "source".to_owned();
        match Unevaluated::of(&units, &Default::default(), Some(unlisted)) {
            Some(unevaluated) => {
                assert!(unevaluated.describe(&mut event));
                let mut shown = event.evidence.iter();
                let shown = shown.find(|item| item.field == "unevaluated_units");
                let count = (unevaluated.units > 0).then(|| (1 + unlisted).to_string());
                assert_eq!(shown.map(|item| item.redacted_value.clone()), count);
                state.should_emit_unevaluated(source, &event, &unevaluated)
            }
            None => state.should_emit_detection(source, &event, &BTreeSet::new(), None),
        }
    };
    let bad = "unreadable_record";
    assert!(news(&[bad], 0));
    assert!(!news(&[bad], 0));
    for end in [
        "source_ceiling_exceeded",
        "source_read_interrupted",
        "source_ends_unfinished",
        "missing_records",
    ] {
        assert!(news(&[bad, end], 0), "{end}");
        assert!(!news(&[bad, end], 0), "{end}");
    }
    // More of them than before are new, however many there were.
    for (units, new) in [(2, true), (2, false), (3, true), (40, true), (41, true)] {
        assert_eq!(news(&vec![bad; units], 0), new, "{units}");
    }
    assert!(!news(&[bad; 41], 0) && !news(&[bad; 5], 0) && news(&[bad; 6], 0));
    let left = "evaluation_capacity_exceeded";
    for (unlisted, new) in [
        (70_000, true),
        (70_000, false),
        (70_001, true),
        (70_002, true),
        // Another file in its place.
        (10, false),
        (11, true),
    ] {
        assert_eq!(news(&[left], unlisted), new, "{unlisted}");
    }
}

/// A source that had units left out for themselves while it was smaller has its
/// notice stored without a count. The first line that is not read once it is over
/// 128 MiB is news all the same.
#[test]
fn a_source_that_grew_large_reports_its_first_unread_line() {
    let unit = |code| {
        let unit = QuarantinedUnit {
            session_id: None,
            native_id: String::new(),
            source_sequence: 7,
            code,
            bound: None,
        };
        ("codex.sessions".to_owned(), unit)
    };
    let mut state = ScanState::default();
    let event = telltale_core::canonical_runtime::quarantine_event(&quarantined_source(), &[]);
    let source = || "source".to_owned();
    assert!(state.should_emit_detection(source(), &event, &BTreeSet::new(), None));
    let units = [unit("foreign_thread_item"), unit("unreadable_record")];
    let unevaluated = Unevaluated::of(&units, &Default::default(), Some(0)).unwrap();
    assert!(state.should_emit_unevaluated(source(), &event, &unevaluated));
    assert!(!state.should_emit_unevaluated(source(), &event, &unevaluated));
}

/// Units without evaluation work are news for a new session and when their number
/// reaches a power of two, whatever an older state holds for the source.
#[test]
fn unevaluated_units_are_news_by_session_and_power_of_two() {
    let event = telltale_core::canonical_runtime::quarantine_event(&quarantined_source(), &[]);
    let news = |state: &mut ScanState, sessions: &[Option<&str>], units: usize, others: bool| {
        let unevaluated = Unevaluated {
            sessions: sessions.iter().map(|id| id.map(str::to_owned)).collect(),
            sessions_left_out: Default::default(),
            units,
            others: usize::from(others),
            each: false,
        };
        let mut event = event.clone();
        assert!(unevaluated.describe(&mut event));
        state.should_emit_unevaluated("source".to_owned(), &event, &unevaluated)
    };
    // The state of a version that did not count: the notice alone.
    let mut state = ScanState::default();
    assert!(state.should_emit_detection("source".to_owned(), &event, &BTreeSet::new(), None));

    let state = &mut state;
    assert!(news(state, &[Some("a")], 5, true));
    for units in [5, 6, 7, 4, 1] {
        assert!(!news(state, &[Some("a")], units, true), "{units}");
    }
    assert!(news(state, &[Some("a")], 8, false));
    assert!(!news(state, &[Some("a")], 15, false));
    assert!(news(state, &[Some("a"), Some("")], 15, false));
    assert!(news(state, &[Some("a"), None], 15, false));
    assert!(!news(state, &[Some("a"), Some(""), None], 15, false));
    assert!(news(state, &[Some("a")], 1_000, false));
    assert!(!news(state, &[Some("a")], 1_000, false));
    // Sources do not share it, and a later version of the state reads the same.
    let text = serde_json::to_string(state).unwrap();
    let mut state = serde_json::from_str::<ScanState>(&text).unwrap();
    assert!(!news(&mut state, &[Some("a")], 1_000, true));
    assert_eq!(state.seen_detection_fingerprints.len(), 5);

    let mut fresh = ScanState::default();
    assert!(news(&mut fresh, &[Some("a")], 1, false));
    // Units left out for themselves are news of their own.
    assert!(news(&mut fresh, &[Some("a")], 1, true));
    assert!(!news(&mut fresh, &[Some("a")], 1, true));
}

/// Sessions left out whole are news when some came after the last scan, or when
/// the source is another one. A scan that saw the same is none.
#[test]
fn sessions_left_out_whole_are_news_when_no_scan_read_them() {
    use telltale_core::canonical_runtime::SessionsLeftOut;
    let event = telltale_core::canonical_runtime::quarantine_event(&quarantined_source(), &[]);
    let mut state = ScanState::default();
    // Each source has as many units, so that no power of two is news.
    let mut news = |scored_in_part: &[&str], latest: i64, read: &[(i64, u64)]| {
        let unevaluated = Unevaluated {
            sessions: scored_in_part
                .iter()
                .map(|id| Some(id.to_string()))
                .collect(),
            sessions_left_out: SessionsLeftOut {
                ids: ["x".to_owned(), "y".to_owned()].into(),
                unlisted: 0,
                without_id: 3,
                latest,
                read: read.to_vec(),
            },
            units: 9,
            others: 0,
            each: false,
        };
        let mut event = event.clone();
        assert!(unevaluated.describe(&mut event));
        let count = (5 + scored_in_part.len()).to_string();
        let mut evidence = event.evidence.iter();
        let shown = evidence.find(|item| item.field == "unevaluated_sessions");
        assert_eq!(shown.unwrap().redacted_value, count);
        let news = state.should_emit_unevaluated("source".to_owned(), &event, &unevaluated);
        // One key for the units and one for how far the source was read.
        let keys = state.seen_detection_fingerprints.len() - 2;
        (news, keys)
    };
    let mut read = vec![(10, 1), (20, 2), (20, 3)];
    assert_eq!(news(&[], 10, &read), (true, 0));
    assert_eq!(news(&[], 10, &read), (false, 0));
    // What came is evaluated, and only what earlier scans read is left out.
    read.push((30, 4));
    assert_eq!(news(&[], 20, &read), (false, 0));
    read.push((40, 5));
    assert_eq!(news(&[], 40, &read), (true, 0));
    assert_eq!(news(&[], 40, &read), (false, 0));
    // A row that does not tell its time is news as long as rows are added.
    read.push((i64::MAX, 6));
    assert_eq!(news(&[], i64::MAX, &read), (true, 0));
    assert_eq!(news(&[], i64::MAX, &read), (false, 0));
    assert_eq!(news(&[], 20, &read), (false, 0));
    // Shorter, and replaced by one that is as long.
    assert_eq!(news(&[], 10, &read[..3]), (true, 0));
    assert_eq!(news(&[], 10, &[(10, 1), (20, 7)]), (true, 0));
    assert_eq!(news(&["a"], 10, &[(10, 1), (20, 7)]), (true, 1));
}
