use super::super::{DistinctUnits, Unevaluated, UnitIdentity, UnitSalt};
use super::*;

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

/// Units without evaluation work are news for a new session and when their number
/// reaches a power of two, whatever an older state holds for the source.
#[test]
fn unevaluated_units_are_news_by_session_and_power_of_two() {
    let event = telltale_core::canonical_runtime::quarantine_event(&Source {
        client: telltale_schema::clients::ClientId::Claude,
        kind: telltale_schema::clients::SourceKind::Jsonl,
        source_id: "claude.projects".into(),
        path: "synthetic.jsonl".into(),
    });
    let news = |state: &mut ScanState, sessions: &[Option<&str>], units: usize, others: bool| {
        let unevaluated = Unevaluated {
            sessions: sessions.iter().map(|id| id.map(str::to_owned)).collect(),
            sessions_left_out: Default::default(),
            units,
            seen: units_seen(units as u64),
            others,
            ..Default::default()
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

/// Also after a failure that did not come from what the source holds, and when its
/// records cannot be counted.
#[test]
fn a_failed_source_is_news_as_it_grows_and_after_it_was_read() {
    let source = |path: &str| Source {
        client: telltale_schema::clients::ClientId::Claude,
        kind: telltale_schema::clients::SourceKind::Jsonl,
        source_id: "claude.projects".into(),
        path: path.into(),
    };
    let (one, other) = (source("one.jsonl"), source("other.jsonl"));
    let event = telltale_core::canonical_runtime::quarantine_event;
    let mut state = ScanState::default();
    assert!(state.should_emit_detection("a".to_owned(), &event(&one), &BTreeSet::new(), None));
    let news = |state: &mut ScanState, source: &Source, unread: u64| {
        let mut event = event(source);
        event.evidence.push(Evidence {
            field: super::super::UNREAD_FIELD.to_owned(),
            redacted_value: unread.to_string(),
            hash: None,
            rule_id: None,
        });
        // What the file holds is not what it is known by.
        state.should_emit_failure(source, &format!("content {unread}"), &event, unread)
    };
    assert!(news(&mut state, &one, 5));
    assert!(!news(&mut state, &one, 7));
    assert!(news(&mut state, &one, 8));
    assert!(news(&mut state, &other, 0));
    assert!(!news(&mut state, &other, 0));
    let keys = state.seen_detection_fingerprints.len();
    state.clear_source_failures(&one);
    assert!(news(&mut state, &one, 8));
    assert!(!news(&mut state, &one, 8));
    assert!(!news(&mut state, &other, 0));
    state.clear_source_failures(&other);
    assert!(news(&mut state, &other, 0));
    assert_eq!(state.seen_detection_fingerprints.len(), keys);
}

fn identity() -> UnitIdentity<'static> {
    let salt = UnitSalt("synthetic".to_owned());
    UnitIdentity {
        salt,
        positions: None,
    }
}

/// The first `units` units of a source.
fn units_seen(units: u64) -> DistinctUnits {
    let mut seen = DistinctUnits::default();
    for sequence in 0..units {
        seen.insert(identity().of(Some("a"), "", sequence));
    }
    seen
}

/// A unit counts once however often it is read, a count never falls, and it is not
/// far from the right one.
#[test]
fn units_of_all_scans_are_counted_once_in_little_room() {
    let mut all = DistinctUnits::default();
    let mut before = 0;
    for sequence in 0..20_000 {
        for id in ["", "row"] {
            all.insert(identity().of(Some("a"), id, sequence));
        }
        // A window repeats rows of the one before.
        all.insert(identity().of(Some("a"), "row", sequence.saturating_sub(9)));
        let (count, units) = (all.count(), 2 * (sequence + 1));
        assert!(count >= before);
        if units < 64 {
            assert_eq!(count, units);
        } else {
            assert!((units / 2..units * 2).contains(&count), "{count} {units}");
        }
        before = count;
    }
    let mut read = DistinctUnits::default();
    read.add_written(&all.written());
    assert_eq!(read, all);
    assert_eq!(all.written().len(), 16 * 64);
    // What is no count of ours is none.
    read = DistinctUnits::default();
    read.add_written("not a hash \u{e9} at all, but text");
    assert_eq!(read.count(), 0);
}

/// Units that each scan reads once are news as those of one scan would be, and many
/// sessions do not let the state grow.
#[test]
fn units_of_later_scans_add_up_and_sessions_are_limited() {
    let event = telltale_core::canonical_runtime::quarantine_event(&Source {
        client: telltale_schema::clients::ClientId::Claude,
        kind: telltale_schema::clients::SourceKind::Jsonl,
        source_id: "claude.projects".into(),
        path: "synthetic.jsonl".into(),
    });
    let news = |state: &mut ScanState, session: &str, sequences: std::ops::Range<u64>| {
        let mut unevaluated = Unevaluated {
            sessions: [Some(session.to_owned())].into(),
            units: sequences.clone().count(),
            ..Unevaluated::default()
        };
        for sequence in sequences {
            unevaluated
                .seen
                .insert(identity().of(Some(session), "", sequence));
        }
        let mut event = event.clone();
        assert!(unevaluated.describe(&mut event));
        state.should_emit_unevaluated("source".to_owned(), &event, &unevaluated)
    };
    let mut state = ScanState::default();
    // Each scan reads two units, one of them again.
    let reported = (1..10).filter(|&scan| news(&mut state, "a", scan - 1..scan + 1));
    assert_eq!(reported.collect::<Vec<_>>(), [1, 3, 7]);

    let mut state = ScanState::default();
    let mut reported = 0;
    for session in 0..20_000 {
        let session = format!("session-{session}");
        reported += usize::from(news(&mut state, &session, 0..1));
        assert!(!news(&mut state, &session, 0..1));
    }
    // One for each of the first sessions, and then for powers of two.
    let limit = ScanState::MAX_REPORTED_SESSIONS;
    assert!((limit + 6..limit + 9).contains(&reported), "{reported}");
    assert_eq!(state.seen_detection_fingerprints.len(), limit + 1);
}

/// Sessions left out whole are news when some came after the last scan, or when
/// the source is another one. A scan that saw the same is none.
#[test]
fn sessions_left_out_whole_are_news_when_no_scan_read_them() {
    use telltale_core::canonical_runtime::SessionsLeftOut;
    let event = telltale_core::canonical_runtime::quarantine_event(&Source {
        client: telltale_schema::clients::ClientId::Claude,
        kind: telltale_schema::clients::SourceKind::Jsonl,
        source_id: "claude.projects".into(),
        path: "synthetic.jsonl".into(),
    });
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
                without_id: 3,
                latest,
                read: read.to_vec(),
            },
            units: 9,
            seen: units_seen(9),
            others: false,
            ..Default::default()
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

/// A store is read in windows, so a scan can see less damage than one before.
/// A kind is news once, and records when a session has its first or when those
/// of all scans reach a power of two, beside units left out for capacity as well.
#[test]
fn damage_is_news_by_kind_session_and_power_of_two() {
    let mut state = ScanState::default();
    let mut news = |source: &str, kinds: &[&str], session: &str, damaged: &[u64], units: usize| {
        let mut event = telltale_core::canonical_runtime::quarantine_event(&Source {
            client: telltale_schema::clients::ClientId::OpenCode,
            kind: telltale_schema::clients::SourceKind::Sqlite,
            source_id: "opencode.sqlite".into(),
            path: source.into(),
        });
        let count = damaged.len().to_string();
        let count = (super::super::DAMAGED_UNITS_FIELD, count.as_str());
        let kinds = kinds.iter().map(|kind| (super::super::DAMAGE_FIELD, *kind));
        for (field, value) in kinds.chain([count]) {
            event.evidence.push(telltale_schema::event::Evidence {
                field: field.to_owned(),
                redacted_value: value.to_owned(),
                hash: None,
                rule_id: None,
            });
        }
        let mut unevaluated = Unevaluated {
            sessions: (units > 0)
                .then(|| Some("a".to_owned()))
                .into_iter()
                .collect(),
            units,
            seen: units_seen(units as u64),
            others: true,
            ..Default::default()
        };
        for sequence in damaged {
            let hash = identity().of(Some(session), "id", *sequence);
            unevaluated.damaged.insert(hash);
            unevaluated
                .damaged_sessions
                .insert(Some(session.to_owned()));
        }
        state.should_emit_unevaluated("content".to_owned(), &event, &unevaluated)
    };
    for (kinds, session, damaged, is_news) in [
        (&["a", "b"][..], "s", &[1, 2][..], true),
        (&["a"], "s", &[1], false),
        (&["b", "a"], "s", &[2, 1], false),
        (&[], "s", &[], false),
        (&["b", "c"], "s", &[2], true),
        // The third record is no news, the fourth is.
        (&["a"], "s", &[3], false),
        (&["a"], "s", &[3], false),
        (&["a"], "s", &[3, 4], true),
        (&["a"], "s", &[1, 2, 3, 4], false),
        (&["a"], "t", &[1], true),
        (&["a"], "t", &[2, 3], false),
        (&["a"], "t", &[4], true),
    ] {
        let found = news("a.db", kinds, session, damaged, 0);
        assert_eq!(found, is_news, "{kinds:?} {session} {damaged:?}");
    }
    assert!(news("a.db", &["a"], "s", &[1], 1), "units without work");
    assert!(!news("a.db", &["c"], "s", &[1], 1));
    assert!(news("a.db", &["d"], "s", &[1], 1));
    assert!(!news("a.db", &["d"], "s", &[1], 0));
    assert!(news("b.db", &["a"], "s", &[1], 0));
    let thousands = (0..5_000).collect::<Vec<_>>();
    assert!(news("b.db", &["a"], "s", &thousands, 0));
    assert!(!news("b.db", &["a"], "s", &thousands, 0));
    // However many there are, the state holds few and short keys for them.
    assert!(state.seen_detection_fingerprints.len() < 24);
    let longest = state.seen_detection_fingerprints.iter().map(String::len);
    assert!(longest.max().unwrap() < 1_300);
}

/// Values left out are news for a new session and when the number of units with
/// some reaches a power of two, whatever else is reported of the source.
#[test]
fn replaced_values_are_news_by_session_and_power_of_two() {
    use telltale_core::canonical_runtime::{bounded_values_event, quarantine_event};
    use telltale_schema::observation::{BoundedTarget, ObservedAt};
    use telltale_sources::acquisition::{AcquisitionOptions, acquire_source};
    let directory = tempfile::tempdir().unwrap();
    let source = Source {
        client: telltale_schema::clients::ClientId::Claude,
        kind: telltale_schema::clients::SourceKind::Jsonl,
        source_id: "claude.projects".into(),
        path: directory.path().join("synthetic.jsonl"),
    };
    let call = serde_json::json!({"type": "assistant", "uuid": "message", "sessionId": "a",
        "message": {"role": "assistant", "content": [{"type": "tool_use", "id": "c",
            "name": "Bash", "input": {"command": "x".repeat(100_000)}}]}});
    std::fs::write(&source.path, call.to_string()).unwrap();
    let observed = ObservedAt::new("2026-01-01T00:00:00Z").unwrap();
    let batch = acquire_source(&source, AcquisitionOptions::new(observed)).unwrap();
    let unit = &batch.bounded[0];
    let quarantine = quarantine_event(&source);
    let mut state = ScanState::default();
    assert!(state.should_emit_detection("s".to_owned(), &quarantine, &BTreeSet::new(), None));
    let mut news = |sessions: &[&str], units: u64| {
        let mut listed = Vec::new();
        for sequence in 0..units {
            let session = sessions[sequence as usize % sessions.len()].to_owned();
            // One entry for each field of a unit that was replaced.
            for target in [BoundedTarget::Arguments, BoundedTarget::Result] {
                let mut unit = unit.clone();
                unit.session_id = Some(session.clone());
                unit.source_sequence = sequence;
                unit.target = target;
                listed.push((source.source_id.clone(), unit));
            }
        }
        let bounded = Unevaluated::bounded(&listed, &identity()).unwrap();
        assert!(!bounded.describe_bounded(&mut quarantine.clone()));
        let mut event = bounded_values_event(&source);
        assert!(!bounded.describe(&mut event) && bounded.describe_bounded(&mut event));
        let shown = |field: &str| {
            let mut evidence = event.evidence.iter();
            let item = evidence.find(|item| item.field == field).unwrap();
            item.redacted_value.clone()
        };
        assert_eq!(shown("bounded_units"), units.to_string());
        assert_eq!(shown("bounded_sessions"), sessions.len().to_string());
        state.should_emit_unevaluated("s".to_owned(), &event, &bounded)
    };
    assert!(Unevaluated::bounded(&[], &identity()).is_none());
    assert!(news(&["a"], 1));
    assert!(!news(&["a"], 1));
    assert!(news(&["a"], 2));
    assert!(!news(&["a"], 3));
    assert!(news(&["a", "b"], 3));
    assert!(!news(&["a", "b"], 2));
    assert!(news(&["b"], 1_000));
    assert!(!news(&["b"], 1_000));
}

/// Any text can tell what is reported: one that starts another has its own count, and
/// without units nothing is news.
#[test]
fn notices_and_reports_without_units_do_not_mix() {
    let mut state = ScanState::default();
    let sessions = [Some("a".to_owned())].into();
    assert!(!state.units_are_news("notice", &sessions, &DistinctUnits::default()));
    assert!(state.seen_detection_fingerprints.is_empty());
    for notice in ["notice", "notice:", "notice:more", "", ":"] {
        assert!(
            state.units_are_news(notice, &sessions, &units_seen(9)),
            "{notice}"
        );
    }
    for notice in ["notice", "notice:", "notice:more", "", ":"] {
        assert!(
            !state.units_are_news(notice, &sessions, &units_seen(15)),
            "{notice}"
        );
        assert!(
            state.units_are_news(notice, &sessions, &units_seen(16)),
            "{notice}"
        );
    }
    assert_eq!(state.seen_detection_fingerprints.len(), 10);

    // Nor is what is known of one taken for the other's, or dropped with it.
    let (mut state, none) = (ScanState::default(), BTreeSet::new());
    for notice in ["notice:more", "notice"] {
        assert!(
            state.units_are_news(notice, &none, &units_seen(9)),
            "{notice}"
        );
    }
    for notice in ["notice:more", "notice"] {
        assert!(
            !state.units_are_news(notice, &none, &units_seen(9)),
            "{notice}"
        );
    }
}

/// Who writes a source chooses its IDs, but does not know the salt: IDs whose hashes
/// are low without it are not many units.
#[test]
fn chosen_ids_do_not_look_like_many_units() {
    let count = |salt: UnitSalt, ids: &[u64]| {
        let identity = UnitIdentity {
            salt,
            positions: None,
        };
        let mut seen = DistinctUnits::default();
        for id in ids {
            seen.insert(identity.of(Some("a"), &id.to_string(), 0));
        }
        seen.count()
    };
    let mut hashes = (0..50_000_u64)
        .map(|id| (identity().of(Some("a"), &id.to_string(), 0), id))
        .collect::<Vec<_>>();
    hashes.sort_unstable();
    let ids = hashes[..64].iter().map(|(_, id)| *id).collect::<Vec<_>>();
    assert!(count(identity().salt, &ids) > 25_000);

    let mut state = ScanState::default();
    let salt = state.unit_salt();
    assert!(count(salt.clone(), &ids) < 256);
    // The state keeps it, and another state has another one.
    let text = serde_json::to_string(&state).unwrap();
    let mut read = serde_json::from_str::<ScanState>(&text).unwrap();
    assert_eq!(read.unit_salt().0, salt.0);
    assert_eq!(read.seen_detection_fingerprints.len(), 1);
    assert_ne!(ScanState::default().unit_salt().0, salt.0);
}
