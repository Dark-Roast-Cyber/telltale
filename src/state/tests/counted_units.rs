//! Units left out, damaged or bounded, and sources that fail: when a further
//! scan reports them again.

use super::super::{DistinctUnits, Unevaluated, UnitIdentity, UnitSalt};
use super::*;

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
                unlisted: 0,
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

/// Of a source over 128 MiB units that are only counted are news as listed ones are,
/// and that its end is missing is news once whatever else was reported of it, with
/// no report of its other units again.
#[test]
fn units_that_are_not_listed_and_a_missing_end_are_news() {
    use telltale_sources::acquisition::QuarantinedUnit;
    let source = Source {
        client: telltale_schema::clients::ClientId::Claude,
        kind: telltale_schema::clients::SourceKind::Jsonl,
        source_id: "claude.projects".into(),
        path: "synthetic.jsonl".into(),
    };
    let mut state = ScanState::default();
    let mut news = |units: &[(&'static str, u64)], unlisted: usize| {
        let mut event = telltale_core::canonical_runtime::quarantine_event(&source);
        let mut quarantined = Vec::new();
        for (code, source_sequence) in units {
            let unit = QuarantinedUnit {
                session_id: None,
                native_id: String::new(),
                source_sequence: *source_sequence,
                code,
                bound: None,
            };
            let field = if unit.is_damage() {
                super::super::DAMAGE_FIELD
            } else if telltale_sources::acquisition::MISSING_END_CODES.contains(code) {
                super::super::MISSING_END_FIELD
            } else {
                "ignored"
            };
            if field != "ignored" {
                event.evidence.push(Evidence {
                    field: field.to_owned(),
                    redacted_value: (*code).to_owned(),
                    hash: None,
                    rule_id: None,
                });
            }
            quarantined.push((source.source_id.clone(), unit));
        }
        let unevaluated =
            Unevaluated::of(&quarantined, &Default::default(), &identity(), unlisted).unwrap();
        assert!(unevaluated.describe(&mut event));
        let mut shown = event.evidence.iter();
        let shown = shown.find(|item| item.field == "unevaluated_units");
        let count = (unevaluated.units > 0).then(|| (1 + unlisted).to_string());
        assert_eq!(shown.map(|item| item.redacted_value.clone()), count);
        state.should_emit_unevaluated("source".to_owned(), &event, &unevaluated)
    };
    let bad = ("unreadable_record", 7);
    assert!(news(&[bad], 0));
    assert!(!news(&[bad], 0));
    for end in ["source_ceiling_exceeded", "source_read_interrupted"] {
        assert!(news(&[bad, (end, 900)], 0), "{end}");
        // The end is at another place each time.
        assert!(!news(&[bad, (end, 901)], 0), "{end}");
        assert!(!news(&[(end, 901)], 0), "{end}");
    }
    assert!(!news(&[bad], 0));
    let not_named = "unread_records_not_named";
    for (records, new) in [
        (70_000, true),
        (70_000, false),
        (70_001, false),
        (1 << 20, true),
    ] {
        let found = news(&[bad, (not_named, records)], 0);
        assert_eq!(found, new, "{records}");
    }
    let left = ("evaluation_capacity_exceeded", 7);
    for (unlisted, new) in [
        (0, true),
        (0, false),
        (70_000, true),
        (70_000, false),
        (70_001, false),
        (10, false),
        (1 << 20, true),
    ] {
        assert_eq!(news(&[left], unlisted), new, "{unlisted}");
    }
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
        let bounded = Unevaluated::bounded(&listed, &identity(), 0).unwrap();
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
    assert!(Unevaluated::bounded(&[], &identity(), 0).is_none());
    assert!(news(&["a"], 1));
    assert!(!news(&["a"], 1));
    assert!(news(&["a"], 2));
    assert!(!news(&["a"], 3));
    assert!(news(&["a", "b"], 3));
    assert!(!news(&["a", "b"], 2));
    assert!(news(&["b"], 1_000));
    assert!(!news(&["b"], 1_000));
    // Calls that state no session each have one of their own, and are one here.
    let own = |digit: &str| format!("unusable-session-{}", digit.repeat(64));
    assert!(news(&[&own("1")], 1));
    assert!(!news(&[&own("2"), &own("3")], 2));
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
