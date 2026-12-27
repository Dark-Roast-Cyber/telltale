use super::*;

fn grant(scope: GrantScope, by: &str, rule_ids: &[&str], input: Option<&str>) -> Grant {
    Grant {
        scope,
        tool_name: "Bash".into(),
        rule_ids: rule_ids.iter().map(|id| (*id).to_owned()).collect(),
        input_sha256: input.map(str::to_owned),
        granted_by: by.into(),
        offer_record_id: format!("offer-{by}"),
    }
}

/// A state file written before grants existed loads with no offer and
/// no grants.
#[test]
fn a_state_file_without_grant_fields_loads() {
    let mut value = serde_json::to_value(SessionState::default()).unwrap();
    let object = value.as_object_mut().unwrap();
    object.remove("offer");
    object.remove("grants");
    let state: SessionState = serde_json::from_value(value).unwrap();
    assert_eq!(state.offer, None);
    assert!(state.grants.is_empty());
}

/// The grant past the bound replaces the oldest one.
#[test]
fn the_grant_past_the_bound_replaces_the_oldest() {
    let mut state = SessionState::default();
    for n in 0..=MAX_GRANTS {
        state.add_grant(grant(GrantScope::Session, &format!("g{n}"), &["r"], None));
    }
    assert_eq!(state.grants.len(), MAX_GRANTS);
    assert_eq!(state.grants[0].granted_by, "g1");
    assert_eq!(
        state.grants[MAX_GRANTS - 1].granted_by,
        format!("g{MAX_GRANTS}")
    );
}

/// A matching `once` grant is preferred over a session grant and is used
/// up; a session grant covers only its tool and only calls all of whose
/// detections it names itself: two grants are not combined.
#[test]
fn grants_cover_by_tool_input_and_every_detection() {
    let ids = |list: &[&str]| list.iter().map(|id| (*id).to_owned()).collect::<Vec<_>>();
    let mut state = SessionState::default();
    state.add_grant(grant(GrantScope::Session, "s1", &["a"], None));
    state.add_grant(grant(GrantScope::Session, "s2", &["b"], None));
    state.add_grant(grant(GrantScope::Session, "s3", &["a", "d"], None));
    state.add_grant(grant(GrantScope::Once, "o1", &["a", "c"], Some("h1")));
    assert_eq!(
        state.use_grant("Bash", "h1", &ids(&["a", "c"])),
        Some((GrantScope::Once, "o1".into()))
    );
    assert_eq!(state.use_grant("Bash", "h1", &ids(&["a", "c"])), None);
    assert_eq!(state.use_grant("Bash", "h2", &ids(&["a", "b"])), None);
    assert_eq!(
        state.use_grant("Bash", "h2", &ids(&["a"])),
        Some((GrantScope::Session, "s3".into()))
    );
    assert_eq!(
        state.use_grant("Bash", "h2", &ids(&["b"])),
        Some((GrantScope::Session, "s2".into()))
    );
    assert_eq!(state.use_grant("Read", "h2", &ids(&["a"])), None);
    assert_eq!(state.use_grant("Bash", "h2", &[]), None);
}

#[test]
fn journal_ids_keep_safe_keys_and_encode_the_rest_injectively() {
    let state = SessionState::default();
    assert_eq!(state.journal_id("toolu_01:a%b.c", 7), "toolu_01:a%b.c~7");
    let encoded = state.journal_id("a/b", 7);
    assert!(encoded.starts_with("tth-esc-") && encoded.ends_with("~7"));
    assert_eq!(encoded.len(), "tth-esc-".len() + 32 + 2);
    assert_ne!(state.journal_id("a\\b", 7), encoded);
    for key in ["", "..", "a..b", "a\nb", "a\rb", "a\0b", &"k".repeat(257)] {
        assert!(state.journal_id(key, 1).starts_with("tth-esc-"), "{key:?}");
    }
    assert_eq!(state.journal_id(&"k".repeat(256), 1).len(), 256 + 2);
}

fn decision(id: &str) -> PendingDecision {
    PendingDecision {
        record_id: id.into(),
        verdict: Verdict::Allow,
        returned: false,
        action_score: 0,
        tool_name: "Bash".into(),
        agent_id: None,
        decided_at: String::new(),
        returned_verdict: None,
        prompt_id: None,
        call_id: None,
        request_id: None,
    }
}

#[test]
fn times_strictly_increase() {
    let mut state = SessionState::default();
    assert_eq!(state.next_time_ms(1000), 1000);
    assert_eq!(state.next_time_ms(1000), 1001);
    assert_eq!(state.next_time_ms(900), 1002);
    assert_eq!(state.next_time_ms(5000), 5000);
}

#[test]
fn state_round_trips_under_lock() {
    let dir = tempfile::tempdir().unwrap();
    {
        let mut handle = SessionHandle::open(dir.path(), "claude-code", "s1").unwrap();
        handle.state.cumulative_score = 42;
        handle.state.remember("toolu_1", decision("r1"));
        handle.save().unwrap();
    }
    let mut handle = SessionHandle::open(dir.path(), "claude-code", "s1").unwrap();
    assert_eq!(handle.state.cumulative_score, 42);
    assert_eq!(
        handle
            .state
            .take("toolu_1", None, None)
            .unwrap()
            .1
            .record_id,
        "r1"
    );
    assert!(handle.state.take("toolu_1", None, None).is_none());
}

#[test]
fn only_the_byte_past_16_mib_resets_a_valid_ledger() {
    let dir = tempfile::tempdir().unwrap();
    let open = || SessionHandle::open(dir.path(), "claude-code", "boundary").unwrap();
    let mut handle = open();
    handle.state.cumulative_score = 42;
    handle.state.remember("call", decision("r1"));
    handle.save().unwrap();
    let path = handle.dir.join("state.json");
    let evidence = handle.dir.join("state.json.corrupt");
    drop(handle);

    // Trailing JSON whitespace changes the file length but not the state.
    let mut bytes = std::fs::read(&path).unwrap();
    bytes.resize(16 * 1024 * 1024, b' ');
    std::fs::write(&path, &bytes).unwrap();
    let mut handle = open();
    assert!(handle.anomalies.is_empty());
    assert_eq!(handle.state.cumulative_score, 42);
    assert_eq!(
        handle.state.take("call", None, None).unwrap().1.record_id,
        "r1"
    );
    drop(handle);

    bytes.push(b' ');
    std::fs::write(&path, &bytes).unwrap();
    std::fs::write(&evidence, b"older evidence").unwrap();
    let handle = open();
    assert_eq!(handle.anomalies, ["state_corrupt_reset"]);
    assert_eq!(handle.state.cumulative_score, 0);
    assert!(handle.state.pending.is_empty());
    assert!(!path.exists());
    assert!(std::fs::read(evidence).unwrap() == bytes);
}

#[test]
fn an_oversized_save_leaves_the_previous_ledger_and_no_temporary_file() {
    let dir = tempfile::tempdir().unwrap();
    let mut handle = SessionHandle::open(dir.path(), "claude-code", "save").unwrap();
    // Bypass admission as inherited state can. The first save fits exactly.
    handle.state.agents.insert("child".into(), String::new());
    let room = 16 * 1024 * 1024 - serde_json::to_vec(&handle.state).unwrap().len();
    *handle.state.agents.get_mut("child").unwrap() = "a".repeat(room);
    handle.save().unwrap();
    let path = handle.dir.join("state.json");
    let previous = std::fs::read(&path).unwrap();
    assert_eq!(previous.len(), 16 * 1024 * 1024);

    handle.state.agents.get_mut("child").unwrap().push('b');
    assert_eq!(handle.save().unwrap_err().code(), "state_write_failed");
    assert!(!handle.dir.join("state.json.tmp").exists());
    assert!(std::fs::read(path).unwrap() == previous);
}

/// Compact JSON upper bound for new admissions: a 256-byte identity can
/// double under escaping. Each decision holds four, plus up to 255 bytes
/// of fields and punctuation. Its quoted journal key (512 + '~' + 20
/// digits/sign + quotes) occurs in both the map and the order vector.
/// Pending: 1024 * (2303 + 2*535 + 3); settled adds 72 per decision. The fields of a
/// decision leave room there for the request ID of a pending one.
/// At 1024 * 99 bytes per rule list (96 ASCII bytes, quotes, comma),
/// grants take 32 * 102127 and the offer 102050. Agents: 1024 * 1030.
/// History: 3600 * 44 + 1023 * 62. With 411 for the remaining fields,
/// empty containers and marker, that is at most 11,634,847 bytes.
#[test]
fn a_full_ledger_with_maximally_escaped_identities_round_trips() {
    use crate::hooks::config::Thresholds;

    let dir = tempfile::tempdir().unwrap();
    let open = || SessionHandle::open(dir.path(), "claude-code", "full").unwrap();
    let mut handle = open();
    let state = &mut handle.state;
    let name = "\"".repeat(256);
    for i in 0..1024 {
        // Quotes and backslashes both double in JSON. Vary ten of them.
        let mut id = "\"".repeat(246);
        for bit in 0..10 {
            id.push(if i & (1 << bit) == 0 { '"' } else { '\\' });
        }
        state.remember_agent(&id, &name);
    }
    for i in 0..2048 {
        let key = state.journal_id(&name, i64::MIN + i);
        state.remember(
            &key,
            PendingDecision {
                record_id: format!("tth:{i:032x}"),
                request_id: Some(format!("tth:{i:032x}")),
                call_id: Some(name.clone()),
                agent_id: Some(name.clone()),
                prompt_id: Some(name.clone()),
                tool_name: name.clone(),
                verdict: Verdict::Ask,
                returned: true,
                returned_verdict: Some(Verdict::Deny),
                action_score: u64::MAX,
                decided_at: "2026-12-16T21:23:00.000Z".into(),
            },
        );
        if i < 1024 {
            let decision = state.take_entry(&key).unwrap();
            state.settle(
                &key,
                Settled {
                    decision,
                    outcome_record_id: format!("tth:{:032x}", i + 2048),
                },
            );
        }
    }
    let rules: Vec<_> = (0..1024)
        .map(|i| format!("{}{:04}", "a".repeat(92), i))
        .collect();
    for i in 0..32 {
        state.add_grant(Grant {
            scope: GrantScope::Once,
            tool_name: name.clone(),
            rule_ids: rules.clone(),
            input_sha256: Some("a".repeat(64)),
            granted_by: format!("tth:{:032x}", i + 4096),
            offer_record_id: format!("tth:{:032x}", i + 8192),
        });
    }
    state.offer = Some(GrantOffer {
        record_id: "tth:ffffffffffffffffffffffffffffffff".into(),
        tool_name: name,
        input_sha256: "a".repeat(64),
        rule_ids: rules,
    });
    let mut thresholds = Thresholds::default();
    thresholds.time_windows[0].seconds = 3600;
    thresholds.command_windows[0].commands = 1024;
    for i in 0..3600 {
        state
            .risk
            .request(i, &format!("tth:{i:032x}"), u64::MAX, &thresholds);
    }
    state.cumulative_score = u64::MAX;
    assert_eq!(state.pending.len(), 1024);
    assert_eq!(state.settled.len(), 1024);
    assert_eq!(state.agents.len(), 1024);
    assert_eq!(state.grants.len(), 32);
    let history = serde_json::to_value(&state.risk).unwrap();
    assert_eq!(history["seconds"].as_array().unwrap().len(), 3600);
    assert_eq!(history["commands"].as_array().unwrap().len(), 1023);

    handle.save().unwrap();
    let bytes = std::fs::read(handle.dir.join("state.json")).unwrap();
    // Close to the derived bound, so the bound is tested and not just stated.
    assert!((11_500_000..=11_634_847).contains(&bytes.len()));
    assert!((bytes.len() as u64) < MAX_STATE_BYTES);
    assert!(bytes == serde_json::to_vec(&handle.state).unwrap());
    drop(handle);
    let reopened = open();
    assert!(reopened.anomalies.is_empty());
    assert!(bytes == serde_json::to_vec(&reopened.state).unwrap());
}

/// The rolling windows survive a save and a load: time and command windows
/// both still hold a request recorded before.
#[test]
fn rolling_risk_round_trips_under_lock() {
    use crate::hooks::config::Thresholds;
    use crate::hooks::policy::{Basis, Counted, Inputs, decide_with_history};
    use telltale_schema::hooks_record::{HooksRiskWindow, HooksWindowUnit};

    let recorded = Thresholds::default();
    let dir = tempfile::tempdir().unwrap();
    {
        let mut handle = SessionHandle::open(dir.path(), "claude-code", "s1").unwrap();
        handle.state.cumulative_score = 180;
        handle.state.risk.request(1000, "r1", 180, &recorded);
        handle.save().unwrap();
    }
    let handle = SessionHandle::open(dir.path(), "claude-code", "s1").unwrap();
    let inputs = Inputs {
        action_score: 20,
        session_score: handle.state.cumulative_score,
        denied_attempts: 0,
    };
    let time = Thresholds {
        command_windows: Vec::new(),
        ..Thresholds::default()
    };
    let commands = Thresholds {
        time_windows: Vec::new(),
        ..Thresholds::default()
    };
    for (thresholds, unit, size) in [
        (&time, HooksWindowUnit::Seconds, 60),
        (&commands, HooksWindowUnit::Commands, 5),
    ] {
        let counted = Counted {
            action: 20,
            session: 180,
        };
        let risk = &handle.state.risk;
        let basis = decide_with_history(inputs, counted, thresholds, risk, 1001).basis;
        assert_eq!(
            basis,
            Basis::Window(HooksRiskWindow {
                unit,
                size,
                score: 200,
                threshold: 200,
            })
        );
    }
}

/// A ledger written before rolling risk loads with its lifetime score and
/// empty windows. One with a field this build does not know loads too, so
/// a build that reads a newer ledger keeps it rather than resetting it.
#[test]
fn ledgers_without_rolling_risk_or_with_unknown_fields_load() {
    let mut state = SessionState {
        cumulative_score: 7,
        ..SessionState::default()
    };
    state
        .risk
        .request(1000, "r1", 7, &crate::hooks::config::Thresholds::default());
    let mut value = serde_json::to_value(&state).unwrap();
    let ledger = value.as_object_mut().unwrap();
    ledger.remove("risk").unwrap();
    ledger.insert("added_later".into(), serde_json::json!({"any": [1]}));
    let loaded: SessionState = serde_json::from_value(value).unwrap();
    assert_eq!(loaded.cumulative_score, 7);
    assert_eq!(
        serde_json::to_value(&loaded.risk).unwrap(),
        serde_json::to_value(crate::hooks::policy::RiskHistory::default()).unwrap()
    );
}

/// Older state files keyed entries by the harness call ID and had no
/// `call_id` field: they still correlate.
#[test]
fn entries_without_a_call_id_field_correlate_by_key() {
    let json = serde_json::json!({
        "version": STATE_VERSION, "last_time_ms": 5, "cumulative_score": 0,
        "scored_actions": 0, "denied_attempts": 0, "asked_attempts": 0,
        "pending": {"toolu_old": {"record_id": "r", "verdict": "deny", "returned": true,
            "action_score": 90, "tool_name": "Bash", "agent_id": null, "decided_at": ""}},
        "pending_order": ["toolu_old"], "agents": {}, "prompts": 0
    });
    let mut state: SessionState = serde_json::from_value(json).unwrap();
    let (journal_id, decision) = state.take("toolu_old", None, None).unwrap();
    assert_eq!(journal_id, "toolu_old");
    assert_eq!(decision.effective_verdict(), Verdict::Deny);
    assert_eq!(decision.call_id("toolu_old"), "toolu_old");
}

/// The same correlation key pending twice (a harness without call IDs, or
/// a nested call reusing its parent's ID): journal IDs stay unique, in
/// parallel and in sequence, and outcomes settle first in, first out.
#[test]
fn repeated_keys_get_unique_journal_ids_and_settle_fifo() {
    let mut state = SessionState::default();
    let first = state.journal_id("k", 1000);
    assert_eq!(first, "k~1000");
    state.remember(
        &first,
        PendingDecision {
            call_id: Some("k".into()),
            ..decision("r1")
        },
    );
    let second = state.journal_id("k", 1001);
    assert_eq!(second, "k~1001");
    state.remember(
        &second,
        PendingDecision {
            call_id: Some("k".into()),
            ..decision("r2")
        },
    );
    // A harness ID that happens to look like a journal ID cannot collide.
    state.remember("k~1002", decision("legacy"));
    assert_eq!(state.journal_id("k", 1002), "k~1002~");

    let (id, d) = state.take("k", None, None).unwrap();
    assert_eq!((id.as_str(), d.record_id.as_str()), ("k~1000", "r1"));
    state.settle(
        &id,
        Settled {
            decision: d,
            outcome_record_id: "o1".into(),
        },
    );
    let (id, d) = state.take("k", None, None).unwrap();
    assert_eq!((id.as_str(), d.record_id.as_str()), ("k~1001", "r2"));
    assert!(state.take("k", None, None).is_none());
    // Sequential repeats get fresh IDs too.
    assert_eq!(state.journal_id("k", 1003), "k~1003");

    // A settled entry is only matched by the same agent and turn.
    assert!(state.take_settled("k", Some("agent"), None).is_none());
    assert!(state.take_settled("k", None, Some("turn-9")).is_none());
    let (id, settled) = state.take_settled("k", None, None).unwrap();
    assert_eq!(
        (id.as_str(), settled.outcome_record_id.as_str()),
        ("k~1000", "o1")
    );
    assert!(state.take_settled("k", None, None).is_none());
}

#[test]
fn pending_is_bounded() {
    let mut state = SessionState::default();
    for i in 0..(MAX_PENDING + 5) {
        state.remember(&format!("t{i}"), decision("r"));
    }
    assert_eq!(state.pending.len(), MAX_PENDING);
    assert!(!state.pending.contains_key("t0"));
}

#[test]
fn long_decisions_fit_both_queues_and_settle_in_order() {
    let mut state = SessionState::default();
    let long = "x".repeat(10 * 1024);
    // Four digest forms (at most 48 bytes each), two journal keys (40
    // bytes plus '~' and four digits), and 384 bytes for the other fields,
    // including the outcome link and JSON punctuation. No risk or grants.
    let bound = 512 + MAX_PENDING * (4 * 48 + 2 * 45 + 384);
    for i in 0..MAX_PENDING {
        let key = state.journal_id(&long, i as i64);
        state.remember(
            &key,
            PendingDecision {
                call_id: Some(long.clone()),
                agent_id: Some(long.clone()),
                prompt_id: Some(long.clone()),
                tool_name: long.clone(),
                ..decision(&format!("r{i}"))
            },
        );
    }
    let pending = serde_json::to_vec(&state).unwrap().len();
    for i in 0..MAX_PENDING {
        let (key, decision) = state.take(&long, Some(&long), Some(&long)).unwrap();
        assert_eq!(decision.record_id, format!("r{i}"));
        state.settle(
            &key,
            Settled {
                decision,
                outcome_record_id: format!("o{i}"),
            },
        );
    }
    let settled = serde_json::to_vec(&state).unwrap().len();
    assert_eq!(state.settled.len(), MAX_PENDING);
    assert!(
        pending < bound && settled < bound,
        "{pending}, {settled} >= {bound}"
    );
    for i in 0..MAX_PENDING {
        let (_, entry) = state.take_settled(&long, Some(&long), Some(&long)).unwrap();
        assert_eq!(entry.outcome_record_id, format!("o{i}"));
    }
}

#[test]
fn ledger_identity_uses_utf8_bytes_and_rejects_control_characters() {
    let mut state = SessionState::default();
    let limit = "é".repeat(128);
    for (id, expected) in [
        (limit.clone(), limit.as_str()),
        (
            format!("{limit}a"),
            " tth-esc-4d00e4d5112aba1cfe05d460e57b96e1",
        ),
        ("a\nb".into(), " tth-esc-7e18f737311b2dc3b2f269dd78396b03"),
        ("a/b".into(), "a/b"),
    ] {
        state.remember(
            "key",
            PendingDecision {
                call_id: Some(id.clone()),
                agent_id: Some(id.clone()),
                prompt_id: Some(id.clone()),
                tool_name: id.clone(),
                ..decision("r")
            },
        );
        let stored = &state.pending["key"];
        assert_eq!(stored.call_id("key"), expected);
        assert_eq!(stored.agent_id.as_deref(), Some(expected));
        assert_eq!(stored.prompt_id.as_deref(), Some(expected));
        assert_eq!(stored.tool_name, expected);
        assert_eq!(
            state.take(&id, Some(&id), Some(&id)).unwrap().1.record_id,
            "r"
        );
    }
}

#[test]
fn ordinary_decisions_keep_the_same_ledger_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let mut session = SessionHandle::open(dir.path(), "claude-code", "normal").unwrap();
    session.state.remember(
        "call~1",
        PendingDecision {
            call_id: Some("call".into()),
            agent_id: Some("child".into()),
            prompt_id: Some("turn".into()),
            ..decision("r")
        },
    );
    session.save().unwrap();
    assert_eq!(
        std::fs::read_to_string(session.dir.join("state.json")).unwrap(),
        concat!(
            r#"{"version":1,"last_time_ms":0,"cumulative_score":0,"risk":{"last_second":0,"seconds":[],"commands":[]},"#,
            r#""scored_actions":0,"denied_attempts":0,"asked_attempts":0,"pending":{"call~1":{"record_id":"r","#,
            r#""verdict":"allow","returned":false,"action_score":0,"tool_name":"Bash","agent_id":"child","#,
            r#""prompt_id":"turn","decided_at":"","call_id":"call"}},"pending_order":["call~1"],"#,
            r#""settled":{},"settled_order":[],"agents":{},"prompts":0,"offer":null,"grants":[]}"#
        )
    );
}

#[test]
fn session_key_hides_raw_ids() {
    let key = session_key("claude-code", "../../etc/passwd");
    assert_eq!(key.len(), 32);
    assert!(key.chars().all(|c| c.is_ascii_hexdigit()));
}

/// Session directories and every missing parent are created owner-only; an
/// existing directory keeps its permissions.
#[cfg(unix)]
#[test]
fn private_dirs_are_owner_only_on_unix() {
    use std::os::unix::fs::PermissionsExt;
    let temp = tempfile::tempdir().unwrap();
    std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    let session = SessionHandle::open(temp.path(), "claude-code", "s1").unwrap();
    session.save().unwrap();
    let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(temp.path()), 0o755);
    assert_eq!(mode(&temp.path().join("sessions")), 0o700);
    assert_eq!(mode(&session.dir), 0o700);
}

/// The scratch directory for a call with no state directory is owner-only,
/// fresh, and removed with its contents when dropped.
#[cfg(unix)]
#[test]
fn the_scratch_dir_is_owner_only_and_removed_on_unix() {
    use std::os::unix::fs::PermissionsExt;
    let scratch = ScratchDir::create(Some(&std::env::temp_dir())).unwrap();
    let path = scratch.path().to_path_buf();
    assert!(path.starts_with(std::env::temp_dir()));
    let metadata = std::fs::symlink_metadata(&path).unwrap();
    assert!(metadata.is_dir());
    assert_eq!(metadata.permissions().mode() & 0o777, 0o700);
    std::fs::write(path.join("journal.jsonl"), b"{}\n").unwrap();
    drop(scratch);
    assert!(!path.exists());
}

/// On Windows the same directories get an owner-only ACL, and what the session
/// writes in them inherits it; an existing directory keeps its ACL.
#[cfg(windows)]
#[test]
fn private_dirs_are_owner_only_on_windows() {
    use crate::windows_security::{Untrusted, owner_only};
    let temp = tempfile::tempdir().unwrap();
    // An existing parent that grants Users read access stays as it is.
    let granted = std::process::Command::new("icacls")
        .arg(temp.path())
        .args(["/grant", "*S-1-5-32-545:(RX)"])
        .output()
        .unwrap();
    assert!(granted.status.success(), "{granted:?}");
    let before = owner_only(temp.path()).unwrap();
    assert!(
        matches!(&before, Err(Untrusted::Granted(_) | Untrusted::Owner)),
        "{before:?}"
    );
    let state = temp.path().join("hooks");
    let session = SessionHandle::open(&state, "claude-code", "s1").unwrap();
    session.save().unwrap();
    assert_eq!(owner_only(temp.path()).unwrap(), before);
    for dir in [state.clone(), state.join("sessions"), session.dir.clone()] {
        assert_eq!(owner_only(&dir).unwrap(), Ok(()), "{dir:?}");
    }
    // Files are created by the session, so their owner is the token's default
    // owner (Administrators when elevated); their ACL is the directory's.
    for file in ["lock", "state.json"] {
        match owner_only(&session.dir.join(file)).unwrap() {
            Ok(()) | Err(Untrusted::Owner) => {}
            other => panic!("{file}: {other:?}"),
        }
    }
}

#[cfg(windows)]
#[test]
fn the_scratch_dir_is_owner_only_and_removed_on_windows() {
    let scratch = ScratchDir::create(Some(&std::env::temp_dir())).unwrap();
    let path = scratch.path().to_path_buf();
    assert_eq!(
        crate::windows_security::owner_only(&path).unwrap(),
        Ok(()),
        "{path:?}"
    );
    std::fs::write(path.join("journal.jsonl"), b"{}\n").unwrap();
    drop(scratch);
    assert!(!path.exists());
}

#[test]
fn no_supplied_temporary_directory_makes_no_scratch_dir() {
    assert_eq!(
        ScratchDir::create(None).err().map(|error| error.kind()),
        Some(std::io::ErrorKind::NotFound)
    );
    assert_eq!(
        ScratchDir::create(Some(Path::new("relative-temp")))
            .err()
            .map(|error| error.kind()),
        Some(std::io::ErrorKind::InvalidInput)
    );
}
