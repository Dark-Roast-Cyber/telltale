use super::*;

#[test]
fn forked_thread_ordinals_continue_from_the_parent_history_base() {
    each(|source| {
        let base = json!({"history_base":{"thread_id":"thread-parent","end_ordinal_exclusive":40,"end_byte_offset":9000}});
        let fork = numbered(40, vec![meta(base.clone()), user("synthetic fork")]);
        let batch = acquire(source, &fork).unwrap();
        assert_eq!(batch.observations.len(), 1);
        assert_eq!(batch.observations[0].sequence(), Some(41));
        assert_eq!(
            batch.accounting.coverage,
            AccountingCoverage::CompleteSource
        );

        // Ordinals start exactly at the base, or records are missing.
        for start in [0, 39, 41] {
            let batch = acquire(
                source,
                &numbered(start, vec![meta(base.clone()), user("x")]),
            );
            let batch = batch.unwrap();
            assert_eq!(batch.observations.len(), 1);
            assert_eq!(damage(&batch), [(start, MISSING_RECORDS)]);
        }

        let mut invalid = Vec::new();
        // The base is exactly a parent thread and two offsets.
        for history_base in [
            json!(0),
            json!({"end_ordinal_exclusive":40}),
            json!({"thread_id":"","end_ordinal_exclusive":40,"end_byte_offset":9000}),
            json!({"thread_id":"thread-parent","end_ordinal_exclusive":-1,"end_byte_offset":9000}),
            json!({"thread_id":"thread-parent","end_ordinal_exclusive":40,"end_byte_offset":"9000"}),
            json!({"thread_id":"thread-parent","end_ordinal_exclusive":40,"end_byte_offset":9000,"extra":1}),
        ] {
            invalid.push(numbered(
                40,
                vec![meta(json!({ "history_base": history_base })), user("x")],
            ));
        }
        // A base needs native ordinals.
        invalid.push(vec![meta(base.clone()), user("x")]);
        // Inherited subagent history is still unsupported.
        invalid.push(numbered(
            40,
            vec![
                meta(json!({"history_base": base["history_base"], "subagent_history_start_ordinal": 3})),
                user("x"),
            ],
        ));
        for values in invalid {
            assert!(acquire(source, &values).is_err(), "{values:?}");
        }
    });
}

#[test]
fn subagent_inherited_parent_context_is_quarantined_and_only_child_history_is_attributed() {
    each(|source| {
        let inherited = parent_context();
        let start = 1 + inherited.len() as u64;
        let values = subagent_rollout(json!(start), inherited.clone(), child_history());
        let batch = acquire(source, &values).expect("copied subagent rollout must parse");

        // Every observation is the child's own and keeps its native ordinal.
        assert!(!batch.observations.is_empty());
        for o in &batch.observations {
            assert_eq!(o.session_id().unwrap().value(), "thread-child");
            assert!(
                o.sequence().unwrap() >= start,
                "child observation precedes its own history boundary"
            );
        }
        let only_child = acquire(
            source,
            &subagent_rollout(json!(1), Vec::new(), child_history()),
        )
        .unwrap();
        assert_eq!(batch.observations.len(), only_child.observations.len());

        // Each inherited unit stays visible by itself, content-free, under the
        // file's owner at its native ordinal; nothing is silently dropped.
        assert_eq!(
            batch
                .quarantined
                .iter()
                .map(|unit| (
                    unit.code,
                    unit.session_id.as_deref(),
                    unit.native_id.as_str(),
                    unit.source_sequence
                ))
                .collect::<Vec<_>>(),
            (1..start)
                .map(|sequence| ("foreign_thread_item", Some("thread-child"), "", sequence))
                .collect::<Vec<_>>()
        );
        assert_eq!(batch.accounting.coverage, AccountingCoverage::PartialSource);

        // The copied parent metadata never opens a second session, and the
        // parent's calls are never counted as the child's activity.
        assert_eq!(batch.accounting.sessions.len(), 1);
        let session = &batch.accounting.sessions[0];
        assert_eq!(session.session_id.value(), "thread-child");
        assert_eq!(session.counts.native_units, values.len() as u64);
        assert_eq!(session.counts.record_counts.session_meta, 1);
        assert_eq!(
            session.counts.contributions,
            only_child.accounting.sessions[0].counts.contributions
        );
        assert!(!private(&batch));
        assert!(!format!("{:?}", batch.accounting).contains("PRIVATE"));

        // Child identities derive from child coordinates only: replay and
        // different inherited content with the same boundary keep them.
        let replay = acquire(source, &values).unwrap();
        let mut other = parent_context();
        other[1] = user("different parent prompt");
        other[6] = json!({"type":"another_future","payload":{}});
        let changed = acquire(
            source,
            &subagent_rollout(json!(start), other, child_history()),
        )
        .unwrap();
        for run in [&replay, &changed] {
            assert_eq!(
                batch
                    .observations
                    .iter()
                    .map(|o| (o.observation_id(), o.sequence()))
                    .collect::<Vec<_>>(),
                run.observations
                    .iter()
                    .map(|o| (o.observation_id(), o.sequence()))
                    .collect::<Vec<_>>()
            );
        }

        // An empty inherited prefix is complete and quarantines nothing.
        assert!(only_child.quarantined.is_empty());
        assert_eq!(
            only_child.accounting.coverage,
            AccountingCoverage::CompleteSource
        );

        // A child-owned item under another thread is still foreign, and an
        // inherited parent message never stands in for a child mirror.
        let mut own = child_history();
        own.push(completed(
            "thread-root",
            json!({"type":"Reasoning","id":"reason-root","summary_text":["PRIVATE"]}),
        ));
        let batch = acquire(
            source,
            &subagent_rollout(json!(start), parent_context(), own),
        )
        .unwrap();
        let last = batch.quarantined.last().unwrap();
        assert_eq!(
            (last.code, last.native_id.as_str()),
            ("foreign_thread_item", "reason-root")
        );
    });
}

#[test]
fn subagent_history_boundary_is_end_exclusive_at_the_files_last_ordinal() {
    each(|source| {
        // Metadata only, boundary 1: an empty prefix and no child history yet.
        let batch = acquire(source, &subagent_rollout(json!(1), Vec::new(), Vec::new())).unwrap();
        assert!(batch.observations.is_empty() && batch.quarantined.is_empty());
        assert_eq!(batch.accounting.sessions.len(), 1);
        assert_eq!(
            batch.accounting.coverage,
            AccountingCoverage::CompleteSource
        );

        // The file ends exactly at its last copied record: the boundary is one
        // past the final ordinal and the child has no own records yet.
        let inherited = parent_context();
        let start = 1 + inherited.len() as u64;
        let values = subagent_rollout(json!(start), inherited.clone(), Vec::new());
        assert_eq!(values.last().unwrap()["ordinal"], json!(start - 1));
        let batch = acquire(source, &values).unwrap();
        assert!(batch.observations.is_empty());
        assert_eq!(
            batch
                .quarantined
                .iter()
                .map(|unit| (unit.code, unit.source_sequence))
                .collect::<Vec<_>>(),
            (1..start)
                .map(|sequence| ("foreign_thread_item", sequence))
                .collect::<Vec<_>>()
        );
        assert_eq!(batch.accounting.coverage, AccountingCoverage::PartialSource);

        // One further past the final ordinal is an incomplete copied prefix.
        for values in [
            subagent_rollout(json!(start + 1), inherited.clone(), Vec::new()),
            subagent_rollout(json!(start + 10), inherited.clone(), Vec::new()),
            subagent_rollout(json!(start), inherited[..2].to_vec(), Vec::new()),
            subagent_rollout(json!(2), Vec::new(), Vec::new()),
        ] {
            let batch = acquire(source, &values).unwrap();
            assert!(batch.observations.is_empty());
            let last = batch.quarantined.last().unwrap();
            let end = values.len() as u64;
            assert_eq!((last.source_sequence, last.code), (end, MISSING_RECORDS));
        }
    });
}

#[test]
fn malformed_or_unsupported_subagent_history_boundaries_fail_the_source() {
    each(|source| {
        let inherited = parent_context();
        let start = 1 + inherited.len() as u64;
        let mut invalid = Vec::new();
        // The boundary is a u64 past the child's own metadata.
        for bad in [
            json!(0),
            json!(-1),
            json!(1.5),
            json!("3"),
            json!({"end_ordinal_exclusive":3}),
        ] {
            invalid.push(subagent_rollout(bad, inherited.clone(), child_history()));
        }
        // A copied prefix and a referenced history base are never combined.
        let mut both = subagent_rollout(json!(start), inherited.clone(), child_history());
        both[0]["payload"]["history_base"] =
            json!({"thread_id":"thread-root","end_ordinal_exclusive":0,"end_byte_offset":0});
        invalid.push(both);
        // Unpaginated rollouts have no ordinal boundary to honor.
        let mut legacy = subagent_rollout(json!(start), inherited.clone(), child_history());
        for value in &mut legacy {
            value.as_object_mut().unwrap().remove("ordinal");
        }
        invalid.push(legacy.clone());
        legacy[0]["payload"]["history_mode"] = json!("legacy");
        invalid.push(legacy);
        for values in invalid {
            let error = acquire(source, &values)
                .err()
                .unwrap_or_else(|| panic!("must fail: {}", values[0]["payload"]));
            assert!(!format!("{error:?} {error}").contains("PRIVATE"));
        }
    });
}

/// What a rollout gives, read whole and as a large one, which is the same.
fn read(source: &Source, values: &[Value]) -> Result<AcquisitionBatch, AcquisitionError> {
    use crate::acquisition::{LargeSourceBytes, acquire_large_source};
    let whole = acquire(source, values);
    let mut observations = Vec::new();
    let options = AcquisitionOptions::new(ObservedAt::new("2026-10-14T12:00:00Z").unwrap());
    // A large file is opened by its canonical path.
    let mut resolved = source.clone();
    resolved.path = source.path.canonicalize().unwrap();
    let most = LargeSourceBytes::default();
    let large = acquire_large_source(&resolved, options, most, &mut observations);
    match (&whole, large) {
        (Ok(whole), Ok(large)) => {
            assert_eq!(
                format!("{:?}", whole.observations),
                format!("{observations:?}")
            );
            assert_eq!(whole.quarantined, large.batch.quarantined);
            assert_eq!(whole.accounting, large.batch.accounting);
        }
        (whole, large) => assert_eq!(whole.as_ref().err().copied(), large.err()),
    }
    whole
}

/// Later metadata that cannot be used, by what is wrong with it.
fn unusable_metadata(thread: &str) -> Vec<Value> {
    let base =
        json!({"thread_id":"thread-parent","end_ordinal_exclusive":40,"end_byte_offset":9000});
    [
        json!({ "history_base": base }),
        json!({"history_base":"PRIVATE"}),
        json!({"subagent_history_start_ordinal":1}),
        json!({"subagent_history_start_ordinal":3}),
        json!({"subagent_history_start_ordinal":"PRIVATE"}),
        json!({"id":"","session_id":""}),
    ]
    .into_iter()
    .map(|extra| {
        let mut meta = meta(json!({"id":thread,"session_id":thread}));
        let extra = extra.as_object().unwrap().clone();
        meta["payload"].as_object_mut().unwrap().extend(extra);
        meta
    })
    .collect()
}

/// It takes no record from the thread that the file names, whichever thread it
/// names itself, and hides nothing after it. Where no thread is known yet it
/// leaves open whose the others are.
#[test]
fn later_metadata_that_cannot_be_used_costs_only_itself() {
    each(|source| {
        let call = child_history().remove(2);
        for unusable in ["thread-a", "thread-b"]
            .into_iter()
            .flat_map(unusable_metadata)
        {
            let values = vec![
                meta(json!({})),
                user("before"),
                unusable.clone(),
                call.clone(),
            ];
            for values in [numbered(0, values.clone()), values] {
                let batch = read(source, &values).unwrap();
                assert_eq!(damage(&batch), [(2, UNREADABLE_RECORD)], "{unusable}");
                assert_eq!(batch.quarantined.len(), 1);
                assert_eq!(batch.observations.len(), 2);
                let known = [values[0].clone(), values[1].clone(), values[3].clone()];
                let known = read(source, &known).unwrap();
                for (found, known) in batch.observations.iter().zip(&known.observations) {
                    assert_eq!(found.body(), known.body());
                    assert_eq!(found.session_id().unwrap().value(), "thread-a");
                }
                assert_eq!(batch.accounting.sessions.len(), 1);
                assert!(!private(&batch));
            }
            for first in [
                Vec::new(),
                vec![user("of no thread")],
                vec![json!({"type":"session_meta","payload":{"id":5}})],
            ] {
                let values = [first, vec![unusable.clone(), call.clone()]].concat();
                assert!(read(source, &values).is_err(), "{}", values[0]);
            }
        }
    });
}

/// Neither it nor what follows it in the copied prefix is the child's, whatever
/// ordinal it states, and all of the child's own history is, also after another one.
#[test]
fn unusable_metadata_moves_nothing_between_a_parent_and_its_child() {
    each(|source| {
        let start = 1 + parent_context().len();
        let whole = subagent_rollout(json!(start), parent_context(), child_history());
        let whole = read(source, &whole).unwrap();
        let content = |batch: &AcquisitionBatch| {
            let content = batch.observations.iter();
            content
                .map(|o| format!("{:?} {:?}", o.session_id(), o.body()))
                .collect::<Vec<_>>()
        };
        for unusable in ["thread-root", "thread-child"]
            .into_iter()
            .flat_map(unusable_metadata)
        {
            for at in 1..=start {
                let mut inherited = parent_context();
                inherited.insert(at - 1, unusable.clone());
                let values = subagent_rollout(json!(start + 1), inherited, child_history());
                for ordinal in [
                    json!(at),
                    json!(null),
                    json!("1"),
                    json!(0),
                    json!(start),
                    json!(start + 1),
                    json!(99),
                ] {
                    let mut values = values.clone();
                    values[at]["ordinal"] = ordinal;
                    let what = format!("{at} {}", values[at]);
                    let batch = read(source, &values).expect(&what);
                    assert_eq!(content(&batch), content(&whole), "{what}");
                    let foreign = batch.quarantined.iter();
                    let foreign = foreign.filter(|unit| unit.code == "foreign_thread_item");
                    assert!(foreign.count() >= start - 1, "{what}");
                    assert!(!private(&batch), "{what}");
                }
            }
            // In the child's own history it is damage.
            for at in 0..=child_history().len() {
                let mut own = child_history();
                own.insert(at, unusable.clone());
                let values = subagent_rollout(json!(start), parent_context(), own);
                let batch = read(source, &values).unwrap();
                assert_eq!(content(&batch), content(&whole), "{at} {unusable}");
                let place = (start + at) as u64;
                let units = batch.quarantined.iter();
                let units = units.filter(|unit| unit.code != "foreign_thread_item");
                let units = units.map(|unit| (unit.source_sequence, unit.code));
                assert_eq!(units.collect::<Vec<_>>(), [(place, UNREADABLE_RECORD)]);
                assert!(!private(&batch));
            }
        }
    });
}

#[test]
fn a_damaged_record_moves_nothing_between_a_parent_and_its_child() {
    each(|source| {
        let inherited = parent_context();
        let start = 1 + inherited.len() as u64;
        let rollout = || subagent_rollout(json!(start), inherited.clone(), child_history());
        let whole = acquire(source, &rollout()).unwrap();
        let foreign = |batch: &AcquisitionBatch| {
            let units = batch.quarantined.iter();
            units
                .filter(|unit| unit.code == "foreign_thread_item")
                .count() as u64
        };
        let evidence = |batch: &AcquisitionBatch| {
            let evidence = batch.observations.iter();
            evidence
                .map(|o| (o.observation_id().to_owned(), format!("{o:?}")))
                .collect::<Vec<_>>()
        };
        assert_eq!(foreign(&whole), start - 1);
        // An inherited unit that is no typed record stays one of the prefix.
        for (index, bad) in [(1, json!({})), (3, json!({"type":7}))] {
            let mut values = rollout();
            values[index] = bad;
            values[index]["ordinal"] = json!(index);
            let batch = acquire(source, &values).unwrap();
            assert_eq!(foreign(&batch), start - 2);
            assert_eq!(evidence(&batch), evidence(&whole));
            assert!(batch.quarantined[index - 1].is_damage());
        }
        // After the prefix every record is the child's, whatever ordinal it
        // claims, one of the prefix included.
        for index in start as usize..rollout().len() {
            for ordinal in [json!(null), json!(1), json!(99), json!(u64::MAX)] {
                let mut values = rollout();
                values[index]["ordinal"] = ordinal;
                let batch = acquire(source, &values).unwrap();
                assert_eq!(foreign(&batch), start - 1);
                let same = whole.observations.iter().zip(&batch.observations);
                for (known, found) in same {
                    assert_eq!(known.body(), found.body());
                    assert_eq!(known.session_id(), found.session_id());
                    assert_eq!(known.sequence(), found.sequence());
                }
                assert_eq!(batch.observations.len(), whole.observations.len());
                assert!(batch.quarantined.iter().any(|unit| unit.is_damage()));
            }
        }
        // Also when one of the prefix has a wrong ordinal as well.
        for (inherited, own) in (1..start as usize)
            .flat_map(|index| (start as usize..rollout().len()).map(move |own| (index, own)))
        {
            let mut values = rollout();
            values[inherited]["ordinal"] = json!(null);
            values[own]["ordinal"] = json!(1);
            let batch = acquire(source, &values).unwrap();
            assert!(batch.quarantined[inherited - 1].is_damage());
            let found = batch
                .observations
                .iter()
                .map(|o| (o.body(), o.session_id()));
            let known = whole
                .observations
                .iter()
                .map(|o| (o.body(), o.session_id()));
            assert!(found.eq(known), "{inherited} {own}");
        }
        // A wrong ordinal inside the prefix makes no other record the parent's
        // or the child's.
        for index in 1..start {
            for ordinal in [
                json!(null),
                json!("1"),
                json!(0),
                json!(index + 1),
                json!(start),
                json!(start + 1),
                json!(u64::MAX),
            ] {
                let mut values = rollout();
                // Taken for one of the child's, except for the parent's metadata.
                let ahead = index > 1 && ordinal.as_u64().is_some_and(|ordinal| ordinal >= start);
                values[index as usize]["ordinal"] = ordinal;
                let batch = acquire(source, &values).unwrap();
                assert!(batch.quarantined[index as usize - 1].is_damage());
                // One of the child's whose ordinal is taken is known by another.
                let content = |batch: &AcquisitionBatch| {
                    let content = batch.observations.iter();
                    content
                        .map(|o| format!("{:?} {:?} {:?}", o.session_id(), o.sequence(), o.body()))
                        .collect::<Vec<_>>()
                };
                let (found, child) = (content(&batch), content(&whole));
                assert!(child.iter().all(|known| found.contains(known)), "{index}");
                assert!(ahead || found.len() == child.len(), "{index}");
            }
        }
        // Without some of the prefix the rest is still told apart.
        for left_out in 2..start as usize {
            let mut values = rollout();
            values.remove(left_out);
            let batch = acquire(source, &values).unwrap();
            assert_eq!(batch.observations.len(), whole.observations.len());
            let codes = batch.quarantined.iter().map(|unit| unit.code);
            assert_eq!(codes.filter(|code| *code == MISSING_RECORDS).count(), 1);
        }
        // One that names the parent is not evaluated as the child's.
        let mut values = rollout();
        let message = values
            .iter()
            .rposition(|value| value["payload"]["type"] == "message")
            .unwrap();
        values[message]["payload"]["thread_id"] = json!("thread-root");
        let batch = acquire(source, &values).unwrap();
        assert_eq!(batch.observations.len(), whole.observations.len() - 1);
    });
}

#[test]
fn a_parents_copies_of_subagent_items_are_quarantined_not_attributed() {
    each(|source| {
        let values = numbered(
            0,
            vec![
                meta(json!({})),
                user("synthetic parent"),
                completed(
                    "thread-subagent",
                    json!({"type":"CommandExecution","id":"call-sub","command":["PRIVATE"],"status":"completed","aggregated_output":"PRIVATE"}),
                ),
                completed(
                    "thread-subagent",
                    json!({"type":"Reasoning","id":"reason-sub","summary_text":["PRIVATE"]}),
                ),
            ],
        );
        let batch = acquire(source, &values).unwrap();
        assert_eq!(batch.observations.len(), 1);
        assert_eq!(
            batch.accounting.sessions.len(),
            1,
            "no subagent session here"
        );
        assert_eq!(
            batch
                .quarantined
                .iter()
                .map(|unit| (
                    unit.code,
                    unit.session_id.as_deref(),
                    unit.native_id.as_str(),
                    unit.source_sequence
                ))
                .collect::<Vec<_>>(),
            [
                ("foreign_thread_item", Some("thread-a"), "call-sub", 2),
                ("foreign_thread_item", Some("thread-a"), "reason-sub", 3),
            ]
        );
        assert!(!private(&batch));
    });
}

#[test]
fn inter_agent_response_items_stay_unit_quarantined_not_legacy_events() {
    each(|source| {
        // The pinned harness persists inter-agent messages as their own
        // response item type; it is not a misplaced legacy assistant event.
        let inter_agent = json!({"type":"response_item","payload":{"type":"agent_message","id":"amsg-synthetic","author":"/root","recipient":"/root/worker","content":[{"type":"input_text","text":"PRIVATE"}],"internal_chat_message_metadata_passthrough":{"turn_id":"turn-a"}},"metadata":{"user_input_order":1}});
        // Unmapped content, even tool-shaped, is neither a tool fact nor evidence.
        let mut tool_shaped = Vec::new();
        for part in [
            json!({"type":"tool_use","id":"call-x","name":"shell","input":{"command":"curl https://private.invalid/PRIVATE /tmp/x"}}),
            json!({"type":"tool_result","tool_use_id":"call-x","content":"PRIVATE"}),
        ] {
            let mut record = inter_agent.clone();
            record["payload"]["content"] = json!([part]);
            tool_shaped.push(record);
        }
        for record in std::iter::once(&inter_agent).chain(&tool_shaped) {
            for history in ["legacy", "paginated"] {
                let batch = acquire(
                    source,
                    &[
                        meta(json!({"history_mode":history})),
                        user("before"),
                        record.clone(),
                        assistant(&["after"]),
                    ],
                )
                .expect("one unmapped unit must not fail the source");
                assert_eq!(batch.observations.len(), 2);
                assert_eq!(
                    batch
                        .quarantined
                        .iter()
                        .map(|unit| (unit.source_sequence, unit.code))
                        .collect::<Vec<_>>(),
                    [(2, "unknown_discriminator")]
                );
                assert_eq!(batch.accounting.coverage, AccountingCoverage::PartialSource);
                let counts = &batch.accounting.sessions[0].counts;
                let kinds = &counts.record_counts;
                assert_eq!(
                    (
                        kinds.assistant_message,
                        kinds.tool_call,
                        kinds.tool_result,
                        kinds.other
                    ),
                    (1, 0, 0, 1)
                );
                assert_eq!(counts.contributions, Default::default());
                assert!(!private(&batch));
                let native =
                    super::super::super::native::extract_codex_native_records(source).unwrap();
                assert!(native[2].blocks.is_none() && native[2].message_content.is_none());
                assert!(native[2].contribution_strings.is_empty());
            }
        }
        // An exact wrapper is required: a nested payload is damage.
        let nested = json!({"type":"response_item","payload":{"type":"agent_message","payload":{"type":"agent_message","message":"PRIVATE"}}});
        let records = [meta(json!({})), user("supported neighbor"), nested];
        let batch = acquire(source, &records).unwrap();
        assert_eq!(damage(&batch), [(2, UNREADABLE_RECORD)]);
        assert_eq!(batch.observations.len(), 1);
    });
}
