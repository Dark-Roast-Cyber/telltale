//! Assistant content stored as `session_part` rows. The DDL mirrors OpenCode
//! v2.6.6 (`packages/core/src/database/schema.gen.ts` at
//! bd15a6c20e7fc1af357e209f5627f184e644c40c).

use super::*;
use crate::acquisition::{ResumePosition, SourceRead, acquire_resumable, resume_descriptor};
use crate::sources::opencode::bounds::{Bounds, PRODUCTION, with_bounds};
use crate::sources::opencode::session_part::{self, Late, UNPLACED};

const PART_TABLE: &str = "
CREATE TABLE `session_part` (
  `message_id` text NOT NULL, `session_id` text NOT NULL, `ordinal` integer NOT NULL,
  `type` text NOT NULL, `call_id` text, `time_created` integer NOT NULL,
  `time_updated` integer NOT NULL, `data` text NOT NULL,
  CONSTRAINT `session_part_pk` PRIMARY KEY(`message_id`, `ordinal`),
  CONSTRAINT `fk_session_part_message_id_session_message_id_fk` FOREIGN KEY (`message_id`) REFERENCES `session_message`(`id`) ON DELETE CASCADE,
  CONSTRAINT `fk_session_part_session_id_session_v2_id_fk` FOREIGN KEY (`session_id`) REFERENCES `session_v2`(`id`) ON DELETE CASCADE
);
CREATE INDEX `session_part_session_message_idx` ON `session_part` (`session_id`,`message_id`,`ordinal`);
";
const MESSAGE_INDEX: &str = "CREATE INDEX `session_message_session_type_seq_idx` ON `session_message` (`session_id`,`type`,`seq`)";
const MINUTE: i64 = 60_000;

mod containment;
mod limits;
mod look_back;
mod orphans;
mod told_twice;

fn store() -> Store {
    let store = Store::v2();
    store.connection.execute_batch(PART_TABLE).unwrap();
    store.connection.execute(MESSAGE_INDEX, []).unwrap();
    store
}

impl Store {
    fn part(&self, message: &str, ordinal: i64, updated: i64, data: Value) {
        self.connection
            .execute(
                "insert into session_part select ?1, session_id, ?2, ?3, ?4, ?5, ?5, ?6 from session_message where id = ?1",
                rusqlite::params![
                    message,
                    ordinal,
                    data["type"].as_str().unwrap(),
                    data["id"].as_str(),
                    updated,
                    data.to_string()
                ],
            )
            .unwrap();
    }

    /// An assistant message whose content is one completed call as a part.
    fn call_message(&self, id: &str, seq: i64, updated: i64, part_updated: i64) {
        self.call_message_in("ses_synthetic", id, seq, updated, part_updated);
    }

    fn call_message_in(&self, session: &str, id: &str, seq: i64, updated: i64, part_updated: i64) {
        self.message_in(session, id, seq, updated, assistant(json!([]), T0));
        self.part(id, 0, part_updated, call(id));
    }

    fn set_part_time(&self, message: &str, updated: i64) {
        self.connection
            .execute(
                "update session_part set time_updated = ?2 where message_id = ?1",
                rusqlite::params![message, updated],
            )
            .unwrap();
    }

    fn read(&self, read: SourceRead) -> Result<AcquisitionBatch, AcquisitionError> {
        acquire_resumable(
            &self.source,
            AcquisitionOptions::new(ObservedAt::new(OBSERVED_AT).unwrap()),
            read,
        )
    }

    fn resume(&self, positions: &[ResumePosition]) -> SourceRead {
        resume_descriptor(&self.source).unwrap().resume(positions)
    }
}

fn call(id: &str) -> Value {
    completed_tool(id, "bash", json!({"command": format!("ls {id}")}), "ok", T0)
}

fn at(stream: &'static str, checkpoint: i64) -> ResumePosition {
    ResumePosition {
        stream,
        checkpoint,
        draining: false,
        continue_after: None,
    }
}

/// Distinct native ids in returned order.
fn messages(batch: &AcquisitionBatch) -> Vec<String> {
    let mut ids: Vec<String> = Vec::new();
    for (id, ..) in shape(batch) {
        if ids.last() != Some(&id) {
            ids.push(id);
        }
    }
    ids
}

fn sorted(batch: &AcquisitionBatch) -> Vec<String> {
    let mut ids = messages(batch);
    ids.sort_unstable();
    ids
}

fn quarantine_codes(batch: &AcquisitionBatch) -> Vec<&'static str> {
    batch.quarantined.iter().map(|unit| unit.code).collect()
}

fn content() -> Vec<Value> {
    vec![
        json!({"type": "reasoning", "text": "private-reasoning-marker", "time": {"created": T0}}),
        json!({"type": "text", "text": "Working on it."}),
        call("call_done"),
        tool_entry(
            "call_running",
            Some(true),
            json!({"status": "running", "input": {"command": "sleep 1"}, "metadata": {}}),
            json!({"created": T0, "ran": T0 + 1}),
        ),
        tool_entry(
            "call_failed",
            None,
            json!({"status": "error", "input": {"command": "false"}, "error": {"type": "aborted", "message": "declined"}}),
            json!({"created": T0, "completed": T0 + 2}),
        ),
    ]
}

#[test]
fn parts_map_to_the_observations_and_identities_of_the_same_inline_content() {
    let inline = store();
    inline.message("msg", 1, T0 + 9, assistant(json!(content()), T0));
    let parts = store();
    parts.message("msg", 1, T0 + 9, assistant(json!([]), T0));
    // Insertion order is not content order.
    for (ordinal, entry) in content().into_iter().enumerate().rev() {
        parts.part("msg", ordinal as i64, T0 + 3, entry);
    }
    let (inline, parts) = (inline.acquire_default(), parts.acquire_default());
    assert_eq!(shape(&parts).len(), 7);
    assert_eq!(identities(&parts), identities(&inline));
    assert_eq!(
        format!("{:?}", parts.observations),
        format!("{:?}", inline.observations)
    );
    assert_eq!(parts.accounting.sessions, inline.accounting.sessions);
    assert_eq!(parts.accounting.tool_table, inline.accounting.tool_table);
    assert!(parts.quarantined.is_empty());
}

/// A downgrade leaves both shapes on one message. OpenCode reads the parts and
/// then the inline entries, and later moves them to exactly those ordinals.
#[test]
fn a_message_with_both_shapes_reads_each_entry_once_at_its_future_ordinal() {
    let store = store();
    let entries = content();
    store.message(
        "msg",
        1,
        T0 + 9,
        // `call_done` is stored in both shapes.
        assistant(json!([entries[2], entries[3], entries[1]]), T0),
    );
    for (ordinal, entry) in entries[..3].iter().enumerate() {
        store.part("msg", ordinal as i64, T0 + 3, entry.clone());
    }
    let both = store.acquire_default();
    let stages = shape(&both)
        .into_iter()
        .map(|(_, child, stage)| (child, stage))
        .collect::<Vec<_>>();
    assert_eq!(
        stages,
        [
            (1, ObservationStage::MessageObserved),
            (2, ObservationStage::ToolRequested),
            (2, ObservationStage::ToolResultReturned),
            (4, ObservationStage::ToolRequested),
            (4, ObservationStage::ToolExecutionStarted),
            (5, ObservationStage::MessageObserved),
        ]
    );
    // The move itself changes no identity.
    store.update("msg", T0 + 10, assistant(json!([]), T0));
    store.part("msg", 3, T0 + 10, entries[2].clone());
    store.part("msg", 4, T0 + 10, entries[3].clone());
    store.part("msg", 5, T0 + 10, entries[1].clone());
    let moved = identities(&store.acquire_default());
    for (key, id) in identities(&both) {
        assert_eq!(moved.get(&key), Some(&id));
    }
}

#[test]
fn a_part_updated_after_the_cursor_passed_its_message_is_read_again() {
    let store = store();
    store.call_message("msg_old", 1, T0, T0);
    store.message("msg_new", 2, T0 + HOUR, user("next", T0));
    let first = store.acquire_default();
    assert_eq!(
        first.progress,
        AcquisitionProgress::OpenCodeSessionMessages {
            message_max_time_updated: Some(T0 + HOUR),
            window_complete: true
        }
    );
    assert_eq!(first.progress.stream(), Some("session_part"));
    let position = at("session_part", T0 + HOUR);
    let resumed = store.resume(&[position]);
    assert_eq!(messages(&store.read(resumed).unwrap()), ["msg_new"]);

    // Only the part row changes, as OpenCode writes a late tool result.
    store.set_part_time("msg_old", T0 + 2 * HOUR);
    let batch = store.read(resumed).unwrap();
    assert_eq!(messages(&batch), ["msg_old", "msg_new"]);
    assert_eq!(batch.progress.high_water(), Some(T0 + 2 * HOUR));
    // The new position is held by a part alone, which is no regression.
    let settled = store
        .read(store.resume(&[at("session_part", T0 + 2 * HOUR)]))
        .unwrap();
    assert_eq!(messages(&settled), ["msg_old"]);
    // A store without that change is one.
    store.set_part_time("msg_old", T0);
    assert_eq!(
        store
            .read(store.resume(&[at("session_part", T0 + 2 * HOUR)]))
            .err(),
        Some(AcquisitionError::ResumeRegressed)
    );
}

/// A step's end rewrites its message row, so a finished message comes back by
/// its own time and the parts of older messages are not looked at.
#[test]
fn a_finished_step_is_read_again_by_its_message_row() {
    let store = store();
    store.call_message("msg_step", 1, T0, T0 + HOUR);
    store.session("ses_other");
    store.message_in("ses_other", "msg_other", 1, T0 + 2 * HOUR, user("hi", T0));
    // The session's newer user message does not end the running step.
    store.message("msg_queued", 2, T0 + 1, user("queued", T0));
    let position = |time| store.resume(&[at("session_part", time)]);
    let running = store.read(position(T0 + HOUR)).unwrap();
    assert_eq!(sorted(&running), ["msg_other", "msg_step"]);
    // Read while it ran, its position passed by another session, then ended.
    store.update("msg_step", T0 + 3 * HOUR, assistant(json!([]), T0));
    let ended = store.read(position(T0 + 2 * HOUR)).unwrap();
    assert_eq!(sorted(&ended), ["msg_other", "msg_step"]);
    assert_eq!(ended.progress.high_water(), Some(T0 + 3 * HOUR));
    store.call_message("msg_next", 3, T0 + 4 * HOUR, T0 + 5 * HOUR);
    assert_eq!(
        session_part::late_messages(&store.connection, Late::From(T0 + 4 * HOUR), 10)
            .unwrap()
            .0
            .into_values()
            .map(|late| late.newest)
            .collect::<Vec<_>>(),
        [T0 + 5 * HOUR]
    );
}

/// Every page size and row limit delivers each message once, in the order of
/// its own time, or at its newest change when the read starts after that, and a
/// cut never splits or skips a tied timestamp.
#[test]
fn late_and_tied_parts_are_selected_once_whatever_the_page_and_cut() {
    let store = store();
    for session in ["ses_a", "ses_d", "ses_f"] {
        store.session(session);
    }
    // Steps that still run in three sessions, and finished ones.
    store.call_message_in("ses_a", "msg_a", 1, T0 + 10, T0 + 40);
    store.call_message("msg_b", 2, T0 + 20, T0 + 20);
    store.call_message("msg_c", 3, T0 + 30, T0 + 25);
    // Two late parts: only the newest places the message.
    store.call_message_in("ses_d", "msg_d", 4, T0 + 11, T0 + 30);
    store.part("msg_d", 1, T0 + 41, call("second"));
    // Tied with msg_a by its own time, and with msg_d by its part's.
    store.call_message("msg_e", 5, T0 + 40, T0 + 1);
    store.call_message_in("ses_f", "msg_f", 6, T0 + 12, T0 + 41);
    let (late, late_from) =
        session_part::late_messages(&store.connection, Late::From(i64::MIN), 10).unwrap();
    assert_eq!(late.len(), 3);
    // By rowid, with the row's own time and that of its newest change.
    let stored = [
        ("msg_a", T0 + 10, T0 + 40),
        ("msg_b", T0 + 20, T0 + 20),
        ("msg_c", T0 + 30, T0 + 30),
        ("msg_d", T0 + 11, T0 + 41),
        ("msg_e", T0 + 40, T0 + 40),
        ("msg_f", T0 + 12, T0 + 41),
    ];
    let selection = |min_time_updated, limit, page_size| {
        let (records, truncated, next) = session_message::extract_incremental_messages(
            &store.connection,
            &IncrementalSelection {
                late: Some(&late),
                late_from,
                min_time_updated,
                parts_only_below: None,
                limit,
                page_size,
                read_bytes: usize::MAX,
            },
            &mut SqliteAdmission::default(),
            &mut Vec::new(),
        )
        .unwrap();
        let keys = records
            .into_iter()
            .map(|record| (record.source_id, record.time_updated))
            .collect::<Vec<_>>();
        (keys, truncated, next)
    };
    for page in 1..=8 {
        for min in [i64::MIN, T0 + 20, T0 + 21, T0 + 40, T0 + 41, T0 + 42] {
            let mut wanted = stored
                .iter()
                .map(|&(id, own, newest)| (id.to_owned(), if own >= min { own } else { newest }))
                .filter(|(_, time)| *time >= min)
                .collect::<Vec<_>>();
            wanted.sort_by_key(|(_, time)| *time);
            for limit in 1..=7 {
                let (keys, truncated, next) = selection(min, limit, page);
                // The first timestamp is read whole.
                let tied = wanted.iter().take_while(|key| key.1 == wanted[0].1);
                let cut = wanted.len().min(limit as usize).max(tied.count());
                assert_eq!(keys, wanted[..cut], "page {page} min {min} limit {limit}");
                assert_eq!(truncated, wanted.len() > cut);
                assert_eq!(next, wanted.get(cut).map(|(_, time)| *time));
            }
        }
    }
    // Bootstrap samples the messages that changed last.
    let mut expected = stored;
    expected.sort_by_key(|(_, _, newest)| *newest);
    for limit in 1..=6usize {
        let batch = store
            .acquire(OpenCodeSqliteReadOptions {
                message_limit: limit as i64,
                ..OpenCodeSqliteReadOptions::default()
            })
            .unwrap();
        let ids = sorted(&batch);
        let mut wanted = expected[expected.len() - limit..]
            .iter()
            .map(|(id, ..)| (*id).to_owned())
            .collect::<Vec<_>>();
        wanted.sort_unstable();
        assert_eq!(ids, wanted, "limit {limit}");
        assert_eq!(batch.progress.high_water(), Some(T0 + 41));
    }
}

/// A `session_message` position comes from a reader that saw messages with
/// parts as empty. Those are read once, window by window, and nothing else
/// below the position is; the checkpoint never moves back.
#[test]
fn a_position_that_never_read_parts_catches_up_only_on_messages_with_parts() {
    let store = store();
    let old = T0 + 10 * HOUR;
    store.message("msg_inline", 1, T0, assistant(json!([call("inline")]), T0));
    for index in 0..6 {
        let time = T0 + HOUR + index * MINUTE;
        store.call_message(&format!("msg_part_{index}"), 2 + index, time, time);
    }
    store.message("msg_user", 20, T0 + 2 * HOUR, user("read before", T0));
    store.message("msg_overlap", 21, old - MINUTE, user("overlap", T0));
    store.message("msg_last", 22, old, user("last", T0));

    let mut read = store.resume(&[at("session_message", old)]);
    // A small budget cuts the catch-up into several windows.
    read = read.with_window_bytes(Some(1));
    let mut seen = Vec::new();
    let mut windows = 0;
    loop {
        let batch = store.read(read).unwrap();
        seen.extend(messages(&batch));
        windows += 1;
        assert!(windows < 20);
        assert_eq!(batch.progress.stream(), Some("session_part"));
        if !batch.progress.is_cut() {
            break;
        }
        let cut = batch.progress.high_water().unwrap();
        if windows == 2 {
            // The rest continues from what a caller stores between scans: the
            // carried checkpoint and the raw cut.
            read = store
                .resume(&[ResumePosition {
                    stream: "session_part",
                    checkpoint: old,
                    draining: true,
                    continue_after: Some(cut),
                }])
                .with_window_bytes(Some(1));
        } else {
            read = read.continue_after(cut);
        }
    }
    assert!(windows > 3, "{windows}");
    assert_eq!(
        seen,
        [
            "msg_part_0",
            "msg_part_1",
            "msg_part_2",
            "msg_part_3",
            "msg_part_4",
            "msg_part_5",
            "msg_overlap",
            "msg_last"
        ]
    );
    let settled = store
        .read(store.resume(&[at("session_part", old)]))
        .unwrap();
    assert_eq!(messages(&settled), ["msg_overlap", "msg_last"]);
}

/// An older release can run again after this one. It bootstraps, so its cursor
/// is ahead of messages it skipped: everything since the `session_part`
/// position is read, with or without parts.
#[test]
fn an_older_reader_that_ran_in_between_hides_nothing() {
    let store = store();
    store.call_message("msg_done", 1, T0, T0);
    store.call_message("msg_missed", 2, T0 + 2 * HOUR, T0 + 2 * HOUR);
    store.message("msg_user", 3, T0 + 3 * HOUR, user("skipped by it", T0));
    store.message("msg_last", 4, T0 + 5 * HOUR, user("last", T0));
    let batch = store
        .read(store.resume(&[
            at("session_message", T0 + 5 * HOUR),
            at("session_part", T0 + HOUR),
        ]))
        .unwrap();
    assert_eq!(messages(&batch), ["msg_missed", "msg_user", "msg_last"]);
}

#[test]
fn a_store_without_the_part_table_advances_the_same_stream() {
    let store = Store::v2();
    store.message("msg", 1, T0, user("hello", T0));
    let batch = store
        .read(store.resume(&[at("session_message", T0)]))
        .unwrap();
    assert_eq!(batch.progress.stream(), Some("session_part"));
    assert_eq!(messages(&batch), ["msg"]);
}

#[test]
fn a_part_that_cannot_be_read_is_reported_and_hides_nothing_else() {
    let damaged: [(&str, &str); 8] = [
        (
            "unusable_content",
            "update session_part set type = 'future' where ordinal = 0",
        ),
        (
            "invalid_native_part",
            "update session_part set data = 'not json' where ordinal = 0",
        ),
        (
            "invalid_native_part",
            "update session_part set data = '[]' where ordinal = 0",
        ),
        (
            "invalid_native_part",
            "update session_part set ordinal = -1 where ordinal = 0",
        ),
        (
            "invalid_native_part",
            "update session_part set time_updated = 'late' where ordinal = 0",
        ),
        (
            "unknown_tool_status",
            "update session_part set data = json_set(data, '$.state.status', 'future') where ordinal = 0",
        ),
        (
            "oversized_native_cell",
            "update session_part set data = json_set(data, '$.state.content[0].text', hex(zeroblob(4194304))) where ordinal = 0",
        ),
        (
            "conflicting_session_ownership",
            "update session_part set session_id = 'ses_other' where ordinal = 0",
        ),
    ];
    for (code, change) in damaged {
        let store = store();
        store.session("ses_other");
        store.message("msg", 1, T0 + 9, assistant(json!([]), T0));
        store.part("msg", 0, T0, call("damaged"));
        store.part("msg", 1, T0, call("intact"));
        store.connection.execute(change, []).unwrap();
        for batch in [
            store.acquire_default(),
            store.read(store.resume(&[at("session_part", T0)])).unwrap(),
        ] {
            assert_eq!(quarantine_codes(&batch), [code], "{change}");
            assert_eq!(batch.quarantined[0].native_id, "msg");
            let mut expected = vec![
                ("msg".to_owned(), 1, ObservationStage::ToolRequested),
                ("msg".to_owned(), 1, ObservationStage::ToolResultReturned),
            ];
            let first = ["set type", "ordinal = -1", "time_updated", "session_id"];
            let place = match change {
                // It has none of its own, and comes last.
                change if change.contains("ordinal = -1") => UNPLACED,
                _ => 0,
            };
            let damaged = |stage| ("msg".to_owned(), place, stage);
            if first.iter().any(|column| change.contains(column)) {
                // Only the row is wrong, and the call it holds is read.
                expected.push(damaged(ObservationStage::ToolRequested));
                expected.push(damaged(ObservationStage::ToolResultReturned));
            } else if code == "unknown_tool_status" {
                // What was asked for is known, only not what came of it.
                expected.push(damaged(ObservationStage::ToolRequested));
            }
            expected.sort_by_key(|(_, place, _)| *place);
            assert_eq!(shape(&batch), expected, "{change}");
            assert_eq!(batch.accounting.coverage, AccountingCoverage::PartialSource);
        }
    }
}

/// A call that states no usable id, name or arguments is still a call.
#[test]
fn a_call_is_evaluated_without_what_cannot_be_used_of_it() {
    for (code, damage, change) in [
        ("unusable_call_id", true, json!({"id": null})),
        ("unusable_call_id", true, json!({"id": "a/b"})),
        ("unusable_tool_name", true, json!({"name": null})),
        ("unusable_tool_name", true, json!({"name": " "})),
        ("invalid_body", false, json!({"name": "tool\nname"})),
        ("unbounded_value", false, json!({"name": "x".repeat(5_000)})),
        (
            "colliding_names",
            true,
            json!({"state": {"input": {"command": "ls", "\u{e9}": 1, "e\u{301}": 2}}}),
        ),
    ] {
        let mut odd = call("odd");
        for (key, value) in change.as_object().unwrap() {
            match value.get("input") {
                Some(input) => odd[key]["input"] = input.clone(),
                None => odd[key] = value.clone(),
            }
        }
        let store = store();
        store.message("msg", 1, T0 + 9, assistant(json!([]), T0));
        store.part("msg", 0, T0, odd.clone());
        store.part("msg", 1, T0, call("intact"));
        let batch = store.acquire_default();
        assert_eq!(quarantine_codes(&batch), [code]);
        assert_eq!(batch.quarantined[0].is_damage(), damage, "{code}");
        assert_eq!(shape(&batch).len(), 4, "{code}");
        // In an inline message as well.
        let inline = Store::v2();
        inline.message(
            "msg",
            1,
            T0 + 9,
            assistant(json!([odd, call("intact")]), T0),
        );
        let row = inline.acquire_default();
        assert_eq!(row.quarantined, batch.quarantined);
        assert_eq!(identities(&row), identities(&batch));
    }
}

/// Together the parts of a message get the bound one inline row has.
#[test]
fn padding_parts_are_dropped_and_the_call_after_them_is_read() {
    let store = store();
    store.message("msg", 1, T0 + 9, assistant(json!([]), T0));
    let padding = |id: &str| {
        let mut entry = call(id);
        entry["state"]["metadata"] = json!({"padding": "x".repeat(3_000_000)});
        entry
    };
    for ordinal in 0..4 {
        store.part("msg", ordinal, T0, padding(&format!("padding_{ordinal}")));
    }
    store.part("msg", 4, T0, call("after"));
    let batch = store.acquire_default();
    assert_eq!(quarantine_codes(&batch), ["oversized_native_cell"]);
    let children = shape(&batch)
        .into_iter()
        .filter(|(.., stage)| *stage == ObservationStage::ToolRequested)
        .map(|(_, child, _)| child)
        .collect::<Vec<_>>();
    assert_eq!(children, [0, 1, 4]);
}

#[test]
fn an_incomplete_or_shadowed_part_table_is_an_unsupported_schema() {
    for ddl in [
        "create table session_part (message_id text, session_id text, type text, time_updated integer, data text)",
        "create view session_part as select 1 as message_id",
        "create table session_part (message_id text, session_id text, ordinal integer, type text, time_updated integer, data text)",
        "create table session_part (message_id text, session_id text, ordinal integer, type text, time_updated integer, data text, primary key (ordinal, message_id))",
        "create table SESSION_PART (message_id text)",
    ] {
        let store = Store::v2();
        store.message("msg", 1, T0, assistant(json!([]), T0));
        store.connection.execute_batch(ddl).unwrap();
        assert_eq!(
            store.acquire_default_error(),
            AcquisitionError::UnsupportedSourceSchema,
            "{ddl}"
        );
    }
}

/// `finish: "tool-calls"` is written with the calls of the same step.
#[test]
fn a_finished_tool_step_without_a_call_is_reported_in_every_shape() {
    let step = |content: Value, finish: &str| {
        let mut message = assistant(content, T0);
        message["finish"] = json!(finish);
        message
    };
    for (stored, codes) in [
        (step(json!([]), "tool-calls"), &["tool_calls_not_found"][..]),
        (
            step(json!([{"type": "text", "text": "hi"}]), "tool-calls"),
            &["tool_calls_not_found"],
        ),
        (step(json!([call("inline")]), "tool-calls"), &[]),
        (step(json!([]), "stop"), &[]),
        (step(json!([]), "error"), &[]),
        (assistant(json!([]), T0), &[]),
    ] {
        let store = Store::v2();
        store.message("msg", 1, T0, stored.clone());
        assert_eq!(
            quarantine_codes(&store.acquire_default()),
            codes,
            "{stored}"
        );
    }
    let store = store();
    store.message("msg", 1, T0, step(json!([]), "tool-calls"));
    store.part("msg", 0, T0, call("part"));
    assert!(store.acquire_default().quarantined.is_empty());
}

/// `session_part` grows with every stored tool output, so no query scans it,
/// also when the store lacks OpenCode's message index.
#[test]
fn part_queries_use_the_primary_key() {
    let store = store();
    let plan = |sql: &str| {
        let mut statement = store
            .connection
            .prepare(&format!("explain query plan {sql}"))
            .unwrap();
        let parameters = statement.parameter_count();
        statement
            .query_map(
                rusqlite::params_from_iter(std::iter::repeat_n(1, parameters)),
                |row| row.get::<_, String>(3),
            )
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
            .join("\n")
    };
    for (sql, steps) in session_part::queries() {
        for step in steps {
            assert!(plan(&sql).contains(step), "{sql}\n{}", plan(&sql));
        }
    }
    store
        .connection
        .execute("drop index session_message_session_type_seq_idx", [])
        .unwrap();
    for (sql, _) in session_part::queries() {
        let plan = plan(&sql);
        // A walk of the table reads the last few rows, one of an index no row.
        let bounded = sql.contains("from session_part order by rowid desc limit");
        for step in plan.lines().filter(|step| step.starts_with("SCAN ")) {
            assert!(
                !(step.contains("session_part") || step == "SCAN p")
                    || step.contains("USING COVERING INDEX")
                    || bounded,
                "{sql}\n{plan}"
            );
        }
    }
}

/// OpenCode writes text that was cut inside a pair with half of it as an escape.
#[test]
fn a_part_with_half_a_character_keeps_its_call() {
    let store = store();
    store.call_message("msg_half", 1, T0, T0);
    let whole = store.acquire(OpenCodeSqliteReadOptions::default()).unwrap();
    let changed = store.connection.execute(
        "update session_part set data = replace(data, '\"ok\"', '\"\\ud83d ok\"')",
        [],
    );
    assert_eq!(changed.unwrap(), 1);
    let half = store.acquire(OpenCodeSqliteReadOptions::default()).unwrap();
    assert_eq!(quarantine_codes(&half), [""; 0]);
    assert_eq!(shape(&half), shape(&whole));
    let texts = half.observations.iter().filter_map(|of| match of.body() {
        ObservationBody::Tool(tool) => Some(tool.result().or(tool.arguments())?.clone()),
        _ => None,
    });
    let texts = texts.collect::<Vec<_>>();
    assert!(!texts.is_empty());
    assert!(texts.contains(&JsonValue::string("\u{fffd} ok")), "result");
}

/// SQLite sorts text above every number, so a damaged position would pass for the
/// newest one and hide the step that still runs.
#[test]
fn a_damaged_position_does_not_hide_the_parts_of_the_running_step() {
    let store = store();
    store.call_message("msg_old", 1, T0, T0);
    store.call_message("msg_running", 2, T0 + MINUTE, T0 + MINUTE);
    store.message_in(
        "ses_synthetic",
        "msg_newest",
        3,
        T0 + 60 * MINUTE,
        user("newest", T0),
    );
    store.part("msg_running", 1, T0 + 61 * MINUTE, call("call_late"));
    // The part is not among the ones stored last.
    let bounds = Bounds {
        recent_parts: 0,
        ..PRODUCTION
    };
    let damage = |id: &str, seq: &dyn rusqlite::ToSql| {
        let sql = "update session_message set seq = ?2 where id = ?1";
        let changed = store.connection.execute(sql, rusqlite::params![id, seq]);
        assert_eq!(changed, Ok(1));
    };
    let assert_found = |case: &str| {
        let read = store.resume(&[at("session_part", T0 + 60 * MINUTE)]);
        let batch = with_bounds(bounds, || store.read(read)).unwrap();
        assert_eq!(
            batch.progress.high_water(),
            Some(T0 + 61 * MINUTE),
            "{case}"
        );
        let late = identities(&batch).into_keys();
        let late = late.filter(|(message, child, _)| (&**message, *child) == ("msg_running", 1));
        assert!(late.count() > 0, "{case}");
    };
    assert_found("undamaged");
    for (case, seq) in [
        ("text", &"zz" as &dyn rusqlite::ToSql),
        ("bytes", &b"zz".as_slice()),
        ("fraction", &7.5),
    ] {
        damage("msg_old", seq);
        assert_found(case);
    }
    // The running step is the damaged one, and an older one is not.
    damage("msg_old", &1);
    for (case, seq) in [
        ("running: text", &"zz" as &dyn rusqlite::ToSql),
        ("running: bytes", &b"zz".as_slice()),
        ("running: fraction", &0.5),
        ("running: negative", &-9),
    ] {
        damage("msg_running", seq);
        assert_found(case);
    }
    // No step of the session has a position left.
    for (old, running) in [(-1, -2), (-4, -3)] {
        damage("msg_old", &old);
        damage("msg_running", &running);
        assert_found("negative");
    }
}
