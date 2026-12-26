//! A seeded writer of an OpenCode store, shared with the scanner's test of the
//! same name.
//!
//! It follows OpenCode v2.6.6 (`packages/core/src/session/projector.ts`):
//! writing a message row refreshes its `time_updated`, writing a part refreshes
//! only the part's, a step's end writes its row, and inline content moves to
//! parts behind the existing ones in one transaction that also writes the row.
//! It also writes what OpenCode does not: parts of another session, parts of
//! user messages and values that cannot be kept. Once told to, it also damages
//! message rows, and repairs some of them.
//!
//! Every version of a text or call holds a marker of its own, `needle_00012`,
//! so what a scan evaluated shows which versions it read.

use std::collections::BTreeSet;

use rusqlite::{Connection, params};
use serde_json::{Value, json};

const START: i64 = 1_700_000_000_000;
const TABLES: &str = "pragma journal_mode = wal; pragma synchronous = off; pragma foreign_keys = off;
    create table session_v2 (id text primary key, agent text, model text);
    create table session_message (id text primary key, session_id text not null, type text not null,
        seq integer not null, time_created integer not null, time_updated integer not null, data text not null);
    create unique index session_message_session_seq_idx on session_message (session_id, seq);";
const PART_TABLE: &str = "create table session_part (message_id text not null, session_id text not null,
        ordinal integer not null, type text not null, call_id text, time_created integer not null,
        time_updated integer not null, data text not null, primary key (message_id, ordinal));
    create index session_part_session_message_idx on session_part (session_id, message_id, ordinal);";

/// xorshift64*, so a failing seed replays anywhere.
pub(crate) struct Random(u64);

impl Random {
    pub(crate) fn new(seed: u64) -> Self {
        let mut random = Self(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        for _ in 0..8 {
            random.below(1);
        }
        random
    }

    pub(crate) fn below(&mut self, bound: usize) -> usize {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        (self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 33) as usize % bound
    }

    pub(crate) fn one_in(&mut self, bound: usize) -> bool {
        self.below(bound) == 0
    }

    fn pick<T: Clone>(&mut self, items: &[T]) -> Option<T> {
        (!items.is_empty()).then(|| items[self.below(items.len())].clone())
    }
}

/// One marker in the store, and how a scan has to account for it.
#[derive(Clone, Debug)]
pub(crate) struct Item {
    pub(crate) message: String,
    pub(crate) marker: String,
    /// The code it is reported by when it cannot be evaluated, or the codes,
    /// of which one is enough, when it has two defects.
    pub(crate) reported_as: Option<String>,
}

impl Item {
    /// Whether its code was reported for its message, or for a damaged row,
    /// which is named by its place and a hash.
    pub(crate) fn is_told(&self, reported: &BTreeSet<(String, String)>) -> bool {
        reported.iter().any(|(id, code)| {
            let expected = self.reported_as.as_deref().unwrap_or_default();
            expected.split('|').any(|expected| expected == code)
                && (*id == self.message
                    || self.message.starts_with("row-") && id.starts_with(&self.message))
        })
    }
}

/// How a row is damaged: `type` or `data` for one that is no message while its
/// parts still say what happened, `name` for one that is evaluated without its
/// id, session or position.
const DAMAGE: &str = "case when typeof(m.time_updated) != 'integer' then 'time' \
    when typeof(m.type) != 'text' then 'type' when json_type(m.data) = 'array' then 'data' \
    when m.seq < 0 or m.session_id like '%/%' or m.id like '%/%' then 'name' else '' end";

/// A row whose type is damaged is still known as an assistant's by a call in it,
/// and then all its text is evaluated. Without one, the text in its parts is listed.
const HOLDS_CALL: &str = "exists (select 1 from json_each(m.data, '$.content') \
    where json_extract(value, '$.type') = 'tool')";

/// The markers in `text`.
pub(crate) fn markers(text: &str) -> impl Iterator<Item = String> + '_ {
    text.match_indices("needle_")
        .filter_map(|(at, _)| text.get(at..at + 12).map(ToOwned::to_owned))
}

pub(crate) struct Writer {
    pub(crate) store: Connection,
    pub(crate) random: Random,
    now: i64,
    next: usize,
    /// Changes that no scan has to notice: OpenCode wrote a part of an earlier
    /// step long after, or another writer left the message row alone.
    unnoticed: BTreeSet<String>,
    /// Rows that make every read with them fail, until they are removed.
    broken: Vec<String>,
    /// Whether rows are damaged from now on.
    pub(crate) damages: bool,
}

impl Writer {
    pub(crate) fn new(seed: u64, path: &std::path::Path, parts: bool) -> Self {
        let store = Connection::open(path).unwrap();
        store.execute_batch(TABLES).unwrap();
        if parts {
            store.execute_batch(PART_TABLE).unwrap();
        }
        Self {
            store,
            random: Random::new(seed),
            now: START,
            next: 0,
            unnoticed: BTreeSet::new(),
            broken: Vec::new(),
            damages: false,
        }
    }

    fn unique(&mut self, prefix: &str) -> String {
        self.next += 1;
        format!("{prefix}_{:05}", self.next)
    }

    fn has_parts(&self) -> bool {
        self.store
            .query_row(
                "select exists(select 1 from sqlite_master where name = 'session_part')",
                [],
                |row| row.get(0),
            )
            .unwrap()
    }

    pub(crate) fn strings(&self, sql: &str) -> Vec<String> {
        self.store
            .prepare(sql)
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    }

    /// The newest assistant message of a random session.
    fn step(&mut self) -> Option<String> {
        let steps = self.strings(
            "select id from session_message m where type = 'assistant' and seq = \
             (select max(seq) from session_message where session_id = m.session_id and type = 'assistant')",
        );
        self.random.pick(&steps)
    }

    fn message(&mut self, session: &str, kind: &str, data: &Value) -> String {
        let id = self.unique("msg");
        self.store
            .execute(
                "insert or ignore into session_v2 values (?1, null, null)",
                [session],
            )
            .unwrap();
        self.store
            .execute(
                "insert into session_message select ?1, ?2, ?3, \
                   (select ifnull(max(seq), 0) + 1 from session_message where session_id = ?2), ?4, ?4, ?5",
                params![id, session, kind, self.now, data.to_string()],
            )
            .unwrap();
        id
    }

    fn part(&self, message: &str, data: &Value) {
        self.store
            .execute(
                "insert into session_part select id, session_id, \
                   (select ifnull(max(ordinal), -1) + 1 from session_part where message_id = ?1), \
                   ?2, ?3, ?4, ?4, ?5 from session_message where id = ?1",
                params![
                    message,
                    data["type"].as_str(),
                    data["id"].as_str(),
                    self.now,
                    data.to_string()
                ],
            )
            .unwrap();
    }

    fn inline(&self, message: &str) -> Vec<Value> {
        let content: String = self
            .store
            .query_row(
                "select ifnull(json_extract(data, '$.content'), '[]') from session_message where id = ?1",
                [message],
                |row| row.get(0),
            )
            .unwrap();
        serde_json::from_str(&content).unwrap()
    }

    fn set_inline(&self, message: &str, content: &[Value]) {
        self.store
            .execute(
                "update session_message set time_updated = ?2, \
                   data = json_set(data, '$.content', json(?3)) where id = ?1",
                params![message, self.now, json!(content).to_string()],
            )
            .unwrap();
    }

    /// Writes the message row and nothing else, as a step's end does.
    fn touch(&self, message: &str) {
        self.store
            .execute(
                "update session_message set time_updated = ?2 where id = ?1",
                params![message, self.now],
            )
            .unwrap();
    }

    /// Inline entries go behind the existing parts, and the row is written.
    fn split(&self, message: &str) {
        let inline = self.inline(message);
        if !inline.is_empty() {
            for entry in &inline {
                self.part(message, entry);
            }
            self.set_inline(message, &[]);
        }
    }

    /// One commit at the current time.
    fn write(&mut self) {
        self.store.execute_batch("begin").unwrap();
        self.change();
        self.store.execute_batch("commit").unwrap();
    }

    fn session(&mut self) -> String {
        let sessions = self.strings("select distinct session_id from session_message");
        match self.random.pick(&sessions) {
            Some(session) if !self.random.one_in(3) => session,
            _ => self.unique("ses"),
        }
    }

    /// Damages a row, or repairs one, at the current time.
    fn damage(&mut self) {
        let repairs = [
            ("data", "data = json_extract(data, '$[0]')"),
            ("time", "id = id"),
        ];
        let (state, set) = if self.random.one_in(3) {
            self.random.pick(&repairs).unwrap()
        } else {
            let kinds = [
                "data = '[' || data || ']'",
                "seq = -rowid",
                "type = x'00'",
                "session_id = 'ses/' || rowid",
                "time_updated = 'late'",
                "id = id || '/x'",
            ];
            ("", self.random.pick(&kinds).unwrap())
        };
        let ids = self.strings(&format!(
            "select id from session_message m \
             where {DAMAGE} = '{state}' and type != 'synthetic-unknown'"
        ));
        if let Some(id) = self.random.pick(&ids) {
            let sql = format!(
                "update session_message set time_updated = {}, {set} where id = ?1",
                self.now
            );
            self.store.execute(&sql, [&id]).unwrap();
            if set.starts_with("id = id |") && self.has_parts() {
                self.store
                    .execute(
                        "update session_part set message_id = ?1 || '/x' where message_id = ?1",
                        [&id],
                    )
                    .unwrap();
            }
        }
    }

    pub(crate) fn is_damaged(&self) -> bool {
        let sql = format!("select id from session_message m where {DAMAGE} != ''");
        !self.strings(&sql).is_empty()
    }

    fn change(&mut self) {
        if self.damages && self.random.one_in(10) {
            return self.damage();
        }
        let parts = self.has_parts();
        match self.random.below(if parts { 23 } else { 9 }) {
            0..=2 => {
                let session = self.session();
                // The step before it ended, and that wrote its row.
                for step in self.strings(&format!(
                    "select id from session_message where type = 'assistant' and session_id = '{session}' \
                     order by seq desc limit 1"
                )) {
                    self.touch(&step);
                }
                let message = self.message(&session, "assistant", &json!({"content": []}));
                for _ in 0..=self.random.below(3) {
                    self.append(&message, parts);
                }
            }
            3 => {
                if let Some(message) = self.step() {
                    self.append(&message, parts);
                }
            }
            4 => {
                if let Some(message) = self.step() {
                    self.touch(&message);
                }
            }
            5 => {
                let ids = match self.random.below(4) {
                    0 => self.strings("select distinct session_id from session_message"),
                    _ => self.strings("select id from session_message"),
                };
                if let Some(id) = self.random.pick(&ids) {
                    self.delete(&id);
                }
            }
            6 => {
                let (session, text) = (self.session(), self.unique("needle"));
                self.message(&session, "user", &json!({"text": text}));
            }
            7 => {
                let (session, command) = (self.session(), self.unique("needle"));
                self.message(
                    &session,
                    "shell",
                    &json!({"shellID": command, "command": command, "status": "exited", "exit": 0,
                            "output": {"output": "ok", "cursor": 2, "size": 2, "truncated": false},
                            "time": {"created": START, "completed": START}}),
                );
            }
            8 => {
                // An import writes several sessions at one time.
                for _ in 0..self.random.below(6) {
                    let (session, text) = (self.unique("ses"), self.unique("needle"));
                    self.message(&session, "user", &json!({"text": text}));
                }
            }
            9..=12 => {
                // Running calls settle, some in several sessions at one time:
                // their parts alone are written.
                let calls = [1, 1, 3, 8][self.random.below(4)];
                for _ in 0..calls {
                    if let Some(message) = self.step() {
                        self.settle(&message, false);
                    }
                }
            }
            13 | 14 => {
                self.restart();
            }
            15 | 16 => {
                // An older build writes inline what also is a part, and more.
                if let Some(message) = self.step() {
                    let known = self.strings(&format!(
                        "select data from session_part where message_id = '{message}' and type = 'tool'"
                    ));
                    let mut content = self.inline(&message);
                    if let Some(data) = self.random.pick(&known) {
                        let mut stored: Value = serde_json::from_str(&data).unwrap();
                        if self.random.one_in(2) {
                            // The same call, still streaming another request.
                            let input = format!("{{\"command\":\"{}", self.unique("needle"));
                            stored["state"] = json!({"status": "streaming", "input": input});
                        }
                        content.push(stored);
                    }
                    content.push(self.call());
                    self.set_inline(&message, &content);
                }
            }
            17 => {
                if let Some(message) = self.step() {
                    self.split(&message);
                }
            }
            18 => {
                if let Some(message) = self.step() {
                    let mut call = self.call();
                    call["name"] = json!("line\nbreak");
                    self.part(&message, &call);
                }
            }
            19 => self.stray("session_id = 'ses_foreign', time_updated = time_updated + 864000000"),
            20 => self.stray("time_updated = 'soon'"),
            21 => {
                let (session, text) = (self.session(), self.unique("needle"));
                let message = self.message(&session, "user", &json!({"text": text}));
                let call = self.call();
                self.part(&message, &call);
            }
            _ => {
                // More than one message, or one read, has room for.
                if let Some(message) = self.step() {
                    for _ in 0..self.random.below(16) {
                        let entry = if self.random.one_in(2) {
                            json!({"type": "reasoning", "text": "x"})
                        } else {
                            self.call()
                        };
                        self.part(&message, &entry);
                    }
                }
            }
        }
    }

    /// A restart settles an interrupted call, which can be in any earlier step.
    pub(crate) fn restart(&mut self) {
        if self.has_parts() {
            self.now += 1;
            let messages = self.strings("select message_id from session_part");
            if let Some(message) = self.random.pick(&messages) {
                self.settle(&message, true);
            }
        }
    }

    /// A part that `change` makes unusable. Half of them come with a write of
    /// the message row, which every scan notices.
    fn stray(&mut self, change: &str) {
        if let Some(message) = self.step() {
            let call = self.call();
            self.part(&message, &call);
            self.store
                .execute(
                    &format!(
                        "update session_part set {change} where message_id = ?1 and ordinal = \
                           (select max(ordinal) from session_part where message_id = ?1)"
                    ),
                    [&message],
                )
                .unwrap();
            if self.random.one_in(2) {
                self.touch(&message);
            } else {
                self.unnoticed.extend(markers(&call.to_string()));
            }
        }
    }

    fn call(&mut self) -> Value {
        let marker = self.unique("needle");
        let state = if self.random.one_in(2) {
            json!({"status": "completed", "input": {"command": marker},
                   "content": [{"type": "text", "text": "ok"}]})
        } else {
            json!({"status": "running", "input": {"command": marker}, "metadata": {}})
        };
        json!({"type": "tool", "id": marker, "name": "bash", "executed": false, "state": state,
               "time": {"created": START}})
    }

    fn append(&mut self, message: &str, parts: bool) {
        let entry = if self.random.one_in(4) {
            json!({"type": "text", "text": self.unique("needle")})
        } else {
            self.call()
        };
        let stored: i64 = if parts {
            self.store
                .query_row(
                    "select count(*) from session_part where message_id = ?1",
                    [message],
                    |row| row.get(0),
                )
                .unwrap()
        } else {
            0
        };
        // A build that still writes inline, as one that has no table does.
        if !parts || stored == 0 && self.random.one_in(4) {
            let mut content = self.inline(message);
            content.push(entry);
            self.set_inline(message, &content);
        } else {
            self.split(message);
            self.part(message, &entry);
        }
    }

    fn settle(&mut self, message: &str, unnoticed: bool) {
        let ordinals = self.strings(&format!(
            "select cast(ordinal as text) from session_part where message_id = '{message}' and type = 'tool' \
             and session_id != 'ses_foreign' and typeof(time_updated) = 'integer'"
        ));
        if let Some(ordinal) = self.random.pick(&ordinals) {
            let mut call = self.call();
            call["state"]["status"] = json!("completed");
            call["state"]["content"] = json!([{"type": "text", "text": "ok"}]);
            if unnoticed {
                self.unnoticed.extend(markers(&call.to_string()));
            }
            self.store
                .execute(
                    "update session_part set time_updated = ?3, data = ?4 \
                     where message_id = ?1 and ordinal = cast(?2 as integer)",
                    params![message, ordinal, self.now, call.to_string()],
                )
                .unwrap();
        }
    }

    fn delete(&self, id: &str) {
        if self.has_parts() {
            self.store
                .execute(
                    "delete from session_part where message_id in \
                     (select id from session_message where ?1 in (id, session_id))",
                    [id],
                )
                .unwrap();
        }
        self.store
            .execute(
                "delete from session_message where ?1 in (id, session_id)",
                [id],
            )
            .unwrap();
    }

    /// Some commits, later than everything a scan has seen.
    pub(crate) fn work(&mut self, commits: usize) {
        for _ in 0..commits {
            let pause = self.random.pick(&[0, 1, 1, 50, 5_000, 700_000, 4_000_000]);
            self.now += pause.unwrap();
            self.write();
        }
        self.now += 1;
        if !self.has_parts() && self.random.one_in(4) {
            self.store.execute_batch(PART_TABLE).unwrap();
        }
    }

    /// Makes reads fail until [`Self::repair`].
    pub(crate) fn break_store(&mut self) {
        let id = self.message("ses_broken", "synthetic-unknown", &json!({}));
        self.now += 1;
        self.broken.push(id);
    }

    pub(crate) fn repair(&mut self) {
        for id in std::mem::take(&mut self.broken) {
            self.delete(&id);
        }
    }

    /// Something newer than everything: a deleted newest message fails scans
    /// until there is.
    pub(crate) fn finish(&mut self) {
        self.now += 1;
        let text = self.unique("needle");
        self.message("ses_last", "user", &json!({"text": text}));
    }

    /// Everything a scan has to account for: texts and commands. A call's id
    /// also looks like a marker and is not one.
    pub(crate) fn items(&self) -> Vec<Item> {
        let mut sql = format!(
            "select id, data, case {DAMAGE} when 'time' then 'untimed_native_row' \
               when 'type' then 'invalid_native_row' when 'data' then 'invalid_native_row' else '' end, \
             rowid from session_message m"
        );
        if self.has_parts() {
            sql += &format!(
                " union all select p.message_id, p.data, \
                 case when {DAMAGE} = 'time' then 'untimed_native_row' \
                      when p.session_id is not m.session_id then 'conflicting_session_ownership' || \
                        case when typeof(p.time_updated) != 'integer' then '|invalid_native_part' else '' end \
                      when typeof(p.time_updated) != 'integer' then 'invalid_native_part' \
                      when p.type = 'text' and {DAMAGE} = 'type' and not {HOLDS_CALL} then 'misplaced_native_part' \
                      else '' end, \
                 m.rowid from session_part p left join session_message m on m.id = p.message_id"
            );
        }
        let rows: Vec<(String, String, String, Option<i64>)> = self
            .store
            .prepare(&sql)
            .unwrap()
            .query_map([], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        let mut items = Vec::new();
        for (message, data, defect, rowid) in rows {
            let mut data: Value = serde_json::from_str(&data).unwrap();
            if data.is_array() {
                data = data[0].take();
            }
            let message = match rowid {
                Some(rowid) if defect.ends_with("_native_row") || message.contains('/') => {
                    format!("row-{rowid}-")
                }
                _ => message,
            };
            let entries = match data["content"].take() {
                Value::Array(entries) => entries,
                _ => vec![data],
            };
            for entry in entries {
                let name = entry["name"].as_str().unwrap_or_default();
                let reported_as = match defect.as_str() {
                    "" if name.contains('\n') => Some("invalid_body".to_owned()),
                    "" => None,
                    code => Some(code.to_owned()),
                };
                let said = json!([entry["text"], entry["command"], entry["state"]["input"]]);
                items.extend(
                    markers(&said.to_string())
                        .filter(|marker| !self.unnoticed.contains(marker))
                        .map(|marker| Item {
                            message: message.clone(),
                            marker,
                            reported_as: reported_as.clone(),
                        }),
                );
            }
        }
        items
    }

    /// What a release that does not know parts reads from `from` on, or of the
    /// newest `limit` messages.
    pub(crate) fn inline_markers(&self, from: i64, limit: i64) -> Vec<String> {
        self.strings(&format!(
            "select data from session_message where time_updated >= {from} \
             order by time_updated desc limit {limit}"
        ))
        .iter()
        .flat_map(|data| markers(data).collect::<Vec<_>>())
        .collect()
    }

    /// The id of the message a report names, which is `row-<rowid>-<hash>` for
    /// one without a usable id.
    fn named(&self, reported: &str) -> String {
        let rowid = reported
            .strip_prefix("row-")
            .and_then(|row| row.split('-').next());
        rowid
            .and_then(|rowid| {
                self.strings(&format!(
                    "select id from session_message where rowid = {rowid}"
                ))
                .pop()
            })
            .unwrap_or_else(|| reported.to_owned())
    }

    /// The markers of `message` and of every message whose row is not newer
    /// than what `message` holds. A sample places the others by their row too
    /// when their newest part is not among the ones stored last.
    pub(crate) fn up_to(&self, message: &str) -> Vec<String> {
        let message = self.named(message);
        self.strings(&format!(
            "select data || ifnull((select group_concat(data) from session_part where message_id = m.id), '') \
             from session_message m where time_updated <= \
               (select max(m.time_updated, ifnull(max(p.time_updated), 0)) \
                from session_message m left join session_part p on p.message_id = m.id \
                  and p.session_id = m.session_id and typeof(p.time_updated) = 'integer' \
                where m.id = '{message}')"
        ))
        .iter()
        .flat_map(|data| markers(data).collect::<Vec<_>>())
        .collect()
    }

    /// The markers a message holds now.
    pub(crate) fn held_by(&self, message: &str) -> Vec<String> {
        let message = self.named(message);
        let mut sql = format!("select data from session_message where id = '{message}'");
        if self.has_parts() {
            sql +=
                &format!(" union all select data from session_part where message_id = '{message}'");
        }
        let data = self.strings(&sql);
        data.iter()
            .flat_map(|data| markers(data).collect::<Vec<_>>())
            .collect()
    }

    pub(crate) fn newest(&self) -> Option<i64> {
        self.store
            .query_row(
                "select max(time_updated) from session_message where typeof(time_updated) = 'integer'",
                [],
                |row| row.get(0),
            )
            .unwrap()
    }
}
