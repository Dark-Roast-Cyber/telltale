//! OpenCode's `session_part` rows: the assistant content that newer releases
//! store beside `session_message` instead of inside its `data`.
//!
//! Field meanings follow OpenCode v2.6.6
//! (bd15a6c20e7fc1af357e209f5627f184e644c40c): `packages/core/src/session/sql.ts`,
//! `history.ts` (`withParts`) and `projector.ts`. The table exists from v2.2.2,
//! was written on request from v2.2.6 (`experimental.part_rows`) and is the
//! default from v2.4.0. Old rows are not migrated in bulk: a message moves when
//! it is next written, so one store holds both shapes. One message can hold
//! both too, after a downgrade; it reads as its parts, then its inline entries
//! at the ordinals the projector would give them.
//!
//! A part is updated in place and only its own `time_updated` changes, but a
//! step that starts, ends, fails or is settled after a crash rewrites its
//! message row (`projector.ts`, `updateMessage`), and a step that a newer one
//! followed is no longer written to (`getCurrentAssistant`). So a part newer
//! than its message belongs to the newest assistant message of a session, while
//! its step runs. The one exception is a Code Mode call settled after a restart,
//! which `execution/restart.ts` finds by its run in any step of the session.
//! [`late_messages`] therefore looks at the newest assistant message of every
//! session and at the messages of the most recently stored parts, all by key:
//! `session_part` has no index on time, and scanning it would cost more with
//! every byte of tool output the store holds. The coordinate such a message is
//! selected by is its newest part's; see [`EffectiveKeys`]. A part that names
//! another session than its message never places it.
//!
//! OpenCode stores parts for assistant messages only. A part anywhere else is
//! still read, and one whose message is gone is reported ([`strays`]).
//!
//! A part this reader cannot read is reported by itself
//! ([`OpenCodeAssistantContent::Unread`]) and never hides the parts beside it.

use std::collections::{HashMap, VecDeque};
use std::sync::LazyLock;

use rusqlite::types::ValueRef;
use rusqlite::{Connection, Statement};
use serde_json::Value;
use telltale_schema::observation::LOCAL_MAX_STRING_BYTES;

use super::native::{
    SQLITE_CELL_BYTES, SQLITE_ROWS, SqliteAdmission, part_read_error, stream_sqlite_rows,
};
use super::session_message::{
    OpenCodeAssistantContent, OpenCodeAssistantEntry, Stray, decode_content, has_columns,
};
use crate::source_read::SourceReadError;

const COLUMNS: &[&str] = &[
    "message_id",
    "session_id",
    "ordinal",
    "type",
    "time_updated",
    "data",
];

/// Parts read for one message, far above what a model step writes. The parts
/// after them are reported as one unread entry.
const MESSAGE_PARTS: usize = 10_000;

/// Part entries one read outlines, whatever they are and whether their payload
/// is loaded. Entries stay in memory until the read ends.
pub(super) const READ_ENTRIES: usize = SQLITE_ROWS / 2;

/// Far above [`MESSAGE_PARTS`], and low enough that every entry of a message
/// has a transcript position.
const MAX_ORDINAL: i64 = i16::MAX as i64;

/// The parts stored last whose messages a routine read looks at.
const RECENT_PARTS: i64 = 4_096;

/// Messages reported for stray parts.
const STRAYS: i64 = 100;

/// Codes of a part that is not read.
const INVALID: &str = "invalid_native_part";
const OVERSIZED: &str = "oversized_native_cell";
const FOREIGN: &str = "conflicting_session_ownership";
const UNKNOWN: &str = "unknown_content_variant";
const ORPHANED: &str = "orphaned_native_part";

/// Whether the store has the table. The name in another case or kind (a view),
/// a missing column or another primary key is an unsupported schema: messages
/// whose content is in a table that cannot be read must never look empty.
/// Without the key, two parts can share an ordinal, and each message's parts
/// cost a scan of the whole table.
pub(super) fn has_part_table(conn: &Connection) -> Result<bool, SourceReadError> {
    let named = conn
        .prepare("select type = 'table' and name = 'session_part' from sqlite_master where name = 'session_part' collate nocase")?
        .query_map([], |row| row.get::<_, bool>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    match named.as_slice() {
        [] => Ok(false),
        [true] if has_columns(conn, "session_part", COLUMNS)? && has_key(conn)? => Ok(true),
        _ => Err(SourceReadError::UnsupportedSchema),
    }
}

fn has_key(conn: &Connection) -> Result<bool, SourceReadError> {
    let key = conn
        .prepare(
            "select lower(name) from pragma_table_info('session_part') where pk > 0 order by pk",
        )?
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(key == ["message_id", "ordinal"])
}

/// Which of the late messages a read needs: it takes at most `limit` messages,
/// so more late ones than that end it before the rest matter.
#[derive(Clone, Copy)]
pub(super) enum Late {
    /// The first ones at or after a coordinate.
    From(i64),
    Newest,
}

/// Messages with a part newer than the message row, by rowid, with that part's
/// `time_updated`: at most `limit`, in the order `late` asks for. A message
/// past the limit is selected by its own time until a later read places it.
pub(super) fn late_messages(
    conn: &Connection,
    late: Late,
    limit: i64,
) -> Result<HashMap<i64, i64>, SourceReadError> {
    let (sql, from) = match late {
        Late::From(from) => (late_sql(""), from),
        Late::Newest => (late_sql("desc"), i64::MIN),
    };
    Ok(conn
        .prepare(&sql)?
        .query_map(rusqlite::params![from, limit, RECENT_PARTS], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })?
        .collect::<Result<_, _>>()?)
}

/// The grouping reads each message once, from the `(session_id, type, seq)`
/// index where the store has it, so a store without indexes costs one table
/// scan and never one per session. Only numbers are sorted.
fn late_sql(order: &str) -> String {
    format!(
        "select id, max(newest) as newest from ( \
           select m.rowid as id, m.time_updated as own, p.time_updated as newest \
           from (select rowid as id, max(seq) from session_message \
                 where type = 'assistant' group by session_id) as step \
           cross join session_message m on m.rowid = step.id \
           cross join session_part p on p.message_id = m.id and p.session_id = m.session_id \
           union all \
           select m.rowid, m.time_updated, r.time_updated \
           from (select message_id, session_id, time_updated from session_part \
                 order by rowid desc limit ?3) as r \
           cross join session_message m on m.id = r.message_id and m.session_id = r.session_id) \
         where typeof(newest) = 'integer' and newest > own and newest >= ?1 \
         group by id order by 2 {order}, 1 {order} limit ?2"
    )
}

/// The first few [`Stray`] parts, one for each message they name. A read that
/// starts at the earliest message looks for them among all parts, which takes a
/// walk of an index; it reads the other sessions' parts with their messages. A
/// routine read looks at the parts stored last.
pub(super) fn strays(conn: &Connection, all: bool) -> Result<Vec<Stray>, SourceReadError> {
    let bounded = |row: &rusqlite::Row<'_>, index| {
        Ok::<_, rusqlite::Error>(match row.get_ref(index)? {
            ValueRef::Text(text) if text.len() <= LOCAL_MAX_STRING_BYTES => {
                Some(String::from_utf8_lossy(text).into_owned())
            }
            _ => None,
        })
    };
    let mut statement = conn.prepare(if all { ORPHANS } else { RECENT_STRAYS })?;
    let limits = if all {
        vec![STRAYS]
    } else {
        vec![STRAYS, RECENT_PARTS]
    };
    Ok(statement
        .query_map(rusqlite::params_from_iter(limits), |row| {
            let seq = match row.get_ref(2)? {
                ValueRef::Integer(seq) => u64::try_from(seq).ok(),
                _ => None,
            };
            Ok(Stray {
                message: bounded(row, 0)?.unwrap_or_default(),
                session: bounded(row, 1)?
                    .filter(|id| !id.is_empty() && !id.chars().any(char::is_control)),
                seq: seq.unwrap_or_default(),
                code: if row.get(3)? { ORPHANED } else { FOREIGN },
            })
        })?
        .collect::<Result<_, _>>()?)
}

/// The inner query needs no column that the `(session_id, message_id, ordinal)`
/// index lacks, so it reads no part.
const ORPHANS: &str = "with lost as materialized \
       (select message_id, session_id from session_part p \
        where not exists (select 1 from session_message m where m.id = p.message_id) limit 10000) \
     select message_id, min(session_id), 0, 1 from lost group by 1 order by 1 limit ?1";

/// A part of another session that its message does not account for yet: it was
/// stored after the message was last written, and it does not place it.
const RECENT_STRAYS: &str = "select p.message_id, ifnull(m.session_id, min(p.session_id)), m.seq, m.id is null from \
       (select message_id, session_id, time_updated from session_part \
        order by rowid desc limit ?2) as p \
     left join session_message m on m.id = p.message_id \
     where m.id is null or m.session_id is not p.session_id and p.time_updated > m.time_updated \
     group by p.message_id order by p.message_id limit ?1";

/// One message's parts before any payload is loaded.
pub(super) struct PartOutline {
    parts: Vec<OutlinedPart>,
    /// Stored bytes that reading the parts loads.
    pub(super) bytes: usize,
}

struct OutlinedPart {
    ordinal: Option<u32>,
    /// Why the payload is not loaded.
    skip: Option<OpenCodeAssistantContent>,
}

impl PartOutline {
    pub(super) fn len(&self) -> usize {
        self.parts.len()
    }

    /// The outline of a message whose parts this read has no room for: one
    /// unread entry stands for all of them.
    pub(super) fn left_out() -> Self {
        Self {
            parts: vec![OutlinedPart {
                ordinal: None,
                skip: Some(OpenCodeAssistantContent::Unread(OVERSIZED)),
            }],
            bytes: 0,
        }
    }
}

const OUTLINE: &str = "select ordinal, type, octet_length(data), typeof(time_updated) = 'integer' \
     from session_part \
     where message_id = (select id from session_message where rowid = ?1) \
     order by ordinal limit ?2";

const PAYLOAD: &str = "select p.type as type, p.data as data, p.session_id = m.session_id as owned \
     from session_message m cross join session_part p \
     on p.message_id = m.id and p.ordinal = ?2 where m.rowid = ?1 limit 1";

/// Reads parts by the table's primary key, in the caller's snapshot.
pub(super) struct PartReader<'conn> {
    outline: Statement<'conn>,
    payload: Statement<'conn>,
}

impl<'conn> PartReader<'conn> {
    pub(super) fn new(conn: &'conn Connection) -> Result<Self, SourceReadError> {
        Ok(Self {
            outline: conn.prepare(OUTLINE)?,
            payload: conn.prepare(PAYLOAD)?,
        })
    }

    /// The parts of the message at `rowid`. Together they get the bound one
    /// inline row has: a part that no longer fits is not read, and smaller
    /// ones after it still are, so padding cannot hide them.
    pub(super) fn outline(&mut self, rowid: i64) -> Result<PartOutline, SourceReadError> {
        let limit = MESSAGE_PARTS as i64 + 1;
        let mut rows = self.outline.query(rusqlite::params![rowid, limit])?;
        let mut outline = PartOutline {
            parts: Vec::new(),
            bytes: 0,
        };
        let mut next = 0i64;
        while let Some(row) = rows.next()? {
            if outline.parts.len() == MESSAGE_PARTS {
                outline.parts.push(OutlinedPart {
                    ordinal: None,
                    skip: Some(OpenCodeAssistantContent::Unread(OVERSIZED)),
                });
                break;
            }
            // Ordinals ascend, so a repeated one (a table without its key)
            // would give two parts one identity.
            let ordinal = match row.get_ref(0)? {
                ValueRef::Integer(ordinal) if (next..=MAX_ORDINAL).contains(&ordinal) => {
                    u32::try_from(ordinal).ok()
                }
                _ => None,
            };
            let bytes = row
                .get::<_, Option<i64>>(2)?
                .and_then(|bytes| usize::try_from(bytes).ok());
            let skip = match (ordinal, bytes, row.get_ref(1)?) {
                (Some(_), Some(bytes), ValueRef::Text(kind)) if row.get::<_, bool>(3)? => {
                    if kind == b"reasoning" {
                        // Recognized; raw reasoning is not retained, so it is
                        // not loaded either.
                        Some(OpenCodeAssistantContent::Reasoning)
                    } else if bytes > SQLITE_CELL_BYTES - outline.bytes {
                        Some(OpenCodeAssistantContent::Unread(OVERSIZED))
                    } else {
                        outline.bytes += bytes;
                        None
                    }
                }
                _ => Some(OpenCodeAssistantContent::Unread(INVALID)),
            };
            if let Some(ordinal) = ordinal {
                next = i64::from(ordinal) + 1;
            }
            outline.parts.push(OutlinedPart { ordinal, skip });
        }
        Ok(outline)
    }

    /// The outlined parts as content entries.
    pub(super) fn read(
        &mut self,
        rowid: i64,
        outline: PartOutline,
        admission: &mut SqliteAdmission,
    ) -> Result<Vec<OpenCodeAssistantEntry>, SourceReadError> {
        let mut entries = Vec::with_capacity(outline.parts.len());
        for part in outline.parts {
            let content = match (part.skip, part.ordinal) {
                (Some(skipped), _) => skipped,
                (None, None) => OpenCodeAssistantContent::Unread(INVALID),
                (None, Some(ordinal)) => {
                    let mut content = None;
                    stream_sqlite_rows(
                        &mut self.payload,
                        rusqlite::params![rowid, ordinal],
                        admission,
                        None,
                        |row| {
                            content = Some(decode_part(&row));
                            Ok(())
                        },
                    )?;
                    // The same snapshot outlined the part, so its row is there.
                    content.ok_or_else(|| part_read_error("missing keyed part row"))?
                }
            };
            entries.push(OpenCodeAssistantEntry {
                // An entry without an ordinal is unread and maps to nothing.
                child: part.ordinal.unwrap_or(u32::MAX),
                alone: true,
                content,
            });
        }
        Ok(entries)
    }
}

/// The `type` column names the variant, as it does for OpenCode itself.
fn decode_part(row: &Value) -> OpenCodeAssistantContent {
    if row["owned"].as_i64() != Some(1) {
        return OpenCodeAssistantContent::Unread(FOREIGN);
    }
    let Some(Value::Object(mut data)) = row["data"]
        .as_str()
        .and_then(|data| serde_json::from_str(data).ok())
    else {
        return OpenCodeAssistantContent::Unread(INVALID);
    };
    data.insert("type".to_owned(), row["type"].clone());
    match decode_content(&Value::Object(data)) {
        OpenCodeAssistantContent::Unsupported => OpenCodeAssistantContent::Unread(UNKNOWN),
        OpenCodeAssistantContent::Text(None) => {
            OpenCodeAssistantContent::Unread("invalid_message_text")
        }
        OpenCodeAssistantContent::Tool(tool) => match tool.defect() {
            Some((code, _)) => OpenCodeAssistantContent::Unread(code),
            None => OpenCodeAssistantContent::Tool(tool),
        },
        content => content,
    }
}

/// A selected message: the coordinate it is selected by, then its rowid.
pub(super) type EffectiveKey = (i64, i64);

/// Messages in ascending order of their effective coordinate, each once: pages
/// of messages by their own `time_updated`, merged with the few that `late`
/// places further on. Without late messages this is exactly the order of
/// `session_message.time_updated`.
pub(super) struct EffectiveKeys<'conn, 'late> {
    messages: Statement<'conn>,
    late: &'late HashMap<i64, i64>,
    /// `late` in ascending order, from the start of the read.
    moved: VecDeque<EffectiveKey>,
    min: i64,
    /// Below this coordinate only messages that have parts are selected.
    parts_only_below: i64,
    page_size: i64,
    after: Option<EffectiveKey>,
    /// `None` for a `time_updated` that is no integer.
    page: VecDeque<(Option<i64>, i64)>,
    exhausted: bool,
}

impl<'conn, 'late> EffectiveKeys<'conn, 'late> {
    /// `late` is `None` for a store without parts.
    pub(super) fn new(
        conn: &'conn Connection,
        late: Option<&'late HashMap<i64, i64>>,
        min: i64,
        parts_only_below: Option<i64>,
        page_size: i64,
    ) -> Result<Self, SourceReadError> {
        static NONE: LazyLock<HashMap<i64, i64>> = LazyLock::new(HashMap::new);
        let has_parts = if late.is_some() {
            "or exists (select 1 from session_part p where p.message_id = session_message.id)"
        } else {
            ""
        };
        let parts_only_below = parts_only_below.filter(|_| late.is_some());
        let late = late.unwrap_or(&NONE);
        let mut moved = late
            .iter()
            .map(|(rowid, time)| (*time, *rowid))
            .filter(|key| key.0 >= min)
            .collect::<Vec<_>>();
        moved.sort_unstable();
        Ok(Self {
            messages: conn.prepare(&format!(
                "select rowid, time_updated from session_message where time_updated >= ?1 \
                   and (?2 is null or (time_updated, rowid) > (?2, ?3)) \
                   and (time_updated >= ?5 {has_parts}) \
                 order by time_updated, rowid limit ?4"
            ))?,
            late,
            moved: moved.into(),
            min,
            parts_only_below: parts_only_below.unwrap_or(i64::MIN),
            page_size,
            after: None,
            page: VecDeque::new(),
            exhausted: false,
        })
    }

    pub(super) fn next(&mut self) -> Result<Option<EffectiveKey>, SourceReadError> {
        while self
            .page
            .front()
            .is_some_and(|(_, rowid)| self.late.contains_key(rowid))
            || self.page.is_empty() && !self.exhausted
        {
            if self.page.pop_front().is_none() {
                self.fill()?;
            }
        }
        let own = self.page.front().copied();
        // Anything but an integer sorts after every integer.
        if let Some(moved) = self.moved.front().copied()
            && own.is_none_or(|(time, rowid)| time.is_none_or(|time| moved < (time, rowid)))
        {
            self.moved.pop_front();
            return Ok(Some(moved));
        }
        self.page.pop_front();
        match own {
            Some((Some(time), rowid)) => Ok(Some((time, rowid))),
            Some((None, _)) => Err(part_read_error("invalid message continuation time")),
            None => Ok(None),
        }
    }

    fn fill(&mut self) -> Result<(), SourceReadError> {
        #[cfg(test)]
        if self.after.is_some() {
            super::native::run_incremental_page_callback();
        }
        let (after_time, after_row) = self.after.unzip();
        self.page = self
            .messages
            .query_map(
                rusqlite::params![
                    self.min,
                    after_time,
                    after_row,
                    self.page_size,
                    self.parts_only_below,
                ],
                |row| {
                    let time = match row.get_ref(1)? {
                        ValueRef::Integer(time) => Some(time),
                        _ => None,
                    };
                    Ok((time, row.get(0)?))
                },
            )?
            .collect::<Result<_, _>>()?;
        self.after = match self.page.back() {
            Some((Some(time), rowid)) if self.page.len() as i64 == self.page_size => {
                Some((*time, *rowid))
            }
            _ => None,
        };
        self.exhausted = self.after.is_none();
        Ok(())
    }
}

/// The queries that read `session_part`, with what their plans must contain.
#[cfg(test)]
pub(super) fn queries() -> [(String, &'static [&'static str]); 5] {
    const BY_KEY: &str = "sqlite_autoindex_session_part_1 (message_id=?";
    const MESSAGE: &str = "SEARCH session_message USING INTEGER PRIMARY KEY";
    const MESSAGE_ID: &str = "SEARCH m USING COVERING INDEX sqlite_autoindex_session_message_1";
    [
        (OUTLINE.to_owned(), &[MESSAGE, BY_KEY]),
        (
            PAYLOAD.to_owned(),
            &["SEARCH m USING INTEGER PRIMARY KEY", BY_KEY],
        ),
        (
            late_sql(""),
            &[
                "USING COVERING INDEX session_message_session_type_seq_idx",
                "SEARCH m USING INTEGER PRIMARY KEY",
                "SEARCH p USING INDEX session_part_session_message_idx (session_id=? AND message_id=?",
                "SEARCH m USING INDEX sqlite_autoindex_session_message_1 (id=?",
            ],
        ),
        (
            ORPHANS.to_owned(),
            &[
                "SCAN p USING COVERING INDEX session_part_session_message_idx",
                MESSAGE_ID,
            ],
        ),
        (
            RECENT_STRAYS.to_owned(),
            &["SEARCH m USING INDEX sqlite_autoindex_session_message_1 (id=?"],
        ),
    ]
}
