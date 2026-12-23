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
//! message row, and OpenCode never writes to a step that a newer one followed.
//! So only the newest assistant message of a session can have a part newer
//! than itself, while its step runs. [`late_messages`] looks at those messages
//! alone, by key: `session_part` has no index on time, and scanning it would
//! cost more with every byte of tool output the store holds. The coordinate
//! such a message is selected by is its newest part's; see [`EffectiveKeys`].
//!
//! A part this reader cannot read is reported by itself
//! ([`OpenCodeAssistantContent::Unread`]) and never hides the parts beside it.

use std::collections::{HashMap, VecDeque};
use std::sync::LazyLock;

use rusqlite::types::ValueRef;
use rusqlite::{Connection, Statement};
use serde_json::Value;

use super::native::{SQLITE_CELL_BYTES, SqliteAdmission, part_read_error, stream_sqlite_rows};
use super::session_message::{
    OpenCodeAssistantContent, OpenCodeAssistantEntry, decode_content, has_columns,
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

/// Leaves room for the inline entries that can follow the last part.
const MAX_ORDINAL: i64 = i32::MAX as i64;

/// Codes of a part that is not read.
const INVALID: &str = "invalid_native_part";
const OVERSIZED: &str = "oversized_native_cell";
const FOREIGN: &str = "conflicting_session_ownership";
const UNKNOWN: &str = "unknown_content_variant";

/// Whether the store has the table. The name in another case or kind (a view)
/// or a missing column is an unsupported schema: messages whose content is in
/// a table that cannot be read must never look empty.
pub(super) fn has_part_table(conn: &Connection) -> Result<bool, SourceReadError> {
    let named = conn
        .prepare("select type = 'table' and name = 'session_part' from sqlite_master where name = 'session_part' collate nocase")?
        .query_map([], |row| row.get::<_, bool>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    match named.as_slice() {
        [] => Ok(false),
        [true] if has_columns(conn, "session_part", COLUMNS)? => Ok(true),
        _ => Err(SourceReadError::UnsupportedSchema),
    }
}

/// Messages with a part newer than the message row, by rowid, with that part's
/// `time_updated`.
pub(super) fn late_messages(conn: &Connection) -> Result<HashMap<i64, i64>, SourceReadError> {
    Ok(conn
        .prepare(LATE_MESSAGES)?
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<Result<_, _>>()?)
}

/// The grouping reads each message once, from the `(session_id, type, seq)`
/// index where the store has it, so a store without indexes costs one table
/// scan and never one per session.
const LATE_MESSAGES: &str = "select m.rowid, max(p.time_updated) as newest \
     from (select rowid as id, max(seq) from session_message \
           where type = 'assistant' group by session_id) as step \
     cross join session_message m on m.rowid = step.id \
     cross join session_part p on p.message_id = m.id \
     where typeof(p.time_updated) = 'integer' and p.time_updated > m.time_updated \
     group by m.rowid";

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

    /// The outlined parts as content entries, and the stored form of the tool
    /// calls among them.
    pub(super) fn read(
        &mut self,
        rowid: i64,
        outline: PartOutline,
        admission: &mut SqliteAdmission,
    ) -> Result<(Vec<OpenCodeAssistantEntry>, Vec<Value>), SourceReadError> {
        let mut entries = Vec::with_capacity(outline.parts.len());
        let mut calls = Vec::new();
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
                            content = Some(decode_part(&row, &mut calls));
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
                part: true,
                content,
            });
        }
        Ok((entries, calls))
    }
}

/// The `type` column names the variant, as it does for OpenCode itself.
fn decode_part(row: &Value, calls: &mut Vec<Value>) -> OpenCodeAssistantContent {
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
    let data = Value::Object(data);
    match decode_content(&data) {
        OpenCodeAssistantContent::Unsupported => OpenCodeAssistantContent::Unread(UNKNOWN),
        OpenCodeAssistantContent::Text(None) => {
            OpenCodeAssistantContent::Unread("invalid_message_text")
        }
        OpenCodeAssistantContent::Tool(tool) => match tool.defect() {
            Some((code, _)) => OpenCodeAssistantContent::Unread(code),
            None => {
                calls.push(data);
                OpenCodeAssistantContent::Tool(tool)
            }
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
    /// `late` in ascending order, as far as the read covers it.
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
pub(super) fn queries() -> [(&'static str, &'static [&'static str]); 3] {
    const BY_KEY: &str = "sqlite_autoindex_session_part_1 (message_id=?";
    const MESSAGE: &str = "SEARCH session_message USING INTEGER PRIMARY KEY";
    [
        (OUTLINE, &[MESSAGE, BY_KEY]),
        (PAYLOAD, &["SEARCH m USING INTEGER PRIMARY KEY", BY_KEY]),
        (
            LATE_MESSAGES,
            &[
                "USING COVERING INDEX session_message_session_type_seq_idx",
                "SEARCH m USING INTEGER PRIMARY KEY",
                BY_KEY,
            ],
        ),
    ]
}
