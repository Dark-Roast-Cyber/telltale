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
//! its step runs. Two writes reach any step of the session: a restart settles
//! an interrupted Code Mode call (`execution/restart.ts`), and
//! `session.message.content.updated` replaces a message's parts by new rows
//! (`message-updater.ts`). [`late_messages`] therefore looks at the newest assistant message of every
//! session and at the messages of the most recently stored parts, all by key:
//! `session_part` has no index on time, and scanning it would cost more with
//! every byte of tool output the store holds. A read takes such a message at its
//! own time, or at its newest part's when its own lies before the read; see
//! [`EffectiveKeys`]. A part that names another session than its message never
//! places it.
//!
//! OpenCode stores parts for assistant messages only. A part anywhere else is
//! still read, and one whose message is gone is reported ([`strays`]).
//!
//! A part this reader cannot read is reported by itself
//! ([`OpenCodeAssistantContent::Unread`]) and never hides the parts beside it.
//! A call is evaluated whenever its `data` can be read, as one of the message
//! its row names, and reported with what is wrong with the other columns.

use std::collections::{HashMap, VecDeque};

use rusqlite::types::ValueRef;
use rusqlite::{Connection, Statement};
use serde_json::Value;

#[cfg(doc)]
use super::bounds::Bounds;
use super::bounds::bounds;
use super::native::{SqliteAdmission, part_read_error, stream_sqlite_rows};
use super::session_message::{
    Notice, OpenCodeAssistantContent, OpenCodeAssistantEntry, decode_content, has_columns, is_call,
    push_content, text_beside_call,
};
use crate::acquisition::{ORPHANED_PART, ORPHANS_NOT_NAMED};
use crate::source_read::SourceReadError;
use telltale_schema::observation::LOCAL_MAX_STRING_BYTES;

const COLUMNS: &[&str] = &[
    "message_id",
    "session_id",
    "ordinal",
    "type",
    "time_updated",
    "data",
];

/// Far above [`Bounds::message_parts`], and low enough that every entry of a
/// message has a transcript position.
const MAX_ORDINAL: i64 = i16::MAX as i64;
/// The literal in `RECENT_STRAYS`.
const _: () = assert!(MAX_ORDINAL == 32_767);

/// Where the calls whose own ordinal cannot be used are placed: after every
/// other entry, and at a position that a transcript can hold.
pub(super) const UNPLACED: u32 = 1 << 15;
/// Where the calls are that a message holds beside its text: past the last part
/// that is read ([`Bounds::message_parts`]).
pub(super) const BESIDE: u32 = UNPLACED + (1 << 14);

/// Far above the length of any type name. The literal in `OUTLINE`.
const MAX_TYPE_BYTES: usize = 64;
const _: () = assert!(MAX_TYPE_BYTES == 64);

/// Codes of a part that is not read.
const INVALID: &str = "invalid_native_part";
const OVERSIZED: &str = "oversized_native_cell";
const FOREIGN: &str = "conflicting_session_ownership";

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

/// Which of the late messages a read needs: it ends with the timestamp in which
/// it reaches `limit` messages, so late ones after that do not matter yet.
#[derive(Clone, Copy)]
pub(super) enum Late {
    /// The first ones at or after a coordinate.
    From(i64),
    Newest,
}

/// A message with a part newer than its row.
#[derive(Clone, Copy, Debug)]
pub(super) struct LateMessage {
    /// The row's own `time_updated`.
    pub(super) own: i64,
    /// The newest one of its parts.
    pub(super) newest: i64,
}

/// Messages with a part newer than the message row, by rowid: `limit` in the
/// order `late` asks for, and all that share the coordinate of the last one. Then
/// the coordinate of the next one after those, if there is one.
pub(super) fn late_messages(
    conn: &Connection,
    late: Late,
    limit: i64,
) -> Result<(HashMap<i64, LateMessage>, Option<i64>), SourceReadError> {
    let (sql, from) = match late {
        Late::From(from) => (late_sql(""), from),
        Late::Newest => (late_sql("desc"), i64::MIN),
    };
    let mut query = conn.prepare(&sql)?;
    let mut rows = query.query(rusqlite::params![from, bounds().recent_parts])?;
    let mut messages = HashMap::new();
    let mut last = None;
    while let Some(row) = rows.next()? {
        let newest = row.get(1)?;
        if messages.len() as i64 >= limit && last != Some(newest) {
            return Ok((messages, Some(newest)));
        }
        last = Some(newest);
        let own = row.get(2)?;
        messages.insert(row.get(0)?, LateMessage { own, newest });
    }
    Ok((messages, None))
}

/// The two groupings each read every message once, from the `(session_id, type, seq)`
/// index where the store has it, so a store without indexes costs two table
/// scans and never one per session. Only numbers are sorted. A part past
/// [`MAX_ORDINAL`] is never read, so it does not place its message, and a
/// message costs no more than the parts before that; [`strays`] reports it.
///
/// A position is an integer from zero on, though SQLite sorts text above it. The
/// running step can be one that has none, so of those the one stored last is looked
/// at beside the newest by position.
fn late_sql(order: &str) -> String {
    format!(
        "select id, max(newest) as newest, own from ( \
           select m.rowid as id, m.time_updated as own, p.time_updated as newest \
           from (select rowid as id, max(seq) from session_message \
                 where type = 'assistant' and typeof(seq) = 'integer' and seq >= 0 \
                 group by session_id \
                 union all \
                 select max(rowid), null from session_message \
                 where type = 'assistant' and not (typeof(seq) = 'integer' and seq >= 0) \
                 group by session_id) as step \
           cross join session_message m on m.rowid = step.id \
           cross join session_part p on p.message_id = m.id and p.session_id = m.session_id \
             and p.ordinal between 0 and {MAX_ORDINAL} \
           union all \
           select m.rowid, m.time_updated, r.time_updated \
           from (select message_id, session_id, ordinal, time_updated from session_part \
                 order by rowid desc limit ?2) as r \
           cross join session_message m on m.id = r.message_id and m.session_id = r.session_id \
           where r.ordinal between 0 and {MAX_ORDINAL}) \
         where typeof(newest) = 'integer' and typeof(own) = 'integer' and newest > own and newest >= ?1 \
         group by id order by 2 {order}, 1 {order}"
    )
}

/// [`Notice`]s of parts that no message of theirs accounts for: one for each part
/// whose message is not in the store, and of the others one for each message they
/// name and code. A read that starts at the earliest message looks
/// for lost ones among all parts, which takes a walk of an index; it reads the
/// others with their messages. A routine read looks at the parts stored last.
pub(super) fn strays(conn: &Connection, all: bool) -> Result<Vec<Notice>, SourceReadError> {
    let (sql, limit) = if all {
        (ORPHANS, bounds().lost)
    } else {
        (RECENT_STRAYS, bounds().recent_parts)
    };
    let mut found = 0;
    let mut strays = conn
        .prepare(sql)?
        .query_map([limit], |row| {
            found = row.get(4)?;
            let code = match row.get(3)? {
                0 => ORPHANED_PART,
                1 => FOREIGN,
                _ => INVALID,
            };
            Notice::of_row(row, code)
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let unnamed = u64::try_from(found)
        .unwrap_or_default()
        .saturating_sub(strays.len() as u64);
    if unnamed > 0 {
        // First, where a caller that shortens the list itself still has it.
        strays.insert(
            0,
            Notice {
                message: String::new(),
                session: None,
                seq: unnamed,
                code: ORPHANS_NOT_NAMED,
            },
        );
    }
    Ok(strays)
}

/// Needs no column that the `(session_id, message_id, ordinal)` index lacks, so
/// it reads no part. An ordinal that is none is replaced by the row's number,
/// past every ordinal. Of more than it names, the ones stored last are named: those
/// that [`orphaned_parts`] looks at.
const ORPHANS: &str = "with lost as materialized \
       (select rowid as id, session_id, message_id, \
          case when ordinal >= 0 and typeof(ordinal) = 'integer' then ordinal \
             else 4503599627370496 + rowid end as place \
        from session_part p \
        where not exists (select 1 from session_message m where m.id = p.message_id)) \
     select message_id, session_id, place, 0, found from \
       (select *, count(*) over () as found from lost order by id desc limit ?1) \
     order by 1, 3";

/// Parts whose message is not in the store, parts of another session and parts
/// without a time or an ordinal that is read: none of them places its message,
/// so a read can have passed it before they were stored.
const RECENT_STRAYS: &str = "select p.message_id, ifnull(m.session_id, min(p.session_id)), \
       case when m.id is null then p.place else m.seq end, \
       case when m.id is null then 0 when m.session_id is not p.session_id then 1 else 2 end as kind, 0 \
     from (select message_id, session_id, typeof(time_updated) = 'integer' \
             and ordinal between 0 and 32767 as placed, \
             case when ordinal >= 0 and typeof(ordinal) = 'integer' then ordinal \
             else 4503599627370496 + rowid end as place \
           from session_part \
           order by rowid desc limit ?1) as p \
     left join session_message m on m.id = p.message_id \
     where m.id is null or m.session_id is not p.session_id or not p.placed \
     group by p.message_id, kind, case when m.id is null then p.place end \
     order by p.message_id, kind, 3";

/// A call whose message is not in the store, by the ids that its part states.
pub(super) struct OrphanedCall {
    pub(super) rowid: i64,
    /// `None` when it is no text, or a longer one than an id can be.
    pub(super) message: Option<String>,
    pub(super) session: Value,
    /// Its ordinal tells it from the other parts of that message.
    pub(super) placed: bool,
    pub(super) entry: OpenCodeAssistantEntry,
}

/// The parts of [`strays`] whose message is not in the store, the ones stored last
/// first. What a payload holds is not read to find them, only its size. The sort by
/// an expression leaves the planner an index over the ids.
fn orphaned_parts(all: bool) -> String {
    let parts = if all {
        "session_part"
    } else {
        "(select rowid, message_id from session_part order by rowid desc limit ?2)"
    };
    format!(
        "select p.message_id, p.session_id, \
           case when p.ordinal >= 0 and typeof(p.ordinal) = 'integer' then p.ordinal \
             else 4503599627370496 + p.rowid end, \
           p.rowid, octet_length(p.data) \
         from (select q.rowid as id from {parts} q \
               where not exists (select 1 from session_message m where m.id = q.message_id) \
               order by +q.rowid desc limit ?1) as lost \
         cross join session_part p on p.rowid = lost.id"
    )
}

const ORPHANED_PAYLOAD: &str = "select case when typeof(type) = 'text' and octet_length(type) <= 64 then type end as type, \
       data, 1 as owned, ordinal, \
       case when typeof(message_id) = 'text' and octet_length(message_id) <= ?2 then message_id end as message_id, \
       case when octet_length(session_id) <= ?2 then session_id end as session_id \
     from session_part where rowid = ?1";

/// The calls among those parts, as far as they fit `left` bytes and whatever type
/// a part says it has, and the parts that were not read. Each call is of the
/// session that its own row names.
pub(super) fn orphaned_calls(
    conn: &Connection,
    all: bool,
    mut left: usize,
) -> Result<(Vec<OrphanedCall>, Vec<Notice>), SourceReadError> {
    let bounds = bounds();
    let mut parts = conn.prepare(&orphaned_parts(all))?;
    let part = |row: &rusqlite::Row<'_>| {
        let part = Notice::of_row(row, ORPHANED_PART)?;
        Ok((part, row.get::<_, i64>(3)?, row.get::<_, Option<i64>>(4)?))
    };
    let mut parts = if all {
        parts.query_map([bounds.lost], part)?.collect()
    } else {
        parts
            .query_map([bounds.lost, bounds.recent_parts], part)?
            .collect::<Result<Vec<_>, _>>()
    }?;
    parts.sort_by_key(|(_, rowid, _)| std::cmp::Reverse(*rowid));
    let mut payload = conn.prepare(ORPHANED_PAYLOAD)?;
    let mut admission = SqliteAdmission::default();
    let mut calls = Vec::new();
    let mut not_read = Vec::new();
    let mut read = 0;
    for (part, rowid, bytes) in parts {
        let bytes = bytes.map_or(Some(0), |bytes| usize::try_from(bytes).ok());
        let Some(bytes) =
            bytes.filter(|bytes| *bytes <= left.min(bounds.message_bytes) && read < bounds.untimed)
        else {
            not_read.push(part);
            continue;
        };
        left -= bytes;
        read += 1;
        let limit = LOCAL_MAX_STRING_BYTES as i64;
        stream_sqlite_rows(
            &mut payload,
            [rowid, limit],
            &mut admission,
            None,
            |mut row| {
                let ordinal = row["ordinal"]
                    .as_u64()
                    .filter(|at| *at <= MAX_ORDINAL as u64);
                let (_, content) = decode_part(&row);
                if let OpenCodeAssistantContent::Unread(_) = content {
                    not_read.push(Notice {
                        message: part.message.clone(),
                        session: part.session.clone(),
                        ..part
                    });
                }
                if let OpenCodeAssistantContent::Tool(mut tool) = content
                    && tool.has_request()
                {
                    // Its part is listed already.
                    tool.contained = None;
                    calls.push(OrphanedCall {
                        rowid,
                        message: row["message_id"].as_str().map(ToOwned::to_owned),
                        session: row["session_id"].take(),
                        placed: ordinal.is_some(),
                        entry: OpenCodeAssistantEntry {
                            child: ordinal.map_or(UNPLACED, |at| at as u32),
                            content: OpenCodeAssistantContent::Tool(tool),
                        },
                    });
                }
                Ok(())
            },
        )?;
    }
    Ok((calls, not_read))
}

/// One message's parts before any payload is loaded.
pub(super) struct PartOutline {
    parts: Vec<OutlinedPart>,
    /// Stored bytes that reading the parts loads.
    pub(super) bytes: usize,
    /// Stored bytes of reasoning that it looks at for calls.
    pub(super) reasoning: usize,
}

struct OutlinedPart {
    ordinal: Option<u32>,
    /// Its row, where the ordinal cannot name it.
    rowid: Option<i64>,
    /// Its time cannot be read.
    untimed: bool,
    /// The row of one that says it is reasoning, and is only read if it holds a call.
    reasoning: Option<i64>,
    /// Why the payload is not loaded.
    skip: Option<OpenCodeAssistantContent>,
}

impl PartOutline {
    pub(super) fn len(&self) -> usize {
        self.parts.len()
    }

    /// Leaves reasoning unread that this read has no room for. It is reported, because it
    /// may hold a call.
    pub(super) fn leave_out_reasoning(&mut self) {
        let parts = self.parts.iter_mut();
        for part in parts.filter(|part| part.reasoning.is_some()) {
            part.skip
                .get_or_insert(OpenCodeAssistantContent::Unread(OVERSIZED));
        }
        self.reasoning = 0;
    }

    /// The outline of a message whose parts this read has no room for: one
    /// unread entry stands for all of them.
    pub(super) fn left_out() -> Self {
        Self {
            parts: vec![OutlinedPart {
                ordinal: None,
                rowid: None,
                untimed: false,
                reasoning: None,
                skip: Some(OpenCodeAssistantContent::Unread(OVERSIZED)),
            }],
            bytes: 0,
            reasoning: 0,
        }
    }
}

/// The columns beside the payload are not weighed, so none that could be large
/// is loaded: a type past [`MAX_TYPE_BYTES`] is null, as is an ordinal that is
/// no number.
const OUTLINE: &str = "select case when typeof(ordinal) = 'integer' then ordinal end, \
       case when typeof(type) = 'text' and octet_length(type) <= 64 then type end, \
       octet_length(data), typeof(time_updated) = 'integer', rowid \
     from session_part \
     where message_id = (select id from session_message where rowid = ?1) \
     order by ordinal limit ?2";

const PAYLOAD: &str = "select case when typeof(p.type) = 'text' and octet_length(p.type) <= 64 then p.type end as type, \
       p.data as data, p.session_id = m.session_id as owned \
     from session_message m cross join session_part p \
     on p.message_id = m.id and p.ordinal = ?2 where m.rowid = ?1 limit 1";

/// The same of a part whose ordinal cannot name it.
const UNPLACED_PAYLOAD: &str = "select case when typeof(p.type) = 'text' and octet_length(p.type) <= 64 then p.type end as type, \
       p.data as data, p.session_id = m.session_id as owned \
     from session_message m cross join session_part p \
     on p.rowid = ?2 and p.message_id = m.id where m.rowid = ?1 limit 1";

#[cfg(test)]
thread_local! {
    /// The stored bytes of reasoning that were loaded.
    pub(super) static REASONING_BYTES: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

/// What a part that says it is reasoning holds.
const REASONING: &str = "select data from session_part where rowid = ?1";

/// Reads parts by the table's primary key, in the caller's snapshot.
pub(super) struct PartReader<'conn> {
    outline: Statement<'conn>,
    reasoning: Statement<'conn>,
    payload: Statement<'conn>,
    unplaced: Statement<'conn>,
}

impl<'conn> PartReader<'conn> {
    pub(super) fn new(conn: &'conn Connection) -> Result<Self, SourceReadError> {
        Ok(Self {
            outline: conn.prepare(OUTLINE)?,
            reasoning: conn.prepare(REASONING)?,
            payload: conn.prepare(PAYLOAD)?,
            unplaced: conn.prepare(UNPLACED_PAYLOAD)?,
        })
    }

    /// The parts of the message at `rowid`, of which none is loaded. Together they
    /// get the bound one inline row has: a part that no longer fits is not read, and
    /// smaller ones after it still are, so padding cannot hide them.
    pub(super) fn outline(&mut self, rowid: i64) -> Result<PartOutline, SourceReadError> {
        let bounds = bounds();
        let limit = bounds.message_parts as i64 + 1;
        let mut rows = self.outline.query(rusqlite::params![rowid, limit])?;
        let mut outline = PartOutline {
            parts: Vec::new(),
            bytes: 0,
            reasoning: 0,
        };
        while let Some(row) = rows.next()? {
            if outline.parts.len() == bounds.message_parts {
                outline.parts.push(OutlinedPart {
                    ordinal: None,
                    rowid: None,
                    untimed: false,
                    reasoning: None,
                    skip: Some(OpenCodeAssistantContent::Unread(OVERSIZED)),
                });
                break;
            }
            let ordinal = match row.get_ref(0)? {
                ValueRef::Integer(ordinal) if (0..=MAX_ORDINAL).contains(&ordinal) => {
                    u32::try_from(ordinal).ok()
                }
                _ => None,
            };
            let bytes = row
                .get::<_, Option<i64>>(2)?
                .and_then(|bytes| usize::try_from(bytes).ok());
            // Reasoning has a room of its own, so it takes none from others.
            let is_reasoning = row.get_ref(1)? == ValueRef::Text(b"reasoning");
            let taken = if is_reasoning {
                &mut outline.reasoning
            } else {
                &mut outline.bytes
            };
            let skip = match bytes {
                Some(bytes) if bytes <= bounds.message_bytes - *taken => {
                    *taken += bytes;
                    None
                }
                Some(_) => Some(OpenCodeAssistantContent::Unread(OVERSIZED)),
                None => Some(OpenCodeAssistantContent::Unread(INVALID)),
            };
            outline.parts.push(OutlinedPart {
                ordinal,
                rowid: ordinal.is_none().then(|| row.get(4)).transpose()?,
                untimed: !row.get::<_, bool>(3)?,
                reasoning: is_reasoning.then(|| row.get(4)).transpose()?,
                skip,
            });
        }
        // The order in which they were stored, which a further one does not change.
        let (mut unplaced, placed) = outline
            .parts
            .into_iter()
            .partition::<Vec<_>, _>(|part| part.rowid.is_some());
        unplaced.sort_by_key(|part| part.rowid);
        outline.parts = placed;
        outline.parts.extend(unplaced);
        Ok(outline)
    }

    /// Whether the part at `rowid` that says it is reasoning holds a call.
    fn holds_call(&mut self, rowid: i64) -> Result<bool, SourceReadError> {
        Ok(self.reasoning.query_row([rowid], |row| {
            let data = row.get_ref(0)?;
            #[cfg(test)]
            REASONING_BYTES.set(REASONING_BYTES.get() + data.as_bytes().map_or(0, <[u8]>::len));
            Ok(holds_call(data))
        })?)
    }

    /// The outlined parts as content entries.
    pub(super) fn read(
        &mut self,
        rowid: i64,
        outline: PartOutline,
        admission: &mut SqliteAdmission,
    ) -> Result<Vec<OpenCodeAssistantEntry>, SourceReadError> {
        let mut entries = Vec::with_capacity(outline.parts.len());
        let mut unplaced = UNPLACED..;
        for part in outline.parts {
            let mut child = part.ordinal;
            let mut beside = None;
            // Recognized; raw reasoning is not retained. A call is one whatever its part
            // says it is.
            let skip = match (part.skip, part.reasoning) {
                (None, Some(row)) if !self.holds_call(row)? => {
                    Some(OpenCodeAssistantContent::Reasoning)
                }
                (skip, _) => skip,
            };
            let content = match skip {
                Some(skipped) => skipped,
                None => {
                    let (payload, key) = match (part.rowid, part.ordinal) {
                        (Some(rowid), _) => (&mut self.unplaced, rowid),
                        (None, ordinal) => (&mut self.payload, ordinal.unwrap_or_default().into()),
                    };
                    let mut content = None;
                    stream_sqlite_rows(
                        payload,
                        rusqlite::params![rowid, key],
                        admission,
                        None,
                        |row| {
                            let (text, read) = decode_part(&row);
                            beside = text;
                            content = Some(read);
                            Ok(())
                        },
                    )?;
                    // The same snapshot outlined the part, so its row is there.
                    let content =
                        content.ok_or_else(|| part_read_error("missing keyed part row"))?;
                    if part.untimed || part.rowid.is_some() {
                        beside = None;
                        let content = damaged(content, INVALID);
                        if matches!(content, OpenCodeAssistantContent::Tool(_)) {
                            child = child.or_else(|| unplaced.next());
                        }
                        content
                    } else {
                        content
                    }
                }
            };
            // An entry without an ordinal is unread and maps to nothing.
            push_content(&mut entries, child.unwrap_or(u32::MAX), beside, content);
        }
        Ok(entries)
    }
}

/// Whether a payload holds a call. One that cannot be decoded shows none.
fn holds_call(data: ValueRef<'_>) -> bool {
    let (ValueRef::Text(data) | ValueRef::Blob(data)) = data else {
        return false;
    };
    serde_json::from_slice(data).is_ok_and(|entry| is_call(&entry))
}

/// A part whose row is damaged: the call it holds, listed under `code`, or
/// nothing else, because its place or owner is not known.
fn damaged(content: OpenCodeAssistantContent, code: &'static str) -> OpenCodeAssistantContent {
    match content {
        OpenCodeAssistantContent::Tool(mut tool) if tool.has_request() => {
            tool.contained = Some(code);
            OpenCodeAssistantContent::Tool(tool)
        }
        OpenCodeAssistantContent::Reasoning => content,
        _ => OpenCodeAssistantContent::Unread(code),
    }
}

/// The `type` column names the variant, as it does for OpenCode itself. A call
/// is one whatever the column says, beside the text of the message's own part.
fn decode_part(row: &Value) -> (Option<String>, OpenCodeAssistantContent) {
    let Some(Value::Object(mut data)) = row["data"]
        .as_str()
        .and_then(|data| serde_json::from_str(data).ok())
    else {
        return (None, OpenCodeAssistantContent::Unread(INVALID));
    };
    let kind = row["type"].as_str();
    data.insert("type".to_owned(), row["type"].clone());
    let entry = Value::Object(data);
    let content = match decode_content(&entry) {
        content if is_call(&entry) => content,
        _ if kind.is_none() => OpenCodeAssistantContent::Unread(INVALID),
        content => content,
    };
    if row["owned"].as_i64() == Some(1) {
        (text_beside_call(&entry), content)
    } else {
        (None, damaged(content, FOREIGN))
    }
}

/// A selected message: the coordinate it is selected by, then its rowid.
pub(super) type EffectiveKey = (i64, i64);

/// Messages in ascending order of their coordinate, each once: pages of
/// messages by their own `time_updated`, merged with those of `late` whose own
/// time lies before the read, by their newest part's. Without late messages
/// this is exactly the order of `session_message.time_updated`.
///
/// A late message inside the read is taken at its own time, with everything it
/// holds by then. It must not wait for its newest part: the read may end before
/// that, and a later one no longer has to find the message late.
pub(super) struct EffectiveKeys<'conn> {
    messages: Statement<'conn>,
    /// Late messages from before the read, in ascending order.
    moved: VecDeque<EffectiveKey>,
    min: i64,
    /// Below this coordinate only messages that have parts are selected.
    parts_only_below: i64,
    page_size: i64,
    after: Option<EffectiveKey>,
    page: VecDeque<EffectiveKey>,
    exhausted: bool,
}

impl<'conn> EffectiveKeys<'conn> {
    /// `late` is `None` for a store without parts.
    pub(super) fn new(
        conn: &'conn Connection,
        late: Option<&HashMap<i64, LateMessage>>,
        min: i64,
        parts_only_below: Option<i64>,
        page_size: i64,
    ) -> Result<Self, SourceReadError> {
        let has_parts = if late.is_some() {
            "or exists (select 1 from session_part p where p.message_id = session_message.id)"
        } else {
            ""
        };
        let parts_only_below = parts_only_below.filter(|_| late.is_some());
        let mut moved = late
            .into_iter()
            .flatten()
            .filter(|(_, late)| late.own < min && late.newest >= min)
            .map(|(rowid, late)| (late.newest, *rowid))
            .collect::<Vec<_>>();
        moved.sort_unstable();
        Ok(Self {
            messages: conn.prepare(&format!(
                "select time_updated, rowid from session_message where time_updated >= ?1 \
                   and typeof(time_updated) = 'integer' \
                   and (?2 is null or (time_updated, rowid) > (?2, ?3)) \
                   and (time_updated >= ?5 {has_parts}) \
                 order by time_updated, rowid limit ?4"
            ))?,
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
        while self.page.is_empty() && !self.exhausted {
            self.fill()?;
        }
        let own = self.page.front();
        let next = match self.moved.front() {
            Some(moved) if own.is_none_or(|own| moved < own) => &mut self.moved,
            _ => &mut self.page,
        };
        Ok(next.pop_front())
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
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?
            .collect::<Result<_, _>>()?;
        self.after = self
            .page
            .back()
            .copied()
            .filter(|_| self.page.len() as i64 == self.page_size);
        self.exhausted = self.after.is_none();
        Ok(())
    }
}

/// The queries that read `session_part`, with what their plans must contain.
#[cfg(test)]
pub(super) fn queries() -> [(String, &'static [&'static str]); 8] {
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
            UNPLACED_PAYLOAD.to_owned(),
            &[
                "SEARCH m USING INTEGER PRIMARY KEY",
                "SEARCH p USING INTEGER PRIMARY KEY",
            ],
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
        (
            orphaned_parts(true),
            &[
                "SCAN q USING COVERING INDEX",
                MESSAGE_ID,
                "SEARCH p USING INTEGER PRIMARY KEY",
            ],
        ),
        (
            orphaned_parts(false),
            &[MESSAGE_ID, "SEARCH p USING INTEGER PRIMARY KEY"],
        ),
    ]
}
