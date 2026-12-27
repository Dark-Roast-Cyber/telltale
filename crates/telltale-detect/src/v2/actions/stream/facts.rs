//! What stays of every observation, and the text that may be shown beside a
//! finding, held to a number of bytes.
use super::super::downloads::{CallFiles, Save};
use super::super::links::Commands;
#[cfg(doc)]
use super::super::run_forms::Runs;
use super::super::{ActionContextKind, ContextOptions, OffsetDateTime, Rfc3339, context_text};
use crate::v2::modifier_link::{Call, Told};
use crate::v2::related::{CallRecord, ends_call};
use crate::v2::session::{ProcessingError, RetentionBudget};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::ops::Range;
use telltale_schema::observation::*;

/// A list that grows in blocks, so that it never holds twice what is in it.
pub(super) struct Blocks<T>(Vec<Vec<T>>);

const BLOCK: usize = 1 << 16;

impl<T> Default for Blocks<T> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

impl<T> Blocks<T> {
    pub(super) fn push(&mut self, item: T) {
        match self.0.last_mut().filter(|block| block.len() < BLOCK) {
            Some(block) => block.push(item),
            None => {
                // The first block of a small source stays small.
                let mut block = Vec::with_capacity(if self.0.is_empty() { 0 } else { BLOCK });
                block.push(item);
                self.0.push(block);
            }
        }
    }

    pub(super) fn len(&self) -> usize {
        let last = self.0.last().map_or(0, Vec::len);
        self.0.len().saturating_sub(1) * BLOCK + last
    }

    pub(super) fn get(&self, index: usize) -> &T {
        &self.0[index / BLOCK][index % BLOCK]
    }

    pub(super) fn get_mut(&mut self, index: usize) -> &mut T {
        &mut self.0[index / BLOCK][index % BLOCK]
    }

    /// Every item, whose block is let go once it was read.
    pub(super) fn into_iter(self) -> impl Iterator<Item = T> {
        self.0.into_iter().flatten()
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = &T> {
        self.0.iter().flatten()
    }

    /// The items whose key, by which the list is ascending, is `key`.
    pub(super) fn of<'b, K: Ord>(
        &'b self,
        key: K,
        by: impl Fn(&T) -> K,
    ) -> impl Iterator<Item = &'b T> + 'b {
        let (mut from, mut to) = (0, self.len());
        while from < to {
            let middle = from + (to - from) / 2;
            if by(self.get(middle)) < key {
                from = middle + 1;
            } else {
                to = middle;
            }
        }
        let mut end = from;
        while end < self.len() && by(self.get(end)) == key {
            end += 1;
        }
        (from..end).map(|index| self.get(index))
    }
}

/// The first bytes of a text's hash, by which names are compared.
pub(super) type NameDigest = [u8; 16];

pub(super) fn name_digest(name: &str) -> NameDigest {
    let digest = Sha256::digest(name.as_bytes());
    std::array::from_fn(|at| digest[at])
}

/// The digest an ID or a hash ends in.
pub(super) fn digest_of(text: &str) -> Result<[u8; 32], ProcessingError> {
    let hex = text.rsplit(':').next().unwrap_or_default();
    let mut digest = [0; 32];
    hex::decode_to_slice(hex, &mut digest).map_err(|_| ProcessingError::Evaluation)?;
    Ok(digest)
}

/// Where an observation stands in its session: the order of
/// [`crate::v2::session::order_canonical_session_observations`], then of the file.
pub(super) type Order = (bool, Option<(i64, u32)>, Option<u64>, u32, u32);

/// All that is kept of an observation nothing matched.
pub(super) struct Fact {
    pub(super) id: [u8; 32],
    replay: [u8; 32],
    call: NameDigest,
    seconds: i64,
    sequence: u64,
    /// The place its native record is known by, which it need not be ordered by.
    native: u64,
    nanos: u32,
    child: u32,
    /// Its session's number, or [`Fact::NO_SESSION`].
    pub(super) session: u32,
    flags: u32,
}

impl Fact {
    /// The session of an observation that has none and that nothing matched.
    pub(super) const NO_SESSION: u32 = u32::MAX;

    const PRESENT: u32 = 1;
    const TIMED: u32 = 1 << 1;
    const SEQUENCED: u32 = 1 << 2;
    const TOOL: u32 = 1 << 3;
    const RESULT: u32 = 1 << 4;
    const CALLED: u32 = 1 << 5;
    const REPLAY: u32 = 1 << 6;
    pub(super) const REPEATED: u32 = 1 << 7;
    pub(super) const IMPORT: u32 = 1 << 8;
    /// It holds commands.
    pub(super) const COMMANDS: u32 = 1 << 9;
    /// One of them pipes a download to an interpreter.
    pub(super) const PIPED: u32 = 1 << 10;
    /// It has text a neighbor's record can show.
    pub(super) const SHOWN: u32 = 1 << 11;
    /// The source had no work left to read its action.
    pub(super) const UNREAD: u32 = 1 << 12;
    /// It is a result that reports no error.
    const SUCCEEDED: u32 = 1 << 13;
    /// Its call is over.
    const DONE: u32 = 1 << 14;
    /// It is the request of its call.
    const ASKS: u32 = 1 << 15;
    /// Its native record has a place.
    const NATIVE: u32 = 1 << 16;

    pub(super) fn of(
        observation: &CanonicalObservationV2,
        session: u32,
    ) -> Result<Self, ProcessingError> {
        let mut fact = Self {
            id: digest_of(observation.observation_id())?,
            replay: [0; 32],
            call: [0; 16],
            seconds: 0,
            sequence: 0,
            native: 0,
            nanos: 0,
            child: observation.identity_basis().child_ordinal(),
            session,
            flags: 0,
        };
        if let Some(time) = observation.occurred_at() {
            fact.flags |= Self::PRESENT;
            if let Ok(time) = OffsetDateTime::parse(time.as_str(), &Rfc3339) {
                fact.flags |= Self::TIMED;
                (fact.seconds, fact.nanos) = (time.unix_timestamp(), time.nanosecond());
            }
        }
        if let Some(sequence) = observation
            .sequence()
            .or(observation.source().source_sequence())
        {
            fact.flags |= Self::SEQUENCED;
            fact.sequence = sequence;
        }
        if let Some(place) = observation.source().source_sequence() {
            fact.flags |= Self::NATIVE;
            fact.native = place;
        }
        if let Some(call) = observation.correlation().call_id() {
            fact.flags |= Self::CALLED;
            fact.call = name_digest(call.value());
        }
        let returned = observation.stage() == ObservationStage::ToolResultReturned;
        if let ObservationBody::Tool(tool) = observation.body() {
            fact.flags |= Self::TOOL;
            if returned && tool.is_error() == Some(false) {
                fact.flags |= Self::SUCCEEDED;
            }
        }
        if returned {
            fact.flags |= Self::RESULT;
        }
        if observation.stage() == ObservationStage::ToolRequested {
            fact.flags |= Self::ASKS;
        }
        if ends_call(observation.stage()) {
            fact.flags |= Self::DONE;
        }
        if observation.source().ingestion_mode() == IngestionMode::Import {
            fact.flags |= Self::IMPORT;
        }
        Ok(fact)
    }

    pub(super) fn has(&self, flag: u32) -> bool {
        self.flags & flag != 0
    }

    pub(super) fn set(&mut self, flag: u32) {
        self.flags |= flag;
    }

    pub(super) fn order(&self, at: u32) -> Order {
        (
            !self.has(Self::PRESENT),
            self.has(Self::TIMED).then_some((self.seconds, self.nanos)),
            self.has(Self::SEQUENCED).then_some(self.sequence),
            self.child,
            at,
        )
    }

    /// See [`UnevaluatedPlace::source_sequence`].
    pub(super) fn source_sequence(&self) -> Option<u64> {
        self.has(Self::NATIVE).then_some(self.native)
    }

    pub(super) fn time(&self) -> Option<OffsetDateTime> {
        let time = OffsetDateTime::from_unix_timestamp(self.seconds).ok();
        time.filter(|_| self.has(Self::TIMED))
            .map(|time| time + time::Duration::nanoseconds(self.nanos.into()))
    }

    /// Whether it is a call, by which downloaded files are run.
    pub(super) fn runs_commands(&self) -> bool {
        self.has(Self::TOOL) && !self.has(Self::RESULT)
    }

    /// The ID of its call.
    pub(super) fn call_id(&self) -> Option<NameDigest> {
        self.has(Self::CALLED).then_some(self.call)
    }

    /// What it says of its call, if it is a tool record that names one.
    pub(super) fn told(&self) -> Option<Told<NameDigest>> {
        let id = self.call_id().filter(|_| self.has(Self::TOOL))?;
        Some(Told {
            id,
            asks: self.has(Self::ASKS),
            done: self.has(Self::DONE),
            succeeded: self.has(Self::SUCCEEDED),
        })
    }

    pub(super) fn call(&self) -> Call<NameDigest> {
        match (self.has(Self::TOOL), self.has(Self::CALLED)) {
            (true, true) => Call::Known(self.call, self.has(Self::DONE)),
            (true, false) if self.has(Self::RESULT) => Call::Result,
            (true, false) => Call::Tool,
            _ => Call::Other,
        }
    }

    /// What it says of its call, if it is a tool record.
    pub(super) fn call_record(&self) -> Option<CallRecord<NameDigest>> {
        self.has(Self::TOOL).then(|| CallRecord {
            id: self.call_id(),
            done: self.has(Self::DONE),
        })
    }

    pub(super) fn set_replay(&mut self, identity: &str) -> Result<(), ProcessingError> {
        self.replay = digest_of(identity)?;
        self.set(Self::REPLAY);
        Ok(())
    }

    /// What tells its replay identity from others; see [`super::super::replay`].
    pub(super) fn replay(&self) -> Option<&[u8; 32]> {
        self.has(Self::REPLAY).then_some(&self.replay)
    }

    pub(super) fn observation_id(&self) -> String {
        format!("obs:v2:sha256:{}", hex::encode(self.id))
    }
}

/// A file a command stage runs.
pub(super) struct NamedFile {
    pub(super) at: u32,
    pub(super) stage: u32,
    pub(super) name: NameDigest,
}

/// The files of a source's commands, in the order of the file.
#[derive(Default)]
pub(super) struct Files {
    /// (observation, what a stage of it saves)
    pub(super) saves: Blocks<(u32, Save<NameDigest>)>,
    /// See [`Runs`].
    pub(super) plain_runs: Blocks<NamedFile>,
    pub(super) runs: Blocks<NamedFile>,
    /// What they take, and will take once they are linked.
    pub(super) bytes: usize,
}

impl Files {
    /// The stages of an observation that run a file, with its name.
    pub(super) fn run_by(&self, at: u32) -> impl Iterator<Item = &NamedFile> {
        let plain = self.plain_runs.of(at, |file| file.at);
        plain.chain(self.runs.of(at, |file| file.at))
    }
}

/// What stays of an observation's commands.
pub(super) struct FactCommands<'s> {
    pub(super) at: u32,
    pub(super) fact: &'s Fact,
    pub(super) files: &'s Files,
}

impl Commands for FactCommands<'_> {
    type File = NameDigest;

    fn is_empty(&self) -> bool {
        !self.fact.has(Fact::COMMANDS)
    }

    fn files(
        &self,
        _: usize,
        fetches: bool,
        waits: bool,
        _: &mut RetentionBudget,
    ) -> Result<CallFiles<NameDigest>, ProcessingError> {
        let mut files = CallFiles::default();
        if fetches {
            let saves = self.files.saves.of(self.at, |(at, _)| *at);
            files.saves.extend(saves.map(|(_, save)| save.clone()));
        }
        if waits || !files.saves.is_empty() {
            let named = |file: &NamedFile| (file.name, file.stage as usize);
            let plain = self.files.plain_runs.of(self.at, |file| file.at);
            files.runs.plain.extend(plain.map(named));
            let runs = self.files.runs.of(self.at, |file| file.at);
            files.runs.files.extend(runs.map(named));
        }
        Ok(files)
    }

    fn piped(&self, _: &mut RetentionBudget) -> Result<Option<Range<usize>>, ProcessingError> {
        // Where the pipe is, the command that is held says.
        Ok(self.fact.has(Fact::PIPED).then_some(0..0))
    }
}

/// A neighbor's text as it was read.
#[derive(Clone)]
pub(super) struct RawText {
    pub(super) kind: ActionContextKind,
    pub(super) stage: ObservationStage,
    pub(super) time: Option<Box<str>>,
    pub(super) tool: Option<Box<str>>,
    pub(super) text: Box<str>,
}

impl RawText {
    pub(super) fn of(
        observation: &CanonicalObservationV2,
        options: &ContextOptions,
    ) -> Result<Option<Self>, ProcessingError> {
        // Text costs work only once a finding shows it.
        let mut free = |_| Ok::<_, ProcessingError>(());
        let Some((kind, text, tool)) = context_text(observation, options, &mut free)? else {
            return Ok(None);
        };
        let name = match observation.body() {
            ObservationBody::Tool(tool) => tool.name(),
            _ => None,
        };
        Ok(Some(Self {
            kind: ActionContextKind::from_projection(kind).ok_or(ProcessingError::Evaluation)?,
            stage: observation.stage(),
            time: observation.occurred_at().map(|time| time.as_str().into()),
            tool: tool.and(name).map(Into::into),
            text: text.into(),
        }))
    }

    fn bytes(&self) -> usize {
        let length = |text: &Option<Box<str>>| text.as_ref().map_or(0, |text| 16 + text.len());
        size_of::<(u32, u32, Self)>()
            + 16
            + self.text.len()
            + length(&self.time)
            + length(&self.tool)
    }
}

/// The text of the last observations read, the oldest of which goes first.
pub(super) struct TextStore {
    limit: usize,
    bytes: usize,
    /// (observation, its place in the file among its session's, its text)
    texts: VecDeque<(u32, u32, RawText)>,
}

impl TextStore {
    pub(super) fn new(limit: usize) -> Self {
        Self {
            limit,
            bytes: 0,
            texts: VecDeque::new(),
        }
    }

    pub(super) fn add(&mut self, at: u32, place: u32, text: RawText) {
        self.bytes += text.bytes();
        self.texts.push_back((at, place, text));
    }

    /// Takes out the oldest text while there is more than fits.
    pub(super) fn overflow(&mut self) -> Option<(u32, u32, RawText)> {
        if self.bytes <= self.limit {
            return None;
        }
        let oldest = self.texts.pop_front()?;
        self.bytes -= oldest.2.bytes();
        Some(oldest)
    }

    pub(super) fn get(&self, at: u32) -> Option<&RawText> {
        let index = self
            .texts
            .binary_search_by_key(&at, |(at, _, _)| *at)
            .ok()?;
        self.texts.get(index).map(|(_, _, text)| text)
    }
}
