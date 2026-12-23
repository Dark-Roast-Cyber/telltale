//! Which matches keep their evidence, and which actions keep their record, when
//! a source holds more than its bounds retain.
//!
//! Selection reads only how often each rule matched in each session and which
//! of those matches complete a chain. It never sees a score, and rules, scores
//! and chains are decided from every match before it runs.
//!
//! Every rule of every session keeps the same [`Level`], the highest that fits.
//! The matches a level keeps depend only on a match's place among its rule's
//! matches, so the choice does not depend on the order they were found in, and
//! a level never rises as matches are added.

/// Matches whose evidence a source over its bounds keeps, per MiB read and in
/// all.
pub(crate) const MAX_KEPT_MATCHES: usize = 1_024;
pub(crate) const MAX_KEPT_SOURCE_MATCHES: usize = 65_536;
/// Action records a source over its bounds keeps.
pub(crate) const MAX_KEPT_ACTIONS: usize = 65_536;
/// Text of action excerpts and context such a source keeps, unless its scaled
/// bound is larger. Records past it are shortened.
pub(crate) const MAX_ACTION_DETAIL_BYTES: usize = 64 * 1024 * 1024;
/// What one retained item weighs beside its text against the limit below.
pub(crate) const ITEM_BYTES: usize = 64;
/// What such a source may retain in all beyond its scaled bound. The limits
/// above keep it far below; it stops what they do not foresee.
pub(crate) const MAX_RETAINED_PAST_BOUND_BYTES: usize = 256 * 1024 * 1024;

/// One rule's matches in one session, in session order.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct Group {
    /// The rule's place among the session's matched rules.
    pub(crate) ordinal: usize,
    pub(crate) matches: usize,
    /// The most a single match of the group costs.
    pub(crate) width: usize,
    /// Ascending places of the matches that complete a chain.
    pub(crate) chain: Vec<usize>,
}

/// How much every group keeps. Below [`CHAIN`], the first match of each
/// session's first `level + 1` rules: every rule's, unless a source has more
/// rules and sessions than it can show. From there also the matches that
/// complete a chain, then the last match, then one more from each end per
/// level.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) struct Level(usize);

/// The first level that keeps chains; more rules than a session matches.
const CHAIN: usize = 1 << 16;

impl Level {
    /// Keeps one match per session and never less.
    pub(crate) const LOWEST: Self = Self(0);

    /// Matches kept from each end of a group.
    fn ends(self, group: &Group) -> (usize, usize) {
        match self.0.checked_sub(CHAIN) {
            None => (usize::from(group.ordinal <= self.0), 0),
            Some(0) => (1, 0),
            Some(depth) => (depth, depth),
        }
    }
}

impl Group {
    /// The lowest level at which the match at `place` is kept.
    pub(crate) fn level_of(&self, place: usize) -> Level {
        let from_end = self.matches.saturating_sub(place + 1);
        Level(match place {
            0 => self.ordinal.min(CHAIN - 1),
            _ if self.chain.binary_search(&place).is_ok() => CHAIN,
            _ => CHAIN + place.min(from_end) + 1,
        })
    }

    pub(crate) fn keeps(&self, level: Level, place: usize) -> bool {
        self.level_of(place) <= level
    }

    pub(crate) fn keeps_all(&self, level: Level) -> bool {
        self.kept(level) == self.matches
    }

    fn kept(&self, level: Level) -> usize {
        let (front, back) = level.ends(self);
        if front + back >= self.matches {
            return self.matches;
        }
        let between = front..self.matches - back;
        let chain = if level.0 >= CHAIN {
            self.chain.partition_point(|place| *place < between.end)
                - self.chain.partition_point(|place| *place < between.start)
        } else {
            0
        };
        front + back + chain
    }
}

/// The level that keeps every match.
pub(crate) fn whole(groups: &[&Group]) -> Level {
    let depth = groups.iter().map(|group| group.matches.div_ceil(2)).max();
    Level(CHAIN + depth.unwrap_or_default())
}

/// The highest level whose cost fits `limit`. The lowest one is never refused:
/// no session loses all of its evidence.
pub(crate) fn fit(groups: &[&Group], limit: usize) -> Level {
    highest(whole(groups), |level| {
        groups
            .iter()
            .map(|group| group.kept(level).saturating_mul(group.width))
            .fold(0usize, usize::saturating_add)
            <= limit
    })
}

/// The highest level up to `top` that `fits`, or the lowest.
pub(crate) fn highest(top: Level, mut fits: impl FnMut(Level) -> bool) -> Level {
    let (mut low, mut high) = (0, top.0);
    while low < high {
        let middle = low + (high - low).div_ceil(2);
        if fits(Level(middle)) {
            low = middle;
        } else {
            high = middle - 1;
        }
    }
    Level(low)
}

#[cfg(test)]
mod tests;
