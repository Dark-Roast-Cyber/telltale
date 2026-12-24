//! Which matches keep their evidence, and which actions keep their record, when
//! a source holds more than its bounds retain.
//!
//! Selection reads how often each rule matched in each session, which of those
//! matches complete a chain, and what the rules and chains contribute. Rules,
//! scores and chains are decided from every match before it runs.
//!
//! Every rule of every session keeps the same [`Level`], the highest that fits.
//! The matches a level keeps depend only on a match's place among its rule's
//! matches and on what the rules of its session contribute, so the choice does
//! not depend on the order they were found in, and a level never rises as
//! matches are added.
use super::Severity;

/// Matches whose evidence a source over its bounds keeps, per MiB read and in
/// all.
pub(crate) const MAX_KEPT_MATCHES: usize = 1_024;
pub(crate) const MAX_KEPT_SOURCE_MATCHES: usize = 65_536;
/// Process-chain results a source over its bounds shows, per MiB read and in all.
pub(crate) const MAX_KEPT_CHAINS: usize = 256;
pub(crate) const MAX_KEPT_SOURCE_CHAINS: usize = 16_384;
/// Process-chain matches such a source holds to decide its sessions, per MiB
/// read: some 200 bytes each.
pub(crate) const MAX_CHAIN_MATCHES: usize = 65_536;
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

/// What a match contributes to its session, highest last: the severity of its
/// rule or chain, a chain before a single rule, then the score.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) struct Weight(usize);

impl Weight {
    const SCORES: usize = 1_000;
    const MOST: usize = 2 * 5 * Self::SCORES - 1;

    pub(crate) fn new(severity: Severity, score: u64) -> Self {
        let severity = match severity {
            Severity::Informational => 0,
            Severity::Low => 1,
            Severity::Medium => 2,
            Severity::High => 3,
            Severity::Critical => 4,
        };
        let score =
            usize::try_from(score).map_or(Self::SCORES - 1, |score| score.min(Self::SCORES - 1));
        Self(2 * severity * Self::SCORES + score)
    }

    /// A chain that adds `score` to what its steps contribute. It is as severe as
    /// its action is reported, or as its most severe step, and brings about the
    /// scores of all of them. One that adds nothing ranks below every rule that
    /// contributes.
    pub(crate) fn of_chain(score: u64, steps: impl IntoIterator<Item = (Severity, u64)>) -> Self {
        if score == 0 {
            return Self::new(Severity::Informational, 0);
        }
        let (severity, score) = steps.into_iter().fold(
            (Severity::High, score),
            |(most, total), (severity, score)| (most.max(severity), total.saturating_add(score)),
        );
        let Self(weight) = Self::new(severity, score);
        Self(weight + Self::SCORES)
    }
}

/// One of the times a chain links in a session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Link {
    weight: Weight,
    /// The lowest level at which the matches it rests on are kept: the first
    /// link of every chain by its weight, then one more from both ends per level.
    level: Level,
}

impl Link {
    /// The link at `place` of a chain's `links`.
    pub(crate) fn new(weight: Weight, place: usize, links: usize) -> Self {
        let from_end = links.saturating_sub(place + 1);
        let level = if place == 0 {
            Level::of(weight)
        } else {
            Level(DEPTH + place.min(from_end) + 1)
        };
        Self { weight, level }
    }

    pub(crate) fn level(self) -> Level {
        self.level
    }

    /// Whether it is the first of its chain.
    fn is_first(self) -> bool {
        self.level <= Level::FIRST
    }

    /// Keeps it at every level if it is the one that contributes `most`.
    pub(crate) fn keep_if(&mut self, most: Option<Self>) {
        if most == Some(*self) {
            self.level = Level::LOWEST;
        }
    }
}

/// One rule's matches in one session, in session order.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct Group {
    pub(crate) weight: Weight,
    pub(crate) matches: usize,
    /// The most a single match of the group costs.
    pub(crate) width: usize,
    /// Ascending places of the matches a chain rests on, with its link.
    pub(crate) chain: Vec<(usize, Link)>,
    /// The place of the match that contributes most to the session, when it is
    /// in this group and no link contributes more.
    pub(crate) best: Option<usize>,
}

/// How much every group keeps. The lowest level keeps the match or link of each
/// session that contributes most. Below [`DEPTH`], every level adds the first match of
/// the rules, and the first link of the chains, of one more [`Weight`]. Then come
/// the last match of every rule and link of every chain, and one more from each
/// end per level.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) struct Level(usize);

/// The first level that keeps every rule's first match and every chain's first
/// link.
const DEPTH: usize = 1 + Weight::MOST;

impl Level {
    /// Keeps the first match of every rule and the first link of every chain.
    pub(crate) const FIRST: Self = Self(DEPTH);

    /// Keeps one match per session and never less.
    pub(crate) const LOWEST: Self = Self(0);

    fn of(weight: Weight) -> Self {
        Self(DEPTH - weight.0)
    }

    /// The next lower level.
    pub(crate) fn below(self) -> Option<Self> {
        self.0.checked_sub(1).map(Self)
    }

    /// Matches kept from each end of a group, whatever they are.
    fn ends(self) -> usize {
        self.0.saturating_sub(DEPTH)
    }
}

impl Group {
    /// The lowest level at which the match at `place` is kept.
    pub(crate) fn level_of(&self, place: usize) -> Level {
        if self.best == Some(place) {
            return Level::LOWEST;
        }
        let own = if place == 0 {
            Level::of(self.weight)
        } else {
            let from_end = self.matches.saturating_sub(place + 1);
            Level(DEPTH + place.min(from_end) + 1)
        };
        let chain = self.chain.binary_search_by_key(&place, |(place, _)| *place);
        chain.map_or(own, |at| own.min(self.chain[at].1.level()))
    }

    pub(crate) fn keeps(&self, level: Level, place: usize) -> bool {
        self.level_of(place) <= level
    }

    pub(crate) fn keeps_all(&self, level: Level) -> bool {
        self.kept(level) == self.matches
    }

    pub(crate) fn kept(&self, level: Level) -> usize {
        let ends = level.ends();
        if 2 * ends >= self.matches {
            return self.matches;
        }
        // Between the ends only a first match or a chain is kept.
        let between = ends..self.matches - ends;
        let chains = self.chain.iter().map(|(place, _)| *place);
        2 * ends
            + std::iter::once(0)
                .chain(chains.filter(|place| *place > 0))
                .filter(|place| between.contains(place) && self.keeps(level, *place))
                .count()
    }
}

/// Marks what contributes most to a session, given its groups: the first match
/// of a rule or the first link of a chain, the first of equal ones. Gives the
/// link if it is one, as it was, for the steps no group holds.
pub(crate) fn mark_best<'a>(session: impl Iterator<Item = &'a mut Group>) -> Option<Link> {
    let mut groups = session
        .filter(|group| group.matches > 0)
        .collect::<Vec<_>>();
    let links = groups.iter().flat_map(|group| &group.chain);
    let link = links
        .map(|(_, link)| *link)
        .filter(|link| link.is_first())
        .reduce(|best, link| {
            if link.weight > best.weight {
                link
            } else {
                best
            }
        });
    let mut best = None;
    for group in &mut groups {
        if best
            .as_ref()
            .is_none_or(|(weight, _)| group.weight > *weight)
        {
            best = Some((group.weight, group));
        }
    }
    let (weight, group) = best?;
    let link = link.filter(|link| link.weight > weight);
    if link.is_none() {
        group.best = Some(0);
    }
    for group in groups {
        for (_, step) in &mut group.chain {
            step.keep_if(link);
        }
    }
    link
}

/// The level that keeps every match.
pub(crate) fn whole(groups: &[&Group]) -> Level {
    let depth = groups.iter().map(|group| group.matches.div_ceil(2)).max();
    Level(DEPTH + depth.unwrap_or_default())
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

/// The highest level at which no more than `limit` things of these levels are
/// kept, or the lowest.
pub(crate) fn fit_levels(mut levels: Vec<Level>, limit: usize) -> Level {
    levels.sort_unstable();
    match levels.get(limit) {
        Some(over) => over.below().unwrap_or(Level::LOWEST),
        None => levels.last().copied().unwrap_or(Level::LOWEST),
    }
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
