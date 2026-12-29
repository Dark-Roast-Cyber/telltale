//! What a streamed source holds while it is read, and how that is let go.
use super::super::downloads::Save;
use super::*;

/// Matches, actions and text a streamed source holds. Its bounds are what it
/// shows at most, whatever its size.
#[derive(Clone, Copy)]
pub(super) struct HeldLimits {
    pub(super) matches: usize,
    pub(super) actions: usize,
    /// The last observations something matched, of which nothing is let go, and by
    /// how many more they grow before the next time.
    pub(super) recent: usize,
    /// What is held of matches. The oldest of the last ones go beyond it.
    pub(super) bytes: usize,
    /// Text of the last observations, for the context of findings among them.
    pub(super) text: usize,
    /// What is held of the files commands save and run: enough for a gibibyte of
    /// short calls of which each second one saves or runs another file. What runs a
    /// file saved before is held up to an eighth more.
    pub(super) files: usize,
    /// Process-chain matches held to decide the sessions: some 600 bytes each
    /// while that is done.
    pub(super) chains: usize,
    pub(super) sessions: usize,
    /// Observations a fact is held of. A source of a gibibyte has fewer, unless
    /// its records are shorter than any known client writes.
    pub(super) observations: usize,
    /// Places of unevaluated observations it reports, beside the first of each
    /// session.
    pub(super) places: usize,
}

impl Default for HeldLimits {
    fn default() -> Self {
        Self {
            matches: crate::v2::retention::MAX_KEPT_SOURCE_MATCHES,
            actions: crate::v2::retention::MAX_KEPT_ACTIONS,
            recent: 65_536,
            bytes: 384 * 1024 * 1024,
            text: 128 * 1024 * 1024,
            files: 640 * 1024 * 1024,
            chains: 2 * 1024 * 1024,
            sessions: 16_384,
            observations: 8 * 1024 * 1024,
            places: MAX_UNEVALUATED_PLACES,
        }
    }
}

/// A session some observation named, or a matched observation that named none.
#[derive(Default)]
pub(super) struct Session {
    pub(super) id: Option<CorrelationId>,
    pub(super) tallies: RuleTallies,
    pub(super) summary: SessionSummary<Order>,
    /// Whether some of its observations were imported.
    pub(super) imports: bool,
    /// The first match of the shell rule so far.
    pub(super) first_shell: Option<Order>,
    /// How many of its observations were read.
    pub(super) placed: u32,
    /// Where, among those, the ones are whose context may be shown.
    pub(super) near: Vec<(u32, u32)>,
}

impl Session {
    pub(super) fn new(rules: &RuleV1CompatibilityPlan) -> Self {
        Self {
            tallies: RuleTallies::new(rules),
            ..Self::default()
        }
    }

    /// Whether something held is near enough to show the observation at `place`.
    fn shows_beside(&self, place: u32, options: &ContextOptions) -> bool {
        let (before, after) = (options.before as u64, options.after as u64);
        let place = u64::from(place);
        let first = self
            .near
            .partition_point(|(at, _)| u64::from(*at) + after < place);
        let near = self.near.get(first);
        near.is_some_and(|(at, _)| u64::from(*at) <= place + before)
    }
}

/// A match of a session rule.
pub(super) struct RuleMatch {
    pub(super) at: u32,
    pub(super) rule: u16,
    /// The selectors it matched, by their bits.
    pub(super) paths: u16,
}

/// The rules an action matched. Many actions match the same ones.
#[derive(Default)]
pub(super) struct Shape<'a> {
    pub(super) rules: Vec<&'a RuleV1CompatibilityRule>,
    pub(super) ids: BTreeSet<String>,
    pub(super) categories: BTreeSet<String>,
}

/// What a record shows of an action beside what its rules say.
pub(super) struct HeldAction {
    pub(super) evidence: Vec<ActionEvidence>,
    pub(super) destinations: Option<DestinationFacts>,
}

/// A command that may run a download, for the evidence of that link.
pub(super) struct HeldCommand {
    /// Holds nothing but the command.
    pub(super) view: ActionView,
    /// The stages that run a file.
    pub(super) stages: Vec<(u32, Range<usize>)>,
    pub(super) pipe: Option<Range<usize>>,
}

/// The redacted text of a field that session rules matched, and whether an event may not
/// show it.
pub(super) struct KeptField {
    pub(super) field: u8,
    pub(super) text: Box<str>,
    pub(super) is_withheld: bool,
}

/// What is held of an observation something matched.
pub(super) struct Kept {
    pub(super) kind: ObservationFamily,
    pub(super) stage: ObservationStage,
    pub(super) tool: Option<Rc<str>>,
    pub(super) time: Option<Box<str>>,
    /// The redacted text of the fields session rules matched.
    pub(super) fields: Vec<KeptField>,
    pub(super) action: Option<HeldAction>,
    pub(super) command: Option<HeldCommand>,
    /// What is reported of its process-chain matches, by their place.
    pub(super) chains: Vec<(usize, ShownMatch)>,
}

impl Kept {
    pub(super) fn of(o: &CanonicalObservationV2, tools: &mut HashSet<Rc<str>>) -> Self {
        let tool = match o.body() {
            ObservationBody::Tool(tool) => tool.name(),
            _ => None,
        };
        Self {
            kind: o.kind(),
            stage: o.stage(),
            tool: tool.map(|name| match tools.get(name) {
                Some(known) => Rc::clone(known),
                None => {
                    let name = Rc::<str>::from(name);
                    tools.insert(Rc::clone(&name));
                    name
                }
            }),
            time: o.occurred_at().map(|time| time.as_str().into()),
            fields: Vec::new(),
            action: None,
            command: None,
            chains: Vec::new(),
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.fields.is_empty() && !self.shows_context()
    }

    /// Whether something is held that is reported with its neighbors.
    pub(super) fn shows_context(&self) -> bool {
        self.action.is_some() || self.command.is_some() || !self.chains.is_empty()
    }

    fn bytes(&self) -> usize {
        let fields = self.fields.iter().map(|kept| 24 + kept.text.len());
        let evidence = self.action.iter().flat_map(|action| &action.evidence);
        let evidence = evidence.map(|e| 160 + e.counted_bytes);
        let command = self.command.iter().map(|command| {
            let breaks = command.view.added_breaks.len() + 4 * command.stages.len();
            400 + command.view.text("command").len() + 8 * breaks
        });
        let chains = self.chains.iter().map(|(_, shown)| shown.bytes());
        256 + fields
            .chain(evidence)
            .chain(command)
            .chain(chains)
            .sum::<usize>()
    }
}

/// A neighbor as a record shows it, whose raw text is held no longer.
pub(super) struct Neighbor {
    /// Its place in the file among its session's observations.
    place: u32,
    pub(super) text: RawText,
}

/// Everything held of the observations read so far.
pub(super) struct Store<'a> {
    /// How many session rules there are.
    pub(super) rules: usize,
    pub(super) facts: Blocks<Fact>,
    pub(super) sessions: Vec<Session>,
    pub(super) last_session: Option<(CorrelationId, u32)>,
    pub(super) files: Files,
    /// The names of the files downloaded so far.
    downloaded: HashSet<NameDigest>,
    pub(super) matches: Blocks<RuleMatch>,
    /// What identifies the text of each matched field: (observation, field, hash).
    pub(super) hashes: Blocks<(u32, u8, [u8; 32])>,
    /// The [`step_text`] of each observation that can be a step of a link.
    pub(super) steps: Blocks<(u32, ShortHash)>,
    /// (observation, its number in `shapes`)
    pub(super) acts: Blocks<(u32, u32)>,
    pub(super) shapes: Vec<Rc<Shape<'a>>>,
    shape_numbers: HashMap<BTreeSet<String>, u32>,
    /// Process-chain matches, with the observation's number for its place.
    pub(super) chains: Blocks<WorkingMatch>,
    pub(super) tools: HashSet<Rc<str>>,
    pub(super) kept: HashMap<u32, Kept>,
    pub(super) kept_bytes: usize,
    pub(super) texts: TextStore,
    /// The neighbors of what is held whose text the store above let go.
    pub(super) neighbors: HashMap<u32, Neighbor>,
    /// Observations some rule did not read.
    pub(super) unevaluated: Vec<u32>,
    /// Observations that were not read at all, the native records they are of,
    /// and the places of the first and the last.
    pub(super) passed_over: usize,
    passed_records: usize,
    passed_places: Vec<UnevaluatedPlace>,
    last_passed: Option<UnevaluatedPlace>,
}

/// Places of unevaluated observations a source reports.
const MAX_UNEVALUATED_PLACES: usize = 65_536;

impl<'a> Store<'a> {
    pub(super) fn new(rules: usize, limits: &HeldLimits) -> Self {
        Self {
            rules,
            facts: Blocks::default(),
            sessions: Vec::new(),
            last_session: None,
            files: Files::default(),
            downloaded: HashSet::new(),
            matches: Blocks::default(),
            hashes: Blocks::default(),
            steps: Blocks::default(),
            acts: Blocks::default(),
            shapes: Vec::new(),
            shape_numbers: HashMap::new(),
            chains: Blocks::default(),
            tools: HashSet::new(),
            kept: HashMap::new(),
            kept_bytes: 0,
            texts: TextStore::new(limits.text),
            neighbors: HashMap::new(),
            unevaluated: Vec::new(),
            passed_over: 0,
            passed_records: 0,
            passed_places: Vec::new(),
            last_passed: None,
        }
    }

    /// Counts an observation that is not read.
    pub(super) fn pass_over(&mut self, o: &CanonicalObservationV2) {
        self.passed_over += 1;
        let place = Some(UnevaluatedPlace {
            session_id: o.session_id().map(|id| id.value().to_owned()),
            source_sequence: o.source().source_sequence(),
        });
        // The observations of one record follow each other.
        if self.last_passed != place {
            self.passed_records += 1;
            if self.passed_places.len() < MAX_UNEVALUATED_PLACES {
                self.passed_places.extend(place.clone());
            }
            self.last_passed = place;
        }
    }

    /// How many observations were not evaluated, those passed over and these, the
    /// first native records they are of, the first of each session after them, and how
    /// many more there are. Of a stopped source only those of its `finished` sessions:
    /// a session it did not finish reports nothing.
    pub(super) fn places_of(
        &self,
        unevaluated: &[u32],
        most: usize,
        finished: Option<&HashSet<u32>>,
    ) -> (usize, Vec<UnevaluatedPlace>, usize) {
        let (mut places, mut observations, mut records) = (Vec::new(), 0, 0);
        let mut last = None;
        let mut told = HashSet::new();
        for at in unevaluated {
            let fact = self.facts.get(*at as usize);
            if finished.is_some_and(|finished| !finished.contains(&fact.session)) {
                continue;
            }
            observations += 1;
            let session = self.sessions.get(fact.session as usize);
            let session = session.and_then(|session| session.id.as_ref());
            let place = Some((session, fact.source_sequence()));
            if std::mem::replace(&mut last, place) == place {
                continue;
            }
            records += 1;
            let first = told.insert(session.map(|_| fact.session));
            if first || places.len() < most {
                places.push(UnevaluatedPlace {
                    session_id: session.map(|id| id.value().to_owned()),
                    source_sequence: fact.source_sequence(),
                });
            }
        }
        let room = most.saturating_sub(places.len());
        let Some(finished) = finished else {
            places.extend(self.passed_places.iter().take(room).cloned());
            let unlisted = records + self.passed_records - places.len();
            return (observations + self.passed_over, places, unlisted);
        };
        // Those that were not read at all are known by the ID of their session, and
        // past the listed ones not at all.
        let sessions = finished
            .iter()
            .map(|number| &self.sessions[*number as usize]);
        let ids = sessions.filter_map(|session| Some(session.id.as_ref()?.value()));
        let ids = ids.collect::<HashSet<_>>();
        let known = |place: &&UnevaluatedPlace| {
            let id = place.session_id.as_deref();
            id.is_some_and(|id| ids.contains(id))
        };
        let passed = self.passed_places.iter().filter(known);
        let passed = passed.cloned().collect::<Vec<_>>();
        let (observations, records) = (observations + passed.len(), records + passed.len());
        places.extend(passed.into_iter().take(room));
        let unlisted = records - places.len();
        (observations, places, unlisted)
    }

    /// Keeps what `view`'s commands do with files, and gives where they pipe a
    /// download to an interpreter, and whether there was room for all of it.
    pub(super) fn read_files(
        &mut self,
        at: u32,
        fact: &mut Fact,
        view: &ActionView,
        limits: &HeldLimits,
        budget: &mut RetentionBudget,
    ) -> Result<(Option<Range<usize>>, bool), ProcessingError> {
        if Commands::is_empty(view) {
            return Ok((None, true));
        }
        fact.set(Fact::COMMANDS);
        // Which download comes first is known only at the end, so all are read.
        let files = view.files(at as usize, true, true, budget)?;
        let mut whole = true;
        // Where this observation saves each name.
        let mut own = HashMap::<NameDigest, Vec<usize>>::new();
        for save in files.saves {
            let save = Save {
                stage: save.stage,
                plain: save.plain.as_deref().map(name_digest),
                nowhere: save.nowhere,
                keys: save.keys.iter().map(|key| name_digest(key)).collect(),
            };
            for name in save.plain.iter().chain(&save.keys) {
                own.entry(*name).or_default().push(save.stage);
            }
            // The index of the downloads holds each name again.
            let bytes = 256 + 5 * size_of::<NameDigest>() * (1 + save.keys.len());
            if self.files.bytes + bytes > limits.files {
                whole = false;
                continue;
            }
            self.files.bytes += bytes;
            self.downloaded.extend(save.plain.iter().chain(&save.keys));
            self.files.saves.push((at, save));
        }
        for (names, runs) in [
            (files.runs.plain, &mut self.files.plain_runs),
            (files.runs.files, &mut self.files.runs),
        ] {
            let mut last: Option<(NameDigest, usize)> = None;
            for (name, stage) in names {
                let name = name_digest(&name);
                let saves = own.get(&name).map_or(&[][..], Vec::as_slice);
                // Of the stages that run a file, the first is the one a download
                // links to: of all, or after a save here.
                let after = last
                    .filter(|(last, _)| *last == name)
                    .map(|(_, stage)| stage);
                last = Some((name, stage));
                if after.is_some_and(|after| !search::any_between(saves, after, stage)) {
                    continue;
                }
                // A download that came before links with a little more room.
                let known = self.files.bytes > limits.files - size_of::<NamedFile>()
                    && self.downloaded.contains(&name);
                let room = limits.files + if known { limits.files / 8 } else { 0 };
                if self.files.bytes + size_of::<NamedFile>() > room {
                    whole = false;
                    continue;
                }
                self.files.bytes += size_of::<NamedFile>();
                runs.push(NamedFile {
                    at,
                    stage: u32::try_from(stage).map_err(|_| ProcessingError::Bounds)?,
                    name,
                });
            }
        }
        let pipe = view.piped(budget)?;
        if pipe.is_some() {
            fact.set(Fact::PIPED);
        }
        Ok((pipe, whole))
    }

    pub(super) fn runs_files(&self, at: u32) -> bool {
        self.files.run_by(at).next().is_some()
    }

    pub(super) fn saves_files(&self, at: u32) -> bool {
        self.files.saves.of(at, |(at, _)| *at).next().is_some()
    }

    /// The command, if it may be shown to run a download. A download that comes
    /// later in the file but not in the session is missed once much is held.
    pub(super) fn command(
        &self,
        at: u32,
        view: &ActionView,
        pipe: Option<Range<usize>>,
        limits: &HeldLimits,
    ) -> Option<HeldCommand> {
        let early = self.kept.len() < limits.recent;
        let files = self.files.run_by(at);
        let files = files.filter(|file| early || self.downloaded.contains(&file.name));
        let stages = files.map(|file| file.stage).collect::<BTreeSet<_>>();
        let span = |stage: u32| (stage, view.stage_spans[stage as usize].clone());
        let stages = stages.into_iter().map(span).collect::<Vec<_>>();
        let command = || ActionView {
            fields: BTreeMap::from([("command", view.text("command").to_owned())]),
            added_breaks: view.added_breaks.clone(),
            ..ActionView::default()
        };
        (!stages.is_empty() || pipe.is_some()).then(|| HeldCommand {
            view: command(),
            stages,
            pipe,
        })
    }

    pub(super) fn shape(&mut self, matched: &Matched<'a>) -> u32 {
        if let Some(number) = self.shape_numbers.get(&matched.ids) {
            return *number;
        }
        let number = self.shapes.len() as u32;
        self.shape_numbers.insert(matched.ids.clone(), number);
        self.shapes.push(Rc::new(Shape {
            rules: matched.hits.iter().map(|hit| hit.rule).collect(),
            ids: matched.ids.clone(),
            categories: matched.categories.clone(),
        }));
        number
    }

    pub(super) fn keep(&mut self, at: u32, kept: Kept) {
        if !kept.is_empty() {
            self.kept_bytes += kept.bytes();
            self.kept.insert(at, kept);
        }
    }

    /// Lets go of the oldest raw text past what fits. What is near a match found
    /// so far stays, as findings show it.
    pub(super) fn let_go_texts(
        &mut self,
        detailed: Option<&DetailedEvaluationOptions>,
        budget: &RetentionBudget,
    ) -> Result<(), ProcessingError> {
        let Some(options) = detailed else {
            return Ok(());
        };
        while let Some((at, place, mut text)) = self.texts.overflow() {
            let session = self.facts.get(at as usize).session;
            if self.sessions[session as usize].shows_beside(place, &options.context) {
                let mut free = budget.detached();
                let shown = sanitized_context(&text.text, budget.tokenized, &mut |bytes| {
                    free.charge(bytes)
                })?;
                text.text = shown.into();
                self.neighbors.insert(at, Neighbor { place, text });
            }
        }
        Ok(())
    }

    /// Lets go of all but `stay` and what the last observations matched.
    pub(super) fn retain(
        &mut self,
        stay: Stay,
        limits: &HeldLimits,
        detailed: Option<&DetailedEvaluationOptions>,
    ) {
        let mut recent = self.kept.keys().copied().collect::<Vec<_>>();
        recent.sort_unstable_by(|a, b| b.cmp(a));
        recent.truncate(limits.recent);
        let mut bytes = 0;
        let mut last = recent.into_iter().take_while(|at| {
            bytes += self.kept[at].bytes();
            bytes <= limits.bytes / 2
        });
        let from = last.by_ref().last().unwrap_or(u32::MAX);
        self.kept.retain(|at, kept| {
            if *at >= from {
                return true;
            }
            if !stay.fields.contains(at) {
                kept.fields = Vec::new();
            }
            if !stay.actions.contains(at) {
                kept.action = None;
            }
            if !stay.commands.contains(at) {
                kept.command = None;
            }
            if !stay.all_chains {
                let places = stay.chains.get(at);
                kept.chains
                    .retain(|(place, _)| places.is_some_and(|places| places.contains(place)));
                kept.chains.shrink_to_fit();
            }
            !kept.is_empty()
        });
        self.kept.shrink_to_fit();
        self.kept_bytes = self.kept.values().map(Kept::bytes).sum();
        let Some(options) = detailed else {
            return;
        };
        for session in &mut self.sessions {
            let kept = &self.kept;
            session
                .near
                .retain(|(_, at)| kept.get(at).is_some_and(Kept::shows_context));
            session.near.shrink_to_fit();
        }
        let (facts, sessions) = (&self.facts, &self.sessions);
        self.neighbors.retain(|at, neighbor| {
            let session = facts.get(*at as usize).session;
            sessions[session as usize].shows_beside(neighbor.place, &options.context)
        });
        self.neighbors.shrink_to_fit();
    }

    /// Fails a source that has an observation twice, and marks the actions whose
    /// replay identity another one has.
    pub(super) fn compare_identities(&mut self) -> Result<(), ProcessingError> {
        let facts = &self.facts;
        let mut order = (0..facts.len() as u32).collect::<Vec<_>>();
        order.sort_unstable_by_key(|at| facts.get(*at as usize).id);
        if order
            .windows(2)
            .any(|two| facts.get(two[0] as usize).id == facts.get(two[1] as usize).id)
        {
            return Err(ProcessingError::DuplicateObservation);
        }
        order.retain(|at| facts.get(*at as usize).replay().is_some());
        order.sort_unstable_by_key(|at| facts.get(*at as usize).replay());
        for two in order.windows(2) {
            let (first, second) = (two[0] as usize, two[1] as usize);
            if self.facts.get(first).replay() == self.facts.get(second).replay() {
                self.facts.get_mut(first).set(Fact::REPEATED);
                self.facts.get_mut(second).set(Fact::REPEATED);
            }
        }
        Ok(())
    }
}

/// The observations of a source in the order its sessions are decided in.
pub(super) struct Timeline {
    /// By session, each in its order.
    pub(super) order: Vec<u32>,
    /// The place of each observation in its session.
    pub(super) positions: Vec<u32>,
    /// The sessions in the order of [`crate::v2::session::group_sessions`], with
    /// the part of `order` each has.
    pub(super) sessions: Vec<(u32, Range<usize>)>,
    /// Where each session is in `sessions`.
    pub(super) input_of: Vec<u32>,
}

impl Timeline {
    pub(super) fn of(store: &Store<'_>) -> Self {
        let facts = &store.facts;
        let mut order = (0..facts.len() as u32)
            .filter(|at| facts.get(*at as usize).session != Fact::NO_SESSION)
            .collect::<Vec<_>>();
        let key = |at: u32| {
            let fact = facts.get(at as usize);
            (fact.session, fact.order(at))
        };
        // The file is in order nearly always.
        if !order.is_sorted_by_key(|at| key(*at)) {
            order.sort_unstable_by_key(|at| key(*at));
        }
        let mut positions = vec![0; facts.len()];
        let mut sessions = Vec::with_capacity(store.sessions.len());
        let mut from = 0;
        for own in
            order.chunk_by(|a, b| facts.get(*a as usize).session == facts.get(*b as usize).session)
        {
            for (place, at) in own.iter().enumerate() {
                positions[*at as usize] = place as u32;
            }
            let session = facts.get(own[0] as usize).session;
            sessions.push((session, from..from + own.len()));
            from += own.len();
        }
        sessions.sort_by_cached_key(|(session, range)| {
            match &store.sessions[*session as usize].id {
                Some(id) => {
                    let reported = id.origin() == CorrelationOrigin::SourceReported;
                    (u8::from(!reported), id.value().to_owned())
                }
                None => (2, facts.get(order[range.start] as usize).observation_id()),
            }
        });
        let mut input_of = vec![0; store.sessions.len()];
        for (input, (session, _)) in sessions.iter().enumerate() {
            input_of[*session as usize] = input as u32;
        }
        Self {
            order,
            positions,
            sessions,
            input_of,
        }
    }
}

/// What may still be shown of the observations read so far.
#[derive(Default)]
pub(super) struct Stay {
    pub(super) fields: HashSet<u32>,
    pub(super) actions: HashSet<u32>,
    pub(super) commands: HashSet<u32>,
    pub(super) chains: HashMap<u32, BTreeSet<usize>>,
    /// Whether the source's process chains are within its bounds, and all shown.
    pub(super) all_chains: bool,
}
