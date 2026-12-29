//! A detection that only lost evidence is no news, and nothing else is silenced.

use telltale_detect::v2::DetectionMatches;

use telltale_schema::event::EVIDENCE_OMITTED_FIELD;

use super::super::reported::{ALL_HASHES, SESSION_HASHES};
use super::*;
use crate::event::Event;

const RULE: &str = "synthetic.high";

/// A detection and every match behind it, each an observation and its text.
#[derive(Clone)]
struct Detection {
    event: Event,
    matches: DetectionMatches,
}

fn item(field: &str, value: &str, rule: Option<&str>) -> Evidence {
    Evidence {
        field: field.into(),
        redacted_value: value.into(),
        hash: Some(telltale_schema::event::evidence_hash(value)),
        rule_id: rule.map(str::to_owned),
    }
}

fn detection(session: &str, found: &[(&str, &str)]) -> Detection {
    let evidence = found.iter().flat_map(|(observation, text)| {
        [
            item("command", text, Some(RULE)),
            item("canonical_observation_id", observation, Some(RULE)),
        ]
    });
    let mut event = detection_event(DetectionEventInput {
        risk_thresholds: Default::default(),
        client: ClientId::OpenCode,
        agent: Some("build".into()),
        model: Some("one".into()),
        provider: None,
        session_id: session.into(),
        source_path_hash: "synthetic".into(),
        tool_name: Some("bash".into()),
        rule_ids: vec![RULE.into()],
        categories: vec!["execution".into()],
        detection_classes: vec!["security_detection".into()],
        signal_types: vec!["atomic".into()],
        analytic_intents: vec!["alert".into()],
        atlas_tags: Vec::new(),
        tags: vec!["synthetic".into()],
        evidence: evidence.collect(),
        risk_contributions: Vec::new(),
        event_time: None,
    })
    .unwrap();
    (event.severity, event.risk_score) = ("high".into(), 70);
    let mut matches = DetectionMatches::default();
    matches.shown = found
        .iter()
        .map(|(observation, text)| short(&format!("{observation}\0{text}")))
        .collect();
    matches.shown_by.insert(RULE.into(), matches.shown.clone());
    matches.shows_all = true;
    let digest = telltale_schema::event::evidence_hash(&format!("{found:?}"));
    matches.rule_digests.insert(RULE.into(), digest);
    Detection { event, matches }
}

/// The hash of a match or link.
fn short(value: &str) -> [u8; 16] {
    let digest = hex::decode(telltale_schema::event::evidence_hash(value)).unwrap();
    digest[..16].try_into().unwrap()
}

impl Detection {
    fn with(mut self, change: impl FnOnce(&mut Event)) -> Self {
        change(&mut self.event);
        self
    }

    fn is_news(&self, state: &mut ScanState) -> bool {
        state.should_emit_detection(
            "source".into(),
            &self.event,
            &BTreeSet::new(),
            Some(&self.matches),
        )
    }
}

fn reloaded(state: &ScanState) -> ScanState {
    ScanState::validate_native_bytes(&state.canonical_bytes().unwrap()).unwrap()
}

#[test]
fn lost_evidence_is_no_news_and_every_new_or_changed_match_is() {
    let (a, b, c) = (("1", "one"), ("2", "two"), ("3", "three"));
    let mut state = ScanState::default();
    let mut news = |found: &[(&str, &str)]| {
        let news = detection("s", found).is_news(&mut state);
        state = reloaded(&state);
        news
    };
    assert!(news(&[a]));
    assert!(news(&[a, b]));
    assert!(news(&[a, b, c]));
    for less in [&[b, c][..], &[c], &[a, c], &[b], &[a, b, c]] {
        assert!(!news(less), "{less:?}");
    }
    // The same text in another call, beside the first and long after it.
    assert!(news(&[c, ("4", "three")]));
    assert!(!news(&[("4", "three")]));
    assert!(news(&[("5", "three")]));
    // Another text in the same call, also one that another call had.
    assert!(news(&[("5", "changed")]));
    assert!(news(&[("5", "one")]));
    assert!(!news(&[("5", "one"), a]));
    // Sessions share nothing.
    assert!(detection("t", &[a]).is_news(&mut state));
}

#[test]
fn a_higher_severity_or_another_value_is_news_once_and_a_lower_one_is_not() {
    let found = [("1", "one"), ("2", "two")];
    let mut state = ScanState::default();
    let mut news = |found: &[(&str, &str)], change: &dyn Fn(&mut Event)| {
        let changed = detection("s", found).with(|event| change(event));
        let first = changed.is_news(&mut state);
        assert!(!changed.is_news(&mut state));
        first
    };
    assert!(news(&found, &|_| ()));
    let level = |severity: &str, score: u64| {
        let severity = severity.to_owned();
        move |event: &mut Event| {
            (event.severity, event.risk_score) = (severity.clone(), score);
        }
    };
    assert!(!news(&found[1..], &level("low", 20)));
    assert!(news(&found[1..], &level("critical", 95)));
    assert!(!news(&found[..1], &level("high", 90)));
    assert!(news(&found[..1], &level("critical", 96)));
    // Each of the two counts alone, and the highest ones stay known when
    // something else is reported with lower ones.
    let more = [found[0], ("3", "three")];
    assert!(news(&more, &level("high", 96)));
    assert!(!news(&more[1..], &level("critical", 96)));
    let found = [found[0], ("4", "four")];
    assert!(news(&found, &level("medium", 30)));
    assert!(!news(&found[1..], &level("medium", 96)));
    let mut other = ScanState::default();
    let one = detection("s", &found[..1]);
    assert!(one.clone().with(level("high", 70)).is_news(&mut other));
    assert!(one.with(level("critical", 70)).is_news(&mut other));
    // What the session's metadata or the rules say anew is news, as before.
    for (name, change) in [
        (
            "agent",
            (|event| event.agent = Some("plan".into())) as fn(&mut Event),
        ),
        ("model", |event| event.model = Some("two".into())),
        ("provider", |event| event.provider = Some("p".into())),
        ("rule", |event| event.rule_ids.push("chain.x".into())),
        ("tag", |event| event.tags.push("chain".into())),
        ("class", |event| event.detection_classes.push("x".into())),
        ("intent", |event| event.analytic_intents.push("x".into())),
        ("evidence", |event| {
            event.evidence.push(item("other", "x", None));
        }),
    ] {
        assert!(news(&found[1..], &change), "{name}");
    }
    // Losing one is not, nor is another first tool of the session.
    assert!(!news(&found[1..], &|event| event.model = None));
    assert!(!news(&found[1..], &|event| event.tool_name = Some("x".into())));
}

/// A redaction that shows the same text otherwise changes the content. The match
/// is the same, so the detection is not repeated.
#[test]
fn another_redaction_of_known_matches_is_no_news() {
    let mut state = ScanState::default();
    let found = detection("s", &[("1", "one")]);
    assert!(found.is_news(&mut state));
    let redacted = found.with(|event| event.evidence[0].redacted_value = "[redacted]".into());
    assert!(!redacted.is_news(&mut state));
}

/// Only what a detection was made of counts as reported.
#[test]
fn matches_that_were_not_evaluated_or_not_shown_are_news_later() {
    let found = [("1", "one"), ("2", "two")];
    let mut state = ScanState::default();
    // Work ran out before the second match.
    assert!(detection("s", &found[..1]).is_news(&mut state));
    assert!(detection("s", &found).is_news(&mut state));
    assert!(!detection("s", &found[..1]).is_news(&mut state));

    // An event that leaves out the second one shows the first.
    for limited in [false, true] {
        let mut cut = detection("t", &found).with(|event| {
            event.session_id = format!("limited {limited}");
            event.evidence.truncate(2);
            event
                .evidence
                .push(item(EVIDENCE_OMITTED_FIELD, "2", Some(RULE)));
        });
        cut.matches.shown.truncate(1);
        cut.matches.shows_all = false;
        cut.matches.limited = limited;
        assert!(cut.is_news(&mut state));
        assert!(!cut.is_news(&mut state));
        assert!(!detection(&cut.event.session_id, &found[..1]).is_news(&mut state));
        assert!(detection(&cut.event.session_id, &found[1..]).is_news(&mut state));
    }

    // What an allowlist entry hid is news once the entry is gone.
    let hidden = |found| {
        detection("v", found).with(|event| {
            event.tags.push("suppressed".into());
            (event.severity, event.risk_score) = ("informational".into(), 0);
        })
    };
    assert!(detection("v", &found[..1]).is_news(&mut state));
    assert!(hidden(&found).is_news(&mut state));
    assert!(!hidden(&found[1..]).is_news(&mut state));
    assert!(detection("v", &found[1..]).is_news(&mut state));
}

/// A link joins matches that are each known: they were read apart, or in another
/// order, or the work ran out before the link was read.
#[test]
fn a_link_between_known_matches_is_news() {
    let found = [("1", "one"), ("2", "two"), ("3", "three")];
    let mut state = ScanState::default();
    let linked = |found: &[(&str, &str)], links: &[&str]| {
        let mut linked = detection("s", found).with(|event| event.rule_ids.push("chain.x".into()));
        let links = links.iter().map(|link| short(link));
        linked.matches.shown.extend(links);
        linked
    };
    assert!(linked(&found, &["1-2"]).is_news(&mut state));
    assert!(!linked(&found[..2], &["1-2"]).is_news(&mut state));
    assert!(linked(&found[1..], &["2-3"]).is_news(&mut state));
    // A chain that needs no link is decided by its content.
    let mut unlinked = linked(&found[2..], &[]);
    unlinked.matches.shows_all = false;
    assert!(unlinked.is_news(&mut state));
    assert!(!unlinked.is_news(&mut state));
}

/// A match of a low-severity rule alone does not repeat a detection. It is news
/// in one that comes back for another reason.
#[test]
fn a_new_routine_match_is_not_held_back_with_lost_evidence() {
    let routine = BTreeSet::from(["synthetic.low".to_owned()]);
    let with = |found: &[(&str, &str)], low: &[&str]| {
        let mut detection = detection("s", found);
        for observation in low {
            for (field, value) in [
                ("command", "low"),
                ("canonical_observation_id", *observation),
            ] {
                detection
                    .event
                    .evidence
                    .push(item(field, value, Some("synthetic.low")));
            }
            detection.matches.shown.push(short(observation));
            detection.matches.rule_digests.insert(
                "synthetic.low".into(),
                short(observation).map(char::from).iter().collect(),
            );
        }
        detection
    };
    let mut state = ScanState::default();
    let mut news = |detection: Detection| {
        state.should_emit_detection(
            "source".into(),
            &detection.event,
            &routine,
            Some(&detection.matches),
        )
    };
    let found = [("1", "one"), ("2", "two"), ("3", "three")];
    assert!(news(with(&found, &["8"])));
    assert!(!news(with(&found, &["8", "9"])));
    assert!(news(with(&found[1..], &["8", "9"])));
    assert!(!news(with(&found[2..], &["9"])));
}

/// The same session ID in two agents, or in two files, is two sessions.
#[test]
fn a_session_is_known_by_its_client_and_path_too() {
    let found = [("1", "one"), ("2", "two")];
    let mut state = ScanState::default();
    assert!(detection("s", &found).is_news(&mut state));
    let elsewhere = |event: &mut Event| event.source_path_hash = Some("other".into());
    let less = || detection("s", &found[1..]);
    assert!(less().with(elsewhere).is_news(&mut state));
    let other_client = |event: &mut Event| event.client = "claude".into();
    assert!(less().with(other_client).is_news(&mut state));
    assert!(!less().is_news(&mut state));
}

/// State of a release that recorded content alone, and entries that no release
/// wrote. Known content is not taken for reported: nobody may have received it.
#[test]
fn a_state_without_entries_repeats_at_most_once() {
    let found = [("1", "one"), ("2", "two"), ("3", "three")];
    let mut state = ScanState::default();
    assert!(detection("s", &found).is_news(&mut state));
    let entries = state.reported_entries();
    assert_eq!(entries.len(), 1);
    let mut old = reloaded(&state);
    old.forget_reported_since(BTreeSet::new());
    assert!(!detection("s", &found).is_news(&mut old));
    assert!(old.reported_entries().is_empty());
    assert!(detection("s", &found[1..]).is_news(&mut old));
    assert!(!detection("s", &found[2..]).is_news(&mut old));

    let key = entries.first().unwrap();
    for broken in [&key[..key.len() - 1], &key[..60], &key.replace(':', "é")] {
        let mut old = reloaded(&state);
        old.forget_reported_since(BTreeSet::from([broken.to_owned()]));
        let mut old = reloaded(&old);
        assert!(detection("s", &found[1..]).is_news(&mut old));
        assert!(!detection("s", &found[1..]).is_news(&mut old));
    }
}

/// The delivery that is lost may be of any scan, so all is forgotten, and content
/// that was held back meanwhile is news as well. Content that was sent is not.
#[test]
fn what_an_outbox_gave_up_is_not_known_as_reported() {
    let found = [("1", "one"), ("2", "two"), ("3", "three")];
    let named = |name: &str| Ok::<_, ()>(Some(name.to_owned()));
    // What the outbox is called at the second scan and at the third.
    for (second, third, lost) in [
        (named("0@0/9"), named("0@0/9"), false),
        (named("1@5/9"), named("1@5/9"), true),
        (named("0@0/9"), named("1@5/9"), true),
        (named("1@5/9"), named("2@5/9"), true),
        (named("1@5/9"), named("1@6/9"), true),
        (named("0@0/9"), named("0@0/8"), true),
        (named("0@0/9"), Ok(None), true),
        (named("0@0/9"), Err(()), true),
        (Ok(None), Ok(None), true),
    ] {
        let case = format!("{second:?} {third:?}");
        let mut state = ScanState::default();
        state.forget_what_was_given_up(Ok::<_, ()>(None));
        for session in ["s", "t"] {
            assert!(detection(session, &found).is_news(&mut state));
            assert!(!detection(session, &found[1..]).is_news(&mut state));
        }
        let is_new = [second, third.clone()].map(|name| {
            state = reloaded(&state);
            state.forget_what_was_given_up(name)
        });
        assert_eq!(is_new.contains(&true), lost, "{case}");
        assert_eq!(state.reported_entries().is_empty(), lost, "{case}");
        for session in ["s", "t"] {
            assert!(!detection(session, &found).is_news(&mut state), "{case}");
            assert_eq!(
                detection(session, &found[1..]).is_news(&mut state),
                lost,
                "{case}"
            );
            assert!(
                !detection(session, &found[1..]).is_news(&mut state),
                "{case}"
            );
            assert!(
                !detection(session, &found[2..]).is_news(&mut state),
                "{case}"
            );
        }
        if third.as_ref().is_ok_and(Option::is_some) {
            state = reloaded(&state);
            state.forget_what_was_given_up(third);
            assert_eq!(state.reported_entries().len(), 2, "{case}: once");
        }
        // After another loss, only content that was held back until then is news.
        state.forget_what_was_given_up(named("9@9/9"));
        let less = detection("s", &found[1..]);
        assert_eq!(less.is_news(&mut state), !lost, "{case}: again");
    }
}

/// Units left out are counted under a salt and by session. That is not what a sink
/// got or did not get, so it stays, and an entry of one kind is none of the other.
#[test]
fn what_an_outbox_gave_up_leaves_the_counts_of_units() {
    let units = |state: &mut ScanState, session: &str| {
        let mut units = super::super::DistinctUnits::default();
        units.insert(7);
        state.units_are_news("notice", &[Some(session.to_owned())].into(), &units)
    };
    let found = [("1", "one"), ("2", "two")];
    let mut state = ScanState::default();
    assert!(units(&mut state, "s"));
    let salt = state.unit_salt();
    let counted = state.seen_detection_fingerprints.clone();
    assert_eq!(counted.len(), 3);
    assert!(state.reported_entries().is_empty());
    assert!(detection("s", &found).is_news(&mut state));
    assert!(!detection("s", &found[1..]).is_news(&mut state));
    let mut state = reloaded(&state);
    assert!(state.forget_what_was_given_up(Ok::<_, ()>(Some("1@5/9".to_owned()))));
    assert!(state.reported_entries().is_empty());
    assert!(counted.is_subset(&state.seen_detection_fingerprints));
    assert_eq!(state.unit_salt().0, salt.0);
    assert!(!units(&mut state, "s"));
    assert!(units(&mut state, "t"));
}

fn many(session: &str, count: std::ops::Range<usize>) -> Detection {
    let found = count
        .map(|place| (format!("{session}-{place}"), format!("command {place}")))
        .collect::<Vec<_>>();
    let found = found
        .iter()
        .map(|(observation, text)| (observation.as_str(), text.as_str()));
    detection(session, &found.collect::<Vec<_>>())
}

/// More hashes than all sessions together may keep: 100 sessions of 500 matches.
/// Unchanged ones are never repeated, and do not push each other out in turn.
#[test]
fn a_flood_of_sessions_repeats_nothing_while_nothing_changes() {
    let sessions = (0..100).map(|session| many(&format!("s{session}"), 0..500));
    let sessions = sessions.collect::<Vec<_>>();
    let mut state = ScanState::default();
    for session in &sessions {
        assert!(session.is_news(&mut state));
    }
    let hashes = |state: &ScanState| {
        let entries = state.seen_detection_fingerprints.iter();
        let entries = entries.filter(|key| key.starts_with("telltale:reported_"));
        entries
            .map(|key| key.rsplit(':').next().unwrap().len() / 32)
            .sum::<usize>()
    };
    assert!((ALL_HASHES - 600..=ALL_HASHES).contains(&hashes(&state)));
    let mut state = reloaded(&state);
    let settled = state.canonical_bytes().unwrap();
    for scan in 0..10 {
        for session in &sessions {
            assert!(!session.is_news(&mut state), "{scan}");
        }
    }
    assert!(state.canonical_bytes().unwrap() == settled);
    // A session that is no longer known repeats once when it loses evidence, one
    // that still is does not, and both report a new match.
    assert!(many("s0", 100..500).is_news(&mut state));
    assert!(!many("s0", 200..500).is_news(&mut state));
    assert!(!many("s99", 100..500).is_news(&mut state));
    for session in ["s0", "s99", "s50"] {
        assert!(many(session, 200..501).is_news(&mut state));
        assert!(!many(session, 200..501).is_news(&mut state));
    }
    assert!(hashes(&state) <= ALL_HASHES);
}

/// One session with more matches than it may keep.
#[test]
fn a_session_past_its_bound_keeps_its_last_matches() {
    let count = SESSION_HASHES + 500;
    let mut whole = many("s", 0..count);
    // The evaluation names the last ones alone.
    whole.matches.shown.drain(..count - SESSION_HASHES);
    whole.matches.shows_all = false;
    let mut state = ScanState::default();
    assert!(whole.is_news(&mut state));
    for _ in 0..10 {
        assert!(!whole.is_news(&mut state));
    }
    assert!(!many("s", count - 900..count).is_news(&mut state));
    assert!(many("s", count - 900..count + 1).is_news(&mut state));
    let mut entries = state.seen_detection_fingerprints.iter();
    let entry = entries.find(|key| key.starts_with("telltale:reported_"));
    let hashes = entry.unwrap().rsplit(':').next().unwrap();
    assert_eq!(hashes.len(), SESSION_HASHES * 32);
    // Older ones are not known to have been reported.
    assert!(many("s", 0..10).is_news(&mut state));
}

/// A call that took the place of another in a rewritten file has its text and its
/// position, but another time.
#[test]
fn another_match_with_known_content_is_news_once() {
    let routine = BTreeSet::from(["synthetic.low".to_owned()]);
    let run = |time: &str, low: &str, all: bool| {
        let mut run = detection("s", &[("1", "one")]);
        let (id, low) = (short(time), short(low));
        run.matches.shown = vec![id, low];
        run.matches.shown_by = [(RULE, id), ("synthetic.low", low)]
            .map(|(rule, id)| (rule.to_owned(), vec![id]))
            .into();
        run.matches.shows_all = all;
        run
    };
    let news = |state: &mut ScanState, run: &Detection| {
        let matches = Some(&run.matches);
        let news = state.should_emit_detection("source".into(), &run.event, &routine, matches);
        *state = reloaded(state);
        news
    };
    let mut state = ScanState::default();
    assert!(news(&mut state, &run("1", "low", true)));
    let sent = reloaded(&state);
    assert!(!news(&mut state, &run("1", "low", true)));
    assert!(news(&mut state, &run("2", "low", true)));
    for time in ["2", "1", "2"] {
        assert!(!news(&mut state, &run(time, "low", true)), "{time}");
    }
    assert!(!news(&mut state, &run("1", "other", true)));
    // A match of a low-severity rule is no news, and nor is what may be the same.
    let mut state = reloaded(&sent);
    assert!(!news(&mut state, &run("1", "other", true)));
    assert!(!news(&mut state, &run("2", "low", false)));
    assert!(news(&mut state, &run("2", "low", true)));
    // The first scan after an upgrade tells nothing and learns what there is.
    let mut old = sent;
    old.forget_reported_since(BTreeSet::new());
    let kept = |key: &String| !key.starts_with("telltale:last_matches");
    old.seen_detection_fingerprints.retain(kept);
    assert!(!news(&mut old, &run("1", "low", true)));
    assert!(!news(&mut old, &run("1", "low", true)));
    assert!(news(&mut old, &run("2", "low", true)));
    assert!(!news(&mut old, &run("2", "low", true)));
}

/// A finished call says its request twice. The request's match now stands for both,
/// where 0.9.0-rc.1 and earlier gave the later record a match of its own.
#[test]
fn a_state_with_a_match_for_each_record_of_a_call_repeats_nothing() {
    let running = [("1", "one")];
    let finished = |of_later: &'static str| {
        let mut finished = detection("s", &[("1", "one"), ("1-ended", "one")]);
        let shown = vec![short("1\0one"), short(of_later)];
        finished.matches.shown_by.insert(RULE.into(), shown.clone());
        finished.matches.shown = shown;
        finished
    };
    let (earlier, now) = (finished("1-ended\0one"), finished("1\0one"));
    // Reported by an earlier release, while it ran or after it ended.
    for reported in [&detection("s", &running), &earlier] {
        let mut state = ScanState::default();
        assert!(reported.is_news(&mut state));
        state = reloaded(&state);
        assert!(!now.is_news(&mut state));
        // The earlier release again, which knows what it reported itself.
        let known = std::ptr::eq(reported, &raw const earlier);
        assert_eq!(earlier.is_news(&mut state), !known);
        assert!(!now.is_news(&mut state));
    }
    // An earlier release takes up a state of this one: it repeats the call once.
    let mut state = ScanState::default();
    assert!(now.is_news(&mut state));
    assert!(earlier.is_news(&mut state));
    assert!(!earlier.is_news(&mut state));
}

/// What a scan does with a detection that completes a chain begun before it.
fn joins(state: &mut ScanState, found: &Detection, link: &str) -> bool {
    let (event, matches, links) = (&found.event, &found.matches, [short(link)]);
    let routine = BTreeSet::new();
    let news = state.links_are_news("source", event, &routine, matches, &links);
    if news {
        state.report_links("source".into(), event, &routine, matches, &links);
    }
    *state = reloaded(state);
    news
}

/// More links and matches than the state may hold, of all sessions together and of
/// one. A link that it dropped is not reported again; one that is new is, as long as
/// the state has what was reported of its session.
#[test]
fn a_link_the_state_dropped_is_not_news() {
    let forgotten = "telltale:forgotten_v1:";
    let flood = (0..40).map(|session| many(&format!("s{session}"), 0..1_000));
    let flood = flood.collect::<Vec<_>>();
    let long = [many("long", 0..SESSION_HASHES + 500)];
    for (sessions, kept) in [(&flood[..], true), (&long[..], false)] {
        let mut state = ScanState::default();
        for session in sessions {
            assert!(joins(&mut state, session, "first"));
            // The next match of a long session pushes the link out of its entry.
            if !kept {
                let next = many("long", 0..SESSION_HASHES + 501);
                assert!(next.is_news(&mut state));
            }
        }
        // An earlier release dropped hashes as well and left no mark.
        let mut upgraded = reloaded(&state);
        let seen = &mut upgraded.seen_detection_fingerprints;
        let before = seen.len();
        seen.retain(|key| !key.starts_with(forgotten));
        assert_eq!(seen.len() < before, kept);
        for scan in 0..6 {
            for session in sessions {
                assert!(!joins(&mut upgraded, session, "first"), "{scan}");
            }
        }
        let settled = state.canonical_bytes().unwrap();
        for scan in 0..6 {
            for session in sessions {
                assert!(!joins(&mut state, session, "first"), "{scan}");
            }
        }
        assert!(state.canonical_bytes().unwrap() == settled);
        // The first session was dropped, the last one was not.
        assert!(!joins(&mut state, &sessions[0], "second"));
        if kept {
            assert!(joins(&mut state, &sessions[39], "second"));
            assert!(!joins(&mut state, &sessions[39], "second"));
        }
        // New content is news in any case.
        let more = many(&sessions[0].event.session_id, 5_000..5_010);
        assert!(joins(&mut state, &more, "third"));
        assert!(!joins(&mut state, &more, "third"));
    }
}

/// An earlier release dropped the entry of a session, which left no mark, and made
/// another one since. That one does not say that it lacks a link, so the chain comes
/// once more, and then not again, also when the entry is dropped again.
#[test]
fn a_link_that_an_earlier_release_dropped_is_news_once() {
    let found = many("s", 0..10);
    let mut state = ScanState::default();
    assert!(joins(&mut state, &found, "first"));
    let seen = &mut state.seen_detection_fingerprints;
    seen.retain(|key| !key.starts_with("telltale:reported_v1:"));
    assert!(many("s", 20..30).is_news(&mut state));
    assert!(joins(&mut state, &found, "first"));
    for _ in 0..6 {
        assert!(!joins(&mut state, &found, "first"));
    }
    for session in 0..40 {
        assert!(many(&format!("other{session}"), 0..1_000).is_news(&mut state));
    }
    assert!(many("s", 40..50).is_news(&mut state));
    for _ in 0..6 {
        assert!(!joins(&mut state, &found, "first"));
    }
}

/// A sink did not get a chain, but another place did. It is not sent again while its
/// event says the same, whatever else is known of the session, and every other link
/// is news as before.
#[test]
fn a_link_that_a_sink_did_not_get_is_not_news_at_every_scan() {
    let known = detection("s", &[("1", "one")]);
    let found = detection("s", &[("1", "one"), ("2", "two")]);
    for known_before in [true, false] {
        let mut state = ScanState::default();
        assert!(!known_before || known.is_news(&mut state));
        assert!(joins(
            &mut state,
            &detection("other", &[("1", "one")]),
            "other"
        ));
        for scan in 0..6 {
            let before = state.reported_entries();
            let (event, matches) = (&found.event, &found.matches);
            let (routine, links) = (BTreeSet::new(), [short("first")]);
            let news = state.links_are_news("source", event, &routine, matches, &links);
            assert_eq!(news, scan == 0, "{known_before}: {scan}");
            if news {
                state.report_links("source".into(), event, &routine, matches, &links);
            }
            state.forget_reported_since(before);
            state = reloaded(&state);
        }
        // What the event says besides was not received, so what is left of it is news.
        let less = detection("s", &[("2", "two")]);
        assert!(joins(&mut state, &less, "first"), "{known_before}");
        assert!(!joins(&mut state, &less, "first"), "{known_before}");
        assert!(joins(&mut state, &less, "second"), "{known_before}");
        assert!(!joins(&mut state, &less, "second"), "{known_before}");
        let other = detection("other", &[("1", "one")]);
        assert!(!joins(&mut state, &other, "other"));
        assert!(joins(&mut state, &other, "second"));
    }
}
