//! Reads the sample log, which a real telltale wrote from made-up sessions (samples/make_log.sh).

use std::{fs, path::PathBuf};

use telltale_reader::{Event, Kind, Limits, LogReader, Progress, Query, Severity, Store};

fn sample() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../samples/events.jsonl")
}

fn read_all(reader: &mut LogReader, store: &mut Store) {
    loop {
        let (batch, progress) = reader.poll().unwrap();
        store.apply(&[batch]);
        if progress != Progress::Reading {
            return;
        }
    }
}

fn load(path: PathBuf) -> Store {
    let mut store = Store::default();
    read_all(&mut LogReader::open(path).unwrap(), &mut store);
    store
}

fn find<'a>(store: &'a Store, query: &str) -> Vec<&'a Event> {
    store.search(&Query::parse(query)).into_iter().map(|i| &store.events()[i]).collect()
}

/// A folder of this test's own, so tests can run side by side.
fn scratch(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    dir.join("events.jsonl")
}

#[test]
fn a_session_reported_three_times_is_one_finding() {
    let store = load(sample());
    assert_eq!(store.rejected(), 0);
    let hits = find(&store, "session:ticket-triage");
    assert_eq!(hits.len(), 1);
    let e = hits[0];
    assert_eq!((e.severity, e.kind, e.steps.len()), (Severity::Critical, Kind::Detection, 3));

    let at = store.search(&Query::parse("session:ticket-triage"))[0];
    assert_eq!(store.earlier_reports(at), 2);
    let session = store.session(&e.session).unwrap();
    let reports = session.events.iter().filter(|&&i| store.events()[i].kind == Kind::Detection).count();
    assert_eq!(reports, 3, "the session keeps every report");
    assert_eq!(session.events.iter().filter(|&&i| store.is_current(i)).collect::<Vec<_>>(), [&at]);
}

#[test]
fn findings_are_newest_first_and_a_session_is_oldest_first() {
    let store = load(sample());
    let times: Vec<_> = store.findings().iter().map(|&i| store.events()[i].when).collect();
    assert!(times.len() > 5 && times.is_sorted_by(|a, b| a >= b));
    let e = &store.events()[store.findings()[0]];
    let session = store.session(&e.session).unwrap();
    assert!(session.events.iter().map(|&i| store.events()[i].when).is_sorted());
}

#[test]
fn search_combines_words_and_fields() {
    let store = load(sample());
    assert_eq!(find(&store, "").len(), store.findings().len());
    assert!(
        find(&store, "severity:critical client:codex")
            .iter()
            .all(|e| { e.severity == Severity::Critical && e.session.client.as_str() == "codex" })
    );
    assert_eq!(find(&store, "CRONTAB nothing-like-this").len(), 0);
    assert!(!find(&store, "rule:exfil collector.example").is_empty());
}

#[test]
fn hostile_log_text_comes_out_visible() {
    let store = load(sample());
    let e = find(&store, "session:hostile-output")[0];
    let result = e.evidence.iter().find(|x| x.field.as_str() == "tool_result").unwrap();
    assert!(result.value.as_str().contains("\\u{1b}[31mHidden instruction"));
    assert!(result.value.as_str().contains("\\u{202e}gpj.exe\\u{202c}"));
    for e in store.events() {
        for text in e.evidence.iter().map(|x| x.value.as_str()).chain(e.reasons.iter().map(|r| r.0.as_str())) {
            assert!(!text.chars().any(|c| c.is_control() && c != '\n'), "{text:?}");
        }
    }
}

#[test]
fn new_lines_are_followed_and_broken_lines_are_counted() {
    let log = scratch("follow");
    let sample = fs::read_to_string(sample()).unwrap();
    let lines: Vec<&str> = sample.lines().collect();
    let (first, rest) = lines.split_at(20);
    fs::write(&log, first.join("\n") + "\n").unwrap();

    let mut reader = LogReader::open(&log).unwrap();
    let mut store = Store::default();
    read_all(&mut reader, &mut store);
    assert_eq!(store.events().len(), 20);

    let broken = "not json\n{\"schema_version\":\"9.0\"}\n{}\n";
    let more = format!("{}{broken}{}\n", fs::read_to_string(&log).unwrap(), rest.join("\n"));
    fs::write(&log, more).unwrap();
    read_all(&mut reader, &mut store);
    assert_eq!(store.events().len(), lines.len());
    assert_eq!(store.rejected(), 3);
}

#[test]
fn a_missing_log_waits() {
    let mut reader = LogReader::open(scratch("missing").with_file_name("absent.jsonl")).unwrap();
    let (batch, progress) = reader.poll().unwrap();
    assert_eq!((batch.records.len(), progress), (0, Progress::Waiting));
}

#[test]
fn the_oldest_events_go_first_when_the_limit_is_reached() {
    let mut store = Store::new(Limits { max_events: 30 });
    read_all(&mut LogReader::open(sample()).unwrap(), &mut store);
    let total = fs::read_to_string(sample()).unwrap().lines().count() as u64;
    assert!(store.events().len() <= 30);
    assert_eq!(store.dropped() + store.events().len() as u64, total);
    assert!(store.findings().iter().all(|&i| i < store.events().len()));
}
