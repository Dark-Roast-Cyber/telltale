use super::*;
use crate::acquisition::opened::Reach;

#[test]
fn spilled_tool_results_resolve_from_the_session_directory() {
    let project = tempfile::tempdir().unwrap();
    let full = format!("{SPILL_MARKER}\n{}", "x".repeat(3000));
    write_spill(project.path(), "b9synthetic.txt", full.as_bytes());
    // The notice names the writer's absolute path; only the file name is used,
    // so a store copied elsewhere (here, a different directory) still resolves.
    let notice = spill_notice(r"C:\Elsewhere\project\other-session\tool-results\b9synthetic.txt");
    let source = spill_source(
        project.path().join(format!("{SPILL_SESSION}.jsonl")),
        json!(notice),
    );
    assert_eq!(spilled_result(&source), json!(full));

    // Every production read mode resolves it, and the observation carries it.
    let batch = acquire_source(&source, options()).unwrap();
    assert!(batch.quarantined.is_empty());
    assert_eq!(
        observed_result(&batch.observations),
        Some(JsonValue::string(&full))
    );
    let bounded = acquire_source_bounded(
        project.path(),
        &source,
        options(),
        DirectReadLimits::default(),
    )
    .unwrap();
    assert_eq!(
        observed_result(&bounded.observations),
        Some(JsonValue::string(&full))
    );

    // A single-text-block array notice resolves the same way.
    let source = spill_source(
        project.path().join(format!("{SPILL_SESSION}.jsonl")),
        json!([{"type":"text","text":notice}]),
    );
    assert_eq!(spilled_result(&source), json!(full));
}

#[test]
fn spilled_subagent_results_resolve_from_the_parent_session_directory() {
    let project = tempfile::tempdir().unwrap();
    write_spill(
        project.path(),
        "toolu_synthetic.txt",
        SPILL_MARKER.as_bytes(),
    );
    let source = spill_source(
        project
            .path()
            .join(SPILL_SESSION)
            .join("subagents")
            .join("agent-synthetic.jsonl"),
        json!(spill_notice("/home/u/p/s/tool-results/toolu_synthetic.txt")),
    );
    assert_eq!(spilled_result(&source), json!(SPILL_MARKER));
}

#[test]
fn unresolvable_spills_keep_the_notice() {
    let project = tempfile::tempdir().unwrap();
    write_spill(project.path(), "present.txt", SPILL_MARKER.as_bytes());
    write_spill(project.path(), "invalid.txt", &[0xff, 0xfe, 0x00]);
    write_spill(
        project.path(),
        "atlimit.txt",
        &vec![b'y'; telltale_schema::observation::TOOL_RESULT_MAX_TEXT_BYTES],
    );
    let present = spill_notice("/p/s/tool-results/present.txt");
    let cases = [
        // Not exactly one notice: quoted inside other output, or unterminated.
        json!(format!("transcript excerpt: {present}")),
        json!(present.trim_end_matches("</persisted-output>")),
        json!([{"type":"text","text":present},{"type":"text","text":"more"}]),
        // The named file is not a plain name in a tool-results directory.
        json!(spill_notice("/p/s/other/present.txt")),
        json!(spill_notice("/p/s/tool-results/../present.txt")),
        json!(spill_notice("/p/s/tool-results/pre sent.txt")),
        json!(spill_notice("/p/s/tool-results/present.exe")),
        // Missing, or not UTF-8.
        json!(spill_notice("/p/s/tool-results/missing.txt")),
        json!(spill_notice("/p/s/tool-results/invalid.txt")),
    ];
    let transcript = project.path().join(format!("{SPILL_SESSION}.jsonl"));
    for case in cases {
        let source = spill_source(transcript.clone(), case.clone());
        assert_eq!(spilled_result(&source), case);
    }
    let source = spill_source(
        transcript,
        json!(spill_notice("/p/s/tool-results/atlimit.txt")),
    );
    assert_eq!(
        spilled_result(&source).as_str().map(str::len),
        Some(telltale_schema::observation::TOOL_RESULT_MAX_TEXT_BYTES)
    );
}

#[test]
fn spills_outside_a_plain_session_directory_are_not_read() {
    let project = tempfile::tempdir().unwrap();
    write_spill(project.path(), "present.txt", SPILL_MARKER.as_bytes());
    let notice = json!(spill_notice("/p/s/tool-results/present.txt"));
    // A subagent directory under a different session, and a session id that
    // is not a single plain path component, resolve nothing.
    let source = spill_source(
        project
            .path()
            .join("other-session")
            .join("subagents")
            .join("agent-synthetic.jsonl"),
        notice.clone(),
    );
    assert_eq!(spilled_result(&source), notice);
    let transcript = project.path().join("traversal.jsonl");
    let call = json!({"type":"user","sessionId":"../synthetic-spill-session","message":{"role":"user",
        "content":[{"type":"tool_result","tool_use_id":"synthetic-call","content":notice}]}});
    std::fs::write(&transcript, format!("{call}\n")).unwrap();
    let source = Source {
        client: ClientId::Claude,
        kind: SourceKind::Jsonl,
        source_id: "claude.projects".into(),
        path: transcript,
    };
    assert_eq!(spilled_result(&source), notice);
}

/// Records name their session, so a result can belong to any transcript beside it.
#[test]
fn a_spilled_result_belongs_to_every_transcript_beside_its_session() {
    use crate::acquisition::{files_read_along, read_along_for};
    let project = tempfile::tempdir().unwrap();
    let project = project.path();
    write_spill(project, "r.txt", SPILL_MARKER.as_bytes());
    std::fs::write(project.join("notes.txt"), "synthetic").unwrap();
    let session = project.join(SPILL_SESSION);
    let result = session.join("tool-results/r.txt");
    let readers = [project.to_path_buf(), session.join("subagents")];
    let clients = [ClientId::Claude, ClientId::ClaudeCowork];
    let readers = readers
        .iter()
        .flat_map(|directory| clients.map(|client| (client, directory.clone())))
        .collect::<Vec<_>>();
    // Also once it is gone.
    for path in [&result, &session.join("tool-results/gone.txt")] {
        assert_eq!(read_along_for(path), readers, "{path:?}");
    }
    for path in [&session, &session.join("tool-results")] {
        assert_eq!(read_along_for(path), [], "{path:?}");
    }
    for path in ["", "other", "notes.txt", "other/r.txt"] {
        assert_eq!(read_along_for(&project.join(path)), [], "{path}");
    }
    let along = |client, name: &str, reach| {
        files_read_along(client, &project.join(name), reach).map_err(|error| error.kind())
    };
    let (own, resumed) = (format!("{SPILL_SESSION}.jsonl"), "resumed.jsonl");
    let agent = format!("{SPILL_SESSION}/subagents/a.jsonl");
    let result = Ok(vec![result]);
    assert_eq!(along(ClientId::Claude, &own, Reach::Own), result);
    assert_eq!(along(ClientId::Claude, resumed, Reach::Own), Ok(vec![]));
    assert_eq!(along(ClientId::Claude, resumed, Reach::Any), result);
    assert_eq!(along(ClientId::Codex, &own, Reach::Any), Ok(vec![]));
    for reach in [Reach::Own, Reach::Any] {
        assert_eq!(along(ClientId::Claude, &agent, reach), result);
    }
}

/// A directory of results that cannot be told is no empty one, and matters only to a
/// transcript that can name a file in it.
#[cfg(unix)]
#[test]
fn a_link_in_place_of_a_directory_of_results_is_no_empty_one() {
    use crate::acquisition::files_read_along;
    for linked in ["s", "s/tool-results"] {
        for target in ["elsewhere", "nowhere"] {
            let project = tempfile::tempdir().unwrap();
            let project = project.path();
            std::fs::create_dir_all(project.join("elsewhere")).unwrap();
            let link = project.join(linked);
            std::fs::create_dir_all(link.parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(project.join(target), &link).unwrap();
            let is_told = |name: &str, reach| {
                files_read_along(ClientId::Claude, &project.join(name), reach).is_ok()
            };
            assert!(!is_told("s.jsonl", Reach::Own), "{linked} {target}");
            assert!(is_told("other.jsonl", Reach::Own));
            assert!(!is_told("other.jsonl", Reach::Any));
        }
    }
}

/// The scanner is told of every file that a transcript names, and what became of it.
#[test]
fn every_file_that_is_named_is_told() {
    use crate::acquisition::acquire_resolved_source;
    use crate::acquisition::opened::{Read, observe_reads};
    use std::{cell::RefCell, rc::Rc};
    let told = |name: &str, session: &str, bytes: Option<&[u8]>, times: usize| {
        let project = tempfile::tempdir().unwrap();
        let project = project.path().canonicalize().unwrap();
        if let Some(bytes) = bytes {
            for at in 0..times {
                write_spill(&project, &format!("{at}.txt"), bytes);
            }
        }
        let notice = json!(spill_notice("/p/x/tool-results/AT.txt"));
        let source = spill_source(project.join(name), notice);
        let text = std::fs::read_to_string(&source.path).unwrap();
        let (call, result) = text.split_once('\n').unwrap();
        let results = (0..times).map(|at| result.replace("AT.txt", &format!("{at}.txt")));
        let text = format!("{call}\n{}", results.collect::<String>());
        std::fs::write(&source.path, text.replace(SPILL_SESSION, session)).unwrap();
        let told = Rc::new(RefCell::new(Vec::new()));
        let telling = Rc::clone(&told);
        let observer = move |read: Read<'_>| {
            telling.borrow_mut().push(match read {
                Read::File(path, _) if path.extension() == Some("txt".as_ref()) => {
                    "opened".to_owned()
                }
                Read::Named(_, reach) => format!("named {reach:?}"),
                Read::Absent(_) => "absent".to_owned(),
                Read::Missed => "missed".to_owned(),
                _ => return,
            });
        };
        observe_reads(Rc::new(observer), || {
            acquire_resolved_source(&source, options())
        })
        .unwrap();
        told.take().join(", ")
    };
    let own = format!("{SPILL_SESSION}.jsonl");
    let agent = format!("{SPILL_SESSION}/subagents/a.jsonl");
    let present = Some(SPILL_MARKER.as_bytes());
    assert_eq!(told(&own, SPILL_SESSION, present, 1), "named Own, opened");
    assert_eq!(told(&agent, SPILL_SESSION, present, 1), "named Own, opened");
    assert_eq!(
        told("resumed.jsonl", SPILL_SESSION, present, 1),
        "named Any, opened"
    );
    assert_eq!(told(&own, SPILL_SESSION, None, 1), "named Own, absent");
    // It is as long and as unreadable as long as it is the same file.
    // Of so many long ones the last is refused, which is told as well.
    let long = vec![b'x'; 2 << 20];
    for (bytes, times) in [(&long[..], 5), (b"\xff", 1)] {
        let each = vec!["named Own, opened"; times].join(", ");
        assert_eq!(told(&own, SPILL_SESSION, Some(bytes), times), each);
    }
    // A subagent reads only what its parent stored.
    assert_eq!(told(&agent, "other", present, 1), "");
}

/// Reads the transcript at `source` as a transcript of at most `limit` bytes.
fn transcript_result(source: &Source, limit: usize) -> Option<JsonValue> {
    use crate::acquisition::{TranscriptReadOptions, acquire_transcript};
    let batch = acquire_transcript(
        source,
        options(),
        TranscriptReadOptions {
            root: None,
            max_source_bytes: limit,
            session_id: None,
            from_position: None,
        },
    )
    .unwrap();
    let observations = batch
        .entries
        .into_iter()
        .map(|entry| entry.observation)
        .collect::<Vec<_>>();
    observed_result(&observations)
}

/// Pads the transcript with user messages to exactly `bytes`.
fn pad_transcript(source: &Source, bytes: usize) {
    let mut text = std::fs::read_to_string(&source.path).unwrap();
    text.push_str(&padding(bytes - text.len()));
    assert_eq!(text.len(), bytes);
    std::fs::write(&source.path, text).unwrap();
}

/// User messages of exactly `bytes` bytes together.
fn padding(mut bytes: usize) -> String {
    let line = |text: &str| {
        let line = json!({"type":"user","sessionId":SPILL_SESSION,"message":{"role":"user","content":text}});
        format!("{line}\n")
    };
    let mut text = String::new();
    while bytes > 0 {
        let take = if bytes > 4096 { 2048 } else { bytes };
        text.push_str(&line(&"p".repeat(take - line("").len())));
        bytes -= take;
    }
    text
}

/// A spill shares the byte limit with what was read of the transcript, not
/// with the length it had when it was opened.
#[test]
fn the_spill_budget_counts_the_transcript_bytes_that_were_read() {
    use crate::source_read::tests::during_read;
    let project = tempfile::tempdir().unwrap();
    let root = project.path().canonicalize().unwrap();
    let full = "f".repeat(1536);
    write_spill(&root, "full.txt", full.as_bytes());
    let notice = spill_notice("/p/s/tool-results/full.txt");
    let source = spill_source(root.join(format!("{SPILL_SESSION}.jsonl")), json!(notice));
    let (full, preview) = (
        Some(JsonValue::string(&full)),
        Some(JsonValue::string(&notice)),
    );

    pad_transcript(&source, 2048);
    assert_eq!(transcript_result(&source, 4096), full);
    let path = source.path.clone();
    let mut grown = false;
    let result = during_read::with(
        move |_| {
            if !std::mem::replace(&mut grown, true) {
                let mut text = std::fs::read(&path).unwrap();
                text.extend(padding(1024).into_bytes());
                std::fs::write(&path, text).unwrap();
            }
        },
        || transcript_result(&source, 4096),
    );
    assert_eq!(result, preview, "3 KiB read and 1.5 KiB more exceed 4 KiB");

    // 11 KiB when opened, of which one chunk is read before the rest is gone.
    let source = spill_source(source.path.clone(), json!(notice));
    pad_transcript(&source, 8192);
    let mut text = std::fs::read(&source.path).unwrap();
    text.extend(padding(3072).into_bytes());
    std::fs::write(&source.path, text).unwrap();
    assert_eq!(transcript_result(&source, 12 * 1024), preview);
    let path = source.path.clone();
    let result = during_read::with(
        move |_| {
            let file = std::fs::OpenOptions::new().write(true).open(&path);
            file.unwrap().set_len(8192).unwrap();
        },
        || transcript_result(&source, 12 * 1024),
    );
    assert_eq!(result, full);
}

/// A result spilled while the transcript is read is complete by its end.
#[test]
fn spills_are_read_as_they_are_after_the_transcript() {
    use crate::source_read::tests::during_read;
    let project = tempfile::tempdir().unwrap();
    let source = spill_source(
        project.path().join(format!("{SPILL_SESSION}.jsonl")),
        json!(spill_notice("/p/s/tool-results/late.txt")),
    );
    for before in [None, Some("half of it")] {
        let file = project
            .path()
            .join(SPILL_SESSION)
            .join("tool-results/late.txt");
        let _ = std::fs::remove_file(&file);
        if let Some(before) = before {
            write_spill(project.path(), "late.txt", before.as_bytes());
        }
        let directory = project.path().to_owned();
        let batch = during_read::with(
            move |_| write_spill(&directory, "late.txt", SPILL_MARKER.as_bytes()),
            || acquire_source(&source, options()).unwrap(),
        );
        assert_eq!(
            observed_result(&batch.observations),
            Some(JsonValue::string(SPILL_MARKER))
        );
    }
}

/// A transcript that fails to be read opens none of the files it names.
#[test]
fn a_transcript_that_fails_opens_no_spill() {
    use super::super::native::SPILL_READS;
    let project = tempfile::tempdir().unwrap();
    write_spill(project.path(), "present.txt", SPILL_MARKER.as_bytes());
    let source = spill_source(
        project.path().join(format!("{SPILL_SESSION}.jsonl")),
        json!(spill_notice("/p/s/tool-results/present.txt")),
    );
    let text = std::fs::read_to_string(&source.path).unwrap();
    SPILL_READS.set(0);
    let more = "{}\n".repeat(crate::source_read::PRODUCTION_NATIVE_UNITS);
    std::fs::write(&source.path, format!("{text}{more}")).unwrap();
    assert!(acquire_source(&source, options()).is_err());
    assert_eq!(SPILL_READS.get(), 0);
    std::fs::write(&source.path, text).unwrap();
    acquire_source(&source, options()).unwrap();
    assert_eq!(SPILL_READS.get(), 1);
}
