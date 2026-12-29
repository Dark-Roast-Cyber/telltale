//! Saved results that are too long for one text.

use super::*;
use telltale_schema::observation::TOOL_RESULT_MAX_TEXT_BYTES as TEXT;

const WHOLE: usize = 1024 * 1024;
const FIRST: &str = "first-marker";
const MIDDLE: &str = "middle-marker";
const LAST: &str = "last-marker";

/// Lines of `bytes` bytes together, with a marker at both ends and in the middle.
fn lines(bytes: usize) -> String {
    let line = format!("{}\n", "word ".repeat(12).trim_end());
    let fill = |bytes: usize| {
        let mut text = line.repeat(bytes / line.len());
        text.push_str(&"z".repeat(bytes - text.len()));
        text
    };
    let half = (bytes - FIRST.len() - MIDDLE.len() - LAST.len() - 4) / 2;
    let start = format!("{FIRST}\n{}\n{MIDDLE}\n", fill(half));
    let text = format!(
        "{start}{}\n{LAST}",
        fill(bytes - start.len() - LAST.len() - 1)
    );
    assert_eq!(text.len(), bytes);
    text
}

/// The results of one record that names a file for each of `files`, and whether each
/// is listed as bounded.
fn results(files: &[&[u8]]) -> Vec<(String, bool)> {
    let project = tempfile::tempdir().unwrap();
    let source = record_of(project.path(), files);
    let batch = acquire_source(&source, options()).unwrap();
    assert!(batch.quarantined.is_empty(), "{:?}", batch.quarantined);
    let results = kept(&batch.observations);
    let is_bounded = results.iter().any(|(_, bounded)| *bounded);
    assert_eq!(!batch.bounded.is_empty(), is_bounded);
    results
}

fn record_of(project: &std::path::Path, files: &[&[u8]]) -> Source {
    let source = spill_source(project.join(format!("{SPILL_SESSION}.jsonl")), json!(""));
    let blocks = files.iter().enumerate().map(|(at, bytes)| {
        write_spill(project, &format!("r{at}.txt"), bytes);
        // The preview is the start of the file, to a line end if there is one.
        let start = bytes[..bytes.len().min(2_000)].utf8_chunks().next();
        let start = start.map_or("", |start| start.valid());
        let preview = start.rfind('\n').map_or(start, |end| &start[..end]);
        let notice = spill_notice(&format!("/p/s/tool-results/r{at}.txt"));
        json!({"type":"tool_result","tool_use_id":format!("call-{at}"),
            "content":notice.replace("synthetic preview", preview)})
    });
    let record = json!({"type":"user","sessionId":SPILL_SESSION,
        "message":{"role":"user","content":blocks.collect::<Vec<_>>()}});
    std::fs::write(&source.path, format!("{record}\n")).unwrap();
    source
}

fn kept(
    observations: &[telltale_schema::observation::CanonicalObservationV2],
) -> Vec<(String, bool)> {
    let tools = observations.iter().filter_map(|of| match of.body() {
        ObservationBody::Tool(tool) => Some(tool),
        _ => None,
    });
    tools
        .map(|tool| {
            let Some(JsonValue::String(text)) = tool.result_or_text() else {
                panic!("a result that says something")
            };
            (text.clone(), !tool.bounded_values().is_empty())
        })
        .collect()
}

fn result(bytes: &[u8]) -> (String, bool) {
    results(&[bytes]).remove(0)
}

fn is_preview(text: &str) -> bool {
    text.starts_with("<persisted-output>") && text.ends_with("</persisted-output>")
}

#[test]
fn both_ends_of_a_long_result_are_read_and_it_is_listed() {
    let text = lines(60_000);
    assert_eq!(result(text.as_bytes()), (text, false));
    // The first two have room but for the escapes of their line ends.
    for bytes in [TEXT - 1, TEXT, TEXT + 1, 300_000, WHOLE - 1] {
        let text = lines(bytes);
        let (kept, bounded) = result(text.as_bytes());
        assert!(bounded && kept.len() <= TEXT, "{bytes}: {}", kept.len());
        assert!(kept.starts_with(FIRST) && kept.ends_with(LAST), "{bytes}");
        assert_eq!(kept.contains(MIDDLE), bytes <= TEXT + 1, "{bytes}");
        // Nothing is kept but lines of the text, whole and in order.
        let mut all = text.lines();
        assert!(
            kept.lines().all(|line| all.any(|other| other == line)),
            "{bytes}"
        );
    }
}

/// Lines from the start have all the room that they fill. Only what is left of it goes to
/// the last ones that were read.
#[test]
fn a_very_long_result_is_read_from_its_start() {
    let is_of = |kept: &str, text: &str| {
        let mut all = text.lines();
        kept.lines().all(|line| all.any(|other| other == line))
    };
    for bytes in [
        WHOLE,
        WHOLE + 1,
        WHOLE + 64 * 1024,
        WHOLE + 64 * 1024 + 1,
        3 * WHOLE,
    ] {
        let text = lines(bytes);
        let (kept, bounded) = result(text.as_bytes());
        assert!(bounded && kept.starts_with(FIRST), "{bytes}");
        assert!(kept.len() > TEXT - 16 * 1024, "{bytes}: {}", kept.len());
        assert!(!kept.contains(MIDDLE), "{bytes}");
        assert!(
            !kept.contains(LAST) || bytes <= WHOLE + 64 * 1024,
            "{bytes}"
        );
        assert!(text.starts_with(&kept[..TEXT - 16 * 1024]), "{bytes}");
        assert!(is_of(&kept, &text), "{bytes}: whole lines");
    }
    // The read ends within a character, whichever byte it starts at.
    for shift in 0..4 {
        let text = format!(
            "{FIRST}{}\n{}",
            "-".repeat(shift),
            "\u{1f600}\u{1f600}\n".repeat(300_000)
        );
        let (kept, bounded) = result(text.as_bytes());
        assert!(bounded && is_of(&kept, &text) && kept.len() > 1_000);
    }
    // Nor is a line kept that the read ends in.
    let mut text = lines(WHOLE + 64 * 1024 - 100);
    text.push_str("\ncut-line ");
    text.push_str(&"y".repeat(500));
    let (kept, bounded) = result(text.as_bytes());
    assert!(bounded && kept.starts_with(FIRST) && is_of(&kept, &text));
    // Nor does it matter that one is shorter once it is normalized.
    let text = format!("{FIRST}\n{}", "\u{1100}\u{1161}\u{11a8} \n".repeat(200_000));
    let (kept, bounded) = result(text.as_bytes());
    assert!(bounded && kept.starts_with(FIRST) && kept.len() > TEXT / 2);
}

/// A line has no place where it can be divided.
#[test]
fn a_line_with_no_room_is_left_out_whole() {
    let long = format!("start-of-line {} end-of-line", "x".repeat(TEXT));
    let (kept, bounded) = result(long.as_bytes());
    assert!(bounded && is_preview(&kept), "nothing else is left");
    let (kept, bounded) = result(format!("{FIRST}\n{long}\n{LAST}").as_bytes());
    assert_eq!((kept, bounded), (format!("{FIRST}\n{LAST}"), true));
}

/// Empty lines hold nothing that is counted, but the text is no shorter for them.
#[test]
fn a_part_of_a_result_is_never_taken_for_all_of_it() {
    let read = WHOLE + 64 * 1024;
    // Normalized this is a third as long, and what is read just over the limit.
    let marks = format!("{}\n", "\u{1100}\u{1161}\u{11a8}".repeat(300)).repeat(36);
    let mut text = format!(
        "{FIRST}\n{marks}{}\n",
        "\u{1100}\u{1161}\u{11a8}".repeat(114)
    );
    let spaced = format!("\n{}\n", "x".repeat(8 * 1024));
    while text.len() + spaced.len() < read - 100 {
        text.push_str(&spaced);
    }
    text.push_str(&format!(
        "{}\n{MIDDLE}\n",
        "y".repeat(read - 20 - text.len())
    ));
    text.push_str(&spaced.repeat(10));
    let (kept, bounded) = result(text.as_bytes());
    assert!(bounded && kept.starts_with(FIRST));
    assert!(!kept.contains(MIDDLE) && !kept.contains("yy"));
}

#[test]
fn what_is_no_text_keeps_the_notice_as_it_was() {
    let mut damaged = lines(300_000).into_bytes();
    damaged[200_000] = 0xff;
    let mut long = lines(2 * WHOLE).into_bytes();
    long[200_000] = 0xff;
    for bytes in [damaged, long] {
        let (kept, bounded) = result(&bytes);
        assert!(is_preview(&kept) && !bounded);
    }
}

/// Each costs time to redact, so not all of a source's are read, whether one record
/// names them or several do.
#[test]
fn the_long_results_of_one_source_are_limited_together() {
    let project = tempfile::tempdir().unwrap();
    let text = format!("{FIRST}\n{}", "x".repeat(WHOLE - FIRST.len() - 1));
    let short = lines(1_000);
    let source = record_of(project.path(), &[text.as_bytes(), short.as_bytes()]);
    let record = std::fs::read_to_string(&source.path).unwrap();
    let records = (0..5).map(|at| {
        write_spill(project.path(), &format!("long{at}.txt"), text.as_bytes());
        record.replace("r0.txt", &format!("long{at}.txt"))
    });
    std::fs::write(&source.path, records.collect::<String>()).unwrap();
    let batch = acquire_source(&source, options()).unwrap();
    assert_eq!(batch.bounded.len(), 5);
    let several = kept(&batch.observations);
    let mut files = vec![text.as_bytes(); 5];
    files.push(short.as_bytes());
    let one = results(&files);
    for (at, read) in several.iter().step_by(2).chain(&one[..5]).enumerate() {
        let (text, bounded) = read;
        assert!(*bounded);
        assert_eq!(is_preview(text), at % 5 == 4, "{at}");
        assert!(at % 5 == 4 || text == FIRST);
    }
    let mut of_short = several.iter().skip(1).step_by(2).chain(&one[5..]);
    assert!(of_short.all(|read| *read == (short.clone(), false)));
}

/// A source whose results are too much together is read more than once, but its files
/// are not.
#[test]
fn each_long_result_is_read_and_redacted_once() {
    use super::super::native::SPILL_READS;
    use crate::tool_operation::EXCERPTS;
    let project = tempfile::tempdir().unwrap();
    let text = format!("{FIRST}\n{}", "x".repeat(100_000));
    let mut damaged = text.clone().into_bytes();
    damaged[90_000] = 0xff;
    let mut files = vec![text.as_bytes(); 50];
    files[3] = &damaged;
    let source = record_of(project.path(), &files);
    // One record for each, as they are read again one by one.
    let record: Value = serde_json::from_slice(&std::fs::read(&source.path).unwrap()).unwrap();
    let blocks = record["message"]["content"].as_array().unwrap();
    let records = blocks.iter().map(|block| {
        let mut record = record.clone();
        record["message"]["content"] = json!([block]);
        format!("{record}\n")
    });
    std::fs::write(&source.path, records.collect::<String>()).unwrap();
    SPILL_READS.set(0);
    EXCERPTS.set(0);
    let batch = acquire_source(&source, options()).unwrap();
    let read = kept(&batch.observations);
    assert_eq!(read.iter().filter(|(text, _)| text == FIRST).count(), 40);
    assert_eq!(SPILL_READS.get(), 50);
    assert_eq!(EXCERPTS.get(), 40);
}

/// A file that several results name is read for the first of them. What it holds later
/// is not mixed with that, and it takes nothing from the files after it.
#[test]
fn a_long_file_is_read_once_for_all_results_that_name_it() {
    use super::super::native::{ClaudeReader, SPILL_READS};
    use crate::acquisition::RecordReader;
    let project = tempfile::tempdir().unwrap();
    let same = format!("{FIRST}\n{}", "x".repeat(WHOLE - FIRST.len() - 2));
    let other = format!("{LAST}\n{}", "x".repeat(100_000));
    let source = record_of(project.path(), &[same.as_bytes(), other.as_bytes()]);
    let record: Value = serde_json::from_slice(&std::fs::read(&source.path).unwrap()).unwrap();
    let blocks = record["message"]["content"].as_array().unwrap();
    let naming = |blocks: &[&Value]| {
        let mut record = record.clone();
        record["message"]["content"] = json!(blocks);
        record
    };
    let same = &blocks[0];
    // In one record, and in several.
    let one = naming(&[same, same, same, same, &blocks[1]]).to_string();
    let several = [same, same, same, same, &blocks[1]].map(|block| naming(&[block]).to_string());
    for text in [one, several.join("\n")] {
        std::fs::write(&source.path, format!("{text}\n")).unwrap();
        SPILL_READS.set(0);
        let read = kept(&acquire_source(&source, options()).unwrap().observations);
        let texts = read.iter().map(|(text, _)| text.as_str());
        assert_eq!(
            texts.collect::<Vec<_>>(),
            [FIRST, FIRST, FIRST, FIRST, LAST]
        );
        assert_eq!(SPILL_READS.get(), 2);
    }

    // It changes between two of them, whose notices differ.
    let access = crate::acquisition::SourceAccess::ByName;
    let mut reader = ClaudeReader::new(&source, access, false);
    reader.rewind(0).unwrap();
    let mut second = same.clone();
    let notice = second["content"].as_str().unwrap();
    second["content"] = json!(notice.replace("(3KB)", "(4KB)"));
    let mut read = |block: &Value| {
        let record = reader.read(&naming(&[block])).unwrap();
        format!("{:?}", record.blocks.unwrap()[0])
    };
    let before = read(same);
    write_spill(project.path(), "r0.txt", other.as_bytes());
    let after = read(&second);
    assert!(before.contains(FIRST) && before.contains("(3KB)"));
    assert_eq!(after, before.replace("(3KB)", "(4KB)"));
}

/// A long result takes only what the others of the source leave, also those after it.
#[test]
fn a_long_result_costs_no_short_one_its_place() {
    use crate::acquisition::{TranscriptReadOptions, acquire_transcript};
    let project = tempfile::tempdir().unwrap();
    let root = project.path().canonicalize().unwrap();
    let (long, short) = (lines(100_000), lines(40_000));
    let source = record_of(
        &root,
        &[long.as_bytes(), short.as_bytes(), short.as_bytes()],
    );
    let transcript = std::fs::metadata(&source.path).unwrap().len() as usize;
    let read = |more: usize| {
        let read = TranscriptReadOptions {
            root: None,
            max_source_bytes: transcript + more,
            session_id: None,
            from_position: None,
        };
        let batch = acquire_transcript(&source, options(), read).unwrap();
        let observations = batch.entries.into_iter().map(|entry| entry.observation);
        kept(&observations.collect::<Vec<_>>())
    };
    let all = read(180_000);
    assert!(all[0].0.starts_with(FIRST) && all[0].1);
    let less = read(179_999);
    assert!(is_preview(&less[0].0) && less[0].1, "listed as well");
    for read in [&all, &less] {
        assert_eq!(read[1..], [(short.clone(), false), (short.clone(), false)]);
    }
    // Without room for all of the short ones the first of them are read.
    let least = read(79_999);
    assert_eq!(least[1], (short.clone(), false));
    assert!(is_preview(&least[2].0) && least[2].1);
}

/// A large source is measured by what it will read of the files it names.
#[test]
fn a_large_source_reads_the_same_of_long_results() {
    use crate::acquisition::{LargeSourceBytes, acquire_large_source};
    let project = tempfile::tempdir().unwrap();
    let root = project.path().canonicalize().unwrap();
    let source = record_of(
        &root,
        &[lines(300_000).as_bytes(), lines(2 * WHOLE).as_bytes()],
    );
    let whole = acquire_source(&source, options()).unwrap();
    let mut observations = Vec::new();
    acquire_large_source(
        &source,
        options(),
        LargeSourceBytes::default(),
        &mut observations,
    )
    .unwrap();
    assert_eq!(kept(&observations), kept(&whole.observations));
}
