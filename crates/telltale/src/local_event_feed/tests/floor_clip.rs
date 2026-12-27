use super::*;

#[test]
fn recent_byte_floor_skips_clipped_prefix_without_malformed_notice() {
    let directory = tempdir().expect("tempdir");
    let path = directory.path().join("events.jsonl");
    let first_id = "telltale-12121212-1212-4121-8121-121212121212";
    let second_id = "telltale-34343434-3434-4343-8434-343434343434";
    let first = line(first_id);
    let second = line(second_id);
    let mut history = first.clone();
    history.extend_from_slice(&second);
    let recent_bytes = first.len() / 2 + second.len();

    fs::write(&path, &history).expect("journal");
    let limits = FeedLimits {
        max_bytes_per_poll: history.len() + 1,
        ..FeedLimits::default()
    };
    let mut feed = LocalEventFeed::new(
        LocalEventFeedConfig::new(
            &path,
            StartupMode::Recent {
                max_events: 2,
                max_bytes: recent_bytes,
            },
        )
        .with_limits(limits),
    )
    .expect("config");

    let batch = feed.poll().expect("poll");
    assert_eq!(batch.records.len(), 1);
    assert_eq!(batch.records[0].common().event_id, second_id);
    assert!(
        !batch
            .records
            .iter()
            .any(|record| record.common().event_id == first_id)
    );
    assert!(
        !batch
            .notices
            .iter()
            .any(|notice| notice.code == FeedNoticeCode::ParserMalformed)
    );
    assert!(
        !batch
            .notices
            .iter()
            .any(|notice| notice.code == FeedNoticeCode::OversizedFrame)
    );
}

#[test]
fn recent_truncation_does_not_skip_record_starting_at_floor() {
    let directory = tempdir().expect("tempdir");
    let path = directory.path().join("events.jsonl");
    let first_id = "telltale-56565656-5656-4565-8565-565656565656";
    let second_id = "telltale-78787878-7878-4787-8787-787878787878";
    let replacement_id = "telltale-90909090-9090-4909-8909-909090909090";
    let first = line(first_id);
    let second = line(second_id);
    let mut history = first.clone();
    history.extend_from_slice(&second);
    let recent_bytes = first.len() / 2 + second.len();
    let floor_offset = history.len().saturating_sub(recent_bytes);

    fs::write(&path, &history).expect("history");
    let limits = FeedLimits {
        max_bytes_per_poll: history.len() + 1,
        ..FeedLimits::default()
    };
    let mut feed = LocalEventFeed::new(
        LocalEventFeedConfig::new(
            &path,
            StartupMode::Recent {
                max_events: 2,
                max_bytes: recent_bytes,
            },
        )
        .with_limits(limits),
    )
    .expect("config");

    let initial = feed.poll().expect("initial poll");
    assert_eq!(initial.records.len(), 1);
    assert_eq!(initial.records[0].common().event_id, second_id);

    fs::write(&path, []).expect("truncate");
    let truncated = feed.poll().expect("truncation poll");
    assert!(
        truncated
            .notices
            .iter()
            .any(|notice| notice.code == FeedNoticeCode::TruncatedGeneration)
    );

    let mut replacement = vec![b'x'; floor_offset];
    replacement[floor_offset - 1] = b'\n';
    replacement.extend_from_slice(&line(replacement_id));
    fs::write(&path, &replacement).expect("rewrite at floor");

    let emitted = drain(&mut feed, 8);
    assert!(emitted.iter().any(|event_id| event_id == replacement_id));
}

#[test]
fn recent_truncation_reestablishes_the_floor_clip() {
    let directory = tempdir().expect("tempdir");
    let path = directory.path().join("events.jsonl");
    let first_id = "telltale-11223344-1122-4122-8122-112233445566";
    let second_id = "telltale-22334455-2233-4233-8233-223344556677";
    let first = line(first_id);
    let second = line(second_id);
    let mut history = first.clone();
    history.extend_from_slice(&second);
    let recent_bytes = first.len() / 2 + second.len();
    let floor_offset = history.len() - recent_bytes;

    fs::write(&path, &history).expect("history");
    let limits = FeedLimits {
        max_bytes_per_poll: history.len() + 1,
        ..FeedLimits::default()
    };
    let mut feed = LocalEventFeed::new(
        LocalEventFeedConfig::new(
            &path,
            StartupMode::Recent {
                max_events: 2,
                max_bytes: recent_bytes,
            },
        )
        .with_limits(limits),
    )
    .expect("config");

    let initial = feed.poll().expect("initial poll");
    assert_eq!(
        initial
            .records
            .iter()
            .map(|record| record.common().event_id.as_str())
            .collect::<Vec<_>>(),
        vec![second_id]
    );

    let truncated_length = floor_offset + 4;
    fs::write(&path, vec![b'x'; truncated_length]).expect("truncate and rewrite");
    let truncated = feed.poll().expect("truncation poll");
    assert!(truncated.records.is_empty());
    assert!(
        !truncated
            .notices
            .iter()
            .any(|notice| notice.code == FeedNoticeCode::ParserMalformed)
    );

    fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .expect("append newline")
        .write_all(b"\n")
        .expect("complete clipped prefix");
    let completed = feed.poll().expect("completion poll");
    assert!(completed.records.is_empty());
    assert!(
        !completed
            .notices
            .iter()
            .any(|notice| notice.code == FeedNoticeCode::ParserMalformed)
    );
}

#[test]
fn recent_scan_target_shrink_reestablishes_the_floor_clip() {
    let directory = tempdir().expect("tempdir");
    let path = directory.path().join("events.jsonl");
    let first_id = "telltale-51515151-5151-4515-8515-515151515151";
    let second_id = "telltale-62626262-6262-4626-8626-626262626262";
    let replacement_id = "telltale-73737373-7373-4737-8737-737373737373";
    let first = line(first_id);
    let second = line(second_id);
    let mut history = first.clone();
    history.extend_from_slice(&second);
    let recent_bytes = first.len() / 2 + second.len();
    let floor_offset = history.len() - recent_bytes;

    fs::write(&path, &history).expect("history");
    let limits = FeedLimits {
        max_bytes_per_poll: 1,
        ..FeedLimits::default()
    };
    let mut feed = LocalEventFeed::new(
        LocalEventFeedConfig::new(
            &path,
            StartupMode::Recent {
                max_events: 1,
                max_bytes: recent_bytes,
            },
        )
        .with_limits(limits),
    )
    .expect("config");

    let initial = feed.poll().expect("initial poll");
    assert_eq!(initial.bytes_read, 1);
    assert!(initial.records.is_empty());

    let mut replacement = vec![b'x'; floor_offset];
    replacement[floor_offset - 1] = b'\n';
    replacement.extend_from_slice(&line(replacement_id));
    fs::write(&path, &replacement).expect("rewrite at floor");

    let emitted = drain(&mut feed, 1024);

    assert_eq!(emitted, vec![replacement_id.to_owned()]);
}

/// A file cut in place below the startup floor holds no more history than is left.
/// What is added to it is new, and all of it is when it was written anew.
#[test]
fn recent_goes_on_in_a_file_that_was_cut_below_the_floor() {
    let ids: Vec<_> = (0..9)
        .map(|id| format!("telltale-0000000{id}-0000-4000-8000-000000000000"))
        .collect();
    let size = line(&ids[0]).len();
    let history = ids[..6].iter().flat_map(|id| line(id)).collect::<Vec<_>>();
    let new = [line(&ids[7]), line(&ids[8])].concat();
    let recent = StartupMode::Recent {
        max_events: 8,
        max_bytes: size,
    };
    // Cut to nothing, between two lines, within one, and written anew at once.
    for (cut, added, given) in [
        (0, &new[..], &ids[7..]),
        (2 * size, &new[..], &ids[7..]),
        (2 * size - 9, &[b"\n", &new[..]].concat(), &ids[7..]),
        (0, &line(&ids[7])[..], &ids[7..8]),
    ] {
        for polls_between in [true, false] {
            let directory = tempdir().expect("tempdir");
            let path = directory.path().join("events.jsonl");
            fs::write(&path, &history).expect("history");
            let mut feed = LocalEventFeed::from_path(&path, recent).expect("config");
            assert_eq!(drain(&mut feed, 8), ids[5..6]);
            fs::write(&path, &history[..cut]).expect("cut");
            if polls_between {
                let batch = feed.poll().expect("poll");
                assert!(batch.records.is_empty());
                assert!(has_notice(&batch, FeedNoticeCode::TruncatedGeneration));
            } else if cut > 0 {
                // What was added cannot be told from what was left.
                continue;
            }
            append(&path, added);
            assert_eq!(drain(&mut feed, 8), given, "{cut} {polls_between}");
            assert!(feed.poll().expect("poll").caught_up);
        }
    }
}

/// One that is written anew and is longer than the floor by the next poll is clipped
/// there, as at startup, and the batch says that it was replaced.
#[test]
fn recent_clips_a_file_that_was_written_anew_beyond_the_floor() {
    let ids: Vec<_> = (0..9)
        .map(|id| format!("telltale-{id}0000000-0000-4000-8000-000000000000"))
        .collect();
    let lines = |ids: &[String]| ids.iter().flat_map(|id| line(id)).collect::<Vec<_>>();
    let size = line(&ids[0]).len();
    let directory = tempdir().expect("tempdir");
    let path = directory.path().join("events.jsonl");
    fs::write(&path, lines(&ids[..4])).expect("history");
    let recent = StartupMode::Recent {
        max_events: 8,
        max_bytes: 2 * size,
    };
    let mut feed = LocalEventFeed::from_path(&path, recent).expect("config");
    assert_eq!(drain(&mut feed, 8), ids[2..4]);

    let mut anew = b"\n".to_vec();
    anew.extend(lines(&ids[5..8]));
    fs::write(&path, anew).expect("written anew");
    let batch = feed.poll().expect("poll");
    assert!(has_notice(&batch, FeedNoticeCode::ReplacedGeneration));
    let given = batch.records.iter();
    let given = given.map(|record| record.common().event_id.clone());
    // The floor is within the second line.
    assert_eq!(given.collect::<Vec<_>>(), ids[7..8]);
}
