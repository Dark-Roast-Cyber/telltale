use super::*;

#[test]
fn recent_exact_poll_byte_budget_emits_the_only_record() {
    let directory = tempdir().expect("tempdir");
    let path = directory.path().join("events.jsonl");
    let event_id = "telltale-66666666-6666-4666-8666-666666666666";
    let line = line(event_id);

    fs::write(&path, &line).expect("journal");
    let limits = FeedLimits {
        max_bytes_per_poll: line.len(),
        ..FeedLimits::default()
    };
    let mut feed = LocalEventFeed::new(
        LocalEventFeedConfig::new(
            &path,
            StartupMode::Recent {
                max_events: 1,
                max_bytes: line.len(),
            },
        )
        .with_limits(limits),
    )
    .expect("config");

    let first = feed.poll().expect("first poll");
    let second = feed.poll().expect("second poll");
    let third = feed.poll().expect("third poll");
    let emitted = first
        .records
        .into_iter()
        .chain(second.records)
        .chain(third.records)
        .collect::<Vec<_>>();

    assert_eq!(emitted.len(), 1);
    assert_eq!(emitted[0].common().event_id, event_id);
}

#[test]
fn recent_debug_does_not_dump_a_partial_frame() {
    let directory = tempdir().expect("tempdir");
    let path = directory.path().join("events.jsonl");
    let canary = "SYNTHETIC_FEED_PRIVACY_CANARY";
    fs::write(&path, canary).expect("partial journal");
    let mut feed = LocalEventFeed::from_path(&path, StartupMode::Beginning).expect("config");

    feed.poll().expect("poll");

    assert!(!format!("{feed:?}").contains(canary));
}

#[test]
fn recent_floor_peek_counts_against_the_poll_byte_budget() {
    let directory = tempdir().expect("tempdir");
    let path = directory.path().join("events.jsonl");
    let line = line("telltale-66666666-6666-4666-8666-666666666666");
    fs::write(&path, &line).expect("journal");
    let limits = FeedLimits {
        max_bytes_per_poll: 1,
        ..FeedLimits::default()
    };
    let mut feed = LocalEventFeed::new(
        LocalEventFeedConfig::new(
            &path,
            StartupMode::Recent {
                max_events: 1,
                max_bytes: line.len() / 2,
            },
        )
        .with_limits(limits),
    )
    .expect("config");

    let batch = feed.poll().expect("poll");

    assert_eq!(batch.bytes_read, 1);
    assert!(batch.records.is_empty());
}

#[test]
fn recent_window_larger_than_poll_budget_drains_without_loss() {
    let directory = tempdir().expect("tempdir");
    let path = directory.path().join("events.jsonl");
    let event_ids = [
        "telltale-77777777-7777-4777-8777-777777777777",
        "telltale-88888888-8888-4888-8888-888888888888",
        "telltale-99999999-9999-4999-8999-999999999999",
    ];
    let history = event_ids.into_iter().flat_map(line).collect::<Vec<_>>();
    let line_len = history.len() / event_ids.len();

    fs::write(&path, &history).expect("journal");
    let limits = FeedLimits {
        max_bytes_per_poll: line_len,
        ..FeedLimits::default()
    };
    let mut feed = LocalEventFeed::new(
        LocalEventFeedConfig::new(
            &path,
            StartupMode::Recent {
                max_events: event_ids.len(),
                max_bytes: history.len(),
            },
        )
        .with_limits(limits),
    )
    .expect("config");

    assert_eq!(drain(&mut feed, 16), event_ids);
}

#[test]
fn event_limit_exhaustion_does_not_forget_remaining_records() {
    let directory = tempdir().expect("tempdir");
    let path = directory.path().join("events.jsonl");
    let event_ids = [
        "telltale-aaaaaaa1-aaaa-4aaa-8aaa-aaaaaaaaaaa1",
        "telltale-bbbbbbb2-bbbb-4bbb-8bbb-bbbbbbbbbbb2",
        "telltale-ccccccc3-cccc-4ccc-8ccc-ccccccccccc3",
    ];
    let history = event_ids.into_iter().flat_map(line).collect::<Vec<_>>();

    fs::write(&path, &history).expect("journal");
    let limits = FeedLimits {
        max_events_per_poll: 1,
        max_bytes_per_poll: history.len() + 1,
        ..FeedLimits::default()
    };
    let mut feed = LocalEventFeed::new(
        LocalEventFeedConfig::new(
            &path,
            StartupMode::Recent {
                max_events: event_ids.len(),
                max_bytes: history.len(),
            },
        )
        .with_limits(limits),
    )
    .expect("config");

    assert_eq!(drain(&mut feed, 16), event_ids);
}

#[test]
fn beginning_event_limit_drains_remaining_records() {
    let directory = tempdir().expect("tempdir");
    let path = directory.path().join("events.jsonl");
    let event_ids = [
        "telltale-ddddddd4-dddd-4ddd-8ddd-ddddddddddd4",
        "telltale-eeeeeee5-eeee-4eee-8eee-eeeeeeeeeee5",
        "telltale-fffffff6-ffff-4fff-8fff-fffffffffff6",
    ];
    let history = event_ids.into_iter().flat_map(line).collect::<Vec<_>>();

    fs::write(&path, &history).expect("journal");
    let limits = FeedLimits {
        max_events_per_poll: 1,
        max_bytes_per_poll: history.len() + 1,
        ..FeedLimits::default()
    };
    let mut feed = LocalEventFeed::new(
        LocalEventFeedConfig::new(&path, StartupMode::Beginning).with_limits(limits),
    )
    .expect("config");

    assert_eq!(drain(&mut feed, 16), event_ids);
}

#[test]
fn records_split_across_read_blocks_arrive_once_and_in_order() {
    let directory = tempdir().expect("tempdir");
    let path = directory.path().join("events.jsonl");
    let ids = (0..400)
        .map(|index| format!("telltale-66666666-6666-4666-8666-{index:012}"))
        .collect::<Vec<_>>();
    let journal = ids.iter().flat_map(|id| line(id)).collect::<Vec<_>>();
    assert!(journal.len() > 2 * super::super::READ_BLOCK_BYTES);
    fs::write(&path, &journal).expect("journal");
    let limits = FeedLimits {
        max_events_per_poll: 7,
        ..FeedLimits::default()
    };
    let mut feed = LocalEventFeed::new(
        LocalEventFeedConfig::new(&path, StartupMode::Beginning).with_limits(limits),
    )
    .expect("config");

    let mut emitted = Vec::new();
    let mut bytes_read = 0;
    for _ in 0..ids.len() {
        let batch = feed.poll().expect("poll");
        assert!(batch.records.len() <= 7);
        emitted.extend(event_ids(&batch));
        bytes_read += batch.bytes_read;
        assert!(batch.bytes_read <= limits.max_bytes_per_poll);
        if batch.caught_up {
            break;
        }
    }

    assert_eq!(emitted, ids);
    // Each batch of seven leaves the rest of a block, which is read again.
    assert!(bytes_read > journal.len(), "{bytes_read}");
}

/// Every byte that is read counts, also those of a block that a full batch leaves for
/// the next poll to read again.
#[test]
fn bytes_read_again_after_a_full_batch_count_again() {
    let directory = tempdir().expect("tempdir");
    let path = directory.path().join("events.jsonl");
    let ids = [1, 2, 3].map(|id| format!("telltale-1616161{id}-1616-4161-8161-161616161616"));
    let journal = ids.iter().flat_map(|id| line(id)).collect::<Vec<_>>();
    let size = journal.len() / 3;
    fs::write(&path, &journal).expect("journal");
    for max_bytes_per_poll in [1024 * 1024, size + 10] {
        let limits = FeedLimits {
            max_events_per_poll: 1,
            max_bytes_per_poll,
            ..FeedLimits::default()
        };
        let config = LocalEventFeedConfig::new(&path, StartupMode::Beginning).with_limits(limits);
        let mut feed = LocalEventFeed::new(config).expect("config");
        for (index, id) in ids.iter().enumerate() {
            let batch = feed.poll().expect("poll");
            assert_eq!(event_ids(&batch), [id.as_str()]);
            let left = journal.len() - index * size;
            assert_eq!(batch.bytes_read, left.min(max_bytes_per_poll));
        }
    }
}

/// Looking at the end of archived files and of the active one is within one budget, and
/// the active one is looked at in the next poll if nothing is left for it.
#[test]
fn an_end_start_stays_within_one_byte_budget() {
    let history = line("telltale-17171717-1717-4171-8171-171717171717");
    let new = "telltale-18181818-1818-4181-8181-181818181818";
    for (max_bytes_per_poll, polls) in [(10, 1), (3, 1), (2, 2)] {
        let directory = tempdir().expect("tempdir");
        let path = directory.path().join("events.jsonl");
        for day in 1..3 {
            let name = format!("events-2026-01-0{day}.jsonl");
            fs::write(directory.path().join(name), &history).expect("archived");
        }
        fs::write(&path, &history).expect("active");
        let limits = FeedLimits {
            max_bytes_per_poll,
            ..FeedLimits::default()
        };
        let config = LocalEventFeedConfig::new(&path, StartupMode::End).with_limits(limits);
        let mut feed = LocalEventFeed::new(config).expect("config");
        for poll in 1..=polls {
            let batch = feed.poll().expect("poll");
            assert!(batch.bytes_read <= max_bytes_per_poll, "{batch:?}");
            assert!(batch.records.is_empty());
            let pending = has_notice(&batch, FeedNoticeCode::StartupBoundaryUnavailable);
            assert_eq!(pending, poll < polls, "{batch:?}");
        }
        append(&path, &line(new));
        assert_eq!(drain(&mut feed, 400), [new]);
    }
}
