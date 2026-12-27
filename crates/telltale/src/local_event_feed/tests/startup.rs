use super::*;

#[test]
fn startup_empty_beginning_file_is_caught_up_with_no_records() {
    let directory = tempdir().expect("tempdir");
    let path = directory.path().join("events.jsonl");
    fs::write(&path, []).expect("empty journal");
    let mut feed = LocalEventFeed::from_path(&path, StartupMode::Beginning).expect("config");

    let batch = feed.poll().expect("poll");

    assert!(batch.records.is_empty());
    assert!(batch.caught_up);
    assert_eq!(batch.bytes_read, 0);
}

#[test]
fn startup_recent_restart_replays_the_same_latest_record() {
    let directory = tempdir().expect("tempdir");
    let path = directory.path().join("events.jsonl");
    let mut history = line("telltale-01010101-0101-4010-8010-010101010101");
    history.extend_from_slice(&line("telltale-02020202-0202-4020-8020-020202020202"));
    history.extend_from_slice(&line("telltale-03030303-0303-4030-8030-030303030303"));
    fs::write(&path, history).expect("journal");
    let startup = StartupMode::Recent {
        max_events: 1,
        max_bytes: 1024 * 1024,
    };
    let mut first = LocalEventFeed::from_path(&path, startup).expect("first config");
    let mut second = LocalEventFeed::from_path(&path, startup).expect("second config");

    let first_batch = first.poll().expect("first poll");
    let second_batch = second.poll().expect("second poll");

    assert_eq!(event_ids(&first_batch), event_ids(&second_batch));
    assert_eq!(
        event_ids(&first_batch),
        vec!["telltale-03030303-0303-4030-8030-030303030303"]
    );
}

#[test]
fn startup_missing_path_appears_later_without_feed_creation() {
    let directory = tempdir().expect("tempdir");
    let path = directory.path().join("events.jsonl");
    let mut feed = LocalEventFeed::from_path(&path, StartupMode::Beginning).expect("config");

    let missing = feed.poll().expect("missing poll");
    assert!(missing.records.is_empty());
    assert!(has_notice(&missing, FeedNoticeCode::JournalUnavailable));
    assert!(!path.exists());

    fs::write(&path, line("telltale-04040404-0404-4040-8040-040404040404"))
        .expect("journal appears");
    let appeared = feed.poll().expect("appeared poll");

    assert_eq!(
        event_ids(&appeared),
        vec!["telltale-04040404-0404-4040-8040-040404040404"]
    );
}

#[test]
fn startup_beginning_discovers_an_extensionless_active_path() {
    let directory = tempdir().expect("tempdir");
    let path = directory.path().join("events");
    let event_id = "telltale-41414141-4141-4041-8041-414141414141";
    fs::write(&path, line(event_id)).expect("extensionless journal");
    let mut feed = LocalEventFeed::from_path(&path, StartupMode::Beginning).expect("config");

    let batch = feed.poll().expect("poll");

    assert_eq!(event_ids(&batch), vec![event_id.to_owned()]);
    assert!(!has_notice(&batch, FeedNoticeCode::UnsafeFile));
}

#[test]
fn startup_recent_large_journal_reads_only_the_bounded_suffix() {
    let directory = tempdir().expect("tempdir");
    let path = directory.path().join("events.jsonl");
    let mut history = Vec::new();
    let mut ids = Vec::new();
    for index in 0..40 {
        let event_id = format!("telltale-{index:08x}-0000-4000-8000-{index:012x}");
        ids.push(event_id.clone());
        history.extend_from_slice(&line(&event_id));
    }
    let recent_bytes = line(&ids[38]).len() + line(&ids[39]).len();
    fs::write(&path, &history).expect("large journal");
    let limits = FeedLimits {
        max_bytes_per_poll: recent_bytes + 1,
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

    assert_eq!(event_ids(&batch), vec![ids[38].clone(), ids[39].clone()]);
    assert!(batch.bytes_read <= recent_bytes + 1);
    assert!(batch.bytes_read < history.len());
    assert!(!event_ids(&batch).iter().any(|id| ids[..38].contains(id)));
}

#[test]
fn startup_beginning_walks_rotated_generations_oldest_to_newest() {
    let directory = tempdir().expect("tempdir");
    let path = directory.path().join("events.jsonl");
    let ids = [
        "telltale-05050505-0505-4050-8050-050505050505",
        "telltale-06060606-0606-4060-8060-060606060606",
        "telltale-07070707-0707-4070-8070-070707070707",
    ];
    fs::write(
        directory.path().join("events-2026-01-01.jsonl"),
        line(ids[0]),
    )
    .expect("oldest generation");
    fs::write(
        directory.path().join("events-2026-01-02.jsonl"),
        line(ids[1]),
    )
    .expect("newest rotated generation");
    fs::write(&path, line(ids[2])).expect("active generation");
    let mut feed = LocalEventFeed::from_path(&path, StartupMode::Beginning).expect("config");

    let batch = feed.poll().expect("poll");

    assert_eq!(event_ids(&batch), ids.map(str::to_owned));
}

#[test]
fn api_profile_path_matches_resolver_without_creating_override() {
    let directory = tempdir().expect("tempdir");
    let mut defaults = PathDefaults::default();
    defaults.home = Some(directory.path().join("home"));
    defaults.xdg_state_home = Some(directory.path().join("state"));
    defaults.local_app_data = Some(directory.path().join("local"));
    let user_path = resolve_log_path(PathProfile::User, None, &defaults);
    assert!(user_path.starts_with(directory.path()));
    let user = LocalEventFeedConfig::for_profile(
        PathProfile::User,
        None,
        &defaults,
        StartupMode::Beginning,
    );
    assert_eq!(user.path, user_path);
    assert!(!user.path.exists());

    let explicit = directory.path().join("missing/events.jsonl");
    let config = LocalEventFeedConfig::for_profile(
        PathProfile::User,
        Some(explicit.clone()),
        &defaults,
        StartupMode::Beginning,
    );
    assert_eq!(config.path, explicit);
    assert!(!explicit.exists());
    assert!(!explicit.parent().expect("explicit parent").exists());
}

/// What a journal holds when it appears is new to a feed that found none before,
/// so it is no history, whatever the startup position.
#[test]
fn startup_after_a_poll_without_a_journal_reads_the_new_one_from_its_start() {
    let ids = [
        "telltale-11111111-1111-4111-8111-111111111111",
        "telltale-12121212-1212-4121-8121-121212121212",
        "telltale-13131313-1313-4131-8131-131313131313",
    ];
    for startup in [
        StartupMode::End,
        StartupMode::Recent {
            max_events: 1,
            max_bytes: 1024 * 1024,
        },
    ] {
        let directory = tempdir().expect("tempdir");
        let path = directory.path().join("logs").join("events.jsonl");
        let mut feed = LocalEventFeed::from_path(&path, startup).expect("config");
        for _ in 0..2 {
            let missing = feed.poll().expect("missing poll");
            assert!(has_notice(&missing, FeedNoticeCode::JournalUnavailable));
            assert!(!missing.caught_up);
        }

        // Written and rotated between two polls.
        fs::create_dir(path.parent().expect("parent")).expect("directory appears");
        fs::write(path.with_file_name("events-2026-01-01.jsonl"), line(ids[0])).expect("rotated");
        fs::write(&path, line(ids[1])).expect("active");
        assert_eq!(drain(&mut feed, 4), ids[..2], "{startup:?}");

        append(&path, &line(ids[2]));
        assert_eq!(drain(&mut feed, 4), ids[2..], "{startup:?}");
    }
}

/// A feed that finds a journal at its first poll keeps its startup position, also
/// where that poll could not tell whether there is one.
#[test]
fn startup_end_still_skips_history_after_an_inconclusive_poll() {
    let directory = tempdir().expect("tempdir");
    let path = directory.path().join("events.jsonl");
    for index in 0..3 {
        fs::write(directory.path().join(format!("other-{index}")), []).expect("other file");
    }
    let limits = FeedLimits {
        max_directory_entries: 1,
        ..FeedLimits::default()
    };
    let config = LocalEventFeedConfig::new(&path, StartupMode::End).with_limits(limits);
    let mut feed = LocalEventFeed::new(config).expect("config");
    assert!(!feed.poll().expect("bounded poll").caught_up);
    fs::write(&path, line("telltale-14141414-1414-4141-8141-141414141414")).expect("journal");
    assert!(event_ids(&feed.poll().expect("poll")).is_empty());
}

/// A journal that is found but cannot be read at the first polls, as while the writer
/// rotates it, gives no history once it can be. What was written until then counts as
/// history, and each batch without a startup position says so.
#[test]
fn startup_position_is_found_once_the_journal_can_be_read() {
    let ids = [1, 2, 3, 4].map(|id| format!("telltale-1515151{id}-1515-4151-8151-151515151515"));
    let recent = StartupMode::Recent {
        max_events: 1,
        max_bytes: 1024 * 1024,
    };
    for (startup, history) in [(StartupMode::End, &ids[..0]), (recent, &ids[2..3])] {
        let directory = tempdir().expect("tempdir");
        let logs = directory.path().join("logs");
        let away = directory.path().join("away");
        let path = logs.join("events.jsonl");
        fs::create_dir(&logs).expect("directory");
        fs::write(logs.join("events-2026-01-01.jsonl"), line(&ids[0])).expect("rotated");
        fs::write(&path, line(&ids[1])).expect("journal");
        let mut feed = LocalEventFeed::from_path(&path, startup).expect("config");
        for _ in 0..2 {
            let found = discover_generations(&path, 8);
            // The files are gone between the search of a poll and its read.
            fs::rename(&logs, &away).expect("rename");
            let batch = feed.poll_discovery(found).expect("poll");
            fs::rename(&away, &logs).expect("rename");
            assert!(batch.records.is_empty() && !batch.caught_up);
            assert!(has_notice(&batch, FeedNoticeCode::JournalUnavailable));
            let code = FeedNoticeCode::StartupBoundaryUnavailable;
            assert!(has_notice(&batch, code), "{startup:?}");
        }
        append(&path, &line(&ids[2]));
        let batch = feed.poll().expect("poll");
        assert_eq!(event_ids(&batch), history, "{startup:?}");
        assert!(batch.caught_up, "{startup:?}");
        append(&path, &line(&ids[3]));
        assert_eq!(event_ids(&feed.poll().expect("poll")), ids[3..]);
    }
}
