use super::*;

#[test]
fn durable_mode_requires_canonical_jsonl_and_private_outbox() {
    let temp = tempdir().expect("tempdir");
    let log_path = temp.path().join("events.jsonl");
    let outbox_path = temp.path().join("private").join("outbox.sqlite");
    let path = write_outputs(
        temp.path(),
        "durable.yaml",
        &format!(
            "version: 1\ndelivery:\n  policy: durable\n  outbox_path: {}\nsinks:\n  - name: canonical\n    type: jsonl\n  - name: remote-a\n    type: splunk_hec\n    endpoint: https://collector.example.invalid/collector\n    token: {{ env: TELLTALE_TEST_DURABLE_TOKEN }}\n",
            outbox_path.display()
        ),
    );
    let loaded = load_outputs_config_with_delivery(&[path]).expect("load durable config");
    // SAFETY: test-only env mutation; key is unique to this test.
    unsafe { std::env::set_var("TELLTALE_TEST_DURABLE_TOKEN", "synthetic-token") };
    let mut sinks = build_sink_set(
        &loaded.sinks,
        true,
        &CliSinkOverrides {
            log_path: &log_path,
            rotation: RotationConfig::disabled(),
            splunk_hec_endpoint: None,
            splunk_hec_token: None,
        },
        &loaded.delivery,
        false,
    )
    .expect("durable config");
    unsafe { std::env::remove_var("TELLTALE_TEST_DURABLE_TOKEN") };
    assert!(
        !outbox_path.parent().expect("outbox parent").exists(),
        "construction created outbox storage"
    );

    sinks
        .activate_persistent_replay()
        .expect("activate durable replay");
    assert!(sinks.has_persistent_replay());
    assert!(sinks.durable_sink_ids.contains(&"remote-a".to_string()));
    assert!(outbox_path.is_file());
    assert_eq!(
        sinks.delivery_posture(),
        crate::sink::DeliveryPosture::DurableFirstWrite
    );
}

#[test]
fn durable_mode_without_jsonl_is_rejected_without_forcing_a_local_sink() {
    let temp = tempdir().expect("tempdir");
    let outbox_path = temp.path().join("private").join("outbox.sqlite");
    let path = write_outputs(
        temp.path(),
        "durable-remote-only.yaml",
        &format!(
            "version: 1\ndelivery:\n  policy: durable\n  outbox_path: {}\nsinks:\n  - name: remote-a\n    type: splunk_hec\n    endpoint: https://collector.example.invalid/collector\n    token: synthetic-token\n",
            outbox_path.display()
        ),
    );
    let loaded = load_outputs_config_with_delivery(&[path]).expect("load durable config");
    let result = build_sink_set(
        &loaded.sinks,
        true,
        &CliSinkOverrides {
            log_path: temp.path().join("events.jsonl").as_path(),
            rotation: RotationConfig::disabled(),
            splunk_hec_endpoint: None,
            splunk_hec_token: None,
        },
        &loaded.delivery,
        false,
    );
    let error = match result {
        Err(error) => error,
        Ok(_) => panic!("durable remote-only config must fail"),
    };
    assert!(error.to_string().contains("requires canonical JSONL"));
}

#[test]
fn durable_mode_retains_existing_tls_validation() {
    let temp = tempdir().expect("tempdir");
    let outbox_path = temp.path().join("private").join("outbox.sqlite");
    let path = write_outputs(
        temp.path(),
        "durable-invalid-tls.yaml",
        &format!(
            "version: 1\ndelivery:\n  policy: durable\n  outbox_path: {}\nsinks:\n  - name: canonical\n    type: jsonl\n  - name: remote-a\n    type: splunk_hec\n    endpoint: https://collector.example.invalid/collector\n    token: synthetic-token\n    tls:\n      ca_file: {}/missing-ca.pem\n",
            outbox_path.display(),
            temp.path().display()
        ),
    );
    let loaded = load_outputs_config_with_delivery(&[path]).expect("load durable config");
    let log_path = temp.path().join("events.jsonl");
    let result = build_sink_set(
        &loaded.sinks,
        true,
        &CliSinkOverrides {
            log_path: &log_path,
            rotation: RotationConfig::disabled(),
            splunk_hec_endpoint: None,
            splunk_hec_token: None,
        },
        &loaded.delivery,
        false,
    );
    let error = match result {
        Err(error) => error,
        Ok(_) => panic!("missing TLS CA must fail in durable mode"),
    };
    assert!(error.to_string().contains("ca_file"));
}

#[test]
fn durable_capacity_defaults_and_yaml_overrides_are_loaded() {
    let temp = tempdir().expect("tempdir");
    let default_path = write_outputs(
        temp.path(),
        "default.yaml",
        &format!(
            "version: 1\ndelivery:\n  policy: durable\n  outbox_path: {}/outbox.sqlite\nsinks: []\n",
            temp.path().display()
        ),
    );
    let defaults = load_outputs_config_with_delivery(&[default_path])
        .expect("default durable config")
        .delivery;
    assert_eq!(defaults.policy, ConfigDeliveryPolicy::Durable);
    assert_eq!(
        defaults.capacity_limits,
        CapacityLimits {
            max_pending_events: DEFAULT_MAX_PENDING_EVENTS,
            max_pending_bytes: DEFAULT_MAX_PENDING_BYTES,
        }
    );

    let override_path = write_outputs(
        temp.path(),
        "override.yaml",
        &format!(
            "version: 1\ndelivery:\n  policy: durable\n  outbox_path: {}/outbox.sqlite\n  max_pending_events: 7\n  max_pending_bytes: 4096\nsinks: []\n",
            temp.path().display()
        ),
    );
    let overrides = load_outputs_config_with_delivery(&[override_path])
        .expect("overridden durable config")
        .delivery;
    assert_eq!(
        overrides.capacity_limits,
        CapacityLimits {
            max_pending_events: 7,
            max_pending_bytes: 4096,
        }
    );
}

#[test]
fn zero_capacity_and_best_effort_capacity_fields_are_rejected() {
    let temp = tempdir().expect("tempdir");
    for field in ["max_pending_events", "max_pending_bytes"] {
        let path = write_outputs(
            temp.path(),
            &format!("zero-{field}.yaml"),
            &format!(
                "version: 1\ndelivery:\n  policy: durable\n  outbox_path: {}/outbox.sqlite\n  {field}: 0\nsinks: []\n",
                temp.path().display()
            ),
        );
        let error = match load_outputs_config_with_delivery(&[path]) {
            Ok(_) => panic!("zero durable capacity must be rejected"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("must be greater than zero"));
    }

    let path = write_outputs(
        temp.path(),
        "best-effort-capacity.yaml",
        "version: 1\ndelivery:\n  policy: best_effort\n  max_pending_events: 1\nsinks: []\n",
    );
    let error = match load_outputs_config_with_delivery(&[path]) {
        Ok(_) => panic!("best-effort capacity fields must be rejected"),
        Err(error) => error,
    };
    assert!(
        error
            .to_string()
            .contains("best-effort delivery cannot configure durable capacity limits")
    );
}

/// The `retry` setting that the telemetry guide recommends for long outages: how
/// often and for how long a receiver is tried that never answers.
#[test]
fn the_recommended_durable_retry_lasts_about_69_hours() {
    use crate::sink::outbox::{DeliveryClock, DeliveryState, Outbox};
    struct Clock(i64);
    impl DeliveryClock for Clock {
        fn now_millis(&self) -> i64 {
            self.0
        }
    }
    let temp = tempdir().expect("tempdir");
    let outbox_path = temp.path().join("private").join("outbox.sqlite");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    // Hangs up on whoever connects.
    std::thread::spawn(move || listener.incoming().for_each(drop));
    let path = write_outputs(
        temp.path(),
        "durable-retry.yaml",
        &format!(
            "version: 1\ndelivery:\n  policy: durable\n  outbox_path: {}\nsinks:\n  - name: canonical\n    type: jsonl\n  - name: remote\n    type: elastic_bulk\n    endpoint: http://{address}\n    retry:\n      max_attempts: 17\n      base_delay_ms: 5000\n",
            outbox_path.display()
        ),
    );
    let loaded = load_outputs_config_with_delivery(&[path]).expect("load durable config");
    let sinks = build_sink_set(
        &loaded.sinks,
        true,
        &CliSinkOverrides {
            log_path: &temp.path().join("events.jsonl"),
            rotation: RotationConfig::disabled(),
            splunk_hec_endpoint: None,
            splunk_hec_token: None,
        },
        &loaded.delivery,
        false,
    )
    .expect("durable config");
    let event = crate::sink::test_support::make_health_event();
    let mut outbox = Outbox::open(&outbox_path).unwrap();
    outbox.insert_event(&event, &["remote"]).unwrap();
    let mut now = 0;
    let mut waits = Vec::new();
    let last = loop {
        let failures = sinks.dispatch_durable_with_clock(&Clock(now)).unwrap();
        assert_eq!(failures.len(), 1);
        let row = outbox.get_delivery(&event.event_id, "remote").unwrap();
        let row = row.unwrap();
        let Some(next) = row.next_attempt_at else {
            break row;
        };
        waits.push((next - now) / 1000);
        now = next;
    };
    assert_eq!((last.state, last.attempts), (DeliveryState::Dead, 17));
    // Doubled each time, but never over a day.
    assert_eq!(waits[..3], [5, 10, 20]);
    assert_eq!(waits[13..], [40_960, 81_920, 86_400]);
    assert_eq!(now / 1000, 250_235);
    assert_eq!(now / 3_600_000, 69);
}

/// The loader itself is bounded, so what is checked is what is parsed.
#[test]
fn outputs_past_the_limits_are_refused_by_the_loader() {
    let temp = tempdir().expect("tempdir");
    for (text, error) in [
        (
            format!("version: 1\nsinks: []\n#{}", " ".repeat(1024 * 1024)),
            "larger than",
        ),
        (
            format!("\u{feff}{}", "[".repeat(20_000)),
            "nested more than",
        ),
    ] {
        let path = write_outputs(temp.path(), "outputs.yaml", &text);
        let Err(refused) = load_outputs_config_with_delivery(&[path]) else {
            panic!("{error}");
        };
        assert!(refused.to_string().contains(error), "{refused}");
    }
}
