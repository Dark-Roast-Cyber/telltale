use super::*;

#[cfg(test)]
#[test]
fn telemetry_rotation_settings_merge_by_field() {
    let mut settings = HooksSettings::default();
    assert_eq!(
        settings.config().telemetry_rotation,
        RotationConfig::default()
    );
    settings.apply_keys(
        &mut serde_yaml::from_str("telemetry: {max_size_bytes: 1024, keep: 3}").unwrap(),
        Path::new("synthetic-system.yaml"),
    );
    settings.apply_keys(
        &mut serde_yaml::from_str("telemetry: {max_size_bytes: 0}").unwrap(),
        Path::new("synthetic-managed.yaml"),
    );
    assert_eq!(
        settings.config().telemetry_rotation,
        RotationConfig {
            max_size_bytes: 0,
            keep: 3
        }
    );
    assert!(serde_yaml::from_str::<HooksSection>("telemetry: {keep: -1}").is_err());
    assert!(serde_yaml::from_str::<HooksSection>("telemetry: {unknown: true}").is_err());
}

#[test]
fn window_lists_replace_whole_and_an_empty_list_turns_them_off() {
    let defaults = Thresholds::default();
    let mut settings = HooksSettings::default();
    assert_eq!(settings.config().thresholds, defaults);
    settings.apply_keys(
        &mut serde_yaml::from_str(
            "thresholds: {session_ask: 120, time_windows: [{seconds: 10, ask: 5, deny: 7}], command_windows: [{commands: 2, ask: 6, deny: 8}, {commands: 9, ask: 12, deny: 16}]}",
        )
        .unwrap(),
        Path::new("synthetic-system.yaml"),
    );
    settings.apply_keys(
        &mut serde_yaml::from_str("thresholds: {command_windows: [], session_deny: 240}").unwrap(),
        Path::new("synthetic-managed.yaml"),
    );
    let thresholds = settings.config().thresholds;
    assert_eq!(
        thresholds.time_windows,
        vec![TimeWindow {
            seconds: 10,
            ask: 5,
            deny: 7
        }],
        "a later file without the key keeps the earlier list"
    );
    assert_eq!(thresholds.command_windows, Vec::<CommandWindow>::new());
    assert_eq!(
        (thresholds.session_ask, thresholds.session_deny),
        (Some(120), Some(240))
    );
    assert_eq!(thresholds.action_ask, defaults.action_ask);
}

#[test]
fn window_entries_are_strict() {
    for refused in [
        "thresholds: {time_windows: [{seconds: 10, ask: 5}]}",
        "thresholds: {time_windows: [{seconds: 10, ask: 5, deny: 7, commands: 3}]}",
        "thresholds: {time_windows: [{seconds: -1, ask: 5, deny: 7}]}",
        "thresholds: {command_windows: [{seconds: 10, ask: 5, deny: 7}]}",
        "thresholds: {command_windows: {commands: 2, ask: 6, deny: 8}}",
        "thresholds: {command_windows: [{commands: 2, ask: many, deny: 8}]}",
    ] {
        assert!(
            serde_yaml::from_str::<HooksSection>(refused).is_err(),
            "{refused}"
        );
    }
}
