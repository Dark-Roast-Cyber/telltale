use super::*;
use crate::acquisition::MAX_CONTRIBUTION_KEYS;

#[test]
fn tool_usage_is_bounded_checked_and_private() {
    let mut builder = AccountingBuilder::default();
    builder
        .record(Some("s"), &Ok(SessionMetadata::default()), &[], 0)
        .unwrap();
    builder
        .tool_usage(Some("s"), RecordKind::ToolCall, Some("private-tool"), None)
        .unwrap();
    builder
        .tool_usage(
            Some("s"),
            RecordKind::ToolCall,
            Some("private-tool"),
            Some("2026-09-20T02:00:00Z"),
        )
        .unwrap();
    builder
        .tool_usage(
            Some("s"),
            RecordKind::ToolCall,
            Some("private-tool"),
            Some("2026-09-20T01:00:00Z"),
        )
        .unwrap();
    let counts = &mut builder.sessions.get_mut("s").unwrap().counts;
    assert_eq!(counts.tool_usage["private-tool"].count, 3);
    assert_eq!(counts.tool_usage["private-tool"].first_order, 1);
    assert_eq!(
        counts.tool_usage["private-tool"]
            .first_timestamp
            .as_ref()
            .unwrap()
            .0,
        2
    );
    assert!(!format!("{counts:?}").contains("private-tool"));
    counts.tool_usage.get_mut("private-tool").unwrap().count = u64::MAX;
    assert_eq!(
        builder.tool_usage(Some("s"), RecordKind::ToolCall, Some("private-tool"), None),
        Err(AcquisitionError::AccountingOverflow)
    );
    // Past the bound a new name is left out and counted, and so is a name or
    // a time accounting cannot hold.
    builder.tool_usage.keys = MAX_CONTRIBUTION_KEYS;
    for name in ["new-private-tool", "bad\u{7}name"] {
        builder
            .tool_usage(Some("s"), RecordKind::ToolCall, Some(name), None)
            .unwrap();
    }
    assert_eq!(builder.tool_usage.skipped, 2);
    assert_eq!(builder.sessions["s"].counts.tool_usage.len(), 1);
    let (accounting, skipped) = builder.finish(AccountingCoverage::CompleteSource);
    assert_eq!(skipped, 2);
    assert_eq!(accounting.coverage, AccountingCoverage::PartialSource);
}

#[test]
fn contribution_capacity_is_source_wide_including_unscoped() {
    let mut builder = AccountingBuilder::default();
    for index in 0..MAX_CONTRIBUTION_KEYS {
        let session = format!("s-{}", index % 2);
        builder
            .record(Some(&session), &Ok(SessionMetadata::default()), &[], 0)
            .unwrap();
        builder
            .contribute(
                Some(&session),
                RecordKind::ToolCall,
                Some(&format!("synthetic-{index}")),
                None,
                [],
            )
            .unwrap();
    }
    builder
        .record(None, &Ok(SessionMetadata::default()), &[], 0)
        .unwrap();
    builder
        .contribute(None, RecordKind::ToolCall, Some("synthetic"), None, [])
        .unwrap();
    assert_eq!(builder.contributions.keys, MAX_CONTRIBUTION_KEYS);
    assert_eq!(builder.contributions.skipped, 1);
    assert!(builder.unscoped.contributions.tool_calls.is_empty());
}

#[test]
fn overflow_and_capacity_fail_without_private_diagnostics() {
    let mut counts = NativeCounts {
        native_units: u64::MAX,
        ..Default::default()
    };
    assert_eq!(
        counts.add_unit(&[], 0),
        Err(AcquisitionError::AccountingOverflow)
    );
    let mut counts = RecordCounts {
        tool_call: u64::MAX,
        ..Default::default()
    };
    assert_eq!(
        counts.increment(RecordKind::ToolCall),
        Err(AcquisitionError::AccountingOverflow)
    );
    let mut builder = AccountingBuilder::default();
    for index in 0..MAX_ATTESTED_SESSIONS {
        builder
            .record(
                Some(&format!("synthetic-{index}")),
                &Ok(SessionMetadata::default()),
                &[],
                0,
            )
            .unwrap();
    }
    // One more session is counted outside session scope, and costs the source
    // its baseline, not its records.
    let past = Some("private-marker");
    let call = RecordKind::ToolCall;
    assert_eq!(
        builder.tool_usage(past, call, Some("tool"), None),
        Err(AcquisitionError::InvalidAttestation)
    );
    builder
        .record(past, &Ok(SessionMetadata::default()), &[call], 1)
        .unwrap();
    builder.tool_usage(past, call, Some("tool"), None).unwrap();
    builder
        .contribute(past, call, Some("tool"), None, [])
        .unwrap();
    let (accounting, skipped) = builder.finish(AccountingCoverage::CompleteSource);
    // Its facts are no skipped ones: those are of a call that is in scope.
    assert_eq!(skipped, 0);
    assert_eq!(accounting.coverage, AccountingCoverage::PartialSource);
    assert_eq!(accounting.sessions.len(), MAX_ATTESTED_SESSIONS);
    assert_eq!(accounting.unscoped.record_counts.tool_call, 1);
}
