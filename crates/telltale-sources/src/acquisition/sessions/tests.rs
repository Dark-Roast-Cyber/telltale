use super::super::ambiguous_sessions;
use super::*;

/// The IDs that cannot be told apart are those the whole list of IDs gives.
#[test]
fn ambiguous_sessions_are_found_from_hashes() {
    let (composed, decomposed) = ("caf\u{e9}", "cafe\u{301}");
    // Two spellings of one ID, neither of them as it is reported.
    let (first, second) = ("\u{1e63}\u{307}", "s\u{307}\u{323}");
    let kelvin = "\u{212a}";
    let every = [composed, decomposed, first, second, kelvin, "K", "s", ""];
    for chosen in 0..1_u32 << every.len() {
        let ids = every.iter().enumerate();
        let ids = ids.filter(|(at, _)| chosen & (1 << at) != 0);
        let ids = ids.map(|(_, id)| *id).collect::<Vec<_>>();
        let mut sessions = Sessions::default();
        // Each comes again after the others.
        ids.iter().chain(&ids).for_each(|id| sessions.add(Some(id)));
        sessions.add(None);
        let ambiguous = sessions.ambiguous();
        let expected = ambiguous_sessions(ids.iter().map(|id| Some(*id)));
        for id in every {
            assert_eq!(
                ambiguous.contains(id),
                expected.contains(id),
                "{ids:?} {id}"
            );
        }
        assert_eq!(ambiguous.is_empty(), expected.is_empty());
    }
}

/// The sessions a reader of the whole order would choose, for records that come
/// back to earlier sessions, have none, or are not evaluated.
#[test]
fn the_sessions_written_last_are_found_in_one_pass() {
    for spread in [900, 5_000, 9_000] {
        let mut order = SessionOrder::default();
        let mut last = BTreeMap::new();
        let mut number = 7_u64;
        for place in 0..12_000_u64 {
            number = number
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let session = (number >> 33) % spread;
            let kind = match number >> 40 & 7 {
                0 => RecordKind::Other,
                1 => RecordKind::ToolCall,
                _ => RecordKind::UserMessage,
            };
            let id = (!session.is_multiple_of(5)).then(|| format!("s{session}"));
            order.add(id.as_deref(), kind, place);
            if kind != RecordKind::Other {
                let key = id.unwrap_or_else(|| format!("none {place}"));
                last.insert(key, place);
            }
        }
        let latest = order.latest();
        let mut expected = last.into_iter().collect::<Vec<_>>();
        expected.sort_by_key(|(_, place)| std::cmp::Reverse(*place));
        assert_eq!(latest.leaves_out(), expected.len() > MAX_EVALUATED_SESSIONS);
        expected.truncate(MAX_EVALUATED_SESSIONS);
        let (without, ids): (Vec<_>, Vec<_>) = expected
            .into_iter()
            .partition(|(id, _)| id.starts_with("none"));
        assert_eq!(latest.ids, ids.into_iter().map(|(id, _)| id).collect());
        assert_eq!(latest.without_id, without.iter().map(|(_, at)| *at).min());
    }
}

/// An ID is the same session however it is spelled.
#[test]
fn a_session_is_named_by_the_id_it_is_reported_as() {
    let mut order = SessionOrder::default();
    order.add(Some("cafe\u{301}"), RecordKind::UserMessage, 0);
    order.add(Some("s"), RecordKind::SessionMeta, 1);
    order.add(Some("caf\u{e9}"), RecordKind::UserMessage, 2);
    let latest = order.latest();
    assert!(latest.names("caf\u{e9}") && latest.names("cafe\u{301}"));
    assert!(!latest.names("s") && !latest.leaves_out());
}
