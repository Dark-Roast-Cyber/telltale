use super::{ClientId, NativeSource};

#[test]
fn every_client_name_round_trips() {
    for client in ClientId::ALL {
        assert_eq!(ClientId::from_name(client.as_str()), Some(*client));
    }
    for name in ["", "Claude", "claude-code", "gemini", " codex"] {
        assert_eq!(ClientId::from_name(name), None, "{name:?}");
    }
}

/// The rule covers every client, with no table to keep in step: the hook
/// journal of a client is `<name>.hooks`, owned by that client alone.
#[test]
fn every_client_has_its_own_hook_journal_source_id() {
    for client in ClientId::ALL {
        let id = client.hook_journal_source_id();
        assert_eq!(id, format!("{}.hooks", client.as_str()));
        for other in ClientId::ALL {
            assert_eq!(other.owns_hook_journal(id), other == client, "{id}");
        }
    }
    assert!(!ClientId::Claude.owns_hook_journal("claude.hooks.x"));
    assert!(!ClientId::Claude.owns_hook_journal("Claude.hooks"));
}

/// Each native pair is distinct, found only by itself and never a hook
/// journal. Exact matching is pinned at the detector entrypoint.
#[test]
fn native_sources_are_distinct_exact_pairs() {
    assert_eq!(NativeSource::ALL.len(), 10);
    for (index, source) in NativeSource::ALL.iter().enumerate() {
        let pair = (source.client(), source.source_id());
        assert_eq!(NativeSource::lookup(pair.0, pair.1), Some(*source));
        assert!(!pair.0.owns_hook_journal(pair.1), "{pair:?}");
        assert!(
            NativeSource::ALL[index + 1..]
                .iter()
                .all(|other| (other.client(), other.source_id()) != pair),
            "{pair:?}"
        );
    }
    assert_eq!(
        NativeSource::lookup(ClientId::Claude, "codex.sessions"),
        None
    );
    // The retired process log keeps its constant but is no native source.
    let retired = NativeSource::COPILOT_PROCESS_LOG;
    assert!(!NativeSource::ALL.contains(&retired));
    assert_eq!(
        NativeSource::lookup(retired.client(), retired.source_id()),
        None
    );
    assert_eq!(
        NativeSource::lookup(ClientId::Claude, "Claude.projects"),
        None
    );
}
