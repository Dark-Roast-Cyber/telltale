//! What an experimental client's tool table may say of another client's calls.

use super::*;

/// An experimental client is read only on opt-in, so what its table lists says
/// nothing of a call of another client, opted in or not.
#[test]
fn an_experimental_table_changes_no_other_clients_text() {
    let supported = || {
        let clients = crate::clients::supported_clients().iter();
        clients.map(|client| client.id)
    };
    let every_bound = [
        ValueBounds::Replace,
        ValueBounds::OmitText,
        ValueBounds::FitTo(1_000),
        ValueBounds::Fit,
        ValueBounds::Listed(None),
        ValueBounds::Listed(Some(1_000)),
        ValueBounds::Small,
        ValueBounds::Whole,
        ValueBounds::Strict,
    ];
    let mut unlisted = 0;
    for experimental in crate::clients::experimental_clients() {
        let rows = table(experimental.id).expect("every client has a table");
        for (client, own) in tables() {
            if client == experimental.id {
                continue;
            }
            for name in rows.iter().map(ToolSpec::name) {
                let listed = supported()
                    .filter_map(table)
                    .chain([own])
                    .flatten()
                    .any(|spec| spec.is_named(name));
                for bounds in every_bound {
                    let actual = argument_text(own, Some(name), bounds);
                    let without = argument_text_with(own, supported(), Some(name), bounds);
                    assert_eq!(actual, without, "{client:?} {name} {bounds:?}");
                    if !listed {
                        unlisted += 1;
                        let unknown = argument_text(own, Some("NoSuchTool"), bounds);
                        assert_eq!(actual, unknown, "{client:?} {name} {bounds:?}");
                    }
                }
            }
        }
    }
    assert!(unlisted > 0);
}
