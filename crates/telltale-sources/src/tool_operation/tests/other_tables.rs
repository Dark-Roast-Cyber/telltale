//! What a client's tool table may say of another client's calls.

use super::*;

const EVERY_BOUND: [ValueBounds; 9] = [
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

/// A name that a client's own table does not list reads as an unknown tool's,
/// whichever other table lists it. A supported client's row adds its keys; an
/// experimental one's, which is read only on opt-in, adds nothing.
#[test]
fn another_clients_table_takes_no_text_from_a_call() {
    let supported = crate::clients::supported_clients().iter();
    let supported: Vec<_> = supported
        .filter_map(|client| table(client.id))
        .flatten()
        .collect();
    let mut checked = 0;
    for (client, own) in tables() {
        let every = tables().into_iter().flat_map(|(_, table)| table);
        for name in every.map(ToolSpec::name).filter(|name| !mcp_shaped(name)) {
            let rows = supported.iter().filter(|spec| spec.is_named(name));
            let is_own = own.iter().any(|spec| spec.is_named(name));
            for bounds in EVERY_BOUND {
                let actual = argument_text(own, Some(name), bounds);
                let label = format!("{client:?} {name} {bounds:?}");
                if !is_own {
                    checked += 1;
                    let unknown = argument_text(own, Some("NoSuchTool"), bounds);
                    assert_eq!(actual.every_key(), unknown.every_key(), "{label}");
                    assert_eq!(actual.less_text(), unknown.less_text(), "{label}");
                    assert!(actual.whole() || !unknown.whole(), "{label}");
                    if rows.clone().next().is_none() {
                        assert_eq!(actual, unknown, "{label}");
                    }
                }
                for key in actual.keys() {
                    let names = |spec: &ToolSpec| {
                        let (keys, ..) = spec.text_declaration();
                        keys.contains(&key.as_str())
                    };
                    let mut own = own.iter().filter(|spec| spec.is_named(name));
                    assert!(
                        rows.clone().any(|spec| names(spec)) || own.any(names),
                        "{label}: {key}"
                    );
                }
            }
        }
    }
    assert!(checked > 0);
}
