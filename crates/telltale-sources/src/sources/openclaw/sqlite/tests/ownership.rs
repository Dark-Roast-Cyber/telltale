//! A session whose own entry names another session.

use serde_json::json;

use super::super::fixture;
use super::{SESSION, entry, header, options, rows};
use crate::acquisition::{AccountingCoverage, AcquisitionBatch, AcquisitionError, acquire_source};

#[test]
fn a_header_naming_another_session_is_conflicting_ownership() {
    let (_directory, source) = fixture(&rows(
        SESSION,
        vec![
            header("0b5d6c1e-0000-7000-8000-00000000ffff"),
            entry("e1", json!({"role":"user","content":"x","timestamp":1})),
        ],
    ));
    assert_eq!(
        acquire_source(&source, options()).map(|_| ()),
        Err(AcquisitionError::ConflictingSessionOwnership)
    );
}

/// Its rows are listed and evaluated under neither session, also when the store
/// holds the other one, and every other session is read as without it.
#[test]
fn a_session_whose_header_names_another_costs_only_itself() {
    const OTHER: &str = "0b5d6c1e-0000-7000-8000-00000000ffff";
    let turn = |id: &str| entry(id, json!({"role":"user","content":id,"timestamp":1}));
    let healthy = rows(SESSION, vec![header(SESSION), turn("mine")]);
    let mut store = healthy.clone();
    store.extend(rows(OTHER, vec![header(SESSION), turn("whose")]));

    let (_directory, source) = fixture(&store);
    let batch = acquire_source(&source, options()).unwrap();
    let (_alone, alone) = fixture(&healthy);
    let alone = acquire_source(&alone, options()).unwrap();
    let ids = |batch: &AcquisitionBatch| {
        let observations = batch.observations.iter();
        observations
            .map(|observation| {
                let session = observation.session_id().map(|id| id.value().to_owned());
                let native_id = observation.source().native_id().map(str::to_owned);
                (session, native_id)
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(
        ids(&batch),
        [(Some(SESSION.to_owned()), Some("mine".to_owned()))]
    );
    assert_eq!(ids(&batch), ids(&alone));
    assert_eq!(
        batch.accounting.sessions.len(),
        alone.accounting.sessions.len()
    );
    assert_eq!(batch.accounting.coverage, AccountingCoverage::PartialSource);
    let units = batch.quarantined.iter();
    let units = units.map(|unit| (unit.code, unit.session_id.as_deref(), &*unit.native_id));
    assert_eq!(
        units.collect::<Vec<_>>(),
        [
            ("conflicting_session_ids", None, SESSION),
            ("conflicting_session_ids", None, "whose"),
        ]
    );
    assert!(
        batch
            .quarantined
            .iter()
            .all(|unit| unit.is_damage() && unit.is_unread())
    );
}
