//! Links each action on a tool request to the record of that call, with the
//! reader's own position, record text and key. Every other action keeps no
//! link, and nothing here can fail a scan.

use std::collections::BTreeMap;

use telltale_detect::v2::{ActionFinding, SessionRecordLink};
use telltale_schema::observation::{ObservationBody, ObservationStage};
use telltale_sources::acquisition::{AcquisitionBatch, TranscriptPositions};

use super::{record_parts, redacted_record};

/// Argument text one scan redacts for keys, at most, serving findings in order.
/// A call that does not fit what is left is linked by its ordinal alone, which
/// takes no redaction: a session cannot spend the bound to hide where a later
/// call is.
///
/// Text built to be slow takes over 20 microseconds a byte to redact, so this
/// keeps a scan from spending seconds here. It holds one call with the longest
/// arguments a source keeps. A call without arguments takes none of it: its key
/// costs a few microseconds, and the scan bounds how many findings there are.
const MAX_KEY_TEXT_BYTES: usize = 64 * 1024;

/// Sets the link of every finding of `batch` that has one.
pub(crate) fn link_actions(batch: &AcquisitionBatch, findings: &mut [ActionFinding]) {
    let links = links(batch, findings, MAX_KEY_TEXT_BYTES);
    for (finding, link) in findings.iter_mut().zip(links) {
        if let Some(link) = link {
            finding.set_session_record_link(link);
        }
    }
}

/// Each finding's link, in order; nothing for a source without a transcript.
fn links(
    batch: &AcquisitionBatch,
    findings: &[ActionFinding],
    mut text_left: usize,
) -> Vec<Option<SessionRecordLink>> {
    if batch.transcript_positions == TranscriptPositions::Unknown {
        return Vec::new();
    }
    let mut anchors: BTreeMap<&str, Option<usize>> = findings
        .iter()
        .map(|finding| (finding.observation_id(), None))
        .collect();
    for (index, observation) in batch.observations.iter().enumerate() {
        if let Some(anchor) = anchors.get_mut(observation.observation_id()) {
            *anchor = Some(index);
        }
    }
    // Several findings can name one call; its record is keyed once.
    let mut links = BTreeMap::new();
    findings
        .iter()
        .map(|finding| {
            let anchor = anchors.get(finding.observation_id()).copied().flatten()?;
            let request = request(batch, anchor)?;
            let link = links
                .entry(request)
                .or_insert_with_key(|request| record_link(batch, *request, &mut text_left))
                .clone();
            // Only after its key was paid for, so no other link changes.
            link.filter(|_| {
                let observation = &batch.observations[request];
                batch.transcript_positions.reaches(observation)
            })
        })
        .collect()
}

/// The record of the tool request at `index`, as the reader returns it;
/// nothing for a request the reader has no record for.
fn record_link(
    batch: &AcquisitionBatch,
    index: usize,
    text_left: &mut usize,
) -> Option<SessionRecordLink> {
    let ordinal = batch.transcript_positions.get(index)?;
    let observation = &batch.observations[index];
    let parts = record_parts(observation, false)?;
    let record_key = text_left.checked_sub(parts.text.len()).map(|rest| {
        *text_left = rest;
        redacted_record(observation, parts).1
    });
    Some(SessionRecordLink::new(ordinal, record_key))
}

/// The tool request the observation at `anchor` is, or is a later stage of. A
/// result stored on its own is neither: the call id it reports does not say
/// which request it answers.
fn request(batch: &AcquisitionBatch, anchor: usize) -> Option<usize> {
    let is_request = |index: usize| {
        let observation = &batch.observations[index];
        matches!(observation.body(), ObservationBody::Tool(_))
            && observation.stage() == ObservationStage::ToolRequested
    };
    if is_request(anchor) {
        return Some(anchor);
    }
    // Only a store read in windows keeps the stages of a call in one entry of
    // one row, which is mapped to neighboring observations.
    if !batch.progress.is_window() {
        return None;
    }
    // A request has a position only where its row is the one row of its session
    // with its sequence. Row ids do not tell rows apart: they are normalized.
    let entry = |index: usize| {
        let observation = &batch.observations[index];
        Some((
            observation.session_id()?.value(),
            observation.source().source_sequence()?,
            observation.identity_basis().child_ordinal(),
        ))
    };
    // A row without a position is in no proved order, and its coordinates can
    // equal another's once normalized.
    batch.transcript_positions.get(anchor)?;
    let own = entry(anchor)?;
    (0..anchor)
        .rev()
        .take_while(|&index| entry(index) == Some(own))
        .find(|&index| is_request(index))
}

#[cfg(test)]
mod tests;
