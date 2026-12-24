//! Links each action on a tool request to the record of that call, with the
//! reader's own position, record text and key. Every other action keeps no
//! link. Only a record key that does not encode fails the scan, as a typed
//! projection failure; a call over the key budget is linked by ordinal.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;

use telltale_detect::v2::{ActionFinding, SessionRecordLink};
use telltale_schema::observation::{ObservationBody, ObservationStage};
use telltale_sources::acquisition::{AcquisitionBatch, TranscriptPositions};

use super::{record_parts, redacted_record};
use crate::PipelineError;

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
pub(crate) fn link_actions(
    batch: &AcquisitionBatch,
    findings: &mut [ActionFinding],
) -> Result<(), PipelineError> {
    let links = links(batch, findings, MAX_KEY_TEXT_BYTES)?;
    for (finding, link) in findings.iter_mut().zip(links) {
        if let Some(link) = link {
            finding.set_session_record_link(link);
        }
    }
    Ok(())
}

/// Each finding's link, in order; nothing for a source without a transcript.
fn links(
    batch: &AcquisitionBatch,
    findings: &[ActionFinding],
    mut text_left: usize,
) -> Result<Vec<Option<SessionRecordLink>>, PipelineError> {
    if batch.transcript_positions == TranscriptPositions::Unknown {
        return Ok(Vec::new());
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
    let mut links = BTreeMap::<usize, Option<SessionRecordLink>>::new();
    let mut linked = Vec::with_capacity(findings.len());
    for finding in findings {
        let Some(request) = anchors
            .get(finding.observation_id())
            .copied()
            .flatten()
            .and_then(|anchor| request(batch, anchor))
        else {
            linked.push(None);
            continue;
        };
        let link: Option<SessionRecordLink> = match links.entry(request) {
            Entry::Occupied(entry) => entry.get().clone(),
            Entry::Vacant(entry) => entry
                .insert(record_link(batch, request, &mut text_left)?)
                .clone(),
        };
        // Only after its key was paid for, so no other link changes.
        linked.push(link.filter(|_| {
            let observation = &batch.observations[request];
            batch.transcript_positions.reaches(observation)
        }));
    }
    Ok(linked)
}

/// The record of the tool request at `index`, as the reader returns it;
/// nothing for a request the reader has no record for.
fn record_link(
    batch: &AcquisitionBatch,
    index: usize,
    text_left: &mut usize,
) -> Result<Option<SessionRecordLink>, PipelineError> {
    let Some(ordinal) = batch.transcript_positions.get(index) else {
        return Ok(None);
    };
    let observation = &batch.observations[index];
    let Some(parts) = record_parts(observation, false)? else {
        return Ok(None);
    };
    // The reader can show more of this call than this scan read.
    let less = matches!(observation.body(), ObservationBody::Tool(tool)
        if tool.argument_text().less_text() && parts.incomplete);
    let record_key = match text_left.checked_sub(parts.text.len()).filter(|_| !less) {
        Some(rest) => {
            *text_left = rest;
            Some(redacted_record(observation, parts)?.1)
        }
        None => None,
    };
    Ok(Some(SessionRecordLink::new(ordinal, record_key)))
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
