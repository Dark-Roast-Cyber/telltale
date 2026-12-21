//! Retired harness formats a scan recognized but did not read.
//!
//! The owning adapter recognizes each format from metadata alone
//! (`telltale_sources::retired`). A scan reports what it found on every run,
//! as summary entries, a `coverage_limitation` warning and one operator line
//! per format, and raises one `operational_alert` per presence episode,
//! keyed by (client, format). None of this is a source failure: it never
//! changes the exit status, cursors or baselines.
//!
//! The episode latch is the outage latch's pattern: it is kept among the
//! scanner state's fingerprints (no state schema change) and saved with the
//! state after the scan's required output. It clears only when a scan that
//! looked at every source of the format's client finds none, so a targeted,
//! client-filtered, truncated, deferred or failed scan never restarts an
//! episode. While a format is present, every health event a scan writes is
//! followed by its alert again, so `telltale status` stays truthful at the
//! health cadence without an alert on every scan.
//!
//! A store altered to look retired would hide its current sessions; that is
//! why the report is never silent while the artifact exists, and why a store
//! already read in the current format is failed instead (`canonical`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use time::OffsetDateTime;

use crate::event::{Event, OperationalAlertInput, operational_alert_event};
use crate::state::ScanState;
use telltale_schema::clients::ClientId;
use telltale_schema::event::path_hash;
use telltale_sources::retired::{
    RETIRED_SOURCE_FORMATS, RetiredSourceFormat, retired_source_format,
};

/// Artifacts listed in one summary; `count` is always complete.
const MAX_REPORTED_ARTIFACTS: usize = 100;

struct Artifact {
    format: &'static RetiredSourceFormat,
    source_path_hash: String,
    last_modified_at: Option<String>,
}

/// One format's artifacts in this scan.
struct Group {
    format: &'static RetiredSourceFormat,
    count: usize,
    newest: Option<String>,
    /// The search stopped at its bound: `count` and `newest` cover only the
    /// artifacts examined.
    truncated: bool,
}

type GroupKey = (&'static str, &'static str);

#[derive(Default)]
pub(super) struct UnsupportedFormats {
    artifacts: Vec<Artifact>,
    /// Formats whose artifact search stopped at its bound.
    truncated: BTreeSet<&'static str>,
    /// Formats [`Self::alerts`] alerted for in this scan.
    alerted: BTreeSet<GroupKey>,
}

impl UnsupportedFormats {
    /// Records one artifact of the retired format `code` at `path`. Only file
    /// metadata is read. False for a code no adapter declares.
    pub(super) fn record(&mut self, code: &str, path: &Path) -> bool {
        let Some(format) = retired_source_format(code) else {
            return false;
        };
        self.artifacts.push(Artifact {
            format,
            source_path_hash: path_hash(path),
            last_modified_at: last_modified_at(path),
        });
        true
    }

    /// Marks that the search for `code` stopped at its bound.
    pub(super) fn mark_truncated(&mut self, code: &'static str) {
        self.truncated.insert(code);
    }

    pub(super) fn count(&self) -> usize {
        self.artifacts.len()
    }

    /// Summary entry: the count, whether a search stopped at its bound (the
    /// count is then a lower bound), and up to a fixed number of artifacts,
    /// each by client, format, path hash and last-modified time. The list
    /// holds at least one artifact of every format found.
    pub(super) fn json(&self) -> serde_json::Value {
        let mut listed = BTreeSet::new();
        let mut formats = BTreeSet::new();
        for (index, artifact) in self.artifacts.iter().enumerate() {
            if formats.insert(artifact.format.code) && listed.len() < MAX_REPORTED_ARTIFACTS {
                listed.insert(index);
            }
        }
        for index in 0..self.artifacts.len() {
            if listed.len() == MAX_REPORTED_ARTIFACTS {
                break;
            }
            listed.insert(index);
        }
        let details: Vec<_> = listed
            .into_iter()
            .map(|index| &self.artifacts[index])
            .map(|artifact| {
                serde_json::json!({
                    "client": artifact.format.client.as_str(),
                    "format": artifact.format.code,
                    "source_path_hash": artifact.source_path_hash,
                    "last_modified_at": artifact.last_modified_at,
                })
            })
            .collect();
        serde_json::json!({
            "count": self.artifacts.len(),
            "truncated": !self.truncated.is_empty(),
            "details": details,
        })
    }

    fn groups(&self) -> BTreeMap<GroupKey, Group> {
        let mut groups = BTreeMap::<_, Group>::new();
        for artifact in &self.artifacts {
            let group = groups
                .entry((artifact.format.client.as_str(), artifact.format.code))
                .or_insert(Group {
                    format: artifact.format,
                    count: 0,
                    newest: None,
                    truncated: self.truncated.contains(artifact.format.code),
                });
            group.count += 1;
            // RFC 3339 UTC text with a fixed precision orders as time does.
            if artifact.last_modified_at > group.newest {
                group.newest.clone_from(&artifact.last_modified_at);
            }
        }
        groups
    }

    /// One plain line per format. File modification time does not prove that
    /// the harness was used, so it is reported only as "last modified".
    pub(super) fn operator_lines(&self) -> Vec<String> {
        self.groups()
            .into_values()
            .map(|group| {
                let display = display_name(group.format.client);
                let modified = group.newest.as_deref().unwrap_or("unknown");
                if group.truncated {
                    format!(
                        "{display}: {}; at least {} artifacts; newest examined last modified {modified}.",
                        group.format.summary, group.count
                    )
                } else if group.count == 1 {
                    format!(
                        "{display}: {}; last modified {modified}.",
                        group.format.summary
                    )
                } else {
                    format!(
                        "{display}: {}; {} artifacts; newest last modified {modified}.",
                        group.format.summary, group.count
                    )
                }
            })
            .collect()
    }

    /// One alert per (client, format) episode. A format found opens its
    /// episode, alerting when it is new (or always under `repeat`, as
    /// backfill does for outages); a format not found closes its episode only
    /// when `looked_at` says this scan saw every source of its client.
    pub(super) fn alerts(
        &mut self,
        state: &mut ScanState,
        looked_at: impl Fn(ClientId) -> bool,
        repeat: bool,
    ) -> Vec<Event> {
        let groups = self.groups();
        let mut alerts = Vec::new();
        for format in RETIRED_SOURCE_FORMATS {
            let client = format.client.as_str();
            match groups.get(&(client, format.code)) {
                Some(group) => {
                    if state.enter_unsupported_format(client, format.code) || repeat {
                        alerts.push(alert(group));
                        self.alerted.insert((client, format.code));
                    }
                }
                None if looked_at(format.client) => {
                    state.clear_unsupported_format(client, format.code);
                }
                None => {}
            }
        }
        alerts
    }

    /// The alert of every format present that [`Self::alerts`] did not alert
    /// for, for a scan that writes a health event: `telltale status` reads
    /// alerts after the latest health event, so a latched episode is repeated
    /// there. These follow the health decision and never cause one.
    pub(super) fn repeat_alerts(&self) -> Vec<Event> {
        self.groups()
            .into_iter()
            .filter(|(key, _)| !self.alerted.contains(key))
            .map(|(_, group)| alert(&group))
            .collect()
    }
}

/// Operator line for a store that matched a retired format although scanner
/// state shows it was read in the current format before.
pub(super) fn retired_after_current_read_line(code: &str) -> Option<String> {
    let format = retired_source_format(code)?;
    Some(format!(
        "{}: a store read earlier in the current format now matches the retired format {code}; reported as a source failure.",
        display_name(format.client)
    ))
}

fn display_name(client: ClientId) -> &'static str {
    telltale_sources::clients::supported_clients()
        .iter()
        .find(|def| def.id == client)
        .map_or(client.as_str(), |def| def.display_name)
}

fn alert(group: &Group) -> Event {
    operational_alert_event(OperationalAlertInput {
        alert_type: "unsupported_harness_format".to_string(),
        threshold: "supported_format_required".to_string(),
        actual_value: format!(
            "client={}; format={}; artifact_count={}{}; newest_last_modified_at={}",
            group.format.client.as_str(),
            group.format.code,
            group.count,
            if group.truncated {
                "; truncated=true"
            } else {
                ""
            },
            group.newest.as_deref().unwrap_or("unknown"),
        ),
        scan_duration_ms: None,
        scanner_error_count: None,
    })
}

/// File modification time as RFC 3339 UTC to the second, or `None` when the
/// platform or filesystem does not report one representable after 1970.
fn last_modified_at(path: &Path) -> Option<String> {
    let modified = std::fs::metadata(path).ok()?.modified().ok()?;
    let seconds = modified
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs();
    OffsetDateTime::from_unix_timestamp(i64::try_from(seconds).ok()?)
        .ok()?
        .format(&time::format_description::well_known::Rfc3339)
        .ok()
}
