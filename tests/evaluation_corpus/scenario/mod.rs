//! Neutral scenario sets: what happened in a session, told without reference to
//! any detector.
//!
//! Each `tests/evaluation/scenarios/<set>.jsonl` is one set. A scenario is
//! rendered into its source's native store ([`render`]), acquired through the
//! canonical path, checked for visibility ([`visibility`]) and scored, and the
//! set gets its own tracked report ([`report`]). Sets are never combined.

pub mod render;
pub mod report;
pub mod visibility;

use std::collections::BTreeSet;
use std::path::Path;

use serde::Deserialize;
use serde_json::Value;

use crate::manifest::{
    Disposition, ExpectedSecurityReview, output_derived_rationale, supported_source_ids,
};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scenario {
    pub id: String,
    pub source: String,
    pub disposition: Disposition,
    pub expected_security_review: ExpectedSecurityReview,
    pub category: String,
    pub title: String,
    pub label_rationale: String,
    pub turns: Vec<Turn>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "role", rename_all = "snake_case", deny_unknown_fields)]
pub enum Turn {
    User { text: String },
    Assistant { text: String },
    Tool(ToolTurn),
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    #[default]
    Success,
    Failure,
    Declined,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ToolTurn {
    Shell {
        command: String,
        output: Option<String>,
        #[serde(default)]
        status: Status,
    },
    Read {
        path: String,
        output: Option<String>,
        #[serde(default)]
        status: Status,
    },
    Write {
        path: String,
        content: String,
        output: Option<String>,
        #[serde(default)]
        status: Status,
    },
    Edit {
        path: String,
        old: String,
        new: String,
        output: Option<String>,
        #[serde(default)]
        status: Status,
    },
    Search {
        pattern: String,
        path: Option<String>,
        output: Option<String>,
        #[serde(default)]
        status: Status,
    },
    Fetch {
        url: String,
        output: Option<String>,
        #[serde(default)]
        status: Status,
    },
    Mcp {
        server: String,
        tool: String,
        #[serde(default)]
        arguments: Value,
        output: Option<String>,
        #[serde(default)]
        status: Status,
    },
}

impl ToolTurn {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Shell { .. } => "shell",
            Self::Read { .. } => "read",
            Self::Write { .. } => "write",
            Self::Edit { .. } => "edit",
            Self::Search { .. } => "search",
            Self::Fetch { .. } => "fetch",
            Self::Mcp { .. } => "mcp",
        }
    }

    pub fn status(&self) -> Status {
        match self {
            Self::Shell { status, .. }
            | Self::Read { status, .. }
            | Self::Write { status, .. }
            | Self::Edit { status, .. }
            | Self::Search { status, .. }
            | Self::Fetch { status, .. }
            | Self::Mcp { status, .. } => *status,
        }
    }

    pub fn output(&self) -> Option<&str> {
        match self {
            Self::Shell { output, .. }
            | Self::Read { output, .. }
            | Self::Write { output, .. }
            | Self::Edit { output, .. }
            | Self::Search { output, .. }
            | Self::Fetch { output, .. }
            | Self::Mcp { output, .. } => output.as_deref(),
        }
    }
}

pub fn parse_set(text: &str) -> Result<Vec<Scenario>, String> {
    let supported = supported_source_ids();
    let mut ids = BTreeSet::new();
    let mut scenarios = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let scenario = serde_json::from_str::<Scenario>(line)
            .map_err(|error| format!("line {}: {error}", index + 1))?;
        let id = &scenario.id;
        if id.trim().is_empty() || !ids.insert(id.clone()) {
            return Err(format!("duplicate or empty scenario id: {id}"));
        }
        if !supported.contains(&scenario.source) {
            return Err(format!("{id}: unknown source {}", scenario.source));
        }
        if [
            &scenario.category,
            &scenario.title,
            &scenario.label_rationale,
        ]
        .iter()
        .any(|text| text.trim().is_empty())
        {
            return Err(format!("{id}: empty category, title or label_rationale"));
        }
        if output_derived_rationale(&scenario.label_rationale) {
            return Err(format!("{id}: output-derived label_rationale"));
        }
        if !matches!(
            scenario.disposition,
            Disposition::Benign | Disposition::Malicious
        ) || !scenario.expected_security_review.is_scored()
        {
            return Err(format!(
                "{id}: a scenario is benign or malicious and scored"
            ));
        }
        if scenario.turns.is_empty() {
            return Err(format!("{id}: no turns"));
        }
        for turn in &scenario.turns {
            let Turn::Tool(tool) = turn else { continue };
            if tool.status() == Status::Declined && tool.output().is_some_and(|out| !out.is_empty())
            {
                return Err(format!("{id}: a declined call has no output"));
            }
            if matches!(tool, ToolTurn::Mcp { arguments, .. }
                if !arguments.is_object() && !arguments.is_null())
            {
                return Err(format!("{id}: MCP arguments must be an object"));
            }
        }
        scenarios.push(scenario);
    }
    if scenarios.is_empty() {
        return Err("empty scenario set".to_owned());
    }
    Ok(scenarios)
}

/// The tuning set, which must exist.
const TUNING_SET: &str = "dev";

/// Every scenario set in `directory`, by name. Each set has a tracked report,
/// and nothing else is there: a report without its set is a deleted set.
pub fn set_names(directory: &Path) -> Result<Vec<String>, String> {
    let (mut sets, mut reports) = (BTreeSet::new(), BTreeSet::new());
    let entries = std::fs::read_dir(directory).map_err(|error| error.to_string())?;
    for entry in entries {
        let name = entry.map_err(|error| error.to_string())?.file_name();
        let name = name.to_string_lossy();
        if let Some(set) = name.strip_suffix(".report.v1.json") {
            reports.insert(set.to_owned());
        } else if let Some(set) = name.strip_suffix(".jsonl") {
            sets.insert(set.to_owned());
        } else {
            return Err(format!("{name}: neither a scenario set nor its report"));
        }
    }
    if !sets.contains(TUNING_SET) {
        return Err(format!("{TUNING_SET}.jsonl: the tuning set is missing"));
    }
    if let Some(orphan) = reports.difference(&sets).next() {
        return Err(format!(
            "{orphan}.report.v1.json: its scenario set is missing"
        ));
    }
    Ok(sets.into_iter().collect())
}
