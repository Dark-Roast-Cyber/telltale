//! One field with a value its harness never writes costs at most its own record.
//!
//! Every id, name, session and model field of every record of the format cases
//! is replaced by values of each wrong kind, one at a time. The source must
//! still be read, and every other record must give the same observations, in the
//! same session, as before.

use super::*;
use telltale_schema::clients::ClientId;

/// The keys whose value names something: a call, a tool, a session, a record,
/// an agent, a model or a provider.
const FIELDS: &[&str] = &[
    "agent",
    "agentId",
    "callID",
    "call_id",
    "id",
    "messageId",
    "model",
    "modelID",
    "modelId",
    "name",
    "parentId",
    "parentUuid",
    "provider",
    "providerID",
    "requestId",
    "sessionId",
    "session_id",
    "step_index",
    "tool",
    "toolCallId",
    "toolName",
    "tool_call_id",
    "tool_name",
    "tool_use_id",
    "turn_id",
    "uuid",
];

fn wrong_values() -> Vec<Value> {
    vec![
        Value::Null,
        json!(""),
        json!("  "),
        json!(5),
        json!({"a": 1}),
        json!(["a"]),
        json!("x".repeat(5_000)),
        json!("a/b"),
        json!("a\\b"),
        json!("../x"),
        json!("a\nb"),
        json!("a\u{1}b"),
    ]
}

/// The JSON pointers of every field of `value` whose key is one of [`FIELDS`].
fn field_pointers(value: &Value, at: &str, found: &mut Vec<String>) {
    match value {
        Value::Object(object) => {
            for (key, value) in object {
                let pointer = format!("{at}/{}", key.replace('~', "~0").replace('/', "~1"));
                if FIELDS.contains(&key.as_str()) {
                    found.push(pointer.clone());
                }
                field_pointers(value, &pointer, found);
            }
        }
        Value::Array(items) => {
            for (index, value) in items.iter().enumerate() {
                field_pointers(value, &format!("{at}/{index}"), found);
            }
        }
        _ => {}
    }
}

/// A case's records: JSONL lines, or the JSON cells of a store's rows.
enum Records {
    Lines(Vec<Value>),
    Cells(Sqlite, Vec<(String, usize, String, Value)>),
}

impl Records {
    fn of(input: Input) -> Option<Self> {
        if let Some(lines) = input.jsonl {
            return Some(Self::Lines(lines));
        }
        let store = input.sqlite?;
        let mut cells = Vec::new();
        for (table, rows) in &store.rows {
            for (row, columns) in rows.iter().enumerate() {
                for (column, cell) in columns {
                    if let Some(value) = cell
                        .as_str()
                        .and_then(|text| serde_json::from_str::<Value>(text).ok())
                        .filter(Value::is_object)
                    {
                        cells.push((table.clone(), row, column.clone(), value));
                    }
                }
            }
        }
        Some(Self::Cells(store, cells))
    }

    fn values(&self) -> Vec<Value> {
        match self {
            Self::Lines(lines) => lines.clone(),
            Self::Cells(_, cells) => cells.iter().map(|(_, _, _, value)| value.clone()).collect(),
        }
    }

    /// Writes the case with record `index` replaced by `value`.
    fn write(&self, name: &str, path: &Path, index: usize, value: &Value) {
        match self {
            Self::Lines(lines) => {
                let text = lines
                    .iter()
                    .enumerate()
                    .map(|(at, line)| format!("{}\n", if at == index { value } else { line }))
                    .collect::<String>();
                fs::write(path, text).expect("write JSONL");
            }
            Self::Cells(store, cells) => {
                let (table, row, column, _) = &cells[index];
                let mut rows = store.rows.clone();
                rows.get_mut(table).expect("table")[*row]
                    .insert(column.clone(), Value::String(value.to_string()));
                let changed = Sqlite {
                    schema: store.schema.clone(),
                    rows,
                };
                if path.exists() {
                    fs::remove_file(path).expect("remove the previous store");
                }
                write_sqlite(name, &changed, path);
            }
        }
    }
}

/// What each record of a source gives, by its position: the session of its
/// observations, and their content.
type Given = BTreeMap<u64, Vec<(Option<String>, String)>>;

fn given(source: &Source) -> Result<Given, String> {
    let batch = acquire_source(
        source,
        AcquisitionOptions::new(ObservedAt::new(OBSERVED_AT).expect("observed time")),
    )
    .map_err(|error| error.code().to_owned())?;
    let mut given = Given::new();
    for observation in &batch.observations {
        let session = observation.session_id().map(|id| id.value().to_owned());
        given
            .entry(observation.source().source_sequence().unwrap_or(u64::MAX))
            .or_default()
            .push((session, format!("{:?}", observation.body())));
    }
    Ok(given)
}

/// The one session of everything given, when it is one.
fn only_session(given: &Given) -> Option<&str> {
    let sessions = given
        .values()
        .flatten()
        .map(|(session, _)| session.as_deref())
        .collect::<BTreeSet<_>>();
    match sessions.into_iter().collect::<Vec<_>>()[..] {
        [session] => session,
        _ => None,
    }
}

/// What is wrong with a source after one field of record `index` changed, if
/// anything.
fn damage(
    records: &[Value],
    owner: bool,
    index: u64,
    expected: &Given,
    found: Result<Given, String>,
) -> Option<String> {
    let found = match found {
        Ok(found) => found,
        // The first record of a file that names its session says how to read all
        // others.
        Err(_) if owner => return None,
        // Of a source of which nothing is left to read, the format is unknown.
        Err(_) if expected.keys().all(|at| *at == index) => return None,
        Err(code) => return Some(format!("fails as {code}")),
    };
    let same = |at: &&u64| {
        let (Some(expected), Some(found)) = (expected.get(at), found.get(at)) else {
            return false;
        };
        expected.len() == found.len()
            && expected
                .iter()
                .zip(found)
                .all(|(expected, found)| expected.1 == found.1 && (owner || expected.0 == found.0))
    };
    let changed = expected
        .keys()
        .chain(found.keys())
        .filter(|at| !same(at))
        .collect::<BTreeSet<_>>();
    // A completed web search is read from the call it completes, when that call
    // names the tool.
    let record = &records[index as usize];
    let web_search = record.pointer("/payload/name") == Some(&json!("run"));
    // So is the tool of a Copilot result, which names none, from its own call, if
    // the start of that call agrees.
    let is_result = |at: &u64| {
        let requests = record
            .pointer("/data/toolRequests")
            .and_then(Value::as_array);
        let id = records[*at as usize].pointer("/data/toolCallId");
        records[*at as usize]["type"] == "tool.execution_complete"
            && (record.pointer("/data/toolCallId") == id
                || requests.is_some_and(|all| all.iter().any(|call| call.get("toolCallId") == id)))
    };
    // An Antigravity result has no ID at all: it is known by its place in the
    // unbroken run of results that follows the step with the calls.
    let is_in_run = |at: &u64| {
        let is_run_step = |record: &Value| record["type"] == "GENERIC";
        (record.get("tool_calls").is_some() || is_run_step(record))
            && *at > index
            && records[index as usize + 1..=*at as usize]
                .iter()
                .all(is_run_step)
    };
    let others = changed
        .iter()
        .filter(|at| ***at != index && !is_result(at) && !is_in_run(at));
    if others.count() > usize::from(web_search) {
        return Some(format!("changes records {changed:?}"));
    }
    // It names the session of all others too: they stay one session.
    (owner && only_session(&found).is_none()).then(|| "splits the session".to_owned())
}

#[test]
fn a_wrong_value_in_a_naming_field_costs_at_most_its_own_record() {
    let directory = tempfile::tempdir().expect("temporary directory");
    let mut failures = Vec::new();
    let mut changed_fields = 0;
    for (name, case) in load_cases() {
        let Some(acquire) = case
            .acquire
            .filter(|_| runs_on_every_platform(&case.platforms))
        else {
            continue;
        };
        let (client, def) = source_def(&acquire.source_id);
        let path = input_path(directory.path(), &def, &name.replace('/', "-"));
        write_input(&name, &acquire.input, &path);
        let source = Source {
            client: client.id,
            kind: def.kind,
            source_id: def.id.to_owned(),
            path: path.clone(),
        };
        // A case that is not read as it is has nothing to keep.
        let Ok(expected) = given(&source) else {
            continue;
        };
        let Some(records) = Records::of(acquire.input) else {
            continue;
        };
        let all = records.values();
        for (index, record) in all.iter().enumerate() {
            let mut pointers = Vec::new();
            field_pointers(record, "", &mut pointers);
            for pointer in pointers {
                let owner = index == 0
                    && match client.id {
                        ClientId::Codex => true,
                        ClientId::Copilot => pointer == "/data/sessionId",
                        _ => false,
                    };
                for value in wrong_values() {
                    let mut changed = record.clone();
                    *changed.pointer_mut(&pointer).expect("field") = value.clone();
                    records.write(&name, &path, index, &changed);
                    changed_fields += 1;
                    let sequence = u64::try_from(index).expect("record position");
                    if let Some(damage) = damage(&all, owner, sequence, &expected, given(&source)) {
                        failures.push(format!(
                            "{name} record {index} {pointer} = {value:.20}: {damage}"
                        ));
                    }
                }
            }
        }
    }
    assert!(changed_fields > 1_000, "only {changed_fields} changes");
    assert!(
        failures.is_empty(),
        "{} of {changed_fields}:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

fn runs_on_every_platform(platforms: &Option<Vec<String>>) -> bool {
    platforms.is_none()
}
