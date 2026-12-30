//! Agents: which AI agents are on this computer, and does Telltale see them.

use std::collections::BTreeMap;
use std::path::PathBuf;

use rune::{El, Tx, col, row, text};
use rune_kit::{Button, ButtonVariant, Collapsible, IconButton, IconButtonVariant, Kit, glyphs};
use serde::Deserialize;
use telltale_schema::clients::ClientId;
use telltale_sources::clients::{ClientSourceDef, PathRoot, supported_clients};
use time::OffsetDateTime;

use super::{FEATURES, Feature, Group, Pages};
use crate::app::App;
use crate::cli::Output;
use crate::events::inert_line;
use crate::harness::{self, Install, Status};
use crate::jobs::Load;
use crate::ui::{self, icons};

mod transcript;

pub static FEATURE: Feature = Feature {
    id: "agents",
    title: "Agents",
    icon: &icons::AGENTS,
    group: Group::Monitor,
    requires: &[&["discover"]],
    init,
    open,
    view,
    actions: None,
    badge: None,
};

/// `telltale discover`: every tool it knows and what it found of each.
#[derive(Debug, Default, Deserialize)]
struct Inventory {
    entries: Vec<Entry>,
}

#[derive(Debug, Deserialize)]
struct Entry {
    id: String,
    display_name: String,
    candidates: Vec<Candidate>,
}

#[derive(Debug, Deserialize)]
struct Candidate {
    outcome: String,
}

#[derive(Default)]
pub struct Page {
    inventory: Load<Inventory>,
    hooks: Load<Status>,
    /// The open agent, by id.
    selected: Option<String>,
    others_open: bool,
    reader: transcript::Reader,
}

fn init(pages: &mut Pages) {
    pages.insert(Page::default());
}

fn open(app: &mut App, _: &mut Tx) {
    let ticket = app.page_mut::<Page>().inventory.begin();
    app.run(["discover"], move |app, output, _| {
        let inventory = output.and_then(Output::json);
        app.page_mut::<Page>().inventory.finish(ticket, inventory);
    });
    // Without hooks in this telltale the page only lacks their state.
    let ticket = app.page_mut::<Page>().hooks.begin();
    app.run(["hooks", "status", "--json"], move |app, output, _| {
        let status = output.and_then(Output::json);
        app.page_mut::<Page>().hooks.finish(ticket, status);
    });
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Presence {
    Found,
    NotFound,
    /// Something is there that could not be looked at.
    Unclear,
}

#[derive(Debug)]
struct Agent {
    id: String,
    name: String,
    presence: Presence,
    /// Telltale can read this agent's sessions.
    supported: bool,
    /// Session files in the last scan.
    sessions: u32,
    hooks: Option<Install>,
    last_finding: Option<OffsetDateTime>,
}

/// Joins what was discovered with what the scanner read and which hooks are
/// installed. The inventory's ids and Telltale's client names are the same
/// words; one that only a single side knows still gets a row.
fn agents(
    inventory: &Inventory,
    sessions: &BTreeMap<String, u32>,
    hooks: Option<&Status>,
) -> Vec<Agent> {
    let mut agents: Vec<Agent> = inventory
        .entries
        .iter()
        .map(|entry| {
            let any = |outcome: &str| {
                entry
                    .candidates
                    .iter()
                    .any(|candidate| candidate.outcome == outcome)
            };
            let presence = if any("indicator_present") {
                Presence::Found
            } else if [
                "permission_denied",
                "symlink_refused",
                "metadata_unavailable",
            ]
            .into_iter()
            .any(any)
            {
                Presence::Unclear
            } else {
                Presence::NotFound
            };
            Agent::new(&entry.id, inert_line(&entry.display_name), presence)
        })
        .collect();
    for (client, count) in sessions {
        let agent = find_or_add(&mut agents, client);
        agent.supported = true;
        agent.sessions = *count;
        if *count > 0 {
            agent.presence = Presence::Found;
        }
    }
    for harness in hooks.iter().flat_map(|status| &status.harnesses) {
        let id = harness::guide(&harness.name)
            .map_or(harness.name.as_str(), |guide| guide.client.as_str());
        let agent = find_or_add(&mut agents, id);
        agent.hooks = Some(harness.install());
        // Hooks in its settings: the agent has been used here.
        if matches!(harness.install(), Install::Installed) {
            agent.presence = Presence::Found;
        }
    }
    agents.sort_by(|a, b| {
        (b.sessions, a.name.to_lowercase()).cmp(&(a.sessions, b.name.to_lowercase()))
    });
    agents
}

fn find_or_add<'a>(agents: &'a mut Vec<Agent>, id: &str) -> &'a mut Agent {
    let index = agents
        .iter()
        .position(|agent| agent.id == id)
        .unwrap_or_else(|| {
            let name = harness::agent_name(id);
            agents.push(Agent::new(id, name, Presence::NotFound));
            agents.len() - 1
        });
    &mut agents[index]
}

impl Agent {
    fn new(id: &str, name: String, presence: Presence) -> Self {
        Self {
            id: id.to_owned(),
            name,
            presence,
            supported: ClientId::from_name(id).is_some(),
            sessions: 0,
            hooks: None,
            last_finding: None,
        }
    }

    fn about(&self, scanned: bool) -> String {
        if !self.supported {
            return "Telltale cannot read its sessions".into();
        }
        let mut about = match (self.sessions, scanned) {
            (0, true) => "No sessions in the last scan".to_owned(),
            (0, false) => "Not scanned yet".to_owned(),
            (count, _) => ui::count(count as usize, "session file"),
        };
        if let Some(at) = self.last_finding {
            about.push_str(&format!(" · Last finding {}", ui::ago_words(at)));
        }
        about
    }
}

/// The joined list, or `None` until all of it is there.
fn listed(app: &App) -> Option<Vec<Agent>> {
    let page = app.page::<Page>();
    // Hooks that arrive later would change the rows under the pointer.
    if page.hooks.is_loading() && page.hooks.value.is_none() && page.hooks.error.is_none() {
        return None;
    }
    let none = BTreeMap::new();
    let sessions = app.events.health.as_ref().map(|health| &health.sources);
    let mut agents = agents(
        page.inventory.value.as_ref()?,
        sessions.unwrap_or(&none),
        page.hooks.current(),
    );
    // Newest first, so the first finding of a client is its last.
    let mut last: BTreeMap<&str, OffsetDateTime> = BTreeMap::new();
    for finding in app.events.findings() {
        last.entry(finding.record.common().client.as_str())
            .or_insert(finding.at);
    }
    for agent in &mut agents {
        agent.last_finding = last.get(agent.id.as_str()).copied();
    }
    Some(agents)
}

/// Shows an agent, or the list with the agent shown until now in focus.
fn select(app: &mut App, tx: &mut Tx, id: Option<String>) {
    let shown = std::mem::replace(&mut app.page_mut::<Page>().selected, id);
    match shown {
        Some(shown) => tx.focus_when_shown(format!("agent-{shown}"), tx.by_keys()),
        None => tx.focus_when_shown("agent-back", tx.by_keys()),
    }
}

fn is_offered(app: &App, id: &str) -> bool {
    FEATURES
        .iter()
        .any(|feature| feature.id == id && app.available(feature))
}

fn view(app: &App, k: &Kit, layer: &mut Vec<El>) -> El {
    let page = app.page::<Page>();
    if page.reader.is_open() {
        return transcript::view(app, k);
    }
    let Some(agents) = listed(app) else {
        return match &page.inventory.error {
            Some(error) => ui::failed(k, error),
            None => ui::loading(k),
        };
    };
    let selected = page
        .selected
        .as_ref()
        .and_then(|id| agents.iter().find(|agent| agent.id == *id));
    match selected {
        Some(agent) => {
            transcript::form(app, k, layer);
            detail(app, agent, k)
        }
        None => list(app, &agents, k),
    }
}

fn list(app: &App, agents: &[Agent], k: &Kit) -> El {
    let (found, mut others): (Vec<&Agent>, Vec<&Agent>) = agents
        .iter()
        .partition(|agent| agent.presence == Presence::Found);
    let mut possible = Vec::new();
    // Nothing to check: say what Telltale could, and where it looks for it.
    if agents.iter().all(|agent| agent.sessions == 0) {
        (possible, others) = others.into_iter().partition(|agent| agent.supported);
    }
    let mut content = col().gap(ui::SECTION);
    content = if found.is_empty() {
        content.child(
            text("No agents found on this computer.")
                .font(k.ty.ui)
                .color(k.c.text_muted),
        )
    } else {
        let scanned = app.events.health.is_some();
        content.child(ui::section(
            k,
            "On this computer",
            found
                .into_iter()
                .map(|agent| agent_row(agent, &agent.about(scanned), k)),
        ))
    };
    if !possible.is_empty() {
        let rows = possible.into_iter().map(|agent| {
            let places = sources(&agent.id).first().map(location);
            agent_row(agent, &places.unwrap_or_default(), k)
        });
        content = content.child(ui::section(k, "Agents Telltale can check", rows));
    }
    if !others.is_empty() {
        content = content.child(not_found(app, &others, k));
    }
    ui::page(k, "agents-page", content)
}

fn agent_row(agent: &Agent, about: &str, k: &Kit) -> El {
    let is_found = agent.presence == Presence::Found;
    let hooks = agent.hooks.filter(|_| is_found).map(hooks_label);
    let id = agent.id.clone();
    let mut control = row().gap(ui::NEAR).center_y();
    if let (Some(label), Some(install)) = (hooks, agent.hooks) {
        control = control.child(ui::status(k, install_color(k, install), label));
    }
    let open = rune::icon(&glyphs::CHEVRON_RIGHT, k.text_size(ui::ICON_SMALL));
    control = control.child(open.color(k.c.icon_muted));
    let mut label = format!("{}, {about}", agent.name);
    if let Some(hooks) = hooks {
        label.push_str(&format!(", {hooks}"));
    }
    ui::setting(k, &agent.name, about, control)
        .key(format!("agent-{}", agent.id))
        .role("button")
        .label(label)
        .focusable(true)
        .hover(k.c.hover)
        .on_press(move |app: &mut App, tx: &mut Tx| select(app, tx, Some(id.clone())))
}

fn hooks_label(install: Install) -> &'static str {
    match install {
        Install::Installed => "Hooks installed",
        Install::Altered => "Hooks altered",
        Install::Missing => "No hooks",
        Install::Unknown => "Hooks unknown",
    }
}

fn install_color(k: &Kit, install: Install) -> rune::Color {
    match install {
        Install::Installed => k.c.success.fg,
        Install::Altered | Install::Unknown => k.c.warning.fg,
        Install::Missing => k.c.icon_muted,
    }
}

fn not_found(app: &App, others: &[&Agent], k: &Kit) -> El {
    let open = app.page::<Page>().others_open;
    let mut section = Collapsible::new(
        format!("Not found on this computer ({})", others.len()),
        open,
    )
    .key("agents-not-found")
    .ghost()
    .arrow_always()
    .on_toggle(|app: &mut App| {
        let page = app.page_mut::<Page>();
        page.others_open = !page.others_open;
    });
    if open {
        let rows = others.iter().map(|agent| {
            let mut line = ui::item(k, ui::COMPACT).py(ui::TIGHT).child(
                text(agent.name.clone())
                    .font(k.ty.ui)
                    .color(k.c.text_muted)
                    .grow(1.0)
                    .truncate(),
            );
            let remark = match (agent.presence, agent.supported) {
                (Presence::Unclear, _) => Some("Could not be checked"),
                (_, false) => None,
                (_, true) => Some("Supported"),
            };
            if let Some(remark) = remark {
                line = line.child(ui::small(k, remark));
            }
            line.key(format!("other-{}", agent.id))
        });
        section = section.child(
            rune::el()
                .w_full()
                .pt(ui::NEAR)
                .child(ui::section(k, "", rows)),
        );
    }
    section.build(k)
}

/// A page of its own under a heading that leads back.
fn head(k: &Kit, key: &str, title: &str, back: fn(&mut App, &mut Tx)) -> El {
    row()
        .w_full()
        .gap(ui::NEAR)
        .center_y()
        .child(
            IconButton::new(&glyphs::CHEVRON_LEFT)
                .variant(IconButtonVariant::Ghost)
                .label("Back")
                .help("Back")
                .on_press(back)
                .build(k)
                .key(key.to_owned()),
        )
        .child(
            text(title.to_owned())
                .role("heading")
                .font(k.ty.body_medium)
                .color(k.c.text_base)
                .grow(1.0)
                .truncate(),
        )
}

fn detail(app: &App, agent: &Agent, k: &Kit) -> El {
    let mut content = col().gap(ui::SECTION);
    content = content.child(head(k, "agent-back", &agent.name, |app, tx| {
        select(app, tx, None)
    }));
    let sources = sources(&agent.id);
    let read = if !sources.is_empty() && transcript::is_supported(app) {
        Button::new("Read a session…")
            .variant(ButtonVariant::Neutral)
            .on_press(transcript::start)
            .build(k)
            .key("agent-read")
    } else {
        rune::el()
    };
    let about = agent.about(app.events.health.is_some());
    let mut facts = vec![ui::setting(k, "Sessions", &about, read)];
    if let Some(install) = agent.hooks {
        let state = ui::status(k, install_color(k, install), install.label());
        let mut control = row().gap(ui::INSET).center_y().child(state);
        if is_offered(app, "hooks") {
            control = control.child(
                Button::new("Open hooks")
                    .variant(ButtonVariant::Neutral)
                    .on_press(|app: &mut App, tx: &mut Tx| app.open("hooks", tx))
                    .build(k)
                    .key("agent-hooks"),
            );
        }
        facts.push(ui::setting(k, "Hooks", "", control));
    }
    content = content.child(ui::section(k, "", facts));
    if !sources.is_empty() {
        let rows = sources.iter().map(|source| {
            let place = text(location(source))
                .font(k.ty.mono)
                .color(k.c.text_base)
                .wrap_anywhere()
                .selectable(true);
            let words = col().grow(1.0).min_w(0.0).gap(ui::HAIR).child(place);
            ui::item(k, ui::TWO_LINES).child(words.child(ui::small(k, source.id)))
        });
        content = content.child(ui::section(k, "Where Telltale looks", rows));
    }
    ui::page(k, &format!("agent-page-{}", agent.id), content)
}

/// Whether [`read_session`] can find the session `id`: Telltale reads the
/// agent's store, and did not put a hash in place of the ID.
pub(super) fn can_read(app: &App, client: &str, id: &str) -> bool {
    !sources(client).is_empty()
        && transcript::is_supported(app)
        && crate::inert::hidden(id).is_none()
}

pub(super) use transcript::read_by_id as read_session;

/// The session stores of a client that Telltale reads.
fn sources(client: &str) -> &'static [ClientSourceDef] {
    supported_clients()
        .iter()
        .find(|def| def.id.as_str() == client)
        .map_or(&[], |def| def.sources)
}

/// Where a source's sessions are for this user, to start a file dialog in.
fn folder(source: &ClientSourceDef, variable: impl Fn(&str) -> Option<PathBuf>) -> Option<PathBuf> {
    let home = || variable("HOME").or_else(|| variable("USERPROFILE"));
    let root = match source.root {
        PathRoot::CodexHome => variable("CODEX_HOME").or_else(|| Some(home()?.join(".codex")))?,
        PathRoot::DataHome if cfg!(windows) => variable("LOCALAPPDATA")?,
        PathRoot::DataHome if cfg!(target_os = "macos") => {
            home()?.join("Library/Application Support")
        }
        PathRoot::DataHome => {
            variable("XDG_DATA_HOME").or_else(|| Some(home()?.join(".local/share")))?
        }
        _ => home()?,
    };
    Some(root.join(source.relative_path))
}

/// The default place of a source, as a person would write it.
fn location(source: &ClientSourceDef) -> String {
    let root = match source.root {
        PathRoot::Home => "~/",
        PathRoot::CodexHome => "~/.codex/",
        PathRoot::DataHome if cfg!(windows) => "%LOCALAPPDATA%/",
        PathRoot::DataHome if cfg!(target_os = "macos") => "~/Library/Application Support/",
        PathRoot::DataHome => "~/.local/share/",
        PathRoot::ProjectLocal => "<project>/",
        _ => "",
    };
    let path = format!("{root}{}", source.relative_path);
    if cfg!(windows) {
        path.replace('/', "\\")
    } else {
        path
    }
}

#[cfg(test)]
mod tests;
