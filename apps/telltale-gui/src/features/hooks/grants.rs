//! Grants: calls the user allowed for good. The app lists and revokes them.
//! Making one needs a person who types "allow" in a terminal, so for that it
//! only shows the command.

use std::rc::Rc;

use rune::{El, col, text};
use rune_kit::{Button, ButtonVariant, Kit};
use serde::Deserialize;

use super::{GRANTS, Page};
use crate::app::{App, Confirm};
use crate::cli::Output;
use crate::events::inert_line;
use crate::{harness, ui};

/// `telltale hooks grants --json`.
#[derive(Debug, Default, Deserialize)]
pub(super) struct Grants {
    grants: Vec<Grant>,
    #[serde(default)]
    left_out: Vec<LeftOut>,
}

#[derive(Clone, Debug, Deserialize)]
struct Grant {
    id: String,
    project: Option<String>,
    harness: String,
    tool: String,
    rule_ids: Vec<String>,
}

/// A grant file Telltale does not accept.
#[derive(Debug, Deserialize)]
struct LeftOut {
    path: String,
    cause: String,
}

pub(super) fn load(app: &mut App) {
    let ticket = app.page_mut::<Page>().grants.begin();
    app.run(["hooks", "grants", "--json"], move |app, output, _| {
        let grants = output.and_then(Output::json);
        app.page_mut::<Page>().grants.finish(ticket, grants);
    });
}

/// `None` while grants are off and there are none.
pub(super) fn section(app: &App, k: &Kit) -> Option<El> {
    let page = app.page::<Page>();
    page.settings.current()?;
    let on = page.is_on(GRANTS);
    if on && let Some(error) = &page.grants.error {
        let words = format!("The grants could not be read: {}", ui::plain(error));
        let section = col().w_full().gap(8.0).child(ui::heading(k, "Grants"));
        return Some(section.child(note(k, &words)));
    }
    let grants = page.grants.current()?;
    if !on && grants.grants.is_empty() && grants.left_out.is_empty() {
        return None;
    }
    let mut rows: Vec<El> = grants
        .grants
        .iter()
        .map(|grant| grant_row(page, grant, k))
        .collect();
    rows.extend(grants.left_out.iter().map(|file| {
        let name = file.path.rsplit(['/', '\\']).next().unwrap_or_default();
        ui::setting(
            k,
            &inert_line(name),
            &format!("Not used: {}", inert_line(&file.cause)),
            rune::el(),
        )
        .key(format!("left-out-{}", file.path))
    }));
    let mut section = col().w_full().gap(8.0);
    section = if rows.is_empty() {
        section.child(ui::heading(k, "Grants"))
    } else {
        section.child(ui::section(k, "Grants", rows))
    };
    if !on {
        return Some(section.child(note(k, "Grants are off, so these allow nothing.")));
    }
    let program = app.cli.as_ref()?.program().to_string_lossy();
    let program = harness::in_terminal(&program, cfg!(windows));
    Some(
        section
            .child(note(
                k,
                "To always allow a stopped call, run this in a terminal. The record ID ends the call's message.",
            ))
            .child(ui::code(
                k,
                "grant-command",
                &format!("{program} hooks allow RECORD --project"),
            )),
    )
}

fn note(k: &Kit, words: &str) -> El {
    text(words.to_owned())
        .font(k.ty.small)
        .color(k.c.text_faint)
        .px(4.0)
        .wrap()
}

fn grant_row(page: &Page, grant: &Grant, k: &Kit) -> El {
    let what = format!(
        "{} in {}",
        inert_line(&grant.tool),
        page.name(&grant.harness)
    );
    let place = match &grant.project {
        Some(project) => inert_line(project),
        None => "Everywhere".into(),
    };
    let about = format!("{place}  ·  {}", inert_line(&grant.rule_ids.join(", ")));
    let (id, described) = (grant.id.clone(), what.clone());
    let revoke = Button::new("Revoke")
        .variant(ButtonVariant::Neutral)
        .on_press(move |app: &mut App| ask_revoke(app, id.clone(), &described))
        .build(k)
        .label(format!("Revoke {what}"))
        .key(format!("revoke-{}", grant.id));
    ui::setting(k, &what, &about, revoke)
}

pub(super) fn ask_revoke(app: &mut App, id: String, what: &str) {
    app.ask(Confirm {
        title: "Revoke this grant?".into(),
        body: format!("Telltale will check {what} again."),
        action: "Revoke".into(),
        danger: true,
        run: Rc::new(move |app, _| revoke(app, &id)),
    });
}

fn revoke(app: &mut App, id: &str) {
    app.run(["hooks", "revoke", id], |app, output, tx| {
        match output.and_then(Output::text) {
            Ok(_) => app.notify("Grant revoked.", tx),
            Err(reason) => app.fail(ui::plain(&reason), tx),
        }
        load(app);
    });
}
