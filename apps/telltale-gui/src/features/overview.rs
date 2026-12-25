//! Overview.

use rune::{El, Tx};
use rune_kit::Kit;

use super::{Feature, Group, Pages};
use crate::app::App;
use crate::ui::{self, icons};

pub static FEATURE: Feature = Feature {
    id: "overview",
    title: "Overview",
    icon: &icons::OVERVIEW,
    group: Group::Monitor,
    requires: &[],
    init,
    open,
    view,
    actions: None,
    badge: None,
};

#[derive(Default)]
pub struct Page {}

fn init(pages: &mut Pages) {
    pages.insert(Page::default());
}

fn open(_: &mut App, _: &mut Tx) {}

fn view(_: &App, k: &Kit, _: &mut Vec<El>) -> El {
    ui::empty(k, "Overview", "Not built yet.", None)
}
