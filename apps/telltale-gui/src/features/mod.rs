//! The app's pages.
//!
//! To add a page: write a module with a `FEATURE` and list it in
//! [`FEATURES`]. To remove one, delete both; the compiler finds the few links
//! that other pages have to it.

use std::any::{Any, TypeId};
use std::collections::HashMap;

use rune::{El, Icon, Tx};
use rune_kit::Kit;

use crate::app::App;

mod agents;
mod findings;
mod hooks;
mod overview;
mod rules;
mod settings;

pub use settings::{enter_typed, show_files, show_refused, tell_refused};

/// In sidebar order.
pub static FEATURES: &[&Feature] = &[
    &overview::FEATURE,
    &findings::FEATURE,
    &agents::FEATURE,
    &rules::FEATURE,
    &hooks::FEATURE,
    &settings::FEATURE,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Group {
    Monitor,
    Manage,
}

/// Draws a part of the window; overlays go in the last argument.
pub type View = fn(&App, &Kit, &mut Vec<El>) -> El;

pub struct Feature {
    pub id: &'static str,
    pub title: &'static str,
    pub icon: &'static Icon,
    pub group: Group,
    /// `telltale` commands the page needs. It is hidden when the installed
    /// version lacks one.
    pub requires: &'static [&'static [&'static str]],
    /// Creates the page's state.
    pub init: fn(&mut Pages),
    /// Runs each time the page opens, and on refresh: load what it shows.
    pub open: fn(&mut App, &mut Tx),
    /// The page body. Overlays (selects, dialogs) go in `layer`.
    pub view: View,
    /// Controls at the right of the title.
    pub actions: Option<View>,
    /// A short count beside the sidebar entry.
    pub badge: Option<fn(&App) -> Option<String>>,
}

/// Each page's own state, by type.
#[derive(Default)]
pub struct Pages(HashMap<TypeId, Box<dyn Any>>);

impl Pages {
    pub fn insert<T: 'static>(&mut self, state: T) {
        self.0.insert(TypeId::of::<T>(), Box::new(state));
    }

    pub fn get<T: 'static>(&self) -> &T {
        self.0
            .get(&TypeId::of::<T>())
            .and_then(|state| state.downcast_ref())
            .expect("a page's init inserts its state")
    }

    pub fn get_mut<T: 'static>(&mut self) -> &mut T {
        self.0
            .get_mut(&TypeId::of::<T>())
            .and_then(|state| state.downcast_mut())
            .expect("a page's init inserts its state")
    }
}
