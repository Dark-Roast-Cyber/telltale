//! A synthetic catalog in the form `telltale commands` prints.

use crate::cli::{Catalog, CommandSpec};

const CATALOG: &str = include_str!("testing.json");

pub fn catalog() -> Catalog {
    serde_json::from_str(CATALOG).unwrap()
}

pub fn command(name: &str) -> CommandSpec {
    let mut commands = catalog().commands.into_iter();
    commands
        .find(|command| super::name(&command.path) == name)
        .unwrap()
}
