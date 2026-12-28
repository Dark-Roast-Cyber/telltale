//! Telltale's optional desktop app.
//!
//! It never scans and never writes scanner state. Every action runs the
//! installed `telltale` executable ([`cli`]); findings come from the event
//! journal through the public read-only feed ([`events`]); the only files it
//! writes are operator configuration, which `telltale` validates first
//! ([`config`]).
//!
//! A page is one entry in [`features::FEATURES`]. Pages own their state, and a
//! page whose commands the installed `telltale` lacks is not shown.

#![forbid(unsafe_code)]
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod app;
mod cli;
mod config;
mod environment;
mod events;
mod features;
mod harness;
mod inert;
mod jobs;
#[cfg(test)]
mod look;
mod monitor;
mod ui;

fn main() {
    app::run();
}
