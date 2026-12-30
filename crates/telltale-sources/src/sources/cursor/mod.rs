//! Cursor (experimental): the desktop app and the `cursor-agent` CLI. Its
//! tool table and the reader of the transcripts both write under
//! `<data>/projects/<workspace>/agent-transcripts/`.
//!
//! A transcript is a partial record. It has no tool results, times, call IDs,
//! models or working directories, so nothing here says whether a call ran, and
//! no process chain can be found. Cursor writes the whole file again when a
//! conversation goes on after a turn ended, and puts a note in the place of a
//! message over 5 MB. The chat databases it keeps beside are not read.
//!
//! `native` reads the lines. They are messages Pi's canonical mapper already
//! maps, so there is no second one (see `native`).

pub(crate) mod native;
pub(crate) mod tools;

#[cfg(test)]
mod tests;
