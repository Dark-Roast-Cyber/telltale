//! The script of `execute`, OpenCode's code mode. Read at the pin:
//! `packages/core/src/codemode/{tool,input-blocks}.ts`. It can call `shell` only where
//! the `full_codemode` setting is on.
//!
//! A text of several lines stands in a block before the code, and the code names it as
//! `inputs.<name>`:
//!
//! ```text
//! // @input: cmd <<'END'
//! make all
//! END
//! await tools.shell({ command: inputs.cmd })
//! ```

use std::collections::HashMap;

use telltale_schema::observation::{JsonValue, ToolKind, ToolOperation};

use super::tools::TOOLS;
use crate::sources::script::{Form, Inputs, names_a_tool, script_calls};
use crate::tool_operation::Members;

/// The calls of the script. One that calls no member of `tools` is left without any,
/// also where it takes a tool out of `tools` and calls it under another name. One that
/// cannot be read is taken for a command itself.
pub(super) fn execute_calls(arguments: Option<&JsonValue>) -> Option<ToolOperation> {
    let script = Members::of(arguments).text("code")?;
    let (code, inputs) = split_inputs(&script);
    if !names_a_tool(&code) {
        return None;
    }
    script_calls(&code, TOOLS, &inputs, Form::default()).or_else(|| {
        let operation = ToolOperation::new(ToolKind::Other).with_replaces_command();
        Some(operation.with_command(script))
    })
}

/// The code of a script and the texts of its input blocks. OpenCode runs no script that
/// names two blocks alike or, before its code, leaves one open.
fn split_inputs(script: &str) -> (String, Inputs) {
    let lines: Vec<_> = script.split('\n').map(without_return).collect();
    let last: HashMap<_, _> = lines
        .iter()
        .zip(0..)
        .map(|(line, at)| (*line, at))
        .collect();
    let (mut code, mut inputs) = (Vec::new(), Inputs::new());
    let mut at = 0;
    while let Some(line) = lines.get(at) {
        at += 1;
        let block =
            input_block(line).filter(|(_, tag)| last.get(tag).is_some_and(|end| *end >= at));
        let Some((name, tag)) = block else {
            code.push(*line);
            continue;
        };
        let text: Vec<_> = lines[at..]
            .iter()
            .take_while(|line| **line != tag)
            .copied()
            .collect();
        at += text.len() + 1;
        inputs.insert(name.to_owned(), text.join("\n"));
    }
    (code.join("\n"), inputs)
}

/// The name and the tag of the input block that `line` opens.
fn input_block(line: &str) -> Option<(&str, &str)> {
    let line = line.trim_matches(is_space);
    let opener = line.strip_prefix("//")?.trim_start_matches(is_space);
    let (name, tag) = opener.strip_prefix("@input:")?.split_once("<<")?;
    let (name, tag) = (name.trim_matches(is_space), tag.trim_matches(is_space));
    let unquoted = |quote| tag.strip_prefix(quote)?.strip_suffix(quote);
    let tag = unquoted('\'').or_else(|| unquoted('"')).unwrap_or(tag);
    (is_identifier(name) && is_identifier(tag)).then_some((name, tag))
}

/// What JavaScript reads as a space. A line that only another reading makes an opener is
/// a comment, and the lines after it run.
fn is_space(c: char) -> bool {
    c.is_whitespace() && c != '\u{85}' || c == '\u{feff}'
}

fn is_identifier(name: &str) -> bool {
    let is_part = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '$');
    name.chars().all(is_part) && name.starts_with(|c: char| !c.is_ascii_digit())
}

fn without_return(line: &str) -> &str {
    line.strip_suffix('\r').unwrap_or(line)
}

#[cfg(test)]
mod tests;
