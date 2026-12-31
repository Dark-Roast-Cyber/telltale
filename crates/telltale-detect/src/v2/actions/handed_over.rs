//! The files a call opens because one of its commands names them to another: in a
//! list that `xargs` or `tar -T` takes, or in the text of a command that a shell
//! or `git` runs.
//!
//! Only the credential file rules read this. The commands found in such text are
//! no commands of the call to any other rule.

use std::collections::{BTreeMap, BTreeSet};

use super::file_reads::{copies_here, opened_operands, prints, words};
use super::run_forms::{code, redirections};
use super::{
    ActionView, ProcessingError, RetentionBudget, input_files, interpreter_place,
    launched_commands, piped_code, plain_pipes, program, statement_spans, tokenize, trimmed,
    without_written,
};
use crate::v2::http::client_name;
use crate::v2::shell_text::{self, SHELLS};

/// How deep a command in the text of another is read.
const MAX_DEPTH: usize = 4;
/// What stands for the files of a list among the parameters of a command.
pub(super) const LISTED: &str = "listed";
/// How much text is read this way, in lengths of the command it stands in.
const MAX_TEXT: usize = 4;

/// Adds to the view the files its commands hand each other.
pub(super) fn read(
    view: &mut ActionView,
    budget: &mut RetentionBudget,
) -> Result<(), ProcessingError> {
    let [opened, copied] = listed_names(view, budget)?;
    view.opened.names.extend(opened);
    view.copied.names.extend(copied);
    let mut room = MAX_TEXT * view.text("command").len();
    let mut seen = BTreeSet::new();
    let mut texts = scripts(view, budget)?;
    for _ in 0..MAX_DEPTH {
        for text in std::mem::take(&mut texts) {
            if text.len() > room || !seen.insert(text.clone()) {
                continue;
            }
            room -= text.len();
            let inner = script_view(&text, budget)?;
            let [opened, copied] = listed_names(&inner, budget)?;
            view.opened.in_text.extend(opened);
            view.copied.in_text.extend(copied);
            texts.extend(scripts(&inner, budget)?);
            view.opened.in_text.extend(inner.opened.names);
            view.copied.in_text.extend(inner.copied.names);
        }
    }
    Ok(())
}

/// What the reading of files needs of a script: its commands, the pipes between
/// them and the files each opens itself.
fn script_view(script: &str, budget: &mut RetentionBudget) -> Result<ActionView, ProcessingError> {
    budget.charge(script.len())?;
    let shell = shell_text::read(script);
    budget.charge(shell.work)?;
    let mut view = ActionView::default();
    let spans = shell.stages.iter().chain(&shell.inner_commands).cloned();
    let spans = spans
        .chain(statement_spans(&shell.code))
        .map(|span| trimmed(&shell.code, span))
        .filter(|span| !span.is_empty())
        .map(|span| (span.start, span.end))
        .chain(shell.decoded.keys().copied())
        .collect::<BTreeSet<_>>();
    for (start, end) in spans {
        if shell.unrun(start) {
            continue;
        }
        let decoded = shell.decoded.get(&(start, end));
        let stage = decoded.map_or(&shell.command[start..end], String::as_str);
        budget.charge(4 * stage.len())?;
        let tokens = tokenize(stage);
        let read = words(&without_written(stage));
        view.opened.names.extend(input_files(stage, &tokens));
        view.open(&read);
        for tokens in launched_commands(&tokens, budget)?.1 {
            view.open(&tokens);
        }
        view.stage_spans.push(start..end);
        view.commands.push(tokens);
    }
    view.pipes = [shell.pipes, plain_pipes(&shell.code)];
    view.unrun = shell.unrun;
    view.put("command", shell.command);
    Ok(view)
}

/// The files that one command prints or writes the names of and another takes as a
/// list of files to open, through a pipe or a file of this call. Those of a list
/// that is only copied on this machine come second.
fn listed_names(
    view: &ActionView,
    budget: &mut RetentionBudget,
) -> Result<[Vec<String>; 2], ProcessingError> {
    let mut copied = true;
    // Where each list is opened, the last command for a file that several take.
    let mut takers = BTreeMap::new();
    for (stage, tokens) in run(view) {
        if let Some(source) = opened_list(tokens) {
            takers.insert(source, stage);
            copied &= copies_here(tokens);
        }
    }
    if takers.is_empty() {
        return Ok(Default::default());
    }
    let names = |stage: usize| match view.unrun(view.stage_spans[stage].start) {
        true => Vec::new(),
        false => printed_names(&view.commands[stage]),
    };
    let takes = |tokens: &[String]| opened_list(tokens) == Some("-");
    let prints = |stage: usize, _: &mut RetentionBudget| Ok(!names(stage).is_empty());
    let piped = piped_code(view, false, budget, prints, takes)?;
    // Each list counts once, however many take it.
    let mut lists = piped.iter().map(|(from, _)| *from).collect::<BTreeSet<_>>();
    lists.extend((0..view.commands.len()).filter(|stage| {
        let file = written_file(&view.commands[*stage]);
        file.is_some_and(|file| takers.get(file).is_some_and(|taker| taker > stage))
    }));
    let mut opened = Vec::new();
    for name in lists.into_iter().flat_map(names) {
        budget.charge(name.len())?;
        opened.push(name.clone());
    }
    Ok(match copied {
        true => [Vec::new(), opened],
        false => [opened, Vec::new()],
    })
}

/// The commands of a view that run, by their place in it.
fn run(view: &ActionView) -> impl Iterator<Item = (usize, &Vec<String>)> {
    let commands = view.commands.iter().enumerate();
    commands.filter(|(stage, _)| !view.unrun(view.stage_spans[*stage].start))
}

/// [`list_source`] of a command that opens the files of its list. `xargs` puts them
/// last, or where `{}` stands, and its command may do something else with them.
fn opened_list(tokens: &[String]) -> Option<&str> {
    let source = list_source(tokens)?;
    if by_xargs(tokens) {
        let mut words = tokens.to_vec();
        match words.iter_mut().rfind(|word| word.as_str() == "{}") {
            Some(place) => LISTED.clone_into(place),
            None => words.push(LISTED.to_owned()),
        }
        if !opened_operands(&words).iter().any(|word| word == LISTED) {
            return None;
        }
    }
    Some(source)
}

/// Where a command takes a list of files from: the name of a file, or `-` for its
/// standard input.
fn list_source(tokens: &[String]) -> Option<&str> {
    let word = program(tokens)?;
    let name = client_name(word);
    let after = tokens
        .iter()
        .skip_while(|token| !std::ptr::eq(*token, word));
    if !prints(&name, &after.skip(1).collect::<Vec<_>>()) {
        return None;
    }
    let mut source = None;
    if by_xargs(tokens) || name == "cpio" {
        source = Some("-");
    }
    let mut words = tokens.iter().peekable();
    while let Some(word) = words.next() {
        source = match (name.as_str(), word.as_str()) {
            ("tar" | "bsdtar" | "gtar" | "rsync", "--files-from") => words.next().map(|w| &**w),
            ("tar" | "bsdtar" | "gtar" | "rsync", word) if word.starts_with("--files-from=") => {
                word.split_once('=').map(|(_, file)| file)
            }
            ("tar" | "bsdtar" | "gtar", word) if !word.starts_with("--") => {
                match word.strip_prefix('-').and_then(|word| word.split_once('T')) {
                    Some((_, "")) => words.next().map(|word| &**word),
                    Some((_, file)) => Some(file),
                    None => source,
                }
            }
            ("zip", "-@") => Some("-"),
            _ => source,
        };
    }
    match source {
        Some("-" | "/dev/stdin") => {
            let input = redirections(tokens).1.into_iter().flatten().next();
            Some(input.unwrap_or("-"))
        }
        source => source,
    }
}

/// Whether `xargs` starts the program of a command.
fn by_xargs(tokens: &[String]) -> bool {
    let program = program(tokens);
    let before = |token: &&String| !program.is_some_and(|word| std::ptr::eq(*token, word));
    let mut wrappers = tokens.iter().take_while(before);
    wrappers.any(|word| client_name(word) == "xargs")
}

/// The words a command prints that can name files.
fn printed_names(tokens: &[String]) -> Vec<&String> {
    let Some(word) = program(tokens) else {
        return Vec::new();
    };
    if !matches!(client_name(word).as_str(), "ls" | "echo" | "printf") {
        return Vec::new();
    }
    let after = tokens
        .iter()
        .skip_while(|token| !std::ptr::eq(*token, word));
    let after = after.count() - 1;
    let (words, _) = redirections(&tokens[tokens.len() - after..]);
    let names = words.into_iter().filter(|word| !word.starts_with('-'));
    names.collect()
}

/// The file a command writes what it prints to.
fn written_file(tokens: &[String]) -> Option<&str> {
    let at = tokens
        .iter()
        .position(|word| word.trim_start_matches('1').starts_with('>'))?;
    let file = tokens[at]
        .trim_start_matches('1')
        .trim_start_matches(['>', '|']);
    match file {
        "" => tokens.get(at + 1).map(String::as_str),
        file => Some(file),
    }
}

/// The commands a call hands a shell or `git` as text.
fn scripts(
    view: &ActionView,
    budget: &mut RetentionBudget,
) -> Result<Vec<String>, ProcessingError> {
    let mut scripts = Vec::new();
    if view.commands.iter().any(|tokens| runs_input(tokens)) {
        let prints = |stage: usize, _: &mut RetentionBudget| {
            let runs = !view.unrun(view.stage_spans[stage].start);
            Ok(runs && printed_text(&view.commands[stage]).is_some())
        };
        let piped = piped_code(view, false, budget, prints, runs_input)?;
        // Several shells of one pipeline can take the same text.
        for from in piped.iter().map(|(from, _)| *from).collect::<BTreeSet<_>>() {
            scripts.extend(printed_text(&view.commands[from]));
        }
    }
    for (_, tokens) in run(view) {
        if let Some((at, text)) = here_string(tokens)
            && runs_input(&tokens[..at])
        {
            scripts.push(text.to_owned());
        }
        scripts.extend(git_commands(tokens).map(str::to_owned));
    }
    Ok(scripts)
}

/// Whether a command is a shell that runs what stands on its standard input.
fn runs_input(tokens: &[String]) -> bool {
    interpreter_place(tokens, |name| SHELLS.contains(&name))
        .is_some_and(|(name, args)| SHELLS.contains(&name.as_str()) && code(&name, args).input)
}

/// What `echo` or `printf` prints, a line for each argument of `printf`.
fn printed_text(tokens: &[String]) -> Option<String> {
    let printer = client_name(program(tokens)?);
    let words = printed_names(tokens);
    let words = words.iter().map(|word| word.as_str()).collect::<Vec<_>>();
    let text = match printer.as_str() {
        "echo" => words.join(" "),
        "printf" => words.join("\n"),
        _ => return None,
    };
    Some(text.replace("\\n", "\n")).filter(|text| !text.is_empty())
}

/// The text a `<<<` puts on a command's standard input, and where it stands.
fn here_string(tokens: &[String]) -> Option<(usize, &str)> {
    let at = tokens.iter().position(|word| word.starts_with("<<<"))?;
    match &tokens[at][3..] {
        "" => tokens.get(at + 1).map(|text| (at, text.as_str())),
        text => Some((at, text)),
    }
}

/// The commands the options of `git` name: a setting that holds one, or the opener
/// of a search. `!` marks a shell command in a setting that can also be a name.
fn git_commands(tokens: &[String]) -> impl Iterator<Item = &str> {
    const RUN: [&str; 7] = [
        "pager",
        "editor",
        "fsmonitor",
        "sshcommand",
        "askpass",
        "external",
        "textconv",
    ];
    let git = program(tokens).is_some_and(|word| client_name(word) == "git");
    let tokens = if git { tokens } else { &[] };
    let settings = tokens.windows(2).filter(|pair| pair[0] == "-c");
    let settings = settings.filter_map(|pair| pair[1].split_once('='));
    let settings = settings.filter_map(|(name, value)| {
        let name = name.to_ascii_lowercase();
        let runs = name.starts_with("pager.") || RUN.iter().any(|run| name.ends_with(run));
        value.strip_prefix('!').or(runs.then_some(value))
    });
    let greps = tokens.iter().any(|word| word == "grep");
    let openers = tokens.iter().filter(move |_| greps).filter_map(|word| {
        word.strip_prefix("--open-files-in-pager=")
            .or(word.strip_prefix("-O").filter(|opener| !opener.is_empty()))
    });
    settings.chain(openers)
}

#[cfg(test)]
mod tests;
