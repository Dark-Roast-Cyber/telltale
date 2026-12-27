//! The files a call saves and the files it runs, by names that can be compared.
//!
//! A file that one plain option names and a [plain](plain_runs) command runs links
//! by that name as written, wherever each call stands. Any other way to write or
//! run it can only add a link. One file can be written `/tmp/i.sh`, `/tmp/./i.sh`,
//! `./i.sh` after `cd /tmp` or `$F` after `F=/tmp/i.sh`, so a name has
//! [keys](Names::saved): with its steps taken, below the absolute directory its call
//! changed to, and with the call's own variables filled in. A saved and a run file
//! are the same when they share a key.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::rc::Rc;

use super::{NO_FILE, program};
use crate::v2::http::{assignment, client_name};
use crate::v2::session::{ProcessingError, RetentionBudget};
use crate::v2::shell_text;
use telltale_rules::command_effect::{local_wrapper, reserved_word};

/// The longest path a filled-in name can be; past it no system opens the file.
const MAX_NAME: usize = 4096;
/// How much text one call's variables and directories may add to its names. Past it
/// a name stays as written, so nothing a call builds up costs it its evaluation.
const MAX_FILLED: usize = 4 * MAX_NAME;

/// What one call says about its file names.
pub(super) struct Names<'a> {
    commands: &'a [Vec<String>],
    /// The absolute directory a `cd` of the call set for each stage, if any.
    directories: Vec<Option<Rc<str>>>,
    values: BTreeMap<String, String>,
    /// The variables the call assigns exactly once.
    once: BTreeSet<&'a str>,
    /// The part of the command in which each variable the call assigns can have what
    /// it is given.
    set: BTreeMap<&'a str, Range<usize>>,
    /// Where each stage stands.
    spans: &'a [Range<usize>],
    /// How much [`MAX_FILLED`] leaves.
    room: usize,
    /// Marks the names that mean something in this call alone.
    call: usize,
}

impl<'a> Names<'a> {
    /// `command` holds the stages at `spans`; `call` is the call's index.
    pub(super) fn read(
        commands: &'a [Vec<String>],
        command: &str,
        spans: &'a [Range<usize>],
        call: usize,
        budget: &mut RetentionBudget,
    ) -> Result<Self, ProcessingError> {
        budget.charge(command.len())?;
        let mut names = Self {
            commands,
            directories: Vec::with_capacity(commands.len()),
            values: BTreeMap::new(),
            once: BTreeSet::new(),
            set: BTreeMap::new(),
            spans,
            room: MAX_FILLED,
            call,
        };
        names.assign(command, budget)?;
        names.follow(command, budget)?;
        Ok(names)
    }

    /// Takes the variables that every assignment in the call gives one plain value.
    /// The stages at one of `spans` are readings of one text, which assigns once if
    /// they read one value, up to where each of them ends it.
    fn assign(
        &mut self,
        command: &str,
        budget: &mut RetentionBudget,
    ) -> Result<(), ProcessingError> {
        let spans = self.spans;
        let order_known = runs_in_order(command);
        let passed_on = passes_text_on(command, self.commands);
        self.values.insert("HOME".to_owned(), "~".to_owned());
        let mut read = BTreeMap::new();
        let mut raw = BTreeMap::<&str, Option<&str>>::new();
        let mut again = BTreeSet::new();
        let mut order = Vec::new();
        let commands = self.commands;
        for (stage, tokens) in commands.iter().enumerate() {
            super::charge_tokens(tokens, budget)?;
            // The script of `bash -c` or `eval` is read as stages of its own.
            let script = tokens.iter().position(|word| shell_text::script_flag(word));
            let eval = tokens.first().filter(|word| *word == "eval").map(|_| 0);
            let script = script.or(eval).map(|before| before + 1);
            let words = tokens.iter().enumerate();
            let words = words.filter(|(at, token)| Some(*at) != script && assignment(token));
            for (at, token) in words {
                let Some((name, value)) = token.split_once('=') else {
                    continue;
                };
                self.once.insert(name);
                let span = spans.get(stage);
                let stands = span.cloned().unwrap_or(0..usize::MAX);
                let from = if order_known { stands.start } else { 0 };
                // One that is only a parameter of a program is at most set for what
                // that program runs.
                let until = match passed_on || sets_variables(&tokens[..at]) {
                    true => usize::MAX,
                    false => stands.end,
                };
                let set = self.set.entry(name).or_insert(from..until);
                *set = set.start.min(from)..set.end.max(until);
                if let Some((before, last, known)) = read.insert(name, (span, stage, value))
                    && (span != before
                        || last == stage
                        || !(known.starts_with(value) || value.starts_with(known)))
                {
                    again.insert(name);
                }
                let known = raw.entry(name).or_insert_with(|| {
                    order.push(name);
                    Some(value)
                });
                *known = known.filter(|known| *known == value);
            }
            // `for F in …` and `read F` give it a value this does not know.
            if let [word, names @ ..] = tokens.as_slice()
                && matches!(
                    word.as_str(),
                    "for" | "select" | "read" | "mapfile" | "readarray" | "unset"
                )
            {
                raw.extend(names.iter().map(|name| (name.as_str(), None)));
                again.extend(names.iter().map(String::as_str));
            }
        }
        self.once.retain(|name| !again.contains(name));
        // `$HOME` is the home directory unless the call sets it.
        if raw.contains_key("HOME") {
            self.values.remove("HOME");
        }
        for name in order {
            if let Some(Some(value)) = raw.get(name) {
                let value = self.fill(value, budget)?;
                // A longer one names no file, and the variable is still set once.
                if value.len() <= MAX_NAME && plain(&value) {
                    self.values.insert(name.to_owned(), value);
                }
            }
        }
        Ok(())
    }

    /// Notes for each stage the absolute directory the last `cd` before it set. One
    /// in a subshell, substitution or script ends with that.
    fn follow(
        &mut self,
        command: &str,
        budget: &mut RetentionBudget,
    ) -> Result<(), ProcessingError> {
        let (mut directory, mut until) = (None::<Rc<str>>, usize::MAX);
        let (mut depth, mut at, mut outer) = (0i64, 0, 0);
        // Where a `cd` to a Windows path stands. Its other reading takes the
        // backslashes for escapes.
        let mut windows = None;
        for (stage, (tokens, span)) in self.commands.iter().zip(self.spans).enumerate() {
            for byte in command.as_bytes().get(at..span.start).unwrap_or_default() {
                depth += i64::from(*byte == b'(') - i64::from(*byte == b')');
                if depth < 0 {
                    directory = None;
                }
            }
            at = at.max(span.start);
            if span.start >= until {
                directory = None;
            }
            self.directories.push(directory.clone());
            if windows == Some(span) {
                continue;
            }
            if let Some(operand) = changes_directory(tokens) {
                windows = is_windows(operand).then_some(span);
                let set = self.is_set(stage, operand);
                let operand = self.fill(operand, budget)?;
                let from = directory.filter(|_| !rooted(&operand));
                let to = from.map_or_else(|| operand.clone(), |from| format!("{from}/{operand}"));
                let known = set && plain(&operand) && !operand.starts_with('-') && rooted(&to);
                let known = known && self.takes(to.len(), budget)?;
                directory = known.then(|| normal(&to).into());
                // What closes from here on closes what the `cd` stands in.
                let text = &command[span.clone()];
                at = span.start + text.find(['c', 'p']).unwrap_or(0);
                depth = 0;
                until = if outer > span.end { outer } else { usize::MAX };
            }
            outer = outer.max(span.end);
        }
        Ok(())
    }

    /// Reads names with room of their own, so that what they take changes no other.
    pub(super) fn apart(
        &mut self,
        read: impl FnOnce(&mut Self) -> Result<(), ProcessingError>,
    ) -> Result<(), ProcessingError> {
        let room = self.room;
        read(self)?;
        self.room = room;
        Ok(())
    }

    /// The keys of the file the stage at `stage` saves as each of `written`, below
    /// `below` if it names a directory for it. None for names that say nothing.
    pub(super) fn saved(
        &mut self,
        stage: usize,
        written: &[String],
        below: Option<&str>,
        budget: &mut RetentionBudget,
    ) -> Result<Vec<String>, ProcessingError> {
        let mut keys = Vec::new();
        for name in written {
            keys.extend(self.paths(stage, name, budget)?);
            if let Some(directory) = below {
                keys.extend(self.paths(stage, &format!("{directory}/{name}"), budget)?);
            }
        }
        let homes = keys.iter().filter_map(|key| below_a_home(key));
        let homes = homes.map(|rest| format!("home {rest}")).collect::<Vec<_>>();
        keys.extend(homes);
        keys.sort_unstable();
        keys.dedup();
        Ok(keys)
    }

    /// Whether no variable in `text`, a word of the stage at `stage`, is one that the
    /// call assigns only elsewhere: after that stage, or as text for another program.
    fn is_set(&self, stage: usize, text: &str) -> bool {
        let Some(stands) = self.spans.get(stage) else {
            return true;
        };
        let mut variables = text.split('$').skip(1).map(variable);
        variables.all(|name| {
            let set = self.set.get(name);
            set.is_none_or(|set| set.start < stands.end && stands.start < set.end)
        })
    }

    /// The file `name` of the stage at `stage`, each way it can be written.
    fn paths(
        &mut self,
        stage: usize,
        name: &str,
        budget: &mut RetentionBudget,
    ) -> Result<Vec<String>, ProcessingError> {
        if !self.is_set(stage, name) {
            return Ok(Vec::new());
        }
        let name = self.fill(name, budget)?;
        if matches!(name.as_str(), "" | "-" | NO_FILE) || name.contains(['`', '*', '%', '(', ')']) {
            return Ok(Vec::new());
        }
        // A variable of unknown value names one file in its call if set once there.
        if name.contains('$') && !name.to_ascii_lowercase().starts_with("$env:") {
            let mut variables = name.split('$').skip(1).map(variable);
            let known = variables.all(|variable| self.once.contains(variable));
            let key = known.then(|| format!("call {} {name}", self.call));
            return Ok(key.into_iter().collect());
        }
        let path = normal(&name);
        budget.charge(path.len())?;
        let directory = self.directories.get(stage).cloned().flatten();
        let mut paths = Vec::new();
        if let Some(directory) = directory.filter(|_| !rooted(&path))
            && self.takes(directory.len() + path.len(), budget)?
        {
            paths.push(normal(&format!("{directory}/{path}")));
        }
        paths.push(path);
        // Windows takes a name in any letter case.
        let folded = paths
            .iter()
            .filter(|path| is_windows(path) || windows_name(&name));
        let folded = folded.map(|path| path.to_ascii_lowercase());
        let folded = folded.collect::<Vec<_>>();
        paths.extend(folded);
        paths.dedup();
        Ok(paths)
    }

    /// `text` with each variable whose value is known filled in, or as written when
    /// that is longer than a path or than the call has room for. What is filled in
    /// takes from that room also when it is dropped, so the uses of a variable cost
    /// no more than the text they stand in and the room.
    pub(super) fn fill(
        &mut self,
        text: &str,
        budget: &mut RetentionBudget,
    ) -> Result<String, ProcessingError> {
        let limit = MAX_NAME.min(self.room);
        budget.charge(text.len())?;
        let mut out = String::new();
        let mut rest = text;
        let mut filled = None;
        while let Some(at) = rest.find('$') {
            let after = &rest[at + 1..];
            let braced = after.starts_with('{');
            let name = variable(after);
            let end = at + 1 + name.len() + 2 * usize::from(braced);
            let whole = !braced || rest.get(..end).is_some_and(|used| used.ends_with('}'));
            out.push_str(&rest[..at]);
            match self.values.get(name).filter(|_| whole) {
                Some(value) => {
                    if out.len() + value.len() > limit {
                        return self.dropped(text, filled, budget);
                    }
                    out.push_str(value);
                    filled = Some(filled.unwrap_or(0) + value.len());
                    rest = &rest[end..];
                }
                None => {
                    out.push('$');
                    rest = after;
                }
            }
        }
        if filled.is_none() {
            return Ok(text.to_owned());
        }
        if out.len() + rest.len() > limit {
            return self.dropped(text, filled, budget);
        }
        out.push_str(rest);
        self.takes(out.len(), budget)?;
        Ok(out)
    }

    /// `text` as written, once a reading of it with `filled` bytes of values in it
    /// is dropped.
    fn dropped(
        &mut self,
        text: &str,
        filled: Option<usize>,
        budget: &mut RetentionBudget,
    ) -> Result<String, ProcessingError> {
        self.takes(filled.unwrap_or(0).min(self.room), budget)?;
        Ok(text.to_owned())
    }

    /// Whether the call has room for `bytes` more, which this then takes.
    fn takes(
        &mut self,
        bytes: usize,
        budget: &mut RetentionBudget,
    ) -> Result<bool, ProcessingError> {
        if bytes > self.room {
            return Ok(false);
        }
        self.room -= bytes;
        budget.charge(bytes)?;
        Ok(true)
    }

    /// Each file the call runs, by key and stage. `fed` are the stages that print a
    /// file, each with the stage that runs what it prints.
    pub(super) fn runs(
        &mut self,
        fed: &[(usize, usize)],
        budget: &mut RetentionBudget,
    ) -> Result<Runs<String>, ProcessingError> {
        let commands = self.commands;
        let own = commands.iter().enumerate();
        let own = own.map(|(stage, tokens)| (stage, stage, run_files(tokens)));
        let fed = fed.iter();
        let fed = fed.map(|(from, to)| (*from, *to, printed_files(&commands[*from])));
        let mut runs = BTreeSet::new();
        for (named, stage, files) in own.chain(fed) {
            for file in files {
                for path in self.paths(named, file, budget)? {
                    if let Some(rest) = path.strip_prefix("~/") {
                        runs.insert((format!("home {rest}"), stage));
                    } else if let Some(rest) = below_a_home(&path) {
                        runs.insert((format!("~/{rest}"), stage));
                    }
                    runs.insert((path, stage));
                }
            }
        }
        let plain = commands.iter().enumerate().flat_map(|(stage, tokens)| {
            let files = plain_runs(tokens).into_iter();
            files.map(move |file| (file.trim_start_matches("./").to_owned(), stage))
        });
        Ok(Runs {
            plain: plain.collect(),
            files: runs,
        })
    }
}

/// Whether the stages of a command run in the order they are written in, each once: it
/// holds no word that can start a loop, a function or what runs later, and no text
/// that a later command may run.
fn runs_in_order(command: &str) -> bool {
    let word = |character: char| character.is_ascii_alphanumeric() || character == '_';
    let mut words = command.split(|character| !word(character));
    let later = |word| {
        matches!(
            word,
            "for"
                | "foreach"
                | "while"
                | "until"
                | "select"
                | "repeat"
                | "function"
                | "trap"
                | "alias"
        )
    };
    let mut opened = command.split('(').skip(1);
    let function = opened.any(|rest| rest.trim_start().starts_with(')'));
    !words.any(later) && !function && !command.contains("<<")
}

/// Whether text of a command can reach the shell or another program: by a pipe, a
/// file, a here-document or a substitution, or as a script that is read into the shell.
fn passes_text_on(command: &str, commands: &[Vec<String>]) -> bool {
    let reads = |tokens: &Vec<String>| {
        let word = program(tokens).map(String::as_str);
        matches!(word, Some("source" | "." | "eval"))
    };
    command.replace("||", "").contains(['|', '>', '`'])
        || ["$(", "<(", "<<"]
            .iter()
            .any(|opens| command.contains(opens))
        || commands.iter().any(reads)
}

/// Whether an assignment behind these words of a stage is one of the shell: it follows
/// nothing, or a word after which a command starts, or is a parameter of a builtin that
/// sets variables.
fn sets_variables(before: &[String]) -> bool {
    let mut words = before.iter().map(|word| word.trim_start_matches('\\'));
    let command = words.find(|word| {
        !(assignment(word)
            || reserved_word(word)
            || word.starts_with('-')
            || matches!(
                *word,
                "{" | "time" | "command" | "builtin" | "noglob" | "nocorrect"
            ))
    });
    command.is_none_or(|word| {
        word.contains(['(', ')', '$'])
            || matches!(
                word,
                "export"
                    | "declare"
                    | "typeset"
                    | "local"
                    | "readonly"
                    | "set"
                    | "setenv"
                    | "eval"
                    | "case"
            )
    })
}

/// The files one call runs, each with the stage that does.
#[derive(Default)]
pub(super) struct Runs<F> {
    /// By name as written.
    pub(super) plain: BTreeSet<(F, usize)>,
    /// By key.
    pub(super) files: BTreeSet<(F, usize)>,
}

/// The files a stage runs in a plain way: as its first word when that is a path, as
/// the word after an interpreter, or after PowerShell's `-File`.
fn plain_runs(tokens: &[String]) -> Vec<&str> {
    let mut files = Vec::new();
    let Some(first) = tokens.first() else {
        return files;
    };
    files.extend(Some(first.as_str()).filter(|word| word.contains(['/', '\\'])));
    match first.as_str() {
        "bash" | "sh" | "zsh" | "python" | "python3" | "node" | "perl" | "ruby" => {
            let script = tokens.get(1).filter(|word| !word.starts_with('-'));
            files.extend(script.map(String::as_str));
        }
        word if ["powershell", "pwsh"].contains(&word.to_ascii_lowercase().as_str()) => {
            let named = tokens
                .windows(2)
                .filter(|pair| pair[0].eq_ignore_ascii_case("-File"));
            files.extend(named.map(|pair| pair[1].as_str()));
        }
        _ => {}
    }
    files
}

/// The files a command stage runs: its program when that is a path, and the
/// script of an interpreter, past any local wrapper.
fn run_files(tokens: &[String]) -> Vec<&str> {
    // A path is a file whatever its name, also where a wrapper has that name, and a
    // variable can hold one.
    let path = |word: &&String| word.contains(['/', '\\']) || word.starts_with('$');
    let word = program(tokens);
    let at = word.and_then(|word| tokens.iter().position(|token| std::ptr::eq(token, word)));
    let wrappers = &tokens[..at.unwrap_or(tokens.len())];
    let wrappers = wrappers.iter().filter(|word| local_wrapper(word));
    let programs = tokens.first().into_iter().chain(wrappers).chain(word);
    let mut files = programs
        .filter(path)
        .map(String::as_str)
        .collect::<Vec<_>>();
    files.dedup();
    let (Some(word), Some(at)) = (word, at) else {
        return files;
    };
    let args = &tokens[at + 1..];
    // `bash -c "$(< FILE)"` and `eval "$(< FILE)"` run what the file holds.
    let name = client_name(word);
    let argument = match name.as_str() {
        "eval" => args.first(),
        name if shell_text::SHELLS.contains(&name) => {
            let flag = args.iter().position(|word| shell_text::script_flag(word));
            flag.and_then(|flag| args.get(flag + 1))
        }
        _ => None,
    };
    let read = argument.and_then(|word| word.strip_prefix("$(<")?.strip_suffix(')'));
    files.extend(read.map(str::trim).filter(|file| !file.starts_with('<')));
    match name.as_str() {
        "source" | "." => files.extend(args.iter().find(|word| *word != "--").map(String::as_str)),
        // `uv run [OPTIONS] FILE.py` runs the file in Python, as `uv run python FILE` does.
        "uv" if args.first().is_some_and(|word| word == "run") => {
            let mut at = 1;
            // An option may take the next word.
            while args.get(at).is_some_and(|word| word.starts_with('-')) {
                let value = args.get(at + 1).filter(|word| !word.starts_with('-'));
                let value = value.filter(|word| !word.ends_with(".py") && !runs_code(word));
                at += 1 + usize::from(value.is_some());
            }
            match args.get(at) {
                Some(word) if runs_code(word) => files.extend(code(word, &args[at + 1..]).files),
                word => files.extend(word.map(String::as_str)),
            }
        }
        name => {
            files.extend(code(name, args).files);
        }
    }
    files
}

/// Where an interpreter takes the code it runs from.
#[derive(Debug, Default)]
pub(super) struct Code<'a> {
    /// Files, or substitutions that stand for one.
    pub(super) files: Vec<&'a str>,
    /// Its standard input.
    pub(super) input: bool,
}

/// Whether a program named `name` runs code it is given as a file or as input.
pub(super) fn runs_code(name: &str) -> bool {
    shell_text::SHELLS.contains(&name)
        || matches!(
            unversioned(name),
            "python" | "py" | "node" | "perl" | "ruby"
        )
}

/// An interpreter's name without its version: `python3.12` is `python`.
fn unversioned(name: &str) -> &str {
    name.trim_end_matches(|character: char| character.is_ascii_digit() || character == '.')
}

/// What the interpreter `name` runs, by its arguments. One that only checks a
/// script, prints its version or has its code in an argument runs neither.
pub(super) fn code<'a>(name: &str, args: &'a [String]) -> Code<'a> {
    let mut code = Code::default();
    if matches!(name, "powershell" | "pwsh") {
        code.files.extend(powershell_script(args));
        return code;
    }
    // Short options that run other code or none, those that take the next word,
    // and the long ones of either kind.
    let shell = shell_text::SHELLS.contains(&name);
    let (stops, values, long_stops, long_values): (_, _, &[&str], &[&str]) = match unversioned(name)
    {
        _ if shell => ("cn", "oO", &["no-execute"], &[]),
        "python" | "py" => ("cmhV", "WX", &[], &[]),
        "node" => (
            "cephv",
            "r",
            &["check", "eval", "print"],
            &["require", "import", "loader"],
        ),
        "perl" => ("ceEhvV", "IMm", &[], &[]),
        "ruby" => ("ceh", "ICr", &[], &[]),
        _ => return code,
    };
    // `+n` takes `-n` back.
    let executes = |word: &String| word.starts_with('+') && word.contains('n');
    let executes = shell && args.iter().any(executes);
    let (words, inputs) = redirections(args);
    let mut operand = None;
    let mut words = words.into_iter();
    while let Some(word) = words.next() {
        if word == "--" || (shell && word == "-") {
            operand = words.next();
            code.input = operand.is_none();
            break;
        } else if word == "-" {
            code.input = true;
            break;
        } else if let Some(option) = word.strip_prefix("--") {
            let (option, value) = option.split_once('=').unwrap_or((option, ""));
            if ["version", "help"].contains(&option) || long_stops.contains(&option) {
                return Code::default();
            }
            if shell && matches!(option, "rcfile" | "init-file") {
                // An interactive shell runs its start-up file.
                let value = Some(value).filter(|value| !value.is_empty());
                let value = value.or_else(|| words.next().map(String::as_str));
                code.files.extend(value);
                // The words of a substitution are not the shell's.
                if value.is_some_and(|value| value.starts_with("<(")) {
                    return code;
                }
            } else if long_values.contains(&option) && value.is_empty() {
                words.next();
            }
        } else if let Some(cluster) = word.strip_prefix(['-', '+']) {
            // The rest of a cluster is a value once an option takes one.
            let end = cluster.find(|flag| values.contains(flag));
            let flags = &cluster[..end.unwrap_or(cluster.len())];
            if flags.contains(|flag| stops.contains(flag) && !(executes && flag == 'n')) {
                return Code::default();
            }
            if shell && flags.contains('s') {
                code.input = true;
                break;
            }
            // A module Perl loads is always in the word itself.
            let next =
                end.is_some_and(|end| end + 1 == cluster.len() && !cluster.ends_with(['M', 'm']));
            if next
                && words
                    .next()
                    .is_some_and(|value| shell && value == "noexec" && !executes)
            {
                return Code::default();
            }
        } else {
            operand = Some(word);
            break;
        }
    }
    match operand.map(String::as_str) {
        Some("/dev/stdin" | "/dev/fd/0" | "/proc/self/fd/0") => code.input = true,
        Some(file) => code.files.push(file),
        // Without a script it reads its input.
        None => code.input = true,
    }
    if code.input {
        // What stands in for its input: a file, or text of the command's own.
        code.input = inputs.is_empty();
        code.files.extend(inputs.into_iter().flatten());
    }
    code
}

/// The words of a command without its redirections, and what is redirected to its
/// standard input: a file, or none for a here-document. Quotes are gone here.
pub(super) fn redirections(args: &[String]) -> (Vec<&String>, Vec<Option<&str>>) {
    let (mut kept, mut inputs) = (Vec::new(), Vec::new());
    let mut words = args.iter();
    while let Some(word) = words.next() {
        let operator = word.trim_start_matches(|character: char| character.is_ascii_digit());
        let descriptor = &word[..word.len() - operator.len()];
        match operator.strip_prefix('<') {
            Some(from) if !from.starts_with('(') => {
                // An operator that stands alone takes the next word.
                let alone = from.trim_start_matches(['<', '-']).is_empty();
                let next = if alone { words.next() } else { None };
                // Another descriptor, or a copy of one, is not a new input.
                if matches!(descriptor, "" | "0") && !from.starts_with('&') {
                    let file = next.map_or(from, String::as_str);
                    inputs.push((!from.starts_with('<')).then_some(file));
                }
            }
            _ if word.contains('>') && !word.starts_with("<(") => {
                // Where its output goes, in the next word when this one ends there.
                if word.ends_with(['>', '&']) {
                    words.next();
                }
            }
            _ => kept.push(word),
        }
    }
    (kept, inputs)
}

/// The script file of a PowerShell call: after `-File`, or its first parameter.
fn powershell_script(args: &[String]) -> Vec<&str> {
    let option =
        |word: &str| matches!(word.to_ascii_lowercase().as_str(), "-file" | "-f" | "/file");
    let named = args.windows(2).filter(|pair| option(&pair[0]));
    let named = named.map(|pair| pair[1].as_str()).collect::<Vec<_>>();
    if !named.is_empty() {
        return named;
    }
    let mut words = args.iter();
    while let Some(word) = words.next() {
        match word.to_ascii_lowercase().as_str() {
            "-ep" | "-w" | "-windowstyle" | "-version" | "-workingdirectory" | "-wd"
            | "-inputformat" | "-outputformat" | "-configurationname" => {
                words.next();
            }
            option if option.starts_with("-ex") => {
                words.next();
            }
            // A command, plain or encoded, is no file.
            option if option.starts_with("-c") || option.starts_with("-e") => break,
            option if option.starts_with(['-', '/']) => {}
            _ => return vec![word],
        }
    }
    Vec::new()
}

/// The files a stage prints with `cat`.
pub(super) fn printed_files(tokens: &[String]) -> Vec<&str> {
    let Some(word) = program(tokens).filter(|word| client_name(word) == "cat") else {
        return Vec::new();
    };
    let words = tokens
        .iter()
        .skip_while(|token| !std::ptr::eq(*token, word));
    let words = words.skip(1).map(|word| word.trim_start_matches('<'));
    // A word that is no file links nothing.
    words
        .filter(|word| !word.is_empty() && !word.starts_with('-'))
        .collect()
}

/// The files a stage reads instead of what a pipe brings it, if that is certain: those
/// that `cat` is given, or the one that is its standard input. A name that can stand for
/// the pipe, or that is still to be expanded, is not certain.
pub(super) fn reads_only_files(tokens: &[String]) -> Option<Vec<&str>> {
    let word = program(tokens)?;
    let at = tokens.iter().position(|token| std::ptr::eq(token, word))?;
    // A group or a loop can hold another command that reads the pipe, and so can what
    // starts the program (`xargs`).
    let starts = |word: &String| matches!(word.as_str(), "sudo" | "env" | "command" | "time");
    if !tokens[..at].iter().all(starts) || tokens.iter().any(|word| word.contains(['(', ')'])) {
        return None;
    }
    let descriptor = |part: &str| {
        let names = ["dev", "proc", "fd", "stdin"];
        names.iter().any(|name| part.eq_ignore_ascii_case(name))
            || (!part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
    };
    let certain = |name: &str| {
        plain(name)
            && !name.starts_with('-')
            && !name.contains(['\\', '<', '>', '&'])
            && !name.split('/').any(descriptor)
    };
    let (words, inputs) = redirections(&tokens[at + 1..]);
    if tokens.iter().any(|word| word.contains("<&")) {
        return None;
    }
    if let Some(last) = inputs.last() {
        return last.filter(|file| certain(file)).map(|file| vec![file]);
    }
    let option = |word: &str| word.starts_with('-') && word != "-";
    let files = words.iter().map(|word| word.as_str());
    let files = files.filter(|word| !option(word)).collect::<Vec<_>>();
    let reads = client_name(word) == "cat" && !files.is_empty();
    (reads && files.iter().all(|file| certain(file))).then_some(files)
}

/// Whether the stages before one that reads `files` certainly wrote none of them. Only
/// a download that is printed, `cat`, `tee` and `tr` are that certain: others, as `tar`
/// or `ln`, can write a file they do not name.
pub(super) fn leave_alone(before: &[Vec<String>], files: &[&str]) -> bool {
    // Enough for any plain pipeline, and it bounds what is read here.
    const MOST: usize = 16;
    let certain = |tokens: &Vec<String>| {
        let any = |test: &dyn Fn(&str) -> bool| tokens.iter().any(|word| test(word));
        let known = match program(tokens).map(|word| client_name(word)).as_deref() {
            Some("cat" | "tee" | "tr") => true,
            // It may name its file by the response or in a file of options.
            Some("curl") => !any(&|word| match word.strip_prefix("--") {
                Some(option) => option.starts_with("re") || option.starts_with("con"),
                None => word.starts_with('-') && word.contains(['J', 'K', 'O']),
            }),
            Some("wget") => any(&|word| word.starts_with('-') && word.ends_with("O-")),
            _ => false,
        };
        known
            && !any(&|word| {
                let open = word.contains(['$', '`', '*', '?', '[', '{', '(', '\\']);
                let word = word.to_ascii_lowercase();
                (open && !word.contains("://"))
                    || files.iter().any(|file| {
                        let name = file.rsplit('/').next().unwrap_or_default();
                        word.ends_with(&name.to_ascii_lowercase())
                    })
            })
    };
    before.len() <= MOST && before.iter().all(certain)
}

/// The operand of a stage that changes the directory; empty for none.
fn changes_directory(tokens: &[String]) -> Option<&str> {
    let word = program(tokens)?;
    let at = tokens.iter().position(|token| std::ptr::eq(token, word))?;
    let word = word.trim_start_matches('(');
    if !matches!(word, "cd" | "pushd" | "popd" | "Set-Location") {
        return None;
    }
    let mut operands = tokens[at + 1..]
        .iter()
        .filter(|word| !matches!(word.as_str(), "--" | "-P" | "-L"));
    let operand = operands
        .next()
        .map_or("", |word| word.trim_end_matches(')'));
    Some(match operand {
        "" if word == "cd" => "~",
        operand => operand,
    })
}

/// The name of the variable that the text after a `$` starts with.
fn variable(after: &str) -> &str {
    let name = after.strip_prefix('{').unwrap_or(after);
    let end = name.find(|character: char| !character.is_ascii_alphanumeric() && character != '_');
    &name[..end.unwrap_or(name.len())]
}

/// Whether a word is a path as it stands: nothing in it is still to be expanded.
pub(super) fn plain(word: &str) -> bool {
    !word.is_empty() && !word.contains(['$', '`', '*', '?', '%', '(', ')', '{', '['])
}

fn rooted(path: &str) -> bool {
    path.starts_with(['/', '~', '\\']) || is_windows(path)
}

/// `path` without empty and `.` steps, and with each `..` taken. One of Windows,
/// which has a drive or backslashes, takes either separator.
fn normal(path: &str) -> String {
    if path.contains('\\') || is_windows(path) {
        return without_steps(&path.replace('\\', "/"));
    }
    without_steps(path)
}

/// Whether a name is written for Windows, or is that of a script only it runs.
fn windows_name(name: &str) -> bool {
    let end = name.rsplit('.').next().unwrap_or_default();
    let scripts = ["ps1", "bat", "cmd", "exe"];
    name.contains('\\')
        || scripts
            .iter()
            .any(|script| end.eq_ignore_ascii_case(script))
}

/// Whether a path starts with a drive.
fn is_windows(path: &str) -> bool {
    path.as_bytes().get(1) == Some(&b':')
}

fn without_steps(path: &str) -> String {
    if !path.contains('/') {
        return path.to_owned();
    }
    let mut steps = Vec::new();
    for step in path.split('/') {
        match step {
            "" | "." => {}
            ".." if steps
                .last()
                .is_some_and(|last| !matches!(*last, ".." | "~")) =>
            {
                steps.pop();
            }
            ".." if path.starts_with('/') => {}
            step => steps.push(step),
        }
    }
    let joined = steps.join("/");
    match path.starts_with('/') {
        true => format!("/{joined}"),
        false => joined,
    }
}

/// What follows a user's home directory in an absolute path.
fn below_a_home(path: &str) -> Option<&str> {
    path.strip_prefix("/root/").or_else(|| {
        let user = path
            .strip_prefix("/home/")
            .or_else(|| path.strip_prefix("/Users/"))?;
        user.split_once('/').map(|(_, rest)| rest)
    })
}

#[cfg(test)]
mod tests;
