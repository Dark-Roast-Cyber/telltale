//! What the user has filled in for one command, and the arguments it makes.

use std::path::Path;

use rune::TextEdit;
use rune_kit::SelectState;

use crate::cli::{ArgKind, ArgSpec, CommandSpec, Effect};

/// A command's draft. It holds its own copy of the specification, so it stays
/// whole while the catalog reloads.
pub struct Form {
    pub spec: CommandSpec,
    /// One for each of `spec.args`, in order.
    values: Vec<Value>,
    pub more: bool,
    pub filter: TextEdit,
    /// Optional arguments shown above "More options": the ones that were set
    /// when it was last closed, so a field never moves while it is typed in.
    raised: Vec<bool>,
}

pub enum Value {
    Flag(bool),
    Choice {
        picked: Option<String>,
        menu: SelectState,
    },
    /// The chosen ones of a repeatable argument's choices.
    Choices(Vec<String>),
    /// One field, or one per repetition.
    Text(Vec<TextEdit>),
    /// A secret. Every user of the machine can read a process's arguments, so
    /// it is never taken here.
    Withheld,
}

impl Form {
    /// An empty draft, or `old` carried over to a newer specification.
    pub fn new(spec: CommandSpec, old: Option<Form>) -> Self {
        let mut values: Vec<Value> = spec.args.iter().map(Value::empty).collect();
        if let Some(old) = old {
            for (before, value) in old.spec.args.iter().zip(old.values) {
                let same = |arg: &ArgSpec| arg.id == before.id && arg.same_control(before);
                if let Some(at) = spec.args.iter().position(same) {
                    values[at] = value;
                }
            }
        }
        let mut form = Self {
            raised: vec![false; spec.args.len()],
            spec,
            values,
            more: false,
            filter: TextEdit::new(""),
        };
        form.raise();
        form
    }

    pub fn value(&self, arg: usize) -> &Value {
        &self.values[arg]
    }

    pub fn value_mut(&mut self, arg: usize) -> &mut Value {
        &mut self.values[arg]
    }

    pub fn edit_mut(&mut self, arg: usize, row: usize) -> &mut TextEdit {
        let Value::Text(rows) = &mut self.values[arg] else {
            unreachable!("only a text argument draws a text field")
        };
        &mut rows[row]
    }

    /// Puts `text` in a field chosen earlier, if it is still there.
    pub fn fill(&mut self, id: &str, row: usize, text: String) {
        let found = self.spec.args.iter().position(|arg| arg.id == id);
        if let Some(Value::Text(rows)) = found.map(|at| &mut self.values[at])
            && let Some(edit) = rows.get_mut(row)
        {
            *edit = TextEdit::new(text);
        }
    }

    pub fn toggle_more(&mut self) {
        self.more = !self.more;
        if !self.more {
            self.filter = TextEdit::new("");
            self.raise();
        }
    }

    fn raise(&mut self) {
        self.raised = self.values.iter().map(Value::is_set).collect();
    }

    /// The arguments shown first, and the rest behind "More options". Without
    /// a required one there is nothing to put first, and all are shown.
    pub fn split(&self) -> (Vec<usize>, Vec<usize>) {
        let all = 0..self.spec.args.len();
        if !self.spec.args.iter().any(|arg| arg.required) {
            return (Vec::new(), all.collect());
        }
        all.partition(|&at| self.spec.args[at].required || self.raised[at])
    }

    /// Whether `arg` is found by the options filter.
    pub fn matches(&self, arg: usize) -> bool {
        let wanted = self.filter.text.trim().to_lowercase();
        let spec = &self.spec.args[arg];
        [&spec.label(), &spec.name(), &spec.help]
            .iter()
            .any(|text| text.to_lowercase().contains(&wanted))
    }

    pub fn is_empty(&self) -> bool {
        !self.values.iter().any(Value::is_set)
    }

    pub fn clear(&mut self) {
        self.values = self.spec.args.iter().map(Value::empty).collect();
        self.raise();
    }

    /// An argument already set that `arg` cannot be used with.
    pub fn blocked_by(&self, arg: usize) -> Option<&ArgSpec> {
        let conflicts = &self.spec.args[arg].conflicts_with;
        let mut others = self.spec.args.iter().zip(&self.values);
        others
            .find(|(other, value)| conflicts.contains(&other.id) && value.is_set())
            .map(|(other, _)| other)
    }

    /// Why the command cannot run yet, in one short line.
    pub fn problem(&self) -> Option<String> {
        let args = || self.spec.args.iter().zip(&self.values);
        if let Some((missing, _)) = args().find(|(arg, value)| arg.required && !value.is_set()) {
            return Some(format!("{} is required.", missing.label()));
        }
        for (at, arg) in self.spec.args.iter().enumerate() {
            if self.values[at].is_set()
                && let Some(other) = self.blocked_by(at)
            {
                return Some(format!(
                    "{} and {} exclude each other.",
                    arg.label(),
                    other.label()
                ));
            }
        }
        let dashed = args().find(|(arg, value)| {
            arg.positional && value.texts().iter().any(|text| text.starts_with('-'))
        });
        match dashed {
            Some((arg, _)) if !self.takes_separator() => {
                Some(format!("{} cannot start with a dash.", arg.label()))
            }
            _ => None,
        }
    }

    /// `telltale hooks` reads its own arguments and refuses `--`.
    fn takes_separator(&self) -> bool {
        self.spec.path.first().is_none_or(|first| first != "hooks")
    }

    /// The arguments to run, without a shell. `home` replaces a leading `~/`
    /// in a path, which a shell would otherwise do.
    pub fn arguments(&self, home: Option<&Path>) -> Vec<String> {
        let mut words = self.spec.path.clone();
        let mut positionals = Vec::new();
        for (arg, value) in self.spec.args.iter().zip(&self.values) {
            if let Value::Flag(true) = value {
                words.push(arg.name());
            }
            for text in value.texts() {
                let text = match (arg.value_hint, home, text.strip_prefix("~/")) {
                    (Some(_), Some(home), Some(rest)) => home.join(rest).display().to_string(),
                    _ => text,
                };
                if arg.positional {
                    positionals.push(text);
                } else if text.starts_with('-') {
                    words.push(format!("{}={text}", arg.name()));
                } else {
                    words.extend([arg.name(), text]);
                }
            }
        }
        if self.takes_separator() && positionals.iter().any(|text| text.starts_with('-')) {
            words.push("--".into());
        }
        words.extend(positionals);
        words
    }

    /// The command as it would be typed, with a `<PLACEHOLDER>` for each
    /// required value that is missing.
    pub fn preview(&self, home: Option<&Path>) -> String {
        let mut line = String::from("telltale");
        for word in self.arguments(home) {
            line.push(' ');
            line.push_str(&quote(&word, cfg!(windows)));
        }
        for (arg, value) in self.spec.args.iter().zip(&self.values) {
            if arg.required && !value.is_set() {
                if !arg.positional {
                    line.push_str(&format!(" {}", arg.name()));
                }
                let name = arg.value_name.as_deref().unwrap_or(&arg.id);
                line.push_str(&format!(" <{}>", name.to_uppercase()));
            }
        }
        line
    }
}

impl Value {
    fn empty(arg: &ArgSpec) -> Self {
        match arg.kind {
            _ if arg.sensitive => Self::Withheld,
            ArgKind::Flag => Self::Flag(false),
            ArgKind::Value if arg.choices.is_empty() => Self::Text(vec![TextEdit::new("")]),
            ArgKind::Value if arg.repeatable => Self::Choices(Vec::new()),
            ArgKind::Value => Self::Choice {
                picked: None,
                menu: SelectState::new(),
            },
        }
    }

    pub fn is_set(&self) -> bool {
        match self {
            Self::Flag(on) => *on,
            _ => !self.texts().is_empty(),
        }
    }

    /// The values given, without the fields left empty.
    fn texts(&self) -> Vec<String> {
        match self {
            Self::Flag(_) | Self::Withheld => Vec::new(),
            Self::Choice { picked, .. } => picked.iter().cloned().collect(),
            Self::Choices(chosen) => chosen.clone(),
            Self::Text(rows) => rows
                .iter()
                .filter(|edit| !edit.text.is_empty())
                .map(|edit| edit.text.clone())
                .collect(),
        }
    }
}

/// `text` as one word of a POSIX shell or PowerShell.
fn quote(text: &str, powershell: bool) -> String {
    let plain = |c: char| {
        c.is_ascii_alphanumeric()
            || "-_./:=+".contains(c)
            || (powershell && c == '\\')
            || (!powershell && "@%,".contains(c))
    };
    if !text.is_empty() && text.chars().all(plain) {
        text.to_owned()
    } else if powershell {
        // PowerShell also ends a string at the curly single quotes.
        let doubled: String = text
            .chars()
            .flat_map(|c| {
                let twice = matches!(c, '\'' | '‘' | '’' | '‚' | '‛');
                std::iter::repeat_n(c, if twice { 2 } else { 1 })
            })
            .collect();
        format!("'{doubled}'")
    } else {
        format!("'{}'", text.replace('\'', r"'\''"))
    }
}

/// `text` with a capital first letter.
pub fn sentence(text: &str) -> String {
    let mut rest = text.chars();
    rest.next()
        .map(|first| first.to_uppercase().chain(rest).collect())
        .unwrap_or_default()
}

impl ArgSpec {
    /// As typed: `--log-path`, or the value's name for a positional one.
    pub fn name(&self) -> String {
        match &self.long {
            Some(long) => format!("--{long}"),
            None => self.value_name.clone().unwrap_or_else(|| self.id.clone()),
        }
    }

    /// As read: "Log path".
    pub fn label(&self) -> String {
        let name = self.long.as_deref().unwrap_or(&self.id);
        let words: Vec<String> = name
            .split(['-', '_'])
            .map(|word| match word {
                "id" | "json" | "hec" | "yaml" | "url" | "mcp" => word.to_uppercase(),
                _ => word.to_owned(),
            })
            .collect();
        sentence(&words.join(" "))
    }

    fn same_control(&self, other: &Self) -> bool {
        (self.kind, self.sensitive, self.repeatable, &self.choices)
            == (
                other.kind,
                other.sensitive,
                other.repeatable,
                &other.choices,
            )
    }
}

impl Effect {
    /// What running the command does to stored files, in a word or two.
    pub fn caption(self) -> &'static str {
        match self {
            Self::Read => "Reads only",
            Self::Write => "Can change files",
            Self::Discard => "Deletes stored state",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::features::commands::testing::command;

    fn form(name: &str) -> Form {
        Form::new(command(name), None)
    }

    fn set(form: &mut Form, id: &str, texts: &[&str]) {
        let at = form.spec.args.iter().position(|arg| arg.id == id).unwrap();
        match form.value_mut(at) {
            Value::Flag(on) => *on = true,
            Value::Choice { picked, .. } => *picked = Some(texts[0].into()),
            Value::Choices(chosen) => *chosen = texts.iter().map(|&text| text.into()).collect(),
            Value::Text(rows) => {
                *rows = texts.iter().map(|&text| TextEdit::new(text)).collect();
            }
            Value::Withheld => panic!("a secret has no field"),
        }
    }

    fn arguments(form: &Form) -> Vec<String> {
        form.arguments(Some(Path::new("/home/me")))
    }

    #[test]
    fn a_form_becomes_the_arguments_clap_expects() {
        let mut scan = form("scan");
        assert_eq!(arguments(&scan), ["scan"]);
        set(&mut scan, "once", &[]);
        set(&mut scan, "summary", &["counts"]);
        set(&mut scan, "rule_paths", &["~/a b.yaml", "", "c.yaml"]);
        set(&mut scan, "diagnostics", &["scan-phases"]);
        assert_eq!(
            arguments(&scan),
            [
                "scan",
                "--summary",
                "counts",
                "--rules",
                "/home/me/a b.yaml",
                "--rules",
                "c.yaml",
                "--once",
                "--diagnostics",
                "scan-phases"
            ]
        );
    }

    #[test]
    fn a_value_that_starts_with_a_dash_is_never_read_as_a_flag() {
        let mut show = form("rules show");
        set(&mut show, "name", &["-x"]);
        set(&mut show, "policy", &["--force"]);
        assert_eq!(
            arguments(&show),
            ["rules", "show", "--policy=--force", "--", "-x"]
        );
        // The hooks parser would refuse the separator.
        let mut allow = form("hooks allow");
        set(&mut allow, "record", &["-x"]);
        assert_eq!(arguments(&allow), ["hooks", "allow", "-x"]);
        assert_eq!(
            allow.problem().as_deref(),
            Some("Record cannot start with a dash.")
        );
    }

    #[test]
    fn a_secret_cannot_be_put_on_the_command_line() {
        let mut scan = form("scan");
        let secret = |arg: &ArgSpec| arg.sensitive;
        let at = scan.spec.args.iter().position(secret).unwrap();
        let id = scan.spec.args[at].id.clone();
        assert!(matches!(scan.value(at), Value::Withheld));
        scan.fill(&id, 0, "hunter2".into());
        assert_eq!(arguments(&scan), ["scan"]);
        // Whatever kind of argument it is.
        let mut spec = command("rules show");
        for arg in &mut spec.args {
            arg.sensitive = true;
        }
        let show = Form::new(spec, None);
        assert_eq!(show.problem().as_deref(), Some("Name is required."));
    }

    #[test]
    fn the_first_problem_is_named() {
        let mut allow = form("hooks allow");
        assert_eq!(allow.problem().as_deref(), Some("Record is required."));
        assert_eq!(allow.preview(None), "telltale hooks allow <RECORD>");
        set(&mut allow, "record", &["r-1"]);
        assert_eq!(allow.problem(), None);
        let at = |id| allow.spec.args.iter().position(|arg| arg.id == id);
        let (project, user) = (at("project").unwrap(), at("user").unwrap());
        set(&mut allow, "project", &["/work"]);
        assert_eq!(allow.blocked_by(user).unwrap().id, "project");
        assert!(allow.blocked_by(project).is_none());
        set(&mut allow, "user", &[]);
        assert_eq!(
            allow.problem().as_deref(),
            Some("Project and User exclude each other.")
        );
    }

    #[test]
    fn the_shown_command_is_quoted_for_its_shell() {
        let quoted = |text| (quote(text, false), quote(text, true));
        assert_eq!(quoted("a-b.c"), ("a-b.c".into(), "a-b.c".into()));
        assert_eq!(
            quoted("it's $x"),
            (r"'it'\''s $x'".into(), "'it''s $x'".into())
        );
        assert_eq!(quoted(r"C:\a"), (r"'C:\a'".into(), r"C:\a".into()));
        assert_eq!(quoted("a,b"), ("a,b".into(), "'a,b'".into()));
        assert_eq!(quoted("~"), ("'~'".into(), "'~'".into()));
    }

    #[test]
    fn a_draft_survives_a_newer_specification() {
        let mut old = form("scan");
        set(&mut old, "once", &[]);
        set(&mut old, "log_path", &["/tmp/log"]);
        let mut spec = command("scan");
        spec.args.retain(|arg| arg.id != "once");
        spec.args.reverse();
        let new = Form::new(spec, Some(old));
        assert_eq!(arguments(&new), ["scan", "--log-path", "/tmp/log"]);
    }

    #[test]
    fn set_options_stay_in_view_when_the_rest_are_closed() {
        let mut show = form("rules show");
        assert_eq!(show.split().0, [0]);
        show.toggle_more();
        set(&mut show, "policy", &["p.yaml"]);
        assert_eq!(show.split().0, [0], "nothing moves while it is edited");
        show.toggle_more();
        let first = show.split().0;
        assert_eq!(first.len(), 2);
        assert_eq!(show.spec.args[first[1]].id, "policy");
    }
}
