//! The calls that a code-mode script writes out. The harness runs the script, which
//! is JavaScript; nothing of it is run or evaluated here. It is split into tokens, so
//! that strings, comments and nested values are told from calls, and a value is
//! taken only where it is one literal. Which tools a script can call, and under what
//! key they take a command, is for the table of its harness to say.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use telltale_schema::observation::{ToolKind, ToolOperation};

use crate::tool_operation::ToolSpec;

/// The texts that stand in a script outside its code, by their name in the global
/// `inputs`.
pub(crate) type Inputs = BTreeMap<String, String>;

/// The calls a code-mode script names: the command of each shell tool of `tools` it
/// calls and the patch of each `tools.apply_patch(…)`, where they are written out.
/// They stand in place of the script, which is JavaScript and never shell input;
/// nothing is executed or evaluated, so a command or patch built at run time is
/// not read.
///
/// `None` for a script that names no tool, and for one that cannot be read
/// ([`literal_calls`]). With `all`, also for one that uses `tools` in any way but to
/// call a tool, or calls a shell tool with a command that is not written out.
pub(crate) fn script_calls(
    script: &str,
    tools: &[ToolSpec],
    inputs: &Inputs,
    all: bool,
) -> Option<ToolOperation> {
    if !names_a_tool(script) {
        return None;
    }
    let mut operation = ToolOperation::new(ToolKind::Other).with_replaces_command();
    let mut written = Vec::new();
    let (calls, unread) = literal_calls(script, tools, inputs)?;
    if all && unread > 0 {
        return None;
    }
    for call in calls {
        match call {
            ScriptCall::Command(command) => operation = operation.with_command(command),
            ScriptCall::Patch(patch) => {
                let (paths, added) = patch_contents(&patch);
                operation = paths
                    .into_iter()
                    .fold(operation, ToolOperation::with_written_path);
                written.extend(added.into_iter().map(str::to_owned));
            }
        }
    }
    Some(operation.with_authored_content(written.join("\n")))
}

/// Whether `script` can call a tool at all. Shell text can hold the word too, so any
/// form but `tools.` has to be a call.
pub(crate) fn names_a_tool(script: &str) -> bool {
    let named = script.match_indices("tools").any(|(at, word)| {
        let after = &script[at + word.len()..];
        let is_word = !script[..at].bytes().next_back().is_some_and(is_name);
        after.starts_with('.') || is_word && calls_a_member(after.trim_start())
    });
    named || script.contains("tools") && calls_past_a_comment(script)
}

/// Whether `script` calls a tool of which a comment parts the name from `tools`. One
/// that cannot be read may do so.
fn calls_past_a_comment(script: &str) -> bool {
    Lexer::read(script, &mut Work::for_script(script))
        .is_none_or(|tokens| (0..tokens.len()).any(|at| called_tool(&tokens, at).is_some()))
}

/// Whether `after`, what follows an object, calls a member of it.
fn calls_a_member(after: &str) -> bool {
    let dotted = after.strip_prefix("?.").or_else(|| after.strip_prefix('.'));
    let member = dotted.unwrap_or(after).trim_start();
    if let Some(name) = member.strip_prefix('[') {
        return name.trim_start().starts_with(['"', '\'', '`']);
    }
    let len = member.bytes().take_while(|byte| is_name(*byte)).count();
    let call = member[len..].trim_start();
    dotted.is_some() && len > 0 && (call.starts_with('(') || call.starts_with("?."))
}

/// The files a patch names and the lines it adds.
pub(crate) fn patch_contents(patch: &str) -> (Vec<&str>, Vec<&str>) {
    let (mut paths, mut added) = (Vec::new(), Vec::new());
    for line in patch.lines() {
        if let Some(path) = ["*** Add File: ", "*** Update File: ", "*** Delete File: "]
            .iter()
            .find_map(|prefix| line.strip_prefix(prefix))
        {
            paths.push(path);
        } else if !line.starts_with("+++")
            && let Some(line) = line.strip_prefix('+')
        {
            added.push(line);
        }
    }
    (paths, added)
}

/// What a script calls, in its order.
enum ScriptCall {
    /// The command of a shell tool.
    Command(String),
    /// The text that `apply_patch` starts with. An interpolated template has the
    /// source of what it interpolates.
    Patch(String),
}

/// The calls of `script` that state a literal, or name one of `inputs`, and how many
/// other uses of `tools` can run a command. `None` if it cannot be read: its brackets do
/// not match, or it takes more reading than [`Work`] allows.
fn literal_calls(
    script: &str,
    tools: &[ToolSpec],
    inputs: &Inputs,
) -> Option<(Vec<ScriptCall>, usize)> {
    let mut work = Work::for_script(script);
    let tokens = Lexer::read(script, &mut work)?;
    let (mut calls, mut commands) = (Vec::new(), BTreeSet::new());
    let uses = tokens
        .iter()
        .filter(|token| **token == Token::Word("tools"));
    let mut unread = uses.count();
    for at in 0..tokens.len() {
        let Some(name) = called_tool(&tokens, at) else {
            continue;
        };
        unread -= 1;
        if name == "apply_patch" {
            if let Some(Token::Text { value, .. }) = tokens.get(at + 1) {
                calls.push(ScriptCall::Patch(value.clone()));
            }
            continue;
        }
        let shell = tools
            .iter()
            .find(|spec| spec.name() == name && spec.kind() == ToolKind::Shell);
        if let Some([key]) = shell.map(ToolSpec::command_keys) {
            match literal_member(&tokens, at + 1, key, inputs, &mut work)? {
                // A script can name one long input many times.
                Some(command) if commands.insert(command.clone()) => {
                    calls.push(ScriptCall::Command(command.into_owned()));
                }
                Some(_) => {}
                None => unread += 1,
            }
        }
    }
    Some((calls, unread))
}

/// Reading left for one script.
struct Work(usize);

impl Work {
    fn for_script(script: &str) -> Self {
        Self(script.len().saturating_mul(8).saturating_add(1024))
    }

    fn charge(&mut self, bytes: usize) -> Option<()> {
        self.0 = self.0.checked_sub(bytes)?;
        Some(())
    }
}

#[derive(Debug, PartialEq)]
enum Token<'s> {
    /// A name, a keyword or a number.
    Word(&'s str),
    /// A string or a template, with its escapes read.
    Text {
        value: String,
        interpolated: bool,
    },
    /// A bracket, or the start of what a template interpolates, with the position
    /// of its [`Token::Close`]. One that the end of an unclosed text leaves open
    /// has none.
    Open(u8, Option<usize>),
    Close,
    Other(u8),
}

/// The name of the tool that is called with the bracket at `at`, as a member of
/// `tools` by its name or by a string, optional or not. The tools are members of the
/// global `tools`, not of what another object holds under that name.
fn called_tool<'t>(tokens: &'t [Token<'_>], at: usize) -> Option<&'t str> {
    let Some(Token::Open(b'(', _)) = tokens.get(at) else {
        return None;
    };
    let (object, name) = match without_optional(&tokens[..at]) {
        [object @ .., Token::Other(b'.'), Token::Word(name)] => {
            let object = object.strip_suffix(&[Token::Other(b'?')]).unwrap_or(object);
            (object, *name)
        }
        [
            object @ ..,
            Token::Open(b'[', _),
            Token::Text {
                value,
                interpolated: false,
            },
            Token::Close,
        ] => (without_optional(object), value.as_str()),
        _ => return None,
    };
    match object {
        [before @ .., Token::Word("tools")] if is_global(before) => Some(name),
        _ => None,
    }
}

/// `tokens` without the `?.` that they end with.
fn without_optional<'t, 's>(tokens: &'t [Token<'s>]) -> &'t [Token<'s>] {
    let optional = [Token::Other(b'?'), Token::Other(b'.')];
    tokens.strip_suffix(&optional).unwrap_or(tokens)
}

/// Whether a name after `before` is global: a member of no object, or of the global
/// one, which can be in brackets.
fn is_global(before: &[Token<'_>]) -> bool {
    const DOT: Token<'_> = Token::Other(b'.');
    let is_member = |before: &[Token<'_>]| {
        // What is spread is no member.
        matches!(before, [.., Token::Other(b'.' | b'#')]) && !before.ends_with(&[DOT, DOT, DOT])
    };
    if !is_member(before) {
        return true;
    }
    let Some(object) = before.strip_suffix(&[DOT]) else {
        return false;
    };
    let mut object = object.strip_suffix(&[Token::Other(b'?')]).unwrap_or(object);
    let mut brackets = 0;
    while let [inner @ .., Token::Close] = object {
        object = inner;
        brackets += 1;
    }
    let [
        before @ ..,
        Token::Word("globalThis" | "window" | "self" | "global" | "this"),
    ] = object
    else {
        return false;
    };
    let mut before = before;
    for _ in 0..brackets {
        let [outer @ .., Token::Open(b'(', _)] = before else {
            return false;
        };
        before = outer;
    }
    !is_member(before)
}

/// The value of the object's own member `key`, if that is one literal, a list of them
/// or one of `inputs`, and no other member can replace it. The outer `None` is spent
/// [`Work`].
fn literal_member<'t>(
    tokens: &'t [Token<'_>],
    object: usize,
    key: &str,
    inputs: &'t Inputs,
    work: &mut Work,
) -> Option<Option<Cow<'t, str>>> {
    let Some(&Token::Open(b'{', Some(end))) = tokens.get(object) else {
        return Some(None);
    };
    // Otherwise the object is a part of the argument.
    if !matches!(tokens.get(end + 1), Some(Token::Close | Token::Other(b','))) {
        return Some(None);
    }
    let ends = |at: usize| at >= end || tokens[at] == Token::Other(b',');
    let mut found = None;
    let mut stated = 0;
    let mut at = object + 1;
    while at < end {
        let name = match &tokens[at] {
            Token::Word(name) => Some(*name),
            Token::Text {
                value,
                interpolated: false,
            } => Some(value.as_str()),
            _ => None,
        };
        let has_value = tokens[at + 1] == Token::Other(b':');
        if name == Some(key) {
            stated += 1;
            found = match tokens.get(at + 2..end).unwrap_or_default() {
                [
                    Token::Text {
                        value,
                        interpolated: false,
                    },
                    ..,
                ] if has_value && ends(at + 3) => Some(Cow::Borrowed(value.as_str())),
                [Token::Open(b'[', Some(close)), ..] if has_value && ends(close + 1) => {
                    work.charge(close - at)?;
                    literal_list(&tokens[at + 3..*close])
                }
                [
                    Token::Word("inputs"),
                    Token::Other(b'.'),
                    Token::Word(name),
                    ..,
                ] if has_value && ends(at + 5) => {
                    inputs.get(*name).map(|text| text.as_str().into())
                }
                _ => None,
            };
        } else if name.is_none() || !has_value && !ends(at + 1) {
            // A computed or spread member, or an accessor, can be of any name.
            found = None;
        }
        while !ends(at) {
            work.charge(1)?;
            at = match tokens[at] {
                Token::Open(_, Some(close)) => close,
                _ => at,
            } + 1;
        }
        at += 1;
    }
    Some(found.filter(|_| stated == 1))
}

/// The words of a list of literals as one command, as [`Members::command`] joins them.
///
/// [`Members::command`]: crate::tool_operation::Members::command
fn literal_list(items: &[Token<'_>]) -> Option<Cow<'static, str>> {
    let items = items.strip_suffix(&[Token::Other(b',')]).unwrap_or(items);
    let words = items.split(|token| *token == Token::Other(b','));
    let words = words.map(|item| match item {
        [
            Token::Text {
                value,
                interpolated: false,
            },
        ] => Some(value.as_str()),
        _ => None,
    });
    Some(words.collect::<Option<Vec<_>>>()?.join(" ").into())
}

/// What is open where the lexer stands.
struct Frame {
    /// The position of its [`Token::Open`].
    open: usize,
    closed_by: u8,
    /// The template whose interpolation this is, and where that starts.
    template: Option<(usize, usize)>,
}

struct Lexer<'s, 'w> {
    script: &'s str,
    at: usize,
    tokens: Vec<Token<'s>>,
    open: Vec<Frame>,
    work: &'w mut Work,
}

/// How a string or a part of a template ends.
enum TextEnd {
    Closed,
    Interpolates,
    /// The script ends in it.
    Unclosed,
}

impl<'s, 'w> Lexer<'s, 'w> {
    fn read(script: &'s str, work: &'w mut Work) -> Option<Vec<Token<'s>>> {
        let mut lexer = Self {
            script,
            at: 0,
            tokens: Vec::new(),
            open: Vec::new(),
            work,
        };
        while let Some(byte) = lexer.byte(0) {
            let before = lexer.at;
            let goes_on = lexer.token(byte)?;
            lexer.work.charge(lexer.at - before)?;
            if !goes_on {
                // A call that a text never leaves was not made. Elsewhere the text
                // may be none, and hide the calls after it.
                let mut open = lexer.open.iter();
                let in_call = open.any(|frame| called_tool(&lexer.tokens, frame.open).is_some());
                return in_call.then_some(lexer.tokens);
            }
        }
        lexer.open.is_empty().then_some(lexer.tokens)
    }

    fn byte(&self, ahead: usize) -> Option<u8> {
        self.script.as_bytes().get(self.at + ahead).copied()
    }

    /// Reads what starts with `byte`; `false` if the script ends in a text. `None`
    /// if it is no script.
    fn token(&mut self, byte: u8) -> Option<bool> {
        match byte {
            _ if byte.is_ascii_whitespace() => self.at += 1,
            b'/' if self.byte(1) == Some(b'/') => {
                let rest = &self.script[self.at..];
                self.at += rest.find('\n').unwrap_or(rest.len());
            }
            b'/' if self.byte(1) == Some(b'*') => {
                self.at += self.script[self.at + 2..].find("*/")? + 4;
            }
            b'/' if self.starts_value() => match self.regex_len()? {
                Some(len) => {
                    self.at += len;
                    // It is a value that no reader asks for.
                    self.tokens.push(Token::Word("/"));
                }
                None => {
                    self.at += 1;
                    self.tokens.push(Token::Other(byte));
                }
            },
            b'"' | b'\'' | b'`' => {
                self.at += 1;
                let text = self.tokens.len();
                self.tokens.push(Token::Text {
                    value: String::new(),
                    interpolated: false,
                });
                return self.text(text, byte);
            }
            b'(' | b'[' | b'{' => {
                let closed_by = match byte {
                    b'(' => b')',
                    b'[' => b']',
                    _ => b'}',
                };
                self.open(byte, closed_by, None);
                self.at += 1;
            }
            b')' | b']' | b'}' => {
                let frame = self.open.pop().filter(|frame| frame.closed_by == byte)?;
                let close = Some(self.tokens.len());
                if let Token::Open(_, end) = &mut self.tokens[frame.open] {
                    *end = close;
                }
                self.tokens.push(Token::Close);
                self.at += 1;
                if let Some((text, start)) = frame.template {
                    let source = &self.script[start..self.at];
                    self.work.charge(source.len())?;
                    self.push(text, source);
                    return self.text(text, b'`');
                }
            }
            _ if is_name(byte) => {
                let rest = &self.script.as_bytes()[self.at..];
                let len = rest.iter().position(|byte| !is_name(*byte));
                let end = self.at + len.unwrap_or(rest.len());
                self.tokens.push(Token::Word(&self.script[self.at..end]));
                self.at = end;
            }
            _ => {
                self.tokens.push(Token::Other(byte));
                self.at += 1;
            }
        }
        Some(true)
    }

    fn open(&mut self, byte: u8, closed_by: u8, template: Option<(usize, usize)>) {
        self.open.push(Frame {
            open: self.tokens.len(),
            closed_by,
            template,
        });
        self.tokens.push(Token::Open(byte, None));
    }

    fn push(&mut self, text: usize, part: &str) {
        if let Token::Text { value, .. } = &mut self.tokens[text] {
            value.push_str(part);
        }
    }

    /// Reads on in the text at `text` until `quote`, or until a template
    /// interpolates.
    fn text(&mut self, text: usize, quote: u8) -> Option<bool> {
        let mut read = String::new();
        let end = self.text_part(quote, &mut read)?;
        self.push(text, &read);
        if matches!(end, TextEnd::Interpolates) {
            if let Token::Text { interpolated, .. } = &mut self.tokens[text] {
                *interpolated = true;
            }
            self.open(b'$', b'}', Some((text, self.at)));
            self.at += 2;
        }
        Some(!matches!(end, TextEnd::Unclosed))
    }

    fn text_part(&mut self, quote: u8, read: &mut String) -> Option<TextEnd> {
        while let Some(c) = self.script[self.at..].chars().next() {
            match c {
                _ if c == char::from(quote) => {
                    self.at += 1;
                    return Some(TextEnd::Closed);
                }
                '$' if quote == b'`' && self.byte(1) == Some(b'{') => {
                    return Some(TextEnd::Interpolates);
                }
                // No string goes over a line, so this is none.
                '\n' if quote != b'`' => return None,
                '\\' => {
                    self.at += 1;
                    self.escape(read);
                }
                _ => {
                    self.at += c.len_utf8();
                    read.push(c);
                }
            }
        }
        Some(TextEnd::Unclosed)
    }

    /// Reads what follows a backslash. An escape that is none stands for itself.
    fn escape(&mut self, read: &mut String) {
        let rest = &self.script[self.at..];
        let Some(c) = rest.chars().next() else {
            return;
        };
        self.at += c.len_utf8();
        let plain = match c {
            'n' => '\n',
            'r' => '\r',
            't' => '\t',
            'b' => '\u{8}',
            'f' => '\u{c}',
            'v' => '\u{b}',
            '0' => '\0',
            // The line goes on.
            '\n' => return,
            'x' | 'u' => match self.code(c) {
                Some(code) => code,
                None => c,
            },
            _ => c,
        };
        read.push(plain);
    }

    /// The character of a `\x` or `\u` escape; half of one is replaced.
    fn code(&mut self, kind: char) -> Option<char> {
        let hex = |digits: &str| {
            let is_hex = !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_hexdigit());
            is_hex.then(|| u32::from_str_radix(digits, 16).ok())?
        };
        let rest = &self.script[self.at..];
        let (code, len) = if kind == 'x' {
            (hex(rest.get(..2)?)?, 2)
        } else if let Some(braced) = rest.strip_prefix('{') {
            let end = braced.bytes().take(9).position(|byte| byte == b'}')?;
            (hex(&braced[..end])?, end + 2)
        } else {
            let first = hex(rest.get(..4)?)?;
            let second = rest.get(4..10).and_then(|next| next.strip_prefix("\\u"));
            match second.and_then(hex) {
                Some(second)
                    if (0xd800..0xdc00).contains(&first) && (0xdc00..0xe000).contains(&second) =>
                {
                    (0x10000 + ((first - 0xd800) << 10) + (second - 0xdc00), 10)
                }
                _ => (first, 4),
            }
        };
        self.at += len;
        Some(char::from_u32(code).unwrap_or(char::REPLACEMENT_CHARACTER))
    }

    /// Whether a value can start here, so that a slash is no division.
    fn starts_value(&self) -> bool {
        match self.tokens.last() {
            Some(Token::Word(word)) => matches!(
                *word,
                "return" | "typeof" | "case" | "in" | "of" | "await" | "void" | "delete" | "else"
            ),
            Some(Token::Text { .. } | Token::Close) => false,
            Some(Token::Open(..) | Token::Other(_)) | None => true,
        }
    }

    /// The length of the regular expression that starts here, if it ends on its
    /// line. The outer `None` is spent [`Work`].
    fn regex_len(&mut self) -> Option<Option<usize>> {
        let rest = &self.script.as_bytes()[self.at..];
        let (mut in_class, mut escaped) = (false, false);
        for (at, byte) in rest.iter().enumerate().skip(1) {
            self.work.charge(1)?;
            match byte {
                b'\n' => break,
                _ if escaped => escaped = false,
                b'\\' => escaped = true,
                b'[' => in_class = true,
                b']' => in_class = false,
                b'/' if !in_class => return Some(Some(at + 1)),
                _ => {}
            }
        }
        Some(None)
    }
}

fn is_name(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$') || !byte.is_ascii()
}
