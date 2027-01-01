//! The calls that a code-mode script writes out. The harness runs the script, which
//! is JavaScript; nothing of it is run or evaluated here. It is split into tokens, so
//! that strings, comments and nested values are told from calls, and a value is
//! taken only where it is one literal. Which tools a script can call, and under what
//! key they take a command, is for the table of its harness to say.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use telltale_schema::observation::{ToolKind, ToolOperation};

use crate::tool_operation::ToolSpec;

/// The texts that stand in a script outside its code, by their name in the global
/// `inputs`.
pub(crate) type Inputs = BTreeMap<String, String>;

/// What a harness's scripts can do.
#[derive(Clone, Copy, Default)]
pub(crate) struct Form {
    /// A shell tool takes its command as a list of words too.
    pub(crate) lists: bool,
    /// A script that has no `tools.` and may run what it does not write out is a command
    /// itself, beside those it does write out.
    pub(crate) whole: bool,
}

/// The calls a code-mode script names: the command of each shell tool of `tools` it
/// calls and the patch of each `tools.apply_patch(…)`, where they are written out.
/// They stand in place of the script, which is JavaScript and never shell input;
/// nothing is executed or evaluated, so a command or patch built at run time is
/// not read.
///
/// `None` for a script that names no tool, and for one that cannot be read
/// ([`literal_calls`]).
pub(crate) fn script_calls(
    script: &str,
    tools: &[ToolSpec],
    inputs: &Inputs,
    form: Form,
) -> Option<ToolOperation> {
    if !names_a_tool(script) {
        return None;
    }
    let mut operation = ToolOperation::new(ToolKind::Other).with_replaces_command();
    let mut written = Vec::new();
    let (calls, rest) = literal_calls(script, tools, inputs, form)?;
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
    if let Some(rest) = rest {
        operation = operation.with_command(rest);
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
        .is_none_or(|(tokens, ..)| (0..tokens.len()).any(|at| called_tool(&tokens, at).is_some()))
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

/// The calls of `script` that state a literal, or name one of `inputs`, and the rest of
/// its text where that is a command too ([`Form::whole`]). `None` if it cannot be read:
/// its brackets do not match, or it takes more reading than [`Work`] allows.
///
/// The rest has no comment and none of the literals read here: an observation drops all
/// operands of a call that are longer together than its arguments. Where a slash could
/// start a regular expression that hides a quote or a comment, the comments stay, and
/// the rest is always a command, as the calls seen may not be all.
fn literal_calls(
    script: &str,
    tools: &[ToolSpec],
    inputs: &Inputs,
    form: Form,
) -> Option<(Vec<ScriptCall>, Option<String>)> {
    let mut work = Work::for_script(script);
    let (tokens, starts, comments) = Lexer::read(script, &mut work)?;
    let doubt = comments.is_none();
    let mut gaps = comments.unwrap_or_default();
    let place = |from: usize, to: usize| {
        let end = starts.get(to).copied().unwrap_or(script.len());
        starts[from]..end
    };
    let (mut calls, mut commands) = (Vec::new(), BTreeSet::new());
    let tools_at = |at: &usize| tokens[*at] == Token::Word("tools") && is_global(&tokens[..*at]);
    let uses = (0..tokens.len()).filter(tools_at).collect::<Vec<_>>();
    let dotted = uses
        .iter()
        .any(|at| tokens.get(at + 1) == Some(&Token::Other(b'.')));
    let mut unread = uses.len();
    for at in 0..tokens.len() {
        let Some(name) = called_tool(&tokens, at) else {
            continue;
        };
        unread -= 1;
        if name == "apply_patch" {
            if let Some(Token::Text { value, .. }) = tokens.get(at + 1) {
                calls.push(ScriptCall::Patch(value.clone()));
                gaps.push(place(at + 1, at + 2));
            }
            continue;
        }
        let spec = tools.iter().find(|spec| spec.name() == name);
        // One of these can run what it is given, and nothing says what that is.
        unread += usize::from(spec.is_none() || name == "write_stdin");
        let shell = spec.filter(|spec| spec.kind() == ToolKind::Shell);
        if let Some([key]) = shell.map(ToolSpec::command_keys) {
            let list = form.lists;
            match literal_member(&tokens, at + 1, key, inputs, list, &mut work)? {
                Some((command, literal)) => {
                    gaps.push(place(literal.start, literal.end));
                    // A script can name one long input many times.
                    if commands.insert(command.clone()) {
                        calls.push(ScriptCall::Command(command.into_owned()));
                    }
                }
                None => unread += 1,
            }
        }
    }
    if !form.whole || unread == 0 && !doubt || dotted {
        return Some((calls, None));
    }
    let (mut rest, mut from) = (String::with_capacity(script.len()), 0);
    gaps.sort_unstable_by_key(|gap| gap.start);
    for gap in gaps {
        // A gap in another is gone with it.
        if gap.start >= from {
            rest.push_str(&script[from..gap.start]);
            rest.extend((!gap.is_empty()).then_some(' '));
            from = gap.end;
        }
    }
    rest.push_str(&script[from..]);
    Some((calls, Some(rest)))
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
/// or one of `inputs`, and no other member can replace it, with the tokens that state
/// it. The outer `None` is spent [`Work`].
fn literal_member<'t>(
    tokens: &'t [Token<'_>],
    object: usize,
    key: &str,
    inputs: &'t Inputs,
    lists: bool,
    work: &mut Work,
) -> Option<Option<(Cow<'t, str>, Range<usize>)>> {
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
                ] if has_value && ends(at + 3) => {
                    Some((Cow::Borrowed(value.as_str()), at + 2..at + 3))
                }
                [Token::Open(b'[', Some(close)), ..] if lists && has_value && ends(close + 1) => {
                    work.charge(close - at)?;
                    literal_list(&tokens[at + 3..*close]).map(|text| (text, at + 2..close + 1))
                }
                [
                    Token::Word("inputs"),
                    Token::Other(b'.'),
                    Token::Word(name),
                    ..,
                ] if has_value && ends(at + 5) => {
                    let input = inputs.get(*name);
                    input.map(|text| (text.as_str().into(), at + 2..at + 5))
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

/// The tokens of a script, where each starts, and its comments, if what looks like one
/// surely is.
type Lexed<'s> = (Vec<Token<'s>>, Vec<usize>, Option<Vec<Range<usize>>>);

struct Lexer<'s, 'w> {
    script: &'s str,
    at: usize,
    tokens: Vec<Token<'s>>,
    /// Where each of them starts.
    starts: Vec<usize>,
    comments: Option<Vec<Range<usize>>>,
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
    fn read(script: &'s str, work: &'w mut Work) -> Option<Lexed<'s>> {
        let mut lexer = Self {
            script,
            at: 0,
            tokens: Vec::new(),
            starts: Vec::new(),
            comments: Some(Vec::new()),
            open: Vec::new(),
            work,
        };
        while let Some(byte) = lexer.byte(0) {
            let before = lexer.at;
            let goes_on = lexer.token(byte)?;
            lexer.starts.resize(lexer.tokens.len(), before);
            lexer.work.charge(lexer.at - before)?;
            if !goes_on {
                // A call that a text never leaves was not made. Elsewhere the text
                // may be none, and hide the calls after it.
                let mut open = lexer.open.iter();
                let in_call = open.any(|frame| called_tool(&lexer.tokens, frame.open).is_some());
                return in_call.then_some((lexer.tokens, lexer.starts, lexer.comments));
            }
        }
        lexer
            .open
            .is_empty()
            .then_some((lexer.tokens, lexer.starts, lexer.comments))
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
                let (from, rest) = (self.at, &self.script[self.at..]);
                let ends = ['\n', '\r', '\u{2028}', '\u{2029}'];
                let end = rest.find(ends).unwrap_or(rest.len());
                self.at += end;
                self.comment(from);
                // Two of them are no ASCII, and would be read as part of a name.
                if rest[end..].starts_with(['\u{2028}', '\u{2029}']) {
                    self.at += '\u{2028}'.len_utf8();
                }
            }
            b'/' if self.byte(1) == Some(b'*') => {
                let from = self.at;
                self.at += self.script[self.at + 2..].find("*/")? + 4;
                self.comment(from);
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
            // Behind a bracket it can be either, as in `if (a) /b/.test(c)`.
            b'/' if self.comments.is_some() && self.tokens.last() == Some(&Token::Close) => {
                if let Some(len) = self.regex_len()? {
                    let hidden = &self.script[self.at..self.at + len];
                    if hidden.contains(['"', '\'', '`'])
                        || hidden.contains("/*")
                        || hidden.contains("//")
                    {
                        self.comments = None;
                    }
                }
                self.at += 1;
                self.tokens.push(Token::Other(byte));
            }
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

    /// Notes the comment from `from` to here.
    fn comment(&mut self, from: usize) {
        let here = from..self.at;
        self.comments
            .iter_mut()
            .for_each(|all| all.push(here.clone()));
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
