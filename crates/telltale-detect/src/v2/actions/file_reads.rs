//! The files a command opens by itself, whatever else the call does.
//!
//! [`super::read_operands`] says which parameters of a call that prints or
//! searches files can be one it reads, also a name one command hands another.
//! Here each command answers alone, and only the programs listed here open what
//! they are given: those that print, copy, pack or encode a file. Any other one
//! may use the file, look at it from outside or make it.

use std::ops::Range;

use regex::Regex;

use super::handed_over::LISTED;
use super::run_forms::{plain, redirections, runs_code};
use super::{joined_script, program, program_words, tokenize};
use crate::v2::http::client_name;
use crate::v2::shell_text::SHELLS;
use telltale_rules::command_effect;

/// A literal path that inline code opens, with the mode it names.
pub(super) const OPENED_IN_CODE: &str = concat!(
    r#"(?:\b(?:open|fopen|readFile(?:Sync)?|createReadStream|file_get_contents)|\b(?:File|IO)\.(?:read|binread|readlines|foreach))"#,
    // A call that only turns the literal into another path may stand between.
    r#"\s*\(\s*(?:[\w.]+\(\s*)*[rbuRBU]{0,2}\\?["']([^"'\\\s]+)\\?["'][\s)]*"#,
    r#"(?:,\s*(?:mode\s*=\s*)?\\?["']([^"'\\]*))?"#,
    r#"|\bPath\(\s*[rR]?\\?["']([^"'\\\s]+)\\?["']\s*\)(?:\.expanduser\(\))?\.read_(?:text|bytes)\b"#,
);

/// Where in `code` the paths stand that inline code opens to read, as `opened`,
/// compiled from [`OPENED_IN_CODE`], finds them.
pub(super) fn opened_in_code<'a>(
    opened: &'a Regex,
    code: &'a str,
) -> impl Iterator<Item = Range<usize>> + 'a {
    opened.captures_iter(code).filter_map(|found| {
        let writes = found.get(2).is_some_and(|mode| {
            let mode = mode.as_str();
            mode.contains(['w', 'a', 'x']) && mode.chars().all(|c| "rwaxbt+".contains(c))
        });
        let path = found.get(1).or(found.get(3)).filter(|_| !writes);
        path.map(|path| path.range())
    })
}

/// Whether a stage runs an interpreter that is no shell, which may hold code of
/// its own in an argument or a here-document.
pub(super) fn runs_script_code(tokens: &[String]) -> bool {
    program(tokens).is_some_and(|word| {
        let name = client_name(word);
        !SHELLS.contains(&name.as_str()) && (runs_code(&name) || matches!(&*name, "php" | "bun"))
    })
}

/// Programs that print, pack or encode the files they are given.
const READERS: [&str; 53] = [
    "cat", "bat", "tac", "nl", "head", "tail", "less", "more", "cut", "sort", "uniq", "fold",
    "paste", "rev", "pr", "split", "awk", "gawk", "sed", "gsed", "perl", "od", "xxd", "hexdump",
    "strings", "dd", "gc", "type", "tar", "bsdtar", "gtar", "zip", "7z", "7za", "gzip", "bzip2",
    "xz", "zstd", "base64", "base32", "uuencode", "gpg", "gpg2", "age", "rage", "openssl",
    "certutil", "robocopy", "pbcopy", "xclip", "xsel", "clip", "wl-copy",
];
/// Programs that copy or move files to their last parameter.
const COPIERS: [&str; 12] = [
    "cp", "mv", "install", "scp", "sftp", "rsync", "rclone", "copy", "move", "xcopy", "cpi", "mi",
];
/// Clients that copy files with their verb `cp`.
const CP_CLIENTS: [&str; 6] = ["docker", "podman", "kubectl", "aws", "gsutil", "gcloud"];

/// The words of a stage, of which an empty one (`grep '' FILE`) stands as its quotes.
pub(super) fn words(stage: &str) -> Vec<String> {
    tokenize(
        &stage
            .replace(" '' ", " \"''\" ")
            .replace(" \"\" ", " '\"\"' "),
    )
}

/// The program a stage starts, past what launches it, and what it is given.
fn launched(tokens: &[String]) -> Option<(String, &[String])> {
    let tokens = joined_script(tokens).unwrap_or(tokens);
    let tokens = &tokens[tokens.len() - program_words(tokens).count()..];
    let at = command_effect::launched_program(tokens)?;
    Some((client_name(&tokens[at]), &tokens[at + 1..]))
}

/// Whether a stage only copies or moves files on this machine.
pub(super) fn copies_here(tokens: &[String]) -> bool {
    let Some((name, words)) = launched(tokens) else {
        return false;
    };
    // `/dev/stdout`, a share of another host, `host:path`.
    let leaves = |(at, word): (usize, &String)| {
        let value = word.split_once('=').map_or(&**word, |(_, value)| value);
        let owner = |option: &String| {
            matches!(
                &**option,
                "--chown" | "--chmod" | "--usermap" | "--groupmap"
            )
        };
        let host = |(host, _): (&str, &str)| !host.starts_with('-') && !host.contains('/');
        value.starts_with("/dev/")
            || word.starts_with("\\\\")
            || word.eq_ignore_ascii_case("-tosession")
            || name == "rsync"
                && word.split_once(':').is_some_and(host)
                && !(at > 0 && owner(&words[at - 1]))
    };
    let copies = match &*name {
        "dd" => words.iter().any(|word| word.starts_with("of=")),
        "scp" | "sftp" | "rclone" => false,
        name => COPIERS.contains(&name) || matches!(name, "copy-item" | "move-item" | "robocopy"),
    };
    copies && !words.iter().enumerate().any(leaves)
}

/// The parameters of a stage whose files its program opens.
pub(super) fn opened_operands(tokens: &[String]) -> Vec<String> {
    let Some((name, given)) = launched(tokens) else {
        return Vec::new();
    };
    let (mut words, _) = redirections(given);
    // The end of a PowerShell block is no parameter.
    words.retain(|word| *word != "}");
    if matches!(&*name, "grep" | "egrep" | "fgrep" | "rg") {
        return searched(&name, words);
    }
    let verb = words.iter().position(|word| *word == "cp");
    if let Some(verb) = verb.filter(|_| CP_CLIENTS.contains(&name.as_str())) {
        words.drain(..=verb);
        // These take one source and then the target. Options may follow.
        let one = matches!(&*name, "docker" | "podman" | "kubectl" | "aws");
        if one
            && words
                .iter()
                .take_while(|word| !word.starts_with('-'))
                .count()
                >= 2
        {
            words.truncate(2);
        }
    } else if !COPIERS.contains(&&*name) && !matches!(&*name, "copy-item" | "move-item") {
        let long = matches!(&*name, "get-content" | "compress-archive" | "ssh-keygen");
        if !(long || READERS.contains(&&*name)) || !prints(&name, &words) {
            return Vec::new();
        }
        if matches!(&*name, "tar" | "bsdtar" | "gtar") {
            leave_out_archive(&mut words);
        }
        return without_outputs(&name, words);
    }
    // The last parameter is where it writes, unless an option says it.
    let target = |word: &&String| {
        let short = matches!(&*name, "cp" | "mv" | "install") && !word.starts_with("--");
        let options = word.strip_prefix('-').filter(|_| short).unwrap_or_default();
        options.chars().find(|c| "tSmog".contains(*c)) == Some('t')
            || word.starts_with("--target")
            || word.to_ascii_lowercase().starts_with("-dest")
    };
    let named = words.iter().any(target);
    let mut opened = without_outputs(&name, words);
    if !named {
        let last = opened.iter().rposition(|word| !word.starts_with('-'));
        last.map(|last| opened.remove(last));
    }
    opened
}

/// Long options of `rg` with a value, but for those that name files to search.
const RG_VALUED: &str = "after-context before-context color colors context context-separator \
    dfa-size-limit encoding engine field-context-separator field-match-separator file generate \
    hostname-bin hyperlink-format ignore-file max-columns max-count max-depth max-filesize \
    maxdepth path-separator pre pre-glob regex-size-limit regexp replace sort sortr threads type \
    type-add type-clear type-not";
/// The same of `grep`, whose `--color` takes one only behind `=`.
const GREP_VALUED: &str = "after-context before-context binary-files context devices directories \
    exclude exclude-dir exclude-from file group-separator label max-count regexp";

/// The files a search reads: those it is given after its pattern, and those whose name
/// limits it.
fn searched(name: &str, words: Vec<&String>) -> Vec<String> {
    // The options that take a value, which can be the next word.
    let (valued, long) = match name {
        "rg" => ("ABCEMTdefgjmrt", RG_VALUED),
        _ => ("ABCDdefm", GREP_VALUED),
    };
    let mut opened = Vec::new();
    let mut given = Vec::new();
    let mut pattern = false;
    let mut words = words.into_iter();
    while let Some(word) = words.next() {
        if word == "--" {
            given.extend(words.by_ref().cloned());
        } else if let Some(option) = word.strip_prefix("--") {
            let (option, value) = match option.split_once('=') {
                Some((option, _)) => (option, Some(word)),
                None => (option, None),
            };
            pattern |= matches!(option, "regexp" | "file");
            match option {
                "include" | "glob" | "iglob" => {
                    opened.extend(value.or_else(|| words.next()).cloned())
                }
                _ if value.is_none() && long.split_whitespace().any(|long| long == option) => {
                    words.next();
                }
                _ => {}
            }
        } else if let Some(option) = word.strip_prefix('-').filter(|option| !option.is_empty()) {
            let Some(at) = option.find(|c| valued.contains(c)) else {
                continue;
            };
            let value = match &option[at + 1..] {
                "" => words.next().cloned(),
                value => Some(value.to_owned()),
            };
            match &option[at..=at] {
                "g" => opened.extend(value),
                "e" | "f" => pattern = true,
                _ => {}
            }
        } else {
            given.push(word.clone());
        }
    }
    // `!NAME` leaves files out.
    opened.retain(|word| !word.contains('!'));
    opened.extend(given.into_iter().skip(usize::from(!pattern)));
    opened
}

/// Whether the options of a reader leave its files as they are and show what they
/// hold: `sed -i` edits them, `tar x` and `ssh-keygen -t` make them.
pub(super) fn prints(name: &str, words: &[&String]) -> bool {
    let has = |listed: &[&str]| words.iter().any(|word| listed.contains(&&***word));
    // The letters of each word of short options in front of the first one in `end`,
    // which takes a value.
    let flags = |end: &'static [char]| {
        let short = words.iter().filter_map(|word| word.strip_prefix('-'));
        let short = short.filter(|flags| !flags.starts_with('-'));
        short.map(move |flags| flags.split(end).next().unwrap_or_default())
    };
    match name {
        // Its first word is one of options without a dash too.
        "tar" | "bsdtar" | "gtar" => {
            let bare = words.first().filter(|word| !word.starts_with('-'));
            has(&["--create", "--append", "--update"])
                || bare
                    .map(|word| &***word)
                    .into_iter()
                    .chain(flags(&['f']))
                    .any(|flags| flags.contains(['c', 'r', 'u']) && !flags.contains('x'))
        }
        "zip" => !has(&["-d", "--delete"]),
        "7z" | "7za" => words
            .first()
            .is_some_and(|verb| matches!(&***verb, "a" | "u")),
        "certutil" => words.iter().any(|word| {
            let verb = word.trim_start_matches(['-', '/']).to_ascii_lowercase();
            verb != **word && matches!(&*verb, "encode" | "encodehex" | "dump")
        }),
        "ssh-keygen" => {
            flags(&[]).any(|flags| flags.trim_start_matches(['q', 'v']).starts_with(['y', 'e']))
        }
        "sed" | "gsed" => {
            !flags(&['e', 'f', 'l']).any(|flags| flags.contains(['i', 'I']))
                && !words.iter().any(|word| word.starts_with("--in-place"))
        }
        "awk" | "gawk" => !words.iter().any(|word| word.ends_with("inplace")),
        // It prints its files with `-n` or `-p`.
        "perl" => {
            let flags = flags(&['e', 'E', 'F', 'I', 'M', 'm', 'x']).collect::<String>();
            flags.contains(['n', 'p']) && !flags.contains('i')
        }
        _ => true,
    }
}

/// Takes the archive that a `tar` writes out of its parameters, where it is certain
/// which one that is: the value of `--file`, or of an `f` behind letters that take none.
fn leave_out_archive(words: &mut Vec<&String>) {
    let flags = |letters: &str| {
        letters
            .chars()
            .all(|c| "cruzjJZavpPhkmoSlnwUiB".contains(c))
    };
    // Whether an option takes no value, so that what follows it is one as well.
    let takes_none = |word: &str| match word.strip_prefix("--") {
        Some(option) => matches!(
            option,
            "create" | "append" | "update" | "verbose" | "gzip" | "bzip2" | "xz" | "zstd"
        ),
        None => word.strip_prefix('-').is_none_or(flags),
    };
    let mut at = 0;
    while let Some(word) = words.get(at).filter(|word| **word != "--") {
        let before = at == 0 || takes_none(words[at - 1]);
        // The first word can be one of options without a dash.
        let letters = match word.strip_prefix('-') {
            None if at == 0 => Some(word.as_str()),
            letters => letters,
        };
        let named = word.as_str() == "--file"
            || letters
                .and_then(|letters| letters.strip_suffix('f'))
                .is_some_and(flags);
        if before && word.starts_with("--file=") {
            words.remove(at);
        } else if before && named && words.get(at + 1).is_some_and(|file| is_one(file)) {
            words.remove(at + 1);
        }
        at += 1;
    }
}

/// Whether a word is one file: it is not expanded, nor does it stand for a list.
fn is_one(word: &str) -> bool {
    plain(word) && word != LISTED
}

/// The short options of a program whose value is no file that it opens.
fn valued(program: &str) -> &'static str {
    match program {
        "scp" => "DFJPSXcilo",
        "sftp" => "BDFJPRSXbcilos",
        "rsync" => "BMTef",
        "sort" => "STkot",
        "gpg" | "gpg2" => "Noru",
        "age" | "rage" => "Rior",
        "base64" | "base32" | "uuencode" => "bow",
        "zstd" => "DTo",
        "less" => "ko",
        "7z" | "7za" => "ox",
        _ => "",
    }
}

/// Parameters without what an option says is no input: where the program writes,
/// what it leaves out, or a key it works with.
fn without_outputs(program: &str, words: Vec<&String>) -> Vec<String> {
    let mut opened = Vec::new();
    let mut words = words.into_iter().peekable();
    while let Some(word) = words.next() {
        let (option, value) = match word.split_once('=') {
            Some((option, _)) => (option, true),
            None => (word.as_str(), false),
        };
        // What follows these is left out, up to the next option.
        let left_out = match program {
            "zip" => {
                let short = option.starts_with('-') && !option.starts_with("--");
                option == "--exclude" || (short && option.ends_with('x'))
            }
            "robocopy" => matches!(&*option.to_ascii_lowercase(), "/xf" | "/xd"),
            _ => false,
        };
        if left_out {
            while words
                .next_if(|next| !next.starts_with(&option[..1]))
                .is_some()
            {}
            continue;
        }
        let Some(named) = option.strip_prefix('-') else {
            // `NAME=FILE` is a setting to all but `dd`.
            if !value || option.contains('/') || (program == "dd" && option == "if") {
                opened.push(word.clone());
            }
            continue;
        };
        // The value of a short option is the rest of its word or the next one.
        let short = Some(named).filter(|named| !named.starts_with('-'));
        let short = short.and_then(|named| {
            let at = named.find(|c| valued(program).contains(c))?;
            Some(at + 1 == named.len())
        });
        let named = named.trim_start_matches('-').to_ascii_lowercase();
        let holds = |parts: &[&str]| parts.iter().any(|part| named.contains(part));
        let other = named.starts_with("out")
            || named.starts_with("dest")
            || named.starts_with("exclude")
            || holds(&["key", "cert", "identity"]);
        let flag =
            named.starts_with("no-") || (named.starts_with("exclude-") && named != "exclude-from");
        if short.is_none() && !other {
            opened.push(word.clone());
        } else if !value && short.unwrap_or(!flag) {
            words.next_if(|next| !next.starts_with('-'));
        }
    }
    opened
}
