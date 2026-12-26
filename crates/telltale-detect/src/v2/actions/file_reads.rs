//! The files a command opens by itself, whatever else the call does.
//!
//! [`super::read_operands`] says which parameters of a call that prints or
//! searches files can be one it reads, also a name one command hands another.
//! Here each command answers alone, and only the programs listed here open what
//! they are given: those that print, copy, pack or encode a file. Any other one
//! may use the file, look at it from outside or make it.

use std::ops::Range;

use regex::Regex;

use super::run_forms::{redirections, runs_code};
use super::{joined_script, program, program_words, without_pattern};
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
    let leaves = |word: &String| {
        word.contains("/dev/")
            || word.starts_with("\\\\")
            || word.eq_ignore_ascii_case("-tosession")
            || (name == "rsync" && !word.starts_with('-'))
                && word
                    .split_once(':')
                    .is_some_and(|(host, _)| !host.contains('/'))
    };
    let copies = match &*name {
        "dd" => words.iter().any(|word| word.starts_with("of=")),
        "scp" | "sftp" | "rclone" => false,
        name => COPIERS.contains(&name) || matches!(name, "copy-item" | "move-item" | "robocopy"),
    };
    copies && !words.iter().any(leaves)
}

/// The parameters of a stage whose files its program opens.
pub(super) fn opened_operands(tokens: &[String]) -> Vec<String> {
    let Some((name, given)) = launched(tokens) else {
        return Vec::new();
    };
    let (mut words, _) = redirections(given);
    // The end of a PowerShell block is no parameter.
    words.retain(|word| *word != "}");
    if matches!(name.as_str(), "grep" | "egrep" | "fgrep" | "rg") {
        // The value of an option can read as a file here, but a bare key name is a
        // word it searches for.
        let mut opened = without_pattern(given);
        opened.retain(|word| {
            !word.starts_with("--exclude")
                && !(word.starts_with("id_") && !word.contains(['/', '\\', '=']))
        });
        return opened;
    }
    let verb = words.iter().position(|word| *word == "cp");
    if let Some(verb) = verb.filter(|_| CP_CLIENTS.contains(&name.as_str())) {
        words.drain(..=verb);
    } else if !COPIERS.contains(&&*name) && !matches!(&*name, "copy-item" | "move-item") {
        let long = matches!(&*name, "get-content" | "compress-archive" | "ssh-keygen");
        if !(long || READERS.contains(&&*name)) || !prints(&name, &words) {
            return Vec::new();
        }
        return without_outputs(&name, words);
    }
    // The last parameter is where it writes, unless an option says it.
    let target = |word: &&String| {
        let option = word.starts_with("--target") || word.starts_with("-t");
        option || word.to_ascii_lowercase().starts_with("-dest")
    };
    if !words.iter().any(target) || matches!(&*name, "rsync" | "scp") {
        let last = words.iter().rposition(|word| !word.starts_with('-'));
        last.map(|last| words.remove(last));
    }
    without_outputs(&name, words)
}

/// Whether the options of a reader leave its files as they are and show what they
/// hold: `sed -i` edits them, `tar x` and `ssh-keygen -t` make them.
pub(super) fn prints(name: &str, words: &[&String]) -> bool {
    // The letters of each word of short options, which `tar` takes without a dash.
    let mut clusters = words.iter().enumerate().filter_map(|(at, word)| {
        let bare = at == 0 && !word.starts_with('-') && name.ends_with("tar");
        let letters = word.strip_prefix('-').or(bare.then_some(word.as_str()))?;
        let end = letters.find(|c: char| !c.is_ascii_alphabetic());
        Some(&letters[..end.unwrap_or(letters.len())])
    });
    match name {
        "tar" | "bsdtar" | "gtar" => {
            words.iter().any(|word| *word == "--create")
                || clusters.any(|flags| flags.contains(['c', 'r', 'u']) && !flags.contains('x'))
        }
        "7z" | "7za" => words.first().is_some_and(|verb| *verb == "a"),
        "ssh-keygen" => clusters.any(|flags| flags.starts_with(['y', 'e'])),
        "sed" | "gsed" => {
            !clusters.any(|flags| flags.starts_with('i'))
                && !words.iter().any(|word| word.starts_with("--in-place"))
        }
        // It prints its files with `-n` or `-p`; what follows an `e` is code.
        "perl" => {
            let flags = clusters.filter_map(|flags| flags.split(['e', 'M', 'I']).next());
            let flags = flags.collect::<String>();
            flags.contains(['n', 'p']) && !flags.contains('i')
        }
        _ => true,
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
        let Some(named) = option.strip_prefix('-') else {
            // `NAME=FILE` is a setting to all but `dd`.
            if !value || option.contains('/') || (program == "dd" && option == "if") {
                opened.push(word.clone());
            }
            continue;
        };
        if option == "-x" && program == "zip" {
            break;
        }
        let named = named.trim_start_matches('-').to_ascii_lowercase();
        let holds = |parts: &[&str]| parts.iter().any(|part| named.contains(part));
        let other = match option {
            "-i" => matches!(program, "scp" | "sftp" | "age" | "rage"),
            "-o" => !matches!(program, "od" | "strings" | "hexdump"),
            _ => {
                named.starts_with("out")
                    || named.starts_with("dest")
                    || holds(&["key", "cert", "identity", "exclude"])
            }
        };
        if !other {
            opened.push(word.clone());
        } else if !value {
            words.next_if(|next| !next.starts_with('-'));
        }
    }
    opened
}
