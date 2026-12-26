//! The files a command opens by itself, whatever else the call does.
//!
//! [`super::read_operands`] says which parameters of a call that prints or
//! searches files can be one it reads, also a name one command hands another.
//! Here each command answers alone, so a name counts only where its own program
//! opens the file. Any program can pass a file on, so the lists say what does not:
//! programs that look at a file from outside, name it, or make it, and options
//! that hand a client its key or settings, as `ssh -i` does.

use std::ops::Range;

use regex::Regex;

use super::run_forms::{redirections, runs_code};
use super::{joined_script, program, without_pattern};
use crate::v2::http::client_name;
use crate::v2::shell_text::SHELLS;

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

/// The first variable a word names, as `$NAME` or `${NAME}`, with what stands before
/// and after it.
pub(super) fn variable(word: &str) -> Option<(&str, &str, &str)> {
    let (before, rest) = word.split_once('$')?;
    if let Some(braced) = rest.strip_prefix('{') {
        let (name, after) = braced.split_once('}')?;
        return Some((before, name, after));
    }
    let end = rest.find(|c: char| !c.is_ascii_alphanumeric() && c != '_');
    let (name, after) = rest.split_at(end.unwrap_or(rest.len()));
    Some((before, name, after))
}

/// The parameters of a stage whose files its program opens.
pub(super) fn opened_operands(tokens: &[String]) -> Vec<String> {
    let tokens = joined_script(tokens).unwrap_or(tokens);
    let Some(word) = program(tokens) else {
        return Vec::new();
    };
    let name = client_name(word);
    let at = tokens.iter().position(|token| std::ptr::eq(token, word));
    let args = &tokens[at.map_or(tokens.len(), |at| at + 1)..];
    let (mut words, _) = redirections(args);
    match name.as_str() {
        name if only_names_files(name) || edits_in_place(name, args) => return Vec::new(),
        // Without one of these it makes a key, or changes one in place.
        "ssh-keygen" if !args.iter().any(|word| prints_public_key(word)) => return Vec::new(),
        // Its files go into a container by name, but for a copy.
        "docker" | "podman" if args.first().is_none_or(|word| word != "cp") => return Vec::new(),
        "cp" | "mv" | "install" | "scp" | "rsync" | "docker" | "podman" | "copy" | "move"
        | "copy-item" | "move-item" | "cpi" | "mi" => {
            // The last parameter is where it writes, unless an option says it.
            let named = |word: &&String| word.starts_with("-t") || word.starts_with("--target");
            if !(matches!(&*name, "cp" | "mv" | "install") && words.iter().any(named)) {
                words.pop();
            }
        }
        _ => {}
    }
    if matches!(name.as_str(), "grep" | "egrep" | "fgrep" | "rg") {
        let mut opened = without_pattern(args);
        opened.retain(|word| !word.starts_with("--exclude"));
        return opened;
    }
    let mut opened = Vec::new();
    let mut words = words.into_iter().peekable();
    while let Some(word) = words.next() {
        let (option, value) = match word.split_once('=') {
            Some((option, value)) => (option, Some(value)),
            None => (word.as_str(), None),
        };
        if option == "-x" && matches!(name.as_str(), "zip" | "7z") {
            break;
        }
        if names_no_input(&name, option, value.is_some()) {
            if value.is_none() {
                words.next_if(|next| !next.starts_with('-'));
            }
            continue;
        }
        opened.push(word.clone());
    }
    opened
}

/// A program that opens no file its parameters name: it looks at the file from
/// outside, prints or records the name, makes the file, or runs it.
fn only_names_files(name: &str) -> bool {
    matches!(
        name,
        // The shell's own words.
        "echo" | "printf" | "print" | "test" | "[" | "[[" | "export" | "set" | "unset" | "local"
            | "declare" | "typeset" | "readonly" | "alias" | "cd" | "pushd" | "popd" | "command"
            | "which" | "whereis" | "for" | "select" | "case" | "in" | "function" | "exit"
            | "return" | "trap" | ":" | "true" | "false"
            // What a file is, where it is and who may read it.
            | "ls" | "dir" | "stat" | "file" | "du" | "df" | "tree" | "basename" | "dirname"
            | "realpath" | "readlink" | "chmod" | "chown" | "chgrp" | "chattr" | "lsattr"
            | "setfacl" | "getfacl" | "chcon" | "restorecon" | "attrib" | "icacls" | "takeown"
            | "wc" | "cksum" | "md5" | "md5sum" | "shasum" | "sha1sum" | "sha256sum" | "sha512sum"
            | "b2sum" | "get-filehash" | "test-path" | "resolve-path" | "split-path" | "join-path" | "get-item" | "gi"
            | "get-childitem" | "gci" | "get-acl" | "set-acl" | "find"
            // Makes, removes, links or writes one.
            | "rm" | "rmdir" | "unlink" | "shred" | "del" | "erase" | "remove-item" | "ri"
            | "touch" | "truncate" | "mkdir" | "mktemp" | "new-item" | "ni" | "ln" | "tee"
            | "set-content" | "add-content" | "out-file" | "clear-content" | "mkcert"
            // Shows the file to a user, not to what ran the command.
            | "vi" | "vim" | "nvim" | "nano" | "emacs" | "code" | "cursor" | "subl" | "open"
            | "xdg-open"
            // Uses a key, or a name in a repository, without showing the file.
            | "ssh" | "ssh-add" | "ssh-copy-id" | "keychain" | "git"
    )
}

/// Whether an option of `ssh-keygen` reads a private key to print its public half.
fn prints_public_key(word: &str) -> bool {
    let cluster = word.strip_prefix('-').unwrap_or_default();
    cluster.starts_with(['y', 'e'])
}

/// Whether what an option of `program` takes is no file it reads for its content:
/// where it writes, what it leaves out, or the key and settings a client works with.
/// A `setting` has its value in the same word, after `=`.
fn names_no_input(program: &str, option: &str, setting: bool) -> bool {
    let named = option.trim_start_matches('-');
    let word = named.len() == option.len();
    let named = named.to_ascii_lowercase();
    // `NAME=FILE` sets something: where `dd` writes, or a key to work with.
    if word {
        return setting && (program == "dd" && option == "of" || named.contains("key"));
    }
    let holds = |parts: &[&str]| parts.iter().any(|part| named.contains(part));
    match option {
        "-i" => matches!(
            program,
            "scp" | "sftp" | "sshfs" | "sshpass" | "autossh" | "age" | "rage"
        ),
        "-E" => program == "curl",
        "-o" | "-K" => true,
        _ => {
            named.starts_with("out")
                || holds(&["key", "cert", "identity", "env", "exclude"])
                || matches!(named.as_str(), "ignore" | "ignore-path" | "ignore-file")
        }
    }
}

/// Whether a stream editor writes its files in place instead of printing them.
fn edits_in_place(program: &str, args: &[String]) -> bool {
    match program {
        "sed" | "gsed" => args
            .iter()
            .any(|word| word.starts_with("-i") || word.starts_with("--in-place")),
        "perl" => args.iter().any(|word| {
            let cluster = word.strip_prefix('-').unwrap_or_default();
            let flags = cluster.find(|c: char| !c.is_ascii_alphabetic());
            cluster[..flags.unwrap_or(cluster.len())]
                .split(['e', 'M', 'I'])
                .next()
                .is_some_and(|flags| flags.contains('i'))
        }),
        _ => false,
    }
}
