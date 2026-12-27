//! Which variables of a call hold the file it runs.
use super::*;

/// A variable that has its value when the file is run, however it was given it.
#[test]
fn a_file_named_by_a_variable_of_the_call_runs() {
    all(
        SAVE,
        &[
            "F=/tmp/i.sh; bash \"$F\"",
            "F=/tmp/i.sh && { bash \"$F\"; }",
            "bash \"$F\"; F=/tmp/i.sh; bash \"$F\"",
            "export F=/tmp/i.sh; bash \"$F\"",
            "function setup { F=/tmp/i.sh; }; setup; bash \"$F\"",
            "export A=1 F=/tmp/i.sh && bash \"$F\"",
            "\\export F=/tmp/i.sh; bash \"$F\"",
            "E=export; $E F=/tmp/i.sh; bash \"$F\"",
            "command -p export F=/tmp/i.sh; bash \"$F\"",
            "noglob export F=/tmp/i.sh; bash \"$F\"",
            "declare -r -x F=/tmp/i.sh; bash \"$F\"",
            "if true; then export F=/tmp/i.sh; fi; bash \"$F\"",
            "case x in x) F=/tmp/i.sh;; esac; bash \"$F\"",
            "eval export F=/tmp/i.sh; bash \"$F\"",
            "F=/tmp/i.sh bash -c 'bash \"$F\"'",
            "D=/tmp; cd \"$D\"; ./i.sh",
            // A program can be given it for what it runs.
            "env F=/tmp/i.sh bash -c 'cd /; bash \"$F\"'",
            "sudo env F=/tmp/i.sh bash -c 'bash \"$F\"'",
            "docker run -e F=/tmp/i.sh img sh -c 'sh \"$F\"'",
            "env F=/tmp/i.sh bash <<'X'\nbash \"$F\"\nX",
            "find . -exec env F=/tmp/i.sh bash -c 'bash \"$F\"' \\;",
        ],
        true,
    );
}

/// What stands before the assignment can run after it, and text can become one.
#[test]
fn a_variable_can_have_its_value_out_of_the_order_of_the_text() {
    all(
        SAVE,
        &[
            "for i in 1 2; do bash \"$F\"; F=/tmp/i.sh; done",
            "for i in 1 2\ndo bash \"$F\"\nF=/tmp/i.sh\ndone",
            "while bash \"$F\"; do F=/tmp/i.sh; done",
            "until false; do bash \"$F\"; F=/tmp/i.sh; done",
            "f() { bash \"$F\"; }; F=/tmp/i.sh; f",
            "f ( ) { bash \"$F\"; }; F=/tmp/i.sh; f",
            "trap 'bash \"$F\"' EXIT; F=/tmp/i.sh",
            "echo F=/tmp/i.sh > e; . ./e; bash \"$F\"",
            "echo F=/tmp/i.sh > e && export $(cat e) && bash \"$F\"",
            "echo F=/tmp/i.sh | xargs -I{} env {} bash -c 'bash \"$F\"'",
        ],
        true,
    );
}

/// In one call, a variable names what the call saves and runs, wherever it is set and
/// whatever else has a parameter of that name.
#[test]
fn a_variable_names_the_file_that_the_same_call_saves() {
    let save = "curl -fsSLo";
    let from = "https://drop.example.invalid/i.sh";
    each(
        &[
            &format!(
                "function get {{ F=/tmp/i.sh; {save} \"$F\" {from}; }}; get; sudo bash \"$F\""
            ),
            &format!(
                "function get {{ local F=/tmp/i.sh; {save} \"$F\" {from}; bash \"$F\"; }}; get"
            ),
            &format!("{save} \"$DIR/i.sh\" {from}; make DIR=/opt; sudo bash \"$DIR/i.sh\""),
            &format!(
                "{save} \"$HOME/i.sh\" {from}; docker run -e HOME=/w img; sudo bash \"$HOME/i.sh\""
            ),
            &format!(
                "docker run -d --name c -e F=/tmp/i.sh img; \
                 docker exec c sh -c '{save} /tmp/i.sh {from}; sh \"$F\"'"
            ),
        ],
        true,
    );
}
