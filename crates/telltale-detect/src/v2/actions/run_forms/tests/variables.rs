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

#[test]
fn a_variable_set_later_or_only_as_text_names_no_file() {
    all(
        SAVE,
        &[
            "bash \"$F\"; F=/tmp/i.sh",
            "bash \"$F\" && F=/tmp/i.sh",
            "bash \"$F\"\nF=/tmp/i.sh",
            "cat \"$F\" | bash; F=/tmp/i.sh",
            "bash \"$D/i.sh\"; D=/tmp",
            "cd \"$D\" && ./i.sh; D=/tmp",
            "bash -c 'bash \"$F\"; F=/tmp/i.sh'",
            "echo F=/tmp/i.sh; bash \"$F\"",
            "printf '%s\\n' F=/tmp/i.sh; bash \"$F\"",
            "grep F=/tmp/i.sh notes.txt; bash \"$F\"",
            "git commit -m F=/tmp/i.sh; bash \"$F\"",
            "make F=/tmp/i.sh; bash \"$F\"",
            "env F=/tmp/i.sh; bash \"$F\"",
        ],
        false,
    );
}
