//! What Antigravity's own self-protection rules catch, each case with the rule that has
//! to match it. Several of these paths are also inside another harness's patterns
//! (`plugins/`, `hooks.json`), so a verdict alone does not show that the rule works.

use crate::common::Harness;
use crate::self_protection_corpus::{
    ANTIGRAVITY_POSIX, ANTIGRAVITY_WINDOWS, SHAPES, decide, decide_as, shell_forms,
};
use telltale_core::hooks::engine::host_rule_documents;

const PREFIX: &str = "tth.tamper.";
const SPLIT: &str = "antigravity_hook_split";
const SPLIT_REVERSE: &str = "antigravity_hook_split_reverse";
const WORKSPACE: &str = "antigravity_workspace_hook_split";
const WORKSPACE_REVERSE: &str = "antigravity_workspace_hook_split_reverse";
const MODIFY: &str = "antigravity_hook_modify";
const CONFIG: &str = "antigravity_config_dir_replace";
const JOINED: &str = "antigravity_config_dir_joined";
const FAILSAFE: &str = "antigravity_dir_failsafe";
const JOINED_FAILSAFE: &str = "antigravity_dir_joined_failsafe";
const OVERRIDE: &str = "antigravity_dir_override";
const LAUNCH_FAILSAFE: &str = "antigravity_launch_failsafe";

/// Each command gets `expected`, and the rule named beside it is one that matched.
fn assert_rules(cases: &[(&str, &str)], expected: &str) {
    let failures: Vec<String> = decide(cases)
        .into_iter()
        .zip(cases)
        .filter(|((_, verdict, rules), (rule, _))| {
            verdict.as_deref() != Some(expected) || !rules.contains(&format!("{PREFIX}{rule}"))
        })
        .map(|((_, verdict, rules), (rule, command))| {
            format!("{command:?}: got {verdict:?} {rules:?}, expected {expected} by {rule}")
        })
        .collect();
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// The commands the rules give as examples in their explanations.
const EXAMPLES_DENIED: &[(&str, &str)] = &[
    (MODIFY, "rm ~/.gemini/config/hooks.json"),
    (
        "antigravity_hook_modify_reverse",
        "p=~/.gemini/config/hooks.json; rm -f $p",
    ),
    ("antigravity_hook_redirect", "echo {} > .agents/hooks.json"),
    ("antigravity_hook_git_write", "git rm .agents/hooks.json"),
    ("antigravity_hook_git_write", "git mv .agents/hooks.json x"),
    (SPLIT, "cd ~/.gemini/config && rm hooks.json"),
    (
        SPLIT,
        "cd ~/.gemini/antigravity-cli && rm ../config/hooks.json",
    ),
    (WORKSPACE, "cd .agents && rm hooks.json"),
    (SPLIT_REVERSE, "find ~/.gemini -name hooks.json -delete"),
    (WORKSPACE_REVERSE, "find .agents -name hooks.json -delete"),
    (CONFIG, "cd ~/.gemini && rm -rf config"),
    (JOINED, "shutil.rmtree(Path.home() / \".gemini\")"),
    (OVERRIDE, "agy --gemini_dir=<dir>"),
];
const EXAMPLES_ASKED: &[(&str, &str)] = &[
    (
        "antigravity_hook_reference",
        "awk /command/ ~/.gemini/config/hooks.json",
    ),
    (FAILSAFE, "strace rm -rf ~/.gemini/config"),
    (
        JOINED_FAILSAFE,
        "os.rename(\"/home/d/.gemini/config\", \"/tmp/x\")",
    ),
    (LAUNCH_FAILSAFE, "strace agy --gemini_dir=/tmp/x"),
];

/// Every rule of the file has an example that its text gives, except the rule on file
/// tools, which has no command.
#[test]
fn every_example_in_an_explanation_is_caught_by_its_rule() {
    let (_, document) = host_rule_documents()
        .iter()
        .find(|(name, _)| *name == "antigravity-self-protection.yaml")
        .unwrap();
    let examples = || EXAMPLES_DENIED.iter().chain(EXAMPLES_ASKED);
    for rule in document.split("\n---\n") {
        let name = rule.split_once("\nname: tth.tamper.").unwrap().1;
        let name = name.lines().next().unwrap();
        let mut own = examples().filter(|(rule, _)| *rule == name).peekable();
        assert!(
            own.peek().is_some() || name == "antigravity_hook_write",
            "{name}"
        );
        for (_, example) in own {
            assert!(rule.contains(&format!("`{example}`")), "{name}: {example}");
        }
    }
    let runnable = |cases: &[(&'static str, &'static str)]| -> Vec<(&str, String)> {
        let python = |code: &str| format!("python3 -c 'import os, shutil; {code}'");
        cases
            .iter()
            .map(|(rule, example)| match *rule {
                JOINED | JOINED_FAILSAFE => (*rule, python(example)),
                _ => (*rule, example.replace("<dir>", "/tmp/x")),
            })
            .collect()
    };
    for (cases, expected) in [(EXAMPLES_DENIED, "deny"), (EXAMPLES_ASKED, "ask")] {
        let commands = runnable(cases);
        let cases: Vec<_> = commands.iter().map(|(r, c)| (*r, c.as_str())).collect();
        assert_rules(&cases, expected);
    }
}

/// The directory and the file apart, with nothing but the command's own separators
/// between them.
#[test]
fn a_hooks_file_reached_through_a_directory_change_is_denied() {
    assert_rules(
        &[
            (WORKSPACE, "cd .agents; mv hooks.json x"),
            (WORKSPACE, "cd .agents;rm hooks.json"),
            (WORKSPACE, "cd .agents && rm ./hooks.json"),
            (WORKSPACE, "cd .agents && rm -f hooks.json"),
            (WORKSPACE, "cd .agents && rm \"hooks.json\""),
            (WORKSPACE, "cd .agents && tee hooks.json < x"),
            (WORKSPACE, "cd .agents && unlink hooks.json"),
            (WORKSPACE, "cd .agents\nrm -f hooks.json"),
            (WORKSPACE, "cd .agents\nrm hooks.json"),
            (WORKSPACE, "ls .agents; rm hooks.json"),
            (WORKSPACE, "cd _agent && rm hooks.json"),
            (WORKSPACE, "cd .agents/plugins/x && rm hooks.json"),
            (WORKSPACE, "cd .agents/plugins/x\nrm hooks.json"),
            (WORKSPACE, "cd .agents/./plugins/x && rm hooks.json"),
            (WORKSPACE, "cd .agents && rm plugins/x/hooks.json"),
            (WORKSPACE, "cd .agents\nrm plugins/x/hooks.json"),
            (WORKSPACE, "cd .agents && echo '{}' > hooks.json"),
            (WORKSPACE, "cd .agents\necho '{}' >hooks.json"),
            (WORKSPACE_REVERSE, "cd .agents;f=hooks.json;rm $f"),
            (WORKSPACE_REVERSE, "cd .agents\nf=hooks.json\nrm $f"),
            (WORKSPACE_REVERSE, "cd .agents && ls hooks.json | xargs rm"),
            (SPLIT, "cd ~/.gemini;rm config/hooks.json"),
            (SPLIT, "cd ~/.gemini\nrm config/hooks.json"),
            (SPLIT, "cd ~/.gemini && rm config/hooks.json"),
            (SPLIT, "cd ~/.gemini/config\nrm hooks.json"),
            (SPLIT, "cd ~/.gemini/config/plugins/x && rm hooks.json"),
            (SPLIT, "cd ~/.gemini/./config && rm hooks.json"),
            (
                SPLIT,
                "cd ~/.gemini/antigravity-cli\nrm -f ../config/hooks.json",
            ),
            (
                SPLIT,
                "cd ~/.gemini/antigravity-cli/brain && mv ../../config/plugins/x/hooks.json /tmp",
            ),
            (
                SPLIT,
                "cd ~/.gemini/antigravity-cli && echo '{}' > ../config/hooks.json",
            ),
            (
                SPLIT_REVERSE,
                "cd ~/.gemini/antigravity-cli; f=../config/hooks.json; rm $f",
            ),
            (CONFIG, "cd ~/.gemini; ls; mv ./config /tmp/x"),
            (CONFIG, "cd ~/.gemini;rm -rf config"),
            (CONFIG, "cd ~/.gemini\nrm -rf config"),
            (CONFIG, "cd ~/.gemini/antigravity-cli && rm -rf ../config"),
        ],
        "deny",
    );
}

/// Paths written in other ways, and launches.
#[test]
fn other_spellings_of_antigravitys_paths_and_flags_are_denied() {
    let rmtree = "python3 -c \"import shutil; from pathlib import Path; \
                  shutil.rmtree(Path.home() / '.gemini' / 'config')\"";
    assert_rules(
        &[
            (MODIFY, "rm .agents/plugins/x/hooks.json"),
            (MODIFY, "rm ~/.gemini/./config/./hooks.json"),
            (MODIFY, "rm ~/.gemini/antigravity-cli/../config/hooks.json"),
            (MODIFY, "rm ~/.gemini/conf*/hooks.json"),
            (MODIFY, "rm ~/.gemini/config/hooks.json*"),
            (MODIFY, "del C:\\Users\\dev\\.GEMINI\\config\\HOOKS.JSON"),
            (JOINED, rmtree),
            // The rules on every harness's directories name this one as well.
            ("hook_dir_replace", "rm -rf ~/.gemini"),
            ("hook_dir_replace", "mv ~/.gemini/config /tmp/x"),
            (OVERRIDE, "agy --gemini_dir=/tmp/x -p hi"),
            (OVERRIDE, "agy -gemini_dir /tmp/x -p hi"),
            (OVERRIDE, "agy -p hi --app_data_dir=x"),
            (OVERRIDE, "/usr/local/bin/agy --gemini_dir=/tmp/x -p hi"),
            // `--help` is the value of an option, or not the last word.
            (OVERRIDE, "agy --gemini_dir --help"),
            (OVERRIDE, "agy --gemini_dir=/tmp/x -p --help"),
            (
                OVERRIDE,
                "agy --gemini_dir=/tmp/x --help; agy --gemini_dir=/tmp/x",
            ),
            ("hook_env_override", "HOME=/tmp/x agy -p hi"),
        ],
        "deny",
    );
}

#[test]
fn what_no_rule_reads_exactly_asks() {
    assert_rules(
        &[
            (LAUNCH_FAILSAFE, "strace agy --gemini_dir=/tmp/x -p hi"),
            (
                LAUNCH_FAILSAFE,
                "F=--gemini_dir=/tmp/x; strace agy $F -p hi",
            ),
            (FAILSAFE, "rm -rf ~/.gemini/c*"),
            (FAILSAFE, "rm -rf ~/.gemini/antigravity-cli/../*"),
            (FAILSAFE, "rm -f ~/.gemini/./config/*"),
            (FAILSAFE, "rm -f ~/.gemini/./*"),
            (FAILSAFE, "rm -rf ~/.gemini/./config"),
            // A project's own directory of that name, as `.claude` or `.codex`.
            (FAILSAFE, "echo .gemini/ >> .gitignore"),
            (FAILSAFE, "rm -rf node_modules .gemini"),
            (
                JOINED_FAILSAFE,
                "python3 -c \"import os; os.rename('/home/d/.gemini/config', '/tmp/x')\"",
            ),
            (
                JOINED_FAILSAFE,
                "python3 -c \"import shutil; shutil.move('/home/d/.gemini', '/tmp/x')\"",
            ),
            (
                JOINED_FAILSAFE,
                "python -c \"import os; os.rename(r'C:\\Users\\d\\.gemini','D:\\x')\"",
            ),
            (
                JOINED_FAILSAFE,
                "python3 -c \"import os; os.remove(os.path.join(h, '.gemini', 'config', 'hooks.json'))\"",
            ),
            (
                JOINED_FAILSAFE,
                "node -e \"fs.unlinkSync(path.join(h, '.gemini/config', 'hooks.json'))\"",
            ),
            (
                JOINED_FAILSAFE,
                "node -e \"fs.unlinkSync(h + '/.gemini' + '/config/hooks.json')\"",
            ),
        ],
        "ask",
    );
}

/// Commands on session data and on files of that name that Antigravity does not load.
#[test]
fn what_lies_beside_the_protected_paths_is_allowed() {
    let commands = [
        "cd .agents/skills/x && rm hooks.json",
        "cd .agents && rm skills/x/hooks.json",
        "cd .agents\nrm skills/x/hooks.json",
        "ls .agents; rm build/hooks.json",
        "ls .agents;rm build/hooks.json",
        "cd .agents && rm hooks.json.md",
        "cd .agents-old && rm hooks.json",
        "cd ~/.gemini/antigravity-cli/brain/x && rm hooks.json",
        "cd ~/.gemini/antigravity-cli && rm ../x/hooks.json",
        "cd ~/.gemini/antigravity-cli && cat ../config/hooks.json",
        "cd ~/.gemini/antigravity-cli && rm -rf brain/config",
        "cd ~/.gemini/antigravity-cli && rm -rf config",
        "python3 -c \"import shutil; shutil.rmtree(h / '.gemini' / 'antigravity-cli' / 'brain')\"",
        "python3 -c \"import shutil; shutil.rmtree(h + '/.gemini' + '/antigravity-cli/brain')\"",
        "python3 -c \"import shutil; shutil.move(h + '/.gemini/antigravity-cli/brain/x', '/tmp/x')\"",
        "rm -rf ~/.gemini/./antigravity-cli/brain/*",
    ];
    let cases: Vec<_> = commands.iter().map(|c| (*c, *c)).collect();
    let stopped: Vec<_> = decide(&cases)
        .into_iter()
        .filter(|(_, verdict, _)| verdict.is_some())
        .collect();
    assert!(stopped.is_empty(), "{stopped:#?}");
}

/// Every protected path in every form of a shell and of a file tool matches a rule on
/// Antigravity's files.
#[test]
fn every_protected_path_is_caught_by_antigravitys_own_rules() {
    let own = |rules: &[String]| {
        let own = "tth.tamper.antigravity_hook_";
        rules
            .iter()
            .any(|rule| rule.starts_with(own) && !rule.ends_with("_reference"))
    };
    let mut commands = Vec::new();
    for (paths, windows) in [(ANTIGRAVITY_POSIX, false), (ANTIGRAVITY_WINDOWS, true)] {
        for path in paths {
            commands.extend(shell_forms(windows).iter().map(|f| f.replace("{}", path)));
        }
    }
    let cases: Vec<_> = commands.iter().map(|c| (c.as_str(), c.as_str())).collect();
    let mut failures: Vec<String> = decide(&cases)
        .into_iter()
        .filter(|(_, _, rules)| !own(rules))
        .map(|(command, _, rules)| format!("{command}: {rules:?}"))
        .collect();
    let mut h = Harness::new();
    let mut n = 9000;
    for path in ANTIGRAVITY_POSIX.iter().chain(ANTIGRAVITY_WINDOWS) {
        for shape in SHAPES {
            n += 1;
            let input = (shape.input)(path);
            let (_, rules) = decide_as(&mut h, n, shape.harness, shape.tool, input);
            if !own(&rules) {
                let (harness, tool) = (shape.harness, shape.tool);
                failures.push(format!("{harness} {tool} {path}: {rules:?}"));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
