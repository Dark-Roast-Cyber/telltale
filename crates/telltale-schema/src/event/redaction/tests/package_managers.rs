//! The word after a package manager's command is hidden with it. Where a list or an object
//! starts or ends in that word, its signs and names stay, so that the values behind it are
//! found as after any other word.
use super::super::redact_multiline_full;
use super::*;

const VALUE: &str = "SynthHidden42-9x7Kq2";
const COMMANDS: [&str; 14] = [
    "npm install",
    "pnpm add",
    "yarn add",
    "bun x",
    "pip install",
    "pipx run",
    "uv run",
    "cargo add",
    "go get",
    "brew install",
    "apt install",
    "apt-get install",
    "dnf install",
    "yum install",
];

#[test]
fn a_value_is_found_behind_a_package_manager() {
    for command in COMMANDS {
        for form in [
            r#"C ["--password", "V"]"#,
            r#"C ["x","--password","V"]"#,
            r#"C {"password": ["x", "V"]}"#,
            r#"C {"password":["x","V"]}"#,
            r#"C {\"password\": [\"x\", \"V\"]}"#,
            r#"C password: ["x", "V"]"#,
            r#"C {"name": "DB_PASSWORD", "value": "V"}"#,
            r#"C {"name":"DB_PASSWORD","value":"V"}"#,
            r#"C {"value": "V", "name": "DB_PASSWORD"}"#,
            r#"C set(name="DB_PASSWORD", value="V")"#,
            "C\n[\n  \"--password\",\n  \"V\"\n]",
            r#"["C lib", "--password", "V"]"#,
            r#"{"password": ["C lib", "V"]}"#,
            r#"{"password": ["x", "C lib", "V", "V"]}"#,
        ] {
            let text = form.replace('C', command).replace('V', VALUE);
            for shown in [
                redact_multiline_full(&text).0,
                excerpt(&text, None).text,
                redact_sensitive_text(&text),
            ] {
                assert!(!shown.contains("Synth"), "{text:?}: {shown:?}");
                assert!(shown.contains("[package-manager-command]"), "{shown:?}");
                assert_eq!(redact_multiline_full(&shown).0, shown, "{text:?}");
            }
        }
    }
}

/// What names a secret for the objects behind it does so in the word as well.
#[test]
fn every_name_of_an_object_is_kept_in_the_word() {
    let long = format!("{}_PASSWORD", "a".repeat(300));
    for command in COMMANDS {
        for name in [
            "prod/password",
            "/prod/db/api_key",
            "~/db/password",
            "arn:aws:ssm:x:1:parameter/prod/password",
            "a=b/token",
            "DB_PASSWORD",
            &long,
        ] {
            for form in [
                r#"C {"name":"N", "value":"V"}"#,
                r#"C {"key":"N", "value":"V"}"#,
                r#"C {'name':'N', 'value':'V'}"#,
                r#"C {\"name\":\"N\", \"value\":\"V\"}"#,
                r#"C {"value":"V", "name":"N"}"#,
                r#"C [{"name":"N", "value":"V"}]"#,
                r#"C set(name="N", value="V")"#,
            ] {
                let form = form.replace('C', command).replace('V', VALUE);
                let text = form.replace('N', name);
                for shown in [
                    redact_multiline_full(&text).0,
                    excerpt(&text, None).text,
                    redact_sensitive_text(&text),
                ] {
                    assert!(!shown.contains("Synth"), "{text:?}: {shown:?}");
                }
            }
        }
    }
}

/// Of the word, only signs and names show, and nothing where it holds no list or object.
#[test]
fn the_word_after_a_package_manager_stays_hidden() {
    let marker = "[package-manager-command]";
    for (text, shown) in [
        ("npm install leftpad now", "M now"),
        ("npm install @types/node@1.2 now", "M now"),
        ("npm run build:prod now", "M now"),
        ("npm run a=b,c now", "M now"),
        ("npm install", "M"),
        (
            r#"{"cmd": "npm install leftpad", "n": 1}"#,
            r#"{"cmd": "M", "n": 1}"#,
        ),
        (r#"npm install ["leftpad", 1]"#, r#"M ["", 1]"#),
        (r#"npm run {"region": 1}"#, r#"M {"": 1}"#),
        // One that ends as a name does is none, where nothing makes it one.
        (r#"npm run ["hunter2password", 1]"#, r#"M ["", 1]"#),
        (r#"npm run ["--x9", 1]"#, r#"M ["", 1]"#),
    ] {
        let shown = shown.replace('M', marker);
        assert_eq!(redact_multiline_full(text).0, shown, "{text:?}");
        assert_eq!(redact_sensitive_text(text), shown, "{text:?}");
    }
}

/// The word after the command ends behind the name, before what tells that it is one.
#[test]
fn a_name_in_quotes_before_a_blank_is_kept_in_the_word() {
    for command in COMMANDS {
        for form in [
            r#"C "password = [\"V\"]\nb = 2""#,
            r#"C "password = [\"plainitem\", \"V\"]\nb = 2""#,
            r#"C "\"password = [\\\"plainitem\\\", \\\"V\\\"]\\nb = 2\"""#,
        ] {
            let text = form.replace('C', command).replace('V', VALUE);
            for shown in [
                redact_multiline_full(&text).0,
                excerpt(&text, None).text,
                redact_sensitive_text(&text),
            ] {
                assert!(!shown.contains("Synth"), "{text:?}: {shown:?}");
            }
        }
    }
}
