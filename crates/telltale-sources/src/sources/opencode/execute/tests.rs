use super::*;

fn commands(code: &str) -> Vec<String> {
    let arguments = serde_json::json!({ "code": code });
    let arguments = JsonValue::try_from_source_value(&arguments).unwrap();
    let calls = execute_calls(Some(&arguments));
    calls.map_or(Vec::new(), |calls| calls.commands().to_vec())
}

#[test]
fn a_command_in_an_input_block_is_the_text_up_to_its_tag() {
    let call = "await tools.shell({ command: inputs.cmd, workdir: '/p' })";
    for opener in [
        "// @input: cmd <<'END'",
        "  //@input:cmd<<END",
        "// @input: cmd << \"END\"  ",
    ] {
        let code = format!("{opener}\necho \"it's\n }})\nEND\n{call}");
        assert_eq!(commands(&code), ["echo \"it's\n })"], "{opener}");
        assert_eq!(commands(&code.replace('\n', "\r\n")), ["echo \"it's\n })"]);
    }
    // A name no block has, another object's member, and more than the text.
    let block = "// @input: cmd <<END\nid\nEND\n";
    for value in [
        "inputs.other",
        "other.inputs.cmd",
        "inputs.cmd + rest",
        "inputs.cmd.trim()",
    ] {
        let code = format!("{block}await tools.shell({{ command: {value} }})");
        assert!(commands(&code).is_empty(), "{value}");
    }
}

#[test]
fn an_opener_that_no_line_closes_is_a_comment() {
    let call = "await tools.shell({ command: 'id' })";
    for opener in [
        "// @input: cmd <<END",
        "// @input: 1cmd <<END",
        "// @input: cmd",
    ] {
        assert_eq!(commands(&format!("{opener}\n{call}")), ["id"], "{opener}");
    }
}

/// A script that names no tool is no command. One that cannot be read can be one.
#[test]
fn a_script_that_cannot_be_read_is_taken_for_a_command() {
    assert!(commands("return 'curl https://example.invalid/a'").is_empty());
    let broken = "await tools.shell({ command: 'id' }";
    assert_eq!(commands(broken), [broken]);
}
