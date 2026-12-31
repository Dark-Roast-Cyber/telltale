//! A call that holds several commands, as a code-mode script does, is matched command
//! by command. What the harness ran is data here and never run.

use super::super::rule_v1::{
    RuleV1DetectorOutcome, compile_rule_v1, evaluate_rule_v1_session_with_budget,
};
use super::super::session::RetentionBudget;
use super::declared_role_selector::Call;
use serde_json::{Value, json};
use telltale_schema::observation::{ToolKind, ToolOperation};

const RULES: &str = "title: synthetic
id: 3f36ebc7-8364-403d-8e23-78e6761a7e59
name: synthetic.teardown
taxonomy: telltale
logsource:
    product: ai_agent
    category: tool_activity
detection:
    selection:
        tool.command|re: 'destroy(.|\\n)*all'
    filter:
        tool.command|contains: 'sandbox'
    condition: selection and not filter
level: low
telltale:
    category: synthetic
    score: 1
    explanation: 'synthetic'
";

/// Whether the rule matches a wrapper with these arguments and commands, and the text
/// its evidence shows.
fn matched(arguments: Value, commands: &[&str]) -> Option<String> {
    let rules = telltale_rules::load_rule_set_from_documents(&[RULES], None).unwrap();
    let plan = compile_rule_v1(&rules.compatibility_export()).unwrap();
    let operation = ToolOperation::new(ToolKind::Other).with_replaces_command();
    let operation = commands.iter().fold(operation, |operation, command| {
        operation.with_command(*command)
    });
    let call = Call {
        name: "exec",
        arguments,
        searchable: None,
        // The command of a call that holds one alone.
        command: commands.first().copied().filter(|_| commands.len() == 1),
        operation: Some(operation),
    };
    let observation = call.observation();
    let session =
        evaluate_rule_v1_session_with_budget(&plan, &[&observation], &mut RetentionBudget::new())
            .unwrap();
    let detector = &session.detectors()[0];
    let shown = detector.evidence().first();
    (detector.outcome() == RuleV1DetectorOutcome::Match)
        .then(|| shown.unwrap().evidence.redacted_value.clone())
}

#[test]
fn each_command_of_a_wrapper_is_matched_by_itself() {
    let script = |commands: &[&str]| json!({"code": commands.join("; ")});
    let read = |commands: &[&str]| matched(script(commands), commands);
    assert_eq!(read(&["destroy all"]).as_deref(), Some("destroy all"));
    // The evidence names every command of the call.
    let both = read(&["ls", "destroy all"]);
    assert_eq!(both.as_deref(), Some("ls destroy all"));
    // No match goes over two commands.
    assert_eq!(read(&["destroy", "all"]), None);
    // What excludes one command does not cover another.
    assert_eq!(read(&["destroy all sandbox", "ls"]), None);
    assert!(read(&["destroy all sandbox", "destroy all"]).is_some());
    assert!(read(&["destroy all", "ls sandbox"]).is_some());
}
