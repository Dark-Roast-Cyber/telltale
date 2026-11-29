use super::*;
use crate::action_record_v2::ActionRecordV2;

/// [`record`] with its action as a v2 record of `client`, with the entry's
/// destination facts inside the record as well.
fn v2_record(client: &str) -> Value {
    let mut value = record();
    let entry = &mut value["telltale"][0];
    let destinations = entry["destinations"].clone();
    let action = &mut entry["record"];
    action["schema"] = json!("telltale.action.v2");
    action["client"] = json!(client);
    action["source_id"] = json!(format!("{client}.hooks"));
    action["destinations"] = destinations;
    let key = ActionRecordV2::from_json(&bytes(action))
        .unwrap()
        .delivery_key();
    entry["delivery_key"] = json!(key);
    value["harness"] = json!({"name": "pi", "hook_event": "tool_call", "permission_mode": null});
    value
}

#[test]
fn a_client_v1_cannot_name_is_carried_as_v2() {
    let record = HooksRecordV1::from_json(&bytes(&v2_record("pi"))).unwrap();
    let action = &record.telltale[0].record;
    assert!(matches!(action, HooksActionRecord::V2(_)));
    assert_eq!(action.schema(), "telltale.action.v2");
    assert_eq!(action.client(), "pi");
    assert_eq!(action.source_id(), "pi.hooks");
    assert_eq!(action.promotion_score(), 10);
    assert_eq!(action.rule_ids(), ["exfil.outbound_upload"]);
    assert!(!HooksActionRecord::uses_v1(ClientId::Pi));
    record.validate().unwrap();
    // The v1 envelope still reads as v1.
    let v1 = HooksRecordV1::from_json(&bytes(&super::record())).unwrap();
    assert!(matches!(v1.telltale[0].record, HooksActionRecord::V1(_)));
    assert!(HooksActionRecord::uses_v1(ClientId::Claude));
}

#[test]
fn each_client_has_one_record_version() {
    // v1 names Claude Code's client, so its actions are never v2 here.
    check_rejection(
        &bytes(&v2_record("claude")),
        "invalid_action_record",
        Semantic,
    );
    // v1 is frozen: it cannot name a later client.
    let mut v1_pi = v2_record("pi");
    let action = &mut v1_pi["telltale"][0]["record"];
    action["schema"] = json!("telltale.action.v1");
    action.as_object_mut().unwrap().remove("destinations");
    check_rejection(&bytes(&v1_pi), "invalid_action_record", Semantic);
}

#[test]
fn a_v2_record_keeps_the_entry_destination_facts() {
    let mut value = v2_record("pi");
    value["telltale"][0]["record"]["destinations"]["destinations"] = json!(["other.invalid"]);
    let key = ActionRecordV2::from_json(&bytes(&value["telltale"][0]["record"]))
        .unwrap()
        .delivery_key();
    value["telltale"][0]["delivery_key"] = json!(key);
    check_rejection(&bytes(&value), "invalid_destinations", Semantic);
}

#[test]
fn an_unknown_action_record_version_is_rejected() {
    let mut value = v2_record("pi");
    value["telltale"][0]["record"]["schema"] = json!("telltale.action.v3");
    assert!(HooksRecordV1::from_json(&bytes(&value)).is_err());
}
