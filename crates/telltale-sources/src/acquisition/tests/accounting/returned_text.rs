use super::*;

/// What a tool returned is no activity of a call in the same record, and never
/// costs the record: only the request's own text is counted, and its label is
/// still checked.
#[test]
fn a_records_returned_text_is_not_counted_with_its_call() {
    use serde_json::json;
    let long = format!("/{}", "x".repeat(5_000));
    let returned = format!("https://returned.example/a /tmp/returned {long}");
    let blocks = |name: &str, content: serde_json::Value| {
        json!([
            {"type":"tool_use","id":"call-1","name":name,
                "input":{"url":"https://request.example/a"}},
            {"type":"tool_result","tool_use_id":"call-1","content":content},
        ])
    };
    let parts = |name: &str| {
        json!([
            {"functionCall":{"id":"call-1","name":name,
                "args":{"url":"https://request.example/a"}}},
            {"functionResponse":{"id":"call-1","name":name,"response":{"output":returned}}},
        ])
    };
    let list = json!([{"type":"text","text":returned},
        {"type":"image","data":"AAAA","mimeType":"image/png"}]);
    for (client, source_id) in [
        (ClientId::Claude, "claude.projects"),
        (ClientId::Codex, "codex.sessions"),
        (ClientId::OpenClaw, "openclaw.agents"),
        (ClientId::Qwen, "qwen.projects"),
    ] {
        let directory = tempdir().unwrap();
        let source = Source {
            client,
            source_id: source_id.into(),
            kind: SourceKind::Jsonl,
            path: directory.path().join("synthetic.jsonl"),
        };
        let acquire = |record: &serde_json::Value| {
            let mut record = record.clone();
            record["sessionId"] = json!("s");
            if client == ClientId::Codex {
                record["session_id"] = record["sessionId"].take();
                record.as_object_mut().unwrap().remove("sessionId");
            }
            std::fs::write(&source.path, record.to_string()).unwrap();
            acquire_source(&source, options()).unwrap()
        };
        let mut records = Vec::new();
        for content in [json!(returned), list.clone()] {
            // These keep a bare string only within the structured bound, and a
            // record with a replaced value counts nothing.
            if content.is_string() && matches!(client, ClientId::OpenClaw | ClientId::Qwen) {
                continue;
            }
            let content = blocks("fetch", content);
            records.push(json!({"type":"assistant","content":content}));
            if client == ClientId::Claude {
                records.push(
                    json!({"type":"assistant","toolUseResult":{"stdout":returned},
                    "message":{"role":"assistant","content":content}}),
                );
            }
        }
        if client == ClientId::Qwen {
            records.push(
                json!({"type":"assistant","toolCallResult":{"resultDisplay":returned},
                "message":{"role":"model","parts":parts("fetch")}}),
            );
        }
        for record in records {
            let batch = acquire(&record);
            assert!(batch.quarantined.is_empty(), "{client:?}");
            assert_eq!(batch.observations.len(), 3, "{client:?}");
            let counts = &batch.accounting.sessions[0].counts;
            let hosts = counts.contributions.network_hosts.iter();
            assert_eq!(
                hosts
                    .map(|(host, count)| (&**host, *count))
                    .collect::<Vec<_>>(),
                [("request.example", 1)],
                "{client:?}"
            );
            assert!(counts.contributions.path_classes.is_empty(), "{client:?}");
        }
        // The request itself keeps every check.
        let mut over = blocks("fetch", json!("ok"));
        over[0]["input"]["url"] = json!(long);
        for blocks in [over, blocks("fetch\u{7}", json!("ok"))] {
            let record = json!({"type":"assistant","content":blocks});
            let batch = acquire(&record);
            // An argument over the bound is replaced, so it contributes nothing;
            // a name the counts cannot hold is skipped.
            let label = record["content"][0]["name"] != json!("fetch");
            assert!(batch.quarantined.is_empty());
            assert_eq!(batch.skipped_contributions > 0, label);
        }
    }
}
