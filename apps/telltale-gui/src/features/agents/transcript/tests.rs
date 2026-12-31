use super::*;
use crate::app::testing;

fn request(place: Place, session: Option<&str>) -> Request {
    Request {
        client: "codex".into(),
        place,
        session: session.map(str::to_owned),
        results: false,
    }
}

fn page(records: &[&str], more: bool) -> Document {
    let records: Vec<_> = records
        .iter()
        .map(|text| {
            serde_json::json!({"ordinal": 0, "session_id": "s", "occurred_at": "2026-04-27T12:00:00Z",
                "kind": "tool_call", "tool_name": "Bash", "text": text, "truncated": false,
                "imported": false, "record_key": "rec:v1:sha256:ab"})
        })
        .collect();
    serde_json::from_value(serde_json::json!({
        "client": "codex", "source_id": "codex.sessions", "has_more": more,
        "next_after_ordinal": 7, "next_after_record_key": "rec:v1:sha256:ab",
        "quarantined_units": 1, "total_bytes": 1, "records": records,
    }))
    .unwrap()
}

fn session(request: Request) -> Session {
    Session {
        from: "agents",
        request,
        records: Vec::new(),
        next: None,
        unread: 0,
        state: State::Ready,
    }
}

#[test]
fn the_next_page_continues_after_the_last_record() {
    let file = Place::File {
        path: "/s.jsonl".into(),
        source: "codex.sessions".into(),
    };
    let mut session = session(request(file, None));
    assert_eq!(
        session.request.args(None),
        [
            "investigate",
            "transcript",
            "--json",
            "--client",
            "codex",
            "--source",
            "/s.jsonl",
            "--source-id",
            "codex.sessions"
        ]
    );
    session.add(Ok(page(&["one"], true)));
    let args = session.request.args(session.next.as_ref());
    assert_eq!(
        args[args.len() - 2..],
        ["--after-ordinal=7", "--after-key=rec:v1:sha256:ab"]
    );
    session.add(Ok(page(&["two"], false)));
    assert!(session.next.is_none());
    assert_eq!((session.records.len(), session.unread), (2, 2));
}

#[test]
fn a_session_id_is_never_read_as_an_option() {
    let args = request(Place::Below(None), Some("--source=/etc")).args(None);
    assert!(args.contains(&"--session=--source=/etc".into()));
    assert!(args.windows(2).any(|pair| pair == ["--root", "."]));
}

#[test]
fn a_database_needs_a_session_id() {
    let mut form = Form {
        client: "opencode".into(),
        source: "opencode.sqlite".into(),
        path: Some("/opencode.db".into()),
        ..Form::default()
    };
    assert!(form.request().is_none());
    form.session = TextEdit::new(" ses_1 ");
    assert_eq!(form.request().unwrap().session.as_deref(), Some("ses_1"));
}

#[test]
fn a_failed_page_keeps_what_was_read() {
    let mut session = session(request(Place::Below(None), Some("s")));
    session.add(Ok(page(&["one"], true)));
    session.add(Err(
        "investigate transcript failed: session_record_cursor_changed".into(),
    ));
    assert_eq!(session.records.len(), 1);
    assert!(matches!(&session.state, State::Failed(reason) if reason.contains("changed")));
}

#[test]
fn records_are_shown_and_an_answer_to_a_closed_session_is_dropped() {
    let root = tempfile::tempdir().unwrap();
    let mut runtime = testing::runtime(testing::app(root.path(), Some("/no/such/telltale")));
    runtime.update(|app, tx| {
        app.open("agents", tx);
        let mut open = session(request(Place::Below(None), Some("s")));
        open.add(Ok(page(&["\u{202e}gnp.exe", "two"], true)));
        app.page_mut::<Page>().reader.session = Some(open);
    });
    runtime.frame(0.2);
    runtime.frame(0.4);
    crate::look::check(&mut runtime, "session-more");
    let shown = inert("\u{202e}gnp.exe", MAX_TEXT);
    assert!(!shown.contains('\u{202e}') && shown.contains(r"\u{202e}"));
    runtime.click("session-back");
    runtime.frame(0.6);
    assert!(!runtime.state.page::<Page>().reader.is_open());
}

#[test]
fn a_file_goes_only_to_the_form_that_asked_for_it() {
    let root = tempfile::tempdir().unwrap();
    let mut runtime = testing::runtime(testing::app(root.path(), Some("/no/such/telltale")));
    let open = |app: &mut App, client: &str, tx: &mut Tx| {
        app.page_mut::<Page>().selected = Some(client.into());
        start(app, tx);
    };
    let chosen = |app: &App| {
        let form = app.page::<Page>().reader.form.as_ref().unwrap();
        (form.path.clone(), form.root.clone())
    };
    let late = Some(PathBuf::from("/late"));
    type Meanwhile = fn(&mut App, &mut Tx);
    let another: Meanwhile = |app, tx| {
        close_form(app);
        app.page_mut::<Page>().selected = Some("claude".into());
        start(app, tx);
    };
    let source: Meanwhile = |app, _| choose_source(app, "codex.archived_sessions");
    let none: Meanwhile = |_, _| {};
    for (meanwhile, file, folder) in [
        (none, true, true),
        (another, false, false),
        (source, false, false),
    ] {
        for (choose, applies) in [
            (choose_file as fn(&mut App, &mut Tx), file),
            (choose_root, folder),
        ] {
            runtime.update(|app, tx| {
                open(app, "codex", tx);
                choose(app, tx);
            });
            testing::settle_all(&mut runtime);
            runtime.update(meanwhile);
            runtime.resolve_file_dialog(late.clone()).unwrap();
            runtime.frame(0.1);
            let (path, root) = chosen(&runtime.state);
            assert_eq!(path.or(root), late.clone().filter(|_| applies));
        }
    }
}

#[test]
fn a_session_opened_from_a_finding_leads_back_to_it() {
    let root = tempfile::tempdir().unwrap();
    let mut runtime = testing::runtime(testing::app(root.path(), Some("/no/such/telltale")));
    let by_id = request(Place::Below(None), Some("s"));
    runtime.update(|app, tx| read_by_id(app, "codex", "s", "findings", tx));
    let request = |app: &App| {
        app.page::<Page>()
            .reader
            .session
            .as_ref()
            .unwrap()
            .request
            .clone()
    };
    assert_eq!(request(&runtime.state), by_id);
    testing::settle_all(&mut runtime);
    crate::look::check(&mut runtime, "session-results");
    runtime.update(|app, _| toggle_results(app));
    assert!(
        request(&runtime.state)
            .args(None)
            .contains(&"--include-tool-results".into())
    );
    runtime.frame(1.0);
    runtime.click("session-back");
    testing::settle_all(&mut runtime);
    runtime.frame(2.0);
    assert!(runtime.find("page-findings").is_some());
    assert!(!runtime.state.page::<Page>().reader.is_open());
}

#[test]
fn a_call_with_one_string_is_shown_as_that_string() {
    let shown = |text: &str| only_argument(&page(&[text], false).records[0]);
    let command = r#"{"command":"echo \"a\":b"}"#;
    assert_eq!(shown(command).as_deref(), Some(r#"echo "a":b"#));
    for whole in [
        "ls",
        r#"{"command":""}"#,
        r#"{"limit":3}"#,
        r#"{"command":"ls","cwd":"/"}"#,
        r#"{"command":"rm","command":"ls"}"#,
    ] {
        assert_eq!(shown(whole), None, "{whole}");
    }
}
