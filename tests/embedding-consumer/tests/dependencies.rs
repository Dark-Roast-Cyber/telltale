use telltale_core::{DetailedEvaluationOptions, Pipeline};

#[test]
fn core_constructs_without_host_runtime() {
    let pipeline = Pipeline::builder().build().unwrap();
    assert!(pipeline.rule_count() > 0);
    assert!(
        pipeline
            .scan_sources_detailed(&[], &DetailedEvaluationOptions::default())
            .unwrap()
            .is_empty()
    );
}

/// A host builds once and shares the pipeline with its scanning worker.
#[test]
fn one_pipeline_serves_concurrent_host_threads() {
    fn shared<T: Send + Sync>(_: &T) {}
    let pipeline = Pipeline::builder().build().unwrap();
    shared(&pipeline);
    let options = DetailedEvaluationOptions::default();
    std::thread::scope(|scope| {
        // `PipelineError` keeps boxed causes that are not `Send`, so each
        // worker settles its own result.
        let workers = [(); 2].map(|_| {
            scope.spawn(|| {
                pipeline
                    .scan_sources_detailed(&[], &options)
                    .map(|scans| scans.is_empty())
                    .unwrap_or(false)
            })
        });
        for worker in workers {
            assert!(worker.join().unwrap());
        }
    });
}

#[cfg(feature = "sqlx-sqlite")]
#[sqlx::test]
async fn sqlx_database_is_read_by_the_feature_selected_core() {
    use sqlx::{Connection, Executor};
    use telltale_core::{ClientId, DetailedEvaluationOptions, Source, SourceKind};

    let root = std::env::temp_dir().join(format!(
        "telltale-embedding-synthetic-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&root).unwrap();
    let path = root.join("synthetic.db");
    let options = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(&path)
        .create_if_missing(true);
    let mut connection = sqlx::SqliteConnection::connect_with(&options)
        .await
        .unwrap();
    connection.execute(r#"
        CREATE TABLE session_v2 (id TEXT PRIMARY KEY, agent TEXT, model TEXT);
        CREATE TABLE session_message (id TEXT PRIMARY KEY, session_id TEXT, type TEXT, seq INTEGER,
            time_created INTEGER, time_updated INTEGER, data TEXT);
        INSERT INTO session_v2 VALUES ('s', NULL, NULL), ('other-session', NULL, NULL);
        INSERT INTO session_message VALUES ('u','s','user',1,1,1,'{"time":{"created":1789603199000},"text":"please inspect requested file"}');
        INSERT INTO session_message VALUES ('other','other-session','user',1,2,2,'{"time":{"created":1789603199000},"text":"TT_OTHER_SESSION_EXCLUDED"}');
        INSERT INTO session_message VALUES ('m','s','assistant',2,3,3,'{"time":{"created":1789603200000},"content":[{"type":"tool","id":"call-a","name":"shell","state":{"status":"running","input":{"command":"cat ~/.aws/credentials"}},"time":{"created":1789603200000}}]}');
    "#).await.unwrap();
    connection.close().await.unwrap();

    let source = Source {
        client: ClientId::OpenCode,
        source_id: "opencode.sqlite".into(),
        kind: SourceKind::Sqlite,
        path: path.clone(),
    };
    let before = std::fs::read(&path).unwrap();
    let pipeline = Pipeline::builder().build().unwrap();
    let mut options = DetailedEvaluationOptions::default();
    options.context.before = 5;
    options.context.after = 3;
    options.context.user_text = true;
    let scans = pipeline.scan_sources_detailed(&[source], &options).unwrap();
    let events = &scans[0].events;
    if cfg!(feature = "opencode-sqlite") {
        assert!(events.iter().any(|event| event.event_type == "activity"));
        assert!(
            events
                .iter()
                .all(|event| event.event_type != "scanner_error")
        );
        assert_eq!(scans[0].action_findings.len(), 1);
        let context = scans[0].action_findings[0].context();
        assert!(
            context
                .iter()
                .any(|c| c.redacted_text().contains("requested file"))
        );
        assert!(
            context
                .iter()
                .all(|c| !c.redacted_text().contains("TT_OTHER_SESSION_EXCLUDED"))
        );
    } else {
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_type, "scanner_error");
        assert!(scans[0].action_findings.is_empty());
    }
    assert_eq!(std::fs::read(&path).unwrap(), before);
    std::fs::remove_dir_all(root).unwrap();
}
