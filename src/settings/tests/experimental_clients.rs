//! `scan.experimental_clients` and `--experimental-client`.

use telltale_schema::clients::ClientId;

use super::*;

#[test]
fn experimental_clients_are_off_until_a_file_or_the_flag_lists_them() {
    const KEY: &str = "scan.experimental_clients";
    let temp = tempdir().expect("tempdir");
    let list = |names: &str| {
        write(
            temp.path(),
            "50-clients.yaml",
            &format!("version: 1\nscan: {{experimental_clients: [{names}]}}\n"),
        )
    };
    let flag = CliSettings {
        experimental_clients: vec![ClientId::ClaudeCowork],
        ..CliSettings::default()
    };

    let defaults = resolve(&[], &env(&[]), &CliSettings::default()).expect("defaults");
    assert!(defaults.experimental_clients().is_empty());
    assert_eq!(origin(&defaults, KEY).0, "default");

    let file = list("claude_cowork, claude_cowork");
    let files = std::slice::from_ref(&file);
    let settings = resolve(files, &env(&[]), &CliSettings::default()).expect("file");
    assert_eq!(settings.experimental_clients(), [ClientId::ClaudeCowork]);
    assert_eq!(
        origin(&settings, KEY),
        ("settings_file".to_string(), path_hash(&file).into())
    );

    let settings = resolve(files, &env(&[]), &flag).expect("flag");
    assert_eq!(settings.experimental_clients(), [ClientId::ClaudeCowork]);
    assert_eq!(
        origin(&settings, KEY),
        ("cli".to_string(), "--experimental-client".into())
    );

    // A supported client is not experimental either.
    for name in ["unknown", "claude"] {
        let error = resolve(&[list(name)], &env(&[]), &CliSettings::default())
            .expect_err("not an experimental client")
            .to_string();
        assert_eq!(
            error,
            format!(
                "invalid scan.experimental_clients (settings file 50-clients.yaml): \
                 unknown experimental client '{name}'; expected one of: claude_cowork, cursor, antigravity"
            )
        );
    }
}
