//! The value of a secret declared with a type: `password: str = "x"`.

use super::*;

const VALUE: &str = "FAKEhunter2value";

/// `template` with a value for `{V}` and the marker for `{S}`.
pub(super) fn filled(template: &str) -> String {
    template
        .replace("{V}", VALUE)
        .replace("{S}", "[redacted-secret]")
}

pub(super) fn assert_reads(template: &str, expected: &str) {
    let text = filled(template);
    let redacted = redact_sensitive_text(&text);
    assert_eq!(redacted, filled(expected), "{text}");
    assert_eq!(redact_sensitive_text(&redacted), redacted, "{text}");
}

#[test]
fn a_value_declared_with_a_type_is_masked() {
    for (text, expected) in [
        // Python
        (r#"password: str = "{V}""#, r#"password: {S} = "{S}""#),
        (r#"password:str="{V}""#, r#"password:{S}"{S}""#),
        (r#""password": str = "{V}""#, r#""password": {S} = "{S}""#),
        (
            "api_key: Optional[str] = '{V}' # note",
            "api_key: {S}] = '{S}' # note",
        ),
        (
            r#"token: dict[str, list[str]] = "{V}""#,
            r#"token: {S}, list[str]] = "{S}""#,
        ),
        (
            r#"token: Annotated[str, Field(min_length=8)] = "{V}""#,
            r#"token: {S}, Field(min_length=8)] = "{S}""#,
        ),
        // A quote in the brackets, which the marker before it took the start of.
        (
            r#"token: Literal['a', 'b'] = "{V}""#,
            r#"token: {S}'{S}', 'b'] = "{S}""#,
        ),
        (
            r#"token: Annotated[str, "note"] = "{V}""#,
            r#"token: {S}, "note"] = "{S}""#,
        ),
        (r#"token: "str | None" = "{V}""#, r#"token: "{S}" = "{S}""#),
        (
            r#"def f(host: str, password: str = "{V}", port: int = 5432):"#,
            r#"def f(host: str, password: {S} = "{S}", port: int = 5432):"#,
        ),
        (
            r#"password: str = """{V} "two" words""" # note"#,
            r#"password: {S} = """{S}""" # note"#,
        ),
        (
            "password: str = '''{V}'''; port = 1",
            "password: {S} = '''{S}'''; port = 1",
        ),
        (
            "password: str = \"\"\"{V} \"two\" words\nmore\"\"\"",
            "password: {S} = \"\"\"{S}\"\"\"",
        ),
        // TypeScript, Rust, Kotlin
        (
            "const password: string | null = `{V}`;",
            "const password: {S} | null = {S};",
        ),
        (
            r#"const API_KEY: &str = "{V}";"#,
            r#"const API_KEY: {S}&str = "{S}";"#,
        ),
        (
            r#"static TOKEN: &'static str = "{V}";"#,
            r#"static TOKEN: {S}&'static str = "{S}";"#,
        ),
        (
            r#"val secret: String? = "{V}""#,
            r#"val secret: {S} = "{S}""#,
        ),
        (
            r#"static KEY: [u8; 16] = "{V}";"#,
            r#"static KEY: {S}; 16] = "{S}";"#,
        ),
        (
            r#"let secret: Box<dyn Fn() -> String> = "{V}";"#,
            r#"let secret: {S} Fn() -> String> = "{S}";"#,
        ),
        (
            r#"let secret: "a" | "b" = "{V}";"#,
            r#"let secret: "{S}" | "b" = "{S}";"#,
        ),
        (
            r#"let secret: string & Brand = "{V}";"#,
            r#"let secret: {S} & Brand = "{S}";"#,
        ),
        // Nothing masks the type of an optional name.
        (
            r#"password?: string = "{V}";"#,
            r#"password?: string = "{S}";"#,
        ),
        (
            "class A { token?: string | null = '{V}'; b = 1 }",
            "class A { token?: string | null = '{S}'; b = 1 }",
        ),
        // Go, SQL, Visual Basic
        (
            r#"var password string = "{V}""#,
            r#"var password string = "{S}""#,
        ),
        ("var token []byte = `{V}`", "var token []byte = {S}"),
        (
            "DECLARE @password NVARCHAR(50) = '{V}';",
            "DECLARE @password NVARCHAR(50) = '{S}';",
        ),
        (
            r#"Dim password As String = "{V}""#,
            r#"Dim password As String = "{S}""#,
        ),
        // The value ends where an untyped one does.
        (
            r#"password: str = "{V} two words"; port = 5432"#,
            r#"password: {S} = "{S}"; port = 5432"#,
        ),
        (
            "let secret: String = {V}; next()",
            "let secret: {S} = {S}; next()",
        ),
    ] {
        assert_reads(text, expected);
    }
}

#[test]
fn a_value_declared_with_a_type_is_masked_in_every_context() {
    for (text, expected) in [
        (r#"password: str = "{V}""#, r#"password: {S} = "{S}""#),
        (
            r#"var password string = "{V}""#,
            r#"var password string = "{S}""#,
        ),
    ] {
        assert_every_context(&filled(text), &filled(expected), &filled(expected));
    }
}

/// A written file reaches a record as JSON text, its quotes and line breaks
/// escaped.
#[test]
fn a_value_declared_with_a_type_is_masked_in_json_text() {
    for (text, expected) in [
        (
            r#"{"content":"password: str = \"{V}\"\nport: int = 5432"}"#,
            r#"{"content":"password: {S} = \"{S}\"\nport: int = 5432"}"#,
        ),
        (
            r#"{"content":"const TOKEN: &str =\n    \"{V}\";"}"#,
            r#"{"content":"const TOKEN: {S}&str =\n \"{S}\";"}"#,
        ),
        (
            r#"{"content":"var password string = \"{V}\""}"#,
            r#"{"content":"var password string = \"{S}\""}"#,
        ),
        (
            r#"{"content":"password?: string = \"{V}\";\nport = 1"}"#,
            r#"{"content":"password?: string = \"{S}\";\nport = 1"}"#,
        ),
        (
            r#"{"content":"password: str = \"\"\"{V} x\"\"\"\nport = 1"}"#,
            r#"{"content":"password: {S} = \"\"\"{S}\"\"\"\nport = 1"}"#,
        ),
        // A quoted marker before a `=` reads as a name.
        (
            r#"{"content":"password: str = {V}\"=as"}"#,
            r#"{"content":"password: {S} = {S}\"={S}"}"#,
        ),
    ] {
        assert_reads(text, expected);
    }
}

/// Something else that is masked can start in the value and run on past it.
/// The assignment must not leave the rest of that readable.
#[test]
fn a_declared_value_leaves_no_rest_of_another_masked_value() {
    for text in [
        "password: str = Bearer {V}; next",
        "password: str = Authorization: Basic {V}; next",
        "password: str = --token {V}; next",
        "password: str = /srv/plans/{V}; next",
        r"password: str = C:\Plans\{V}; next",
        r"password: str = \\srv\my plans\{V}; next",
        r"password: str = \\\\srv\\my plans\\{V}; next",
        "password: str = https://example.invalid/?token={V}; next",
        "password: str = npm install {V}; next",
        // In JSON text, where the line breaks before the path are escapes.
        r#"{"content":"password: str = \\\\srv\\my plans\\{V}; next"#,
        r#"{"content":"password: str =\n\nC:\\my plans\\{V}; next"#,
        r#"{"content":"password: str =\r\nC:\\my plans\\{V}; next"#,
        // No quote closes the value, and a path or a command ends the text.
        "password: str = \"{V} && cat /srv/next",
        "password: str = \"{V} && npm install next",
        "password: str = \\\"{V}; curl -H 'Authorization: Bearer next",
    ] {
        let redacted = redact_sensitive_text(&filled(text));
        assert!(!redacted.contains(VALUE), "{text}: {redacted}");
        if text.ends_with("; next") {
            assert!(redacted.ends_with("next"), "{text}: {redacted}");
        }
        assert_eq!(redact_sensitive_text(&redacted), redacted, "{text}");
    }
}

/// What an older version stored shows its value behind that version's marker.
/// Redacting it again masks the value. A reader of records reads only the passes,
/// which leave such text as it is, so it accepts such a record.
#[test]
fn a_declared_value_in_stored_text_is_masked() {
    for (stored, expected) in [
        (r#"password: {S} = "{V}""#, r#"password: {S} = "{S}""#),
        (r#"token: {S}] = '{V}'"#, r#"token: {S}] = '{S}'"#),
        (
            r#"const API_KEY: {S}&str = "{V}";"#,
            r#"const API_KEY: {S}&str = "{S}";"#,
        ),
        (
            "password: {S} = \"{V} [truncated]",
            "password: {S} = {S} [truncated]",
        ),
    ] {
        let text = filled(stored);
        assert!(
            PrivacySanitizer::passes_leave_unchanged(SanitizationContext::Evidence, &text),
            "{stored}"
        );
        assert_reads(stored, expected);
    }
}

/// A YAML block would take in the line break a path after it is found by.
#[test]
fn a_block_marker_after_a_type_starts_no_value() {
    assert_reads(
        "token: str = > \"a\"; b = \"\n\\\\srv\\a b\\{V}\"",
        "token: {S} = > \"a\"; b = \" [sensitive-path]\"",
    );
}

/// A `=` later on the line is not always a declaration's.
#[test]
fn other_text_after_a_secret_name_reads_as_before() {
    for (text, expected) in [
        (r#"password: foo; x = "bar""#, r#"password: {S}; x = "bar""#),
        ("password: foo\nx = \"bar\"", r#"password: {S} x = "bar""#),
        (
            r#"password: the old one = "bar""#,
            r#"password: {S} old one = "bar""#,
        ),
        (
            r#"password: foo, mode = "bar""#,
            r#"password: {S}, mode = "bar""#,
        ),
        (r#"password: str == "bar""#, r#"password: {S} == "bar""#),
        (r#"password: x => "bar""#, r#"password: {S} => "bar""#),
        (
            r#"12:00 INFO token: renewed for user = "bar""#,
            r#"12:00 INFO token: {S} for user = "bar""#,
        ),
        // No type, as far as this reads one.
        (
            r#"password: unsigned char = "bar""#,
            r#"password: {S} char = "bar""#,
        ),
        (
            r#"password: { a: string } = "bar""#,
            r#"password: {S} a: string } = "bar""#,
        ),
        (
            r#"password: () -> str = "bar""#,
            r#"password: {S}) -> str = "bar""#,
        ),
        // Already redacted, or with no value to mask.
        (r#"password: str = "{S}""#, r#"password: {S} = "{S}""#),
        (r#"password: str = """#, r#"password: {S} = """#),
        // No colon: only a string type, its `=` and a quote.
        (
            r#"password checked level = "bar""#,
            r#"password checked level = "bar""#,
        ),
        ("password string = bar", "password string = bar"),
        // A quote behind the first value that opens none.
        (
            r#"echo "password: foo"; x "bar""#,
            r#"echo "password: {S}"; x "bar""#,
        ),
        (
            r#"echo "password: Bob's"; x 'bar'"#,
            r#"echo "password: {S}'s"; x 'bar'"#,
        ),
        // The parameters the name is one of.
        (
            r#"fun f(password: String) = "bar""#,
            r#"fun f(password: {S}) = "bar""#,
        ),
        // Two questions, and no type.
        (r#"a = token ?: "bar""#, r#"a = token ?: "bar""#),
        (r#"a = token?.b ? c : "bar""#, r#"a = token?.b ? c : "bar""#),
        (r#"password?: a = "bar""#, r#"password?: a = "bar""#),
        // Not a secret's name.
        (r#"tokenizer: str = "bar""#, r#"tokenizer: str = "bar""#),
        (
            r#"var tokenizer string = "bar""#,
            r#"var tokenizer string = "bar""#,
        ),
    ] {
        assert_reads(text, expected);
    }
}

/// The text before a declaration's `=` is read as without one, so a flag or an
/// assignment in it masks what it always did.
#[test]
fn a_declaration_takes_no_assignment_from_the_text_before_its_value() {
    for (text, expected) in [
        (r#"x--auth text="u" {V}"#, "x--auth {S}"),
        (r#"x--auth text="u" {V}; next"#, "x--auth {S}; next"),
        (r#"x--token text=\"a\""#, r#"x--token {S}\"a\""#),
        // Here the flag's word is in the name, and nothing reads a flag.
        (r#"pass--word text = "{V}""#, r#"pass--word text = "{S}""#),
    ] {
        assert_reads(text, expected);
    }
}

/// A reader of stored text redacts it again and refuses what changes.
#[test]
fn redacted_declarations_are_a_fixed_point() {
    let types = [
        ": str",
        ":str",
        ": Optional[str]",
        ": \"str\"",
        ": &'a str",
        ": A<B<C>> | None",
        ": [u8]",
        " string",
        " As String",
        " VARCHAR(9)",
        " *string",
        "?: string",
        "!:\n string\n| null",
    ];
    let values = [
        "\"V\"",
        "'V'",
        "`V`",
        "V",
        "\"V",
        "\"V\nb\"",
        "\"\nV b\"",
        "\\\"V\\\"",
        "\"V\" = x",
        "V: x",
        "\"a;V\"",
        "(V)",
        "f(\"V\")",
        "/srv/V x",
        "Bearer V",
        "token=V",
        "\"\"\"V\"\"\"",
        "\"\"\"V",
        "\'\'\'a \'V\' b\'\'\'",
        "\"\"\"\"\"\"",
        "\"\"",
        "\"",
        "",
    ];
    for name in ["password", "api_key", "\"token\"", "--secret", "x--token"] {
        for kind in types {
            for equals in ["=", " = ", " := ", " =\n"] {
                for value in values {
                    for after in [
                        "",
                        "; x = 1",
                        "\ntoken: int = 2",
                        ", auth: str",
                        "; key: \"str | None\" = \"a\"",
                    ] {
                        let value = value.replace('V', VALUE);
                        let text = format!("{name}{kind}{equals}{value}{after}");
                        let excerpt = excerpt(&text, None).text;
                        for redacted in [redact_sensitive_text(&text), excerpt] {
                            assert_eq!(redact_sensitive_text(&redacted), redacted, "{text}");
                        }
                    }
                }
            }
        }
    }
}
