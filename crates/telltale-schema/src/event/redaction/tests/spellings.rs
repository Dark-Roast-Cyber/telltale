//! Other spellings of a secret's value that the passes leave readable: a literal
//! behind a prefix or in a call that only holds it (`b"x"`, `$'x'`,
//! `SecretStr("x")`), a value after `:=`, and the value of a subscript that names
//! a secret (`os.environ["PASSWORD"] = "x"`).

use super::typed_declarations::{assert_reads, filled};
use super::*;

/// The passes take what stands before the literal for the value, and leave the
/// literal behind their marker.
#[test]
fn a_literal_behind_a_prefix_or_in_a_wrapper_is_masked() {
    for (text, expected) in [
        (r#"token = Some("{V}")"#, r#"token = {S}"{S}")"#),
        (
            r#"token = Ok(String::from("{V}"))"#,
            r#"token = {S}"{S}"))"#,
        ),
        (
            r#"token = Secret::new("{V}".to_string())"#,
            r#"token = {S}"{S}".to_string())"#,
        ),
        (
            r#"token = secrecy::SecretString::from("{V}")"#,
            r#"token = {S}"{S}")"#,
        ),
        (
            r#"password = pydantic.SecretStr("{V}")"#,
            r#"password = {S}"{S}")"#,
        ),
        ("password = str('{V}')", "password = {S}'{S}')"),
        (
            r#"password = bytes("{V}", "utf-8")"#,
            r#"password = {S}"{S}", "utf-8")"#,
        ),
        (r#"token = Some(b"{V}")"#, r#"token = {S}"{S}")"#),
        (r#"password = b"{V}""#, r#"password = {S}"{S}""#),
        (r#"password = f"{V} two" x"#, r#"password = {S}"{S}" x"#),
        ("password = r'{V}'", "password = {S}'{S}'"),
        ("password = N'{V}'", "password = {S}'{S}'"),
        (r#"password = @"{V}""#, r#"password = {S}"{S}""#),
        (
            r#"password = rb"{V}"; port = 1"#,
            r#"password = {S}"{S}"; port = 1"#,
        ),
        ("PASSWORD=$'{V}'; ls", "PASSWORD={S}'{S}'; ls"),
        ("--password $'{V}' x", "--password {S}'{S}' x"),
        (r#"password = SecretStr("{V}")"#, r#"password = {S}"{S}")"#),
        (
            r#"password = String::from("{V}")"#,
            r#"password = {S}"{S}")"#,
        ),
        ("password=SecretStr('{V}')", "password={S}'{S}')"),
        (
            r#"password = []byte("{V}")"#,
            r#"password = {S}]byte("{S}")"#,
        ),
        // After a type, of which the marker takes the place.
        (r#"password: str = b"{V}""#, r#"password: {S} = b"{S}""#),
        (
            r#"password: SecretStr = SecretStr("{V}")"#,
            r#"password: {S} = SecretStr("{S}")"#,
        ),
        (
            r#"password: str = SecretStr("{V}"); x = 1"#,
            r#"password: {S} = SecretStr("{S}"); x = 1"#,
        ),
        (
            r#"let token: Option<String> = Some(String::from("{V}"));"#,
            r#"let token: {S} = Some(String::from("{S}"));"#,
        ),
    ] {
        assert_reads(text, expected);
    }
}

/// The passes read `password :` as a name and its colon, and mask the `=`.
#[test]
fn a_value_after_colon_equals_is_masked() {
    for (text, expected) in [
        (r#"password := "{V}""#, r#"password :{S} "{S}""#),
        ("TOKEN := {V}", "TOKEN :{S} {S}"),
        ("TOKEN := {V}\nnext := 1", "TOKEN :{S} {S} next := 1"),
        (
            r#"password := []byte("{V}")"#,
            r#"password :{S} []byte("{S}")"#,
        ),
        (
            r#"password := String::from("{V}")"#,
            r#"password :{S} String::from("{S}")"#,
        ),
        ("password := '{V}' || 'x'", "password :{S} '{S}' || 'x'"),
        ("password := `{V}`", "password :{S} {S}"),
    ] {
        assert_reads(text, expected);
    }
}

#[test]
fn the_value_of_a_subscript_that_names_a_secret_is_masked() {
    for (text, expected) in [
        (
            r#"os.environ["PASSWORD"] = "{V}""#,
            r#"os.environ["PASSWORD"] = "{S}""#,
        ),
        (
            "os.environ['PASSWORD']='{V}'",
            "os.environ['PASSWORD']='{S}'",
        ),
        (
            "$config['password'] = '{V}';",
            "$config['password'] = '{S}';",
        ),
        (
            r#"config["db"]["password"] = "{V}""#,
            r#"config["db"]["password"] = "{S}""#,
        ),
        (
            r#"headers["X-Api-Key"] = "{V}""#,
            r#"headers["X-Api-Key"] = "{S}""#,
        ),
        (
            r#"export CONFIG["password"]="{V}""#,
            r#"export CONFIG["password"]="{S}""#,
        ),
        (
            r#"secrets["token"] = "{V} two"; x = 1"#,
            r#"secrets["token"] = "{S}"; x = 1"#,
        ),
    ] {
        assert_reads(text, expected);
    }
}

/// A file a tool call writes reaches a record as JSON text.
#[test]
fn other_spellings_are_masked_in_json_text() {
    for (text, expected) in [
        (
            r#"{"content":"password = b\"{V}\"\nport = 1"}"#,
            r#"{"content":"password = {S}\"{S}\"\nport = 1"}"#,
        ),
        (
            r#"{"content":"password := \"{V}\"\nport = 1"}"#,
            r#"{"content":"password :{S} \"{S}\"\nport = 1"}"#,
        ),
        (
            r#"{"content":"os.environ[\"PASSWORD\"] = \"{V}\"\nport = 1"}"#,
            r#"{"content":"os.environ[\"PASSWORD\"] = \"{S}\"\nport = 1"}"#,
        ),
        (
            r#"{"content":"token = SecretStr(\"{V}\")\nkey = os.getenv(\"DB_LOGIN\")"}"#,
            r#"{"content":"token = {S}\"{S}\")\nkey = {S}\"DB_LOGIN\")"}"#,
        ),
    ] {
        assert_reads(text, expected);
    }
}

/// After a colon the passes mask what stands before a literal, as after a `=`:
/// a prefix, a call, a bracket, or a type and its `=` without blanks.
#[test]
fn after_a_colon_a_literal_behind_a_prefix_or_in_a_wrapper_is_masked() {
    for (text, expected) in [
        (r#"password: b"{V}""#, r#"password: {S}"{S}""#),
        (r#"password: SecretStr("{V}")"#, r#"password: {S}"{S}")"#),
        (
            r#"token: Some(String::from("{V}"))"#,
            r#"token: {S}"{S}"))"#,
        ),
        (
            r#"password:SecretStr=SecretStr("{V}")"#,
            r#"password:{S}"{S}")"#,
        ),
        (r#"password: ["{V}"]"#, r#"password: {S}"{S}"]"#),
        // On a later line, also after another colon on the line of the name.
        (
            "password:\n  SecretStr(\"{V}\"); ls",
            r#"password: {S}"{S}"); ls"#,
        ),
        ("token:\n  Some(\"{V}\")", r#"token: {S}"{S}")"#),
        ("password:\n  $'{V}'", "password: {S}'{S}'"),
        ("password:\r\n  N'{V}'", "password: {S}'{S}'"),
        ("password:\n\n  b\"{V}\"", r#"password: {S}"{S}""#),
        ("a: b, token:\n  r\"{V}\"", r#"a: b, token: {S}"{S}""#),
    ] {
        assert_reads(text, expected);
    }
}

/// A literal that another rule masked part of is still the value, and is masked
/// whole.
#[test]
fn a_literal_another_rule_masked_part_of_is_masked() {
    for (text, expected) in [
        (r#"token: str="{V} /srv/x two""#, r#"token: {S}"{S}""#),
        (r#"password: b"{V} /srv/x""#, r#"password: {S}"{S}""#),
        (
            r#"password: SecretStr("{V} /home/u/x")"#,
            r#"password: {S}"{S}")"#,
        ),
        (r#"PASSWORD:="{V} /srv/x""#, r#"PASSWORD:{S}"{S}""#),
        (r#"password = b"{V} /srv/x""#, r#"password = {S}"{S}""#),
        (
            r#"password = SecretStr("{V} /home/u/x")"#,
            r#"password = {S}"{S}")"#,
        ),
    ] {
        assert_reads(text, expected);
    }
}

/// A literal whose `//` start another rule masked cannot be told from one that
/// starts with a `/` in the text before the passes. Behind a secret's name it is
/// masked behind a prefix or in a call that only holds it, and after a colon also
/// in another call, as a literal there is that the text cannot show behind it.
/// After `=` in another call it reads as the passes leave it, as any literal
/// there does (`token = DocComment("abc")`), and so it does behind no secret's name.
#[test]
fn a_slashed_literal_is_masked_behind_a_wrapper_or_a_colon_and_not_in_another_call_after_an_equals()
{
    for (text, expected) in [
        (
            r#"password = SecretStr("/// {V}")"#,
            r#"password = {S}"{S}")"#,
        ),
        (r#"password = b"//{V} x""#, r#"password = {S}"{S}""#),
        (
            r#"token: Token::DocComment("/// {V}")"#,
            r#"token: {S}"{S}")"#,
        ),
        (
            r#"doc = DocComment("/// {V}")"#,
            r#"doc = DocComment("[redacted-url] {V}")"#,
        ),
        (
            r#"token = DocComment("/// {V}")"#,
            r#"token = {S}"[redacted-url] {V}")"#,
        ),
    ] {
        assert_reads(text, expected);
    }
}

/// After a colon a literal is masked unless the text before the passes shows it
/// behind another call there. Where that text cannot tell (a line break in the
/// literal, a leading path, a URL's user name, too many literals), it is masked.
#[test]
fn after_a_colon_a_literal_the_source_cannot_place_is_masked() {
    for (text, expected) in [
        ("password: b\"{V}\ntwo\"", r#"password: {S}"{S}""#),
        ("password: str=\"{V}\ntwo\"", r#"password: {S}"{S}""#),
        (
            "password: SecretStr(\"{V}\ntwo\")",
            r#"password: {S}"{S}")"#,
        ),
        (r#"token: str="/srv/x {V}""#, r#"token: {S}"{S}""#),
        (
            r#"token: str="{V} https://u:{V}@h.example.invalid/x two""#,
            r#"token: {S}{S} https://h.example.invalid/x two""#,
        ),
        // A literal that the text holds as a value too, also behind another call.
        (
            r#"password: SecretStr("bar"); token: os.getenv("bar")"#,
            r#"password: {S}"{S}"); token: {S}"{S}")"#,
        ),
        // In JSON text an escaped line break before a call is no part of its name.
        (
            r#"{"content":"let PASSWORD :=\nSome(\"{V}\")"}"#,
            r#"{"content":"let PASSWORD :{S}\"{S}\")"}"#,
        ),
        (
            r#"{"content":"my token :=\nSecretStr(\"{V}\").x"}"#,
            r#"{"content":"my token :{S}\"{S}\").x"}"#,
        ),
        (
            r#"{"content":"password :=\r\n(\"{V}\")"}"#,
            r#"{"content":"password :{S}\"{S}\")"}"#,
        ),
        // A parenthesis without a name before it is no call.
        (r#"token: ("{V}")"#, r#"token: {S}"{S}")"#),
        (r#"password:("{V}", 2)"#, r#"password:{S}"{S}", 2)"#),
        // A quote that closes an outer string, before a path: as on main, what
        // follows it is masked up to the next quote.
        (
            r#"echo "token: abc"/srv/x | sh "done""#,
            r#"echo "token: {S}"{S}"done""#,
        ),
    ] {
        assert_reads(text, expected);
    }
}

/// Of more literals behind other calls than are compared, none lets a literal
/// that another rule masked part of read as the passes leave it.
#[test]
fn past_the_compared_literals_a_partly_masked_literal_is_masked() {
    let getters = |count: usize| {
        (0..count)
            .map(|index| format!("a{index}_token: get(\"v{index}\")\n"))
            .collect::<String>()
    };
    let first = r#"token: get("{V} /srv/x")"#;
    for (count, expected) in [
        (3, r#"token: {S}"{V} [sensitive-path]")"#),
        (65, r#"token: {S}"{S}")"#),
    ] {
        let redacted = redact_sensitive_text(&filled(&format!("{first}\n{}", getters(count))));
        assert!(
            redacted.starts_with(&filled(expected)),
            "{count}: {redacted}"
        );
        assert!(
            redacted.contains(r#"a0_token: [redacted-secret]"v0")"#),
            "{redacted}"
        );
        assert_eq!(redact_sensitive_text(&redacted), redacted);
    }
}

/// After `=`, of more literals in wrappers than are compared, a literal that
/// another rule masked part of is masked: the text cannot tell it from one.
#[test]
fn past_the_compared_literals_a_partly_masked_wrapped_literal_is_masked() {
    let wrapped = |count: usize| {
        (0..count)
            .map(|index| format!("a{index}_token = SecretStr(\"v{index}\")\n"))
            .collect::<String>()
    };
    let first = r#"password = SecretStr("{V} /srv/private")"#;
    for count in [3, 65] {
        let redacted = redact_sensitive_text(&filled(&format!("{first}\n{}", wrapped(count))));
        let expected = filled(r#"password = {S}"{S}")"#);
        assert!(redacted.starts_with(&expected), "{count}: {redacted}");
        assert!(
            redacted.contains(r#"a0_token = [redacted-secret]"[redacted-secret]")"#),
            "{redacted}"
        );
        assert_eq!(redact_sensitive_text(&redacted), redacted);
    }
}

/// The literal of a call that does more than hold it is no value: the name a
/// getter reads, an encoding, a tuple's first item. It reads as the passes leave
/// it, also after `:=`, a type or a colon.
#[test]
fn the_literal_of_another_call_reads_as_before() {
    for (text, expected) in [
        (
            r#"{"content":"password :=\nos.getenv(\"DB_LOGIN\")"}"#,
            r#"{"content":"password :{S}\"DB_LOGIN\")"}"#,
        ),
        (
            r#"password = os.getenv("DB_LOGIN")"#,
            r#"password = {S}"DB_LOGIN")"#,
        ),
        (r#"token = config.get("token")"#, r#"token = {S}"token")"#),
        (
            r#"password = get_password("user", "bar")"#,
            r#"password = {S}"user", "bar")"#,
        ),
        (r#"key = key.encode("utf-8")"#, r#"key = {S}"utf-8")"#),
        (r#"password = ("bar", 2)"#, r#"password = {S}"bar", 2)"#),
        (
            r#"password = cfg.RequireSecret("db")"#,
            r#"password = {S}"db")"#,
        ),
        (r#"password = vault.Secret("db")"#, r#"password = {S}"db")"#),
        (
            r#"password := os.Getenv("DB_LOGIN")"#,
            r#"password :{S} os.Getenv("DB_LOGIN")"#,
        ),
        (
            r#"password: str = os.getenv("DB_LOGIN")"#,
            r#"password: {S} = {S}"DB_LOGIN")"#,
        ),
        ("Token::Char('a')", "Token:{S}'a')"),
        (
            "'token': parsed.get('SessionToken'),",
            "'token': {S}'SessionToken'),",
        ),
        (r#"Key: fmt.Sprintf("bar", x)"#, r#"Key: {S}"bar", x)"#),
        (r#"Key:  String("key"),"#, r#"Key: {S}"key"),"#),
        (r#"password:Callable=get("bar")"#, r#"password:{S}"bar")"#),
        // The same literal as a wrapped secret's value is that value.
        (
            r#"password = SecretStr("bar"); token = os.getenv("bar")"#,
            r#"password = {S}"{S}"); token = {S}"{S}")"#,
        ),
    ] {
        assert_reads(text, expected);
    }
}

/// What is not one of these spellings reads as the passes leave it.
#[test]
fn other_text_in_these_places_reads_as_before() {
    for (text, expected) in [
        // A command, which `=` also leaves readable after its first word.
        ("TOKEN := $(shell cat f)", "TOKEN :{S} $(shell cat f)"),
        ("TOKEN = $(shell cat f)", "TOKEN = {S} cat f)"),
        ("password := x y", "password :{S} x y"),
        // The passes took a whole value, and words on the next line are no more of
        // it. Evidence joins its lines, so one word alone at its end is masked.
        ("Bearer :abc\nnext word", "Bearer :{S} next word"),
        ("Bearer :abc\nnext", "Bearer :{S} {S}"),
        // A subscript's or an object's key behind the marker, a list, prose.
        (r#"password = foo["bar"]"#, r#"password = {S}"bar"]"#),
        (r#"password = {"a": "bar"}"#, r#"password = {S}"a": "bar"}"#),
        (r#"secret={"a"="bar"}"#, r#"secret={S}"a"="bar"}"#),
        (r#"password = [ "bar" ]"#, r#"password = {S} "bar" ]"#),
        ("password = Bob's and Al's", "password = {S}'s and Al's"),
        ("password = $'a b'", "password = {S}'a b'"),
        (r#"password = "a" "bar""#, r#"password = "{S}" "bar""#),
        // No assignment, or no secret's name in quotes.
        (
            r#"config["password"] == "bar""#,
            r#"config["password"] == "bar""#,
        ),
        (r#"password == "bar""#, r#"password ={S} "bar""#),
        (r#"config["password"] = bar"#, r#"config["password"] = bar"#),
        (r#"config[password] = "bar""#, r#"config[password] = "bar""#),
        (
            r#"config["tokenizer"] = "bar""#,
            r#"config["tokenizer"] = "bar""#,
        ),
        (r#"x := "bar""#, r#"x := "bar""#),
        (r#"password : "bar""#, r#"password : "{S}""#),
        // A quote that closes an outer string is no literal's.
        (r#"("token: int = 2", 1)"#, r#"("token: {S} = {S}", 1)"#),
    ] {
        assert_reads(text, expected);
    }
}
