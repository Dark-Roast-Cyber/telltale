//! The time and memory redaction takes for texts built to cost more than their length.
//! One test in a process of its own, since the peak is the process's.

#[path = "../src/least_time.rs"]
mod least_time;

use std::time::{Duration, Instant};

use telltale_schema::event::{
    PrivacySanitizer, SanitizationContext, ShownWords, redact_multiline_bounded,
    redact_multiline_full, redact_sensitive_text,
};

/// The most memory the process ever had, where the system tells it.
fn peak_mib() -> Option<usize> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status
        .lines()
        .find_map(|line| line.strip_prefix("VmHWM:"))?;
    let kib: usize = line.trim().strip_suffix(" kB")?.parse().ok()?;
    Some(kib / 1024)
}

/// Many names of one long value, in the order `many` and `one` give.
fn texts(count: usize) -> Vec<(&'static str, String)> {
    let value = "a ".repeat(count * 11 / 2);
    // A list that masks something, so that the values a text tells are read.
    let told = r#"{"token":["a1","b2"]} "#;
    let long = "[redacted-secret] ".repeat(count / 2);
    vec![
        (
            "names before one value",
            format!(
                "{told}{{{}value:\"{value}\"}}",
                "name:token, ".repeat(count)
            ),
        ),
        (
            "quoted names before one value",
            format!(
                r#"{told}{{{}"value":"{value}"}}"#,
                r#""name":"a_token","#.repeat(count)
            ),
        ),
        (
            "values before one masked name",
            format!(
                r#"{told}{{{}"name":"{long}"}}"#,
                r#""value":"x","#.repeat(count)
            ),
        ),
        (
            "values before one long name",
            format!(
                r#"{told}{{{}"name":"{value}token"}}"#,
                r#""value":"x","#.repeat(count)
            ),
        ),
        (
            "names and values on lines",
            told.to_owned() + &"name: a_token\nvalue: x y\n".repeat(count),
        ),
        (
            "attributes of an open tag",
            format!("{told}<a {}name=\"a_token\"", "b ".repeat(count * 5)),
        ),
        (
            "values in the brackets of a value",
            format!(
                "{told}\n{}x{}",
                "value:(".repeat(count * 2),
                ")\nname:token".repeat(count * 2)
            ),
        ),
        (
            "values in the lists of a value",
            format!(
                "{told}\n{}x{}",
                "value:[".repeat(count * 2),
                "]\nname:token".repeat(count * 2)
            ),
        ),
    ]
}

#[test]
fn many_names_of_one_value_cost_no_more_than_their_length() {
    texts(100).iter().for_each(|(_, text)| {
        redact_multiline_full(text);
    });
    let before = peak_mib();
    for (shape, text) in texts(5_500) {
        // Seconds in a build without optimization. Work for each pair takes minutes.
        let limit = Duration::from_secs(60);
        let took = least_time::least_time(limit, || {
            let started = Instant::now();
            redact_multiline_full(&text);
            redact_multiline_bounded(&text, 700);
            redact_sensitive_text(&text);
            PrivacySanitizer::sanitize(SanitizationContext::CommandResult, &text);
            let hit = Some(text.len() - 1..text.len());
            let excerpt =
                PrivacySanitizer::try_sanitize_excerpt(&text, hit, &mut |_| Ok::<(), ()>(()));
            assert!(excerpt.is_ok());
            ShownWords::of(&text, &[], "");
            started.elapsed()
        });
        assert!(took < limit, "{shape}: {took:?}");
        if let (Some(before), Some(peak)) = (before, peak_mib()) {
            assert!(peak - before < 96, "{shape}: {before} MiB, then {peak} MiB");
        }
        println!(
            "{shape}: {} KiB, {took:?}, peak {:?} MiB",
            text.len() / 1024,
            peak_mib()
        );
    }
}
