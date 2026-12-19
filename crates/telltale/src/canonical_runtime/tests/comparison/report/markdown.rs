//! The report's `summary.md`: the headline numbers and known limits first,
//! then the tables of `report.json`'s summary.

use std::fmt::Write as _;

use serde_json::Value;

fn table(out: &mut String, title: &str, rows: &Value) {
    let _ = writeln!(out, "\n### {title}\n");
    let Some(rows) = rows.as_object() else {
        return;
    };
    for (key, counts) in rows {
        let _ = writeln!(out, "- `{key}`: {}", counts);
    }
}

pub(super) fn summary_markdown(summary: &Value) -> String {
    let mut out = String::from("# Raw versus tokenized comparison (generated)\n");
    let _ = writeln!(
        out,
        "\nInputs: {}. Configurations: {}.",
        summary["inputs"], summary["configurations"]
    );
    let _ = writeln!(
        out,
        "\nCategory 11 (a secret value default output redacts is shown) per configuration: {}; by segment: {}.",
        summary["category_11_counts"], summary["category_11_by_segment"]
    );
    let _ = writeln!(
        out,
        "\n### Known limits by cause (`known_limits`)\n\n{}",
        serde_json::to_string_pretty(&summary["known_limits"]).unwrap()
    );
    table(
        &mut out,
        "Categories per configuration",
        &summary["per_configuration"],
    );
    table(
        &mut out,
        "Categories per segment (builtin_all)",
        &summary["per_segment_main"],
    );
    table(
        &mut out,
        "Categories per wrapping (builtin_all)",
        &summary["per_wrapping_main"],
    );
    table(&mut out, "Per rule", &summary["per_rule"]);
    let _ = writeln!(
        out,
        "\n### Lost and gained rules, every input\n\n{}",
        serde_json::to_string_pretty(&summary["rule_differences"]).unwrap()
    );
    table(&mut out, "Lost, one example each", &summary["lost"]);
    table(&mut out, "Gained, one example each", &summary["gained"]);
    table(
        &mut out,
        "Not evaluated (family withheld)",
        &summary["not_evaluated"],
    );
    let _ = writeln!(out, "\n### Spoof\n\n{}", summary["spoof"]);
    for (title, key) in [
        (
            "Category 10: default withheld, tokenized emits",
            "category_10",
        ),
        ("Category 11: redacted secret value shown", "category_11"),
        ("Category 12: context visible, no value", "category_12"),
    ] {
        let _ = writeln!(
            out,
            "\n### {title}\n\n{}",
            serde_json::to_string_pretty(&summary[key]).unwrap()
        );
    }
    let _ = writeln!(
        out,
        "\n### Tokenized evidence shows words raw evidence does not\n\n{}",
        serde_json::to_string_pretty(&summary["tokenized_shows_words_raw_does_not"]).unwrap()
    );
    let _ = writeln!(
        out,
        "\n### Slash cases\n\n{}",
        serde_json::to_string_pretty(&summary["slash"]).unwrap()
    );
    table(
        &mut out,
        "Multiline password text in output",
        &summary["multiline"],
    );
    let _ = writeln!(
        out,
        "\n### Cost\n\n{}",
        serde_json::to_string_pretty(&summary["cost"]).unwrap()
    );
    let _ = writeln!(out, "\n### Determinism\n\n{}", summary["determinism"]);
    let _ = writeln!(
        out,
        "\n### Per-run fields removed\n\n{}",
        summary["per_run_fields_removed"]
    );
    let _ = writeln!(
        out,
        "\n### Skipped fixtures\n\n{}",
        summary["skipped_fixtures"]
    );
    let _ = writeln!(out, "\n### Violations\n");
    for violation in summary["violations"].as_array().into_iter().flatten() {
        let _ = writeln!(out, "- {}", violation.as_str().unwrap_or_default());
    }
    let weakened = summary["weakened"].as_array().map_or(0, Vec::len);
    let _ = writeln!(
        out,
        "\n### Weakened assertions\n\n{weakened} entries; see report.json."
    );
    out
}
