//! Drives the window without a screen: real layout, clicks, keys and accessibility tree.

use std::{fs, path::PathBuf, time::Duration};

use rune::{Env, Key, KeyEvent, Runtime, rune_json::Value};
use telltale_viewer::{State, app};

const SIZE: (f32, f32) = (1280.0, 780.0);
const DT: f64 = 1.0 / 60.0;

fn sample() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../samples/events.jsonl")
}

fn open(log: PathBuf, size: (f32, f32)) -> Runtime<State> {
    let state = move || {
        let mut s = State::new(&log);
        s.load_now();
        s
    };
    let mut rt = app(state).headless_runtime(size, Env::new(true, 1.0));
    settle(&mut rt);
    rt
}

fn settle(rt: &mut Runtime<State>) {
    for _ in 0..90 {
        rt.frame(DT);
    }
}

fn press(rt: &mut Runtime<State>, key: Key) {
    rt.key(KeyEvent::from(key));
    settle(rt);
}

/// Every name and value a screen reader would get, which is every text on screen.
fn texts(rt: &Runtime<State>) -> Vec<String> {
    fn walk(node: &Value, out: &mut Vec<String>) {
        for field in ["name", "value", "description"] {
            out.extend(node.get(field).and_then(Value::as_str).map(str::to_owned));
        }
        for child in node.get("children").and_then(Value::as_array).into_iter().flatten() {
            walk(child, out);
        }
    }
    let mut out = Vec::new();
    walk(&rt.accessibility_json(), &mut out);
    out
}

fn shows(rt: &Runtime<State>, what: &str) -> bool {
    texts(rt).iter().any(|t| t.contains(what))
}

#[test]
fn a_click_opens_the_session_and_arrows_move_on() {
    let mut rt = open(sample(), SIZE);
    assert!(shows(&rt, "6 findings in 7 sessions"));
    assert!(shows(&rt, "Choose a finding to see its session"));

    // The first row, under the 52 point header and the table's own header.
    rt.pointer_down(300.0, 97.0);
    rt.pointer_up(300.0, 97.0);
    settle(&mut rt);
    assert!(shows(&rt, "hostile-output") && shows(&rt, "Telltale suggests: investigate immediately"));

    press(&mut rt, Key::Down);
    assert!(shows(&rt, "codex · 1 finding"), "{:#?}", texts(&rt));
}

#[test]
fn typing_searches_and_escape_clears() {
    let mut rt = open(sample(), SIZE);
    press(&mut rt, Key::Text("/".into()));
    for c in "ticket exfil".chars() {
        press(&mut rt, Key::Text(c.to_string()));
    }
    assert!(shows(&rt, "1 of 6 findings"), "{:#?}", texts(&rt));
    for c in " zzz".chars() {
        press(&mut rt, Key::Text(c.to_string()));
    }
    assert!(shows(&rt, "No finding matches"));
    press(&mut rt, Key::Escape);
    assert!(shows(&rt, "6 findings in 7 sessions"));
}

/// A log that something hostile rewrote: valid events whose text attacks the display. Telltale
/// itself refuses changed rule texts and advice, so the attack is in the fields it accepts.
fn hostile_log() -> PathBuf {
    let attack = [
        "\\u001b]0;owned\\u0007\\u001b[2J",
        "\\u202egpj.exe\\u202c\\u2066\\u200b\\udb40\\udc41",
        &"W".repeat(30_000),
        &"\\n".repeat(2_000),
        &"a\\u0301\\u0301\\u0301\\u0301\\u0301\\u0301".repeat(300),
        &"\\ufdfd".repeat(300),
    ]
    .join(" ");
    let out: Vec<String> = fs::read_to_string(sample())
        .unwrap()
        .lines()
        .filter(|line| line.contains("hostile-output"))
        .map(|line| {
            let line = line.replacen("\"redacted_value\":\"", &format!("\"redacted_value\":\"{attack}"), 1);
            line.replace(
                "\"hostile-output\"",
                "\"\\u202e\\u001b[5mWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWW\"",
            )
            .replace("\"field\":\"command\"", "\"field\":\"\\u202e\\u001b[5mcommand\"")
        })
        .collect();
    let log = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("hostile-{}.jsonl", std::process::id()));
    fs::write(&log, out.join("\n") + "\n").unwrap();
    log
}

#[test]
fn hostile_text_is_shown_and_stays_in_its_place() {
    for size in [SIZE, (980.0, 560.0)] {
        let mut rt = open(hostile_log(), size);
        assert!(shows(&rt, "1 finding in 1 session"), "the log is still valid: {:?}", texts(&rt));
        rt.pointer_down(200.0, 97.0);
        rt.pointer_up(200.0, 97.0);
        settle(&mut rt);
        assert!(shows(&rt, "\\u{1b}[5m") && shows(&rt, "more characters"));
        for t in texts(&rt) {
            let bad = t.chars().find(|&c| (c.is_control() && c != '\n') || ('\u{202A}'..='\u{202E}').contains(&c));
            assert_eq!(bad, None, "{:.80}", t);
        }
        let ([x, _, w, _], _) = rt.presented("session-pane").unwrap();
        assert!(x + w <= size.0 + 0.5, "the session pane runs out of the window: {x} + {w}");
        let ([x, _, w, _], _) = rt.presented("findings-pane").unwrap();
        assert!(x >= 0.0 && w > 200.0, "the list was squeezed out: {x}, {w}");
    }
}

#[test]
fn the_window_follows_a_log_that_appears_later() {
    let log = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("later-{}.jsonl", std::process::id()));
    if log.exists() {
        fs::remove_file(&log).unwrap();
    }
    let reader = telltale_viewer::open(Some(log.clone())).unwrap();
    let mut rt = telltale_viewer::following(reader).headless_runtime_with_on_ready(SIZE, Env::new(true, 1.0));
    let mut wait_for = |what: &str| {
        for _ in 0..400 {
            rt.frame(DT);
            if shows(&rt, what) {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("never showed {what:?}: {:?}", texts(&rt));
    };
    wait_for("No log yet");
    fs::copy(sample(), &log).unwrap();
    wait_for("6 findings in 7 sessions");
}
