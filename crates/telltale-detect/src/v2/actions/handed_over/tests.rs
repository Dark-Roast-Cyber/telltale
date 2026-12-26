use std::sync::atomic::Ordering;

use super::*;

/// The files a command is read to open, and the work of what this module adds.
fn opened(command: &str) -> (BTreeSet<String>, usize) {
    let mut budget = RetentionBudget::new();
    let mut view = script_view(command, &mut budget).expect("within budget");
    let before = budget.work_bytes.load(Ordering::Relaxed);
    read(&mut view, &mut budget).expect("within budget");
    let work = budget.work_bytes.load(Ordering::Relaxed) - before;
    let files = [view.opened, view.copied].into_iter();
    let names = files.flat_map(|files| files.names.into_iter().chain(files.in_text));
    (names.collect(), work)
}

/// `text` in `echo "…" | sh`, `levels` deep, quoted as a shell takes it.
fn nested(text: &str, levels: usize) -> String {
    (0..levels).fold(text.to_owned(), |text, _| {
        let quoted = text.replace('\\', "\\\\").replace('"', "\\\"");
        format!("echo \"{quoted}\" | sh")
    })
}

#[test]
fn text_is_read_only_so_deep() {
    let reads = |levels| opened(&nested("xxd a/b", levels)).0.contains("a/b");
    assert!(reads(1));
    assert!(!reads(MAX_DEPTH + 2));
}

/// Work grows with the length of the command, whatever hands what to what. Each text
/// differs, as the same one is read once.
#[test]
fn hostile_text_costs_no_more_than_its_length_allows() {
    let long = |piece: fn(usize) -> String, bytes: usize| {
        let mut text = String::new();
        for at in 0.. {
            if text.len() >= bytes {
                break;
            }
            text.push_str(&piece(at));
        }
        text
    };
    let shapes: [(&str, &dyn Fn(usize) -> String); 9] = [
        ("texts", &|size| {
            long(|at| format!("echo 'echo a/{at} | sh' | sh; "), size)
        }),
        ("here strings", &|size| {
            long(|at| format!("sh <<< 'xxd a/{at}'; "), size)
        }),
        ("lists", &|size| {
            long(|at| format!("ls a/{at} | xargs xxd; "), size)
        }),
        ("one pipe", &|size| {
            format!("echo 'a b' {}", long(|_| "| sh ".to_owned(), size))
        }),
        ("list files", &|size| {
            let written = long(|at| format!("ls a/{at} > l{at}; "), size / 2);
            written + &long(|at| format!("tar c -T l{at}; "), size / 2)
        }),
        ("one text", &|size| {
            let text = long(|at| format!("ls a/{at} | xargs xxd; "), size);
            format!("echo '{text}' | sh")
        }),
        ("names", &|size| {
            let names = long(|at| format!("a/{at} "), size / 2);
            format!("echo {names} | xargs xxd {names}")
        }),
        ("one text, many shells", &|size| {
            let text = long(|at| format!("xxd a/{at}; "), size / 2);
            format!("echo '{text}' {}", long(|_| "| sh ".to_owned(), size / 2))
        }),
        ("one list, many readers", &|size| {
            let names = long(|at| format!("a/{at} "), size / 2);
            format!(
                "echo {names} {}",
                long(|_| "| xargs xxd ".to_owned(), size / 2)
            )
        }),
    ];
    for (name, shape) in shapes {
        let cost = |size| opened(&shape(size)).1;
        let (small, large) = (cost(4_000), cost(32_000));
        assert!(large < 10 * small, "{name}: {small} {large}");
        assert!(large < 64 * 32_000, "{name}: {large}");
    }
    let deep = nested("xxd a/b", 10);
    let (_, work) = opened(&deep);
    assert!(work < 64 * deep.len(), "{work} for {}", deep.len());
}
