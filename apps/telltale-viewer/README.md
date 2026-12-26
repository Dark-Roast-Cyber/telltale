# Telltale viewer: a Rune trial

A small desktop window onto Telltale's local event log. It lists findings, shows one session's timeline and searches. It only reads. It was built to find out whether [Rune](https://github.com/anomalyco/rune) suits an optional Telltale viewer.

It is a trial, not a product. [#553](https://github.com/Dark-Roast-Cyber/telltale/pull/553) adds a full desktop app on the same Rune commit, which covers nearly all of this and was run on macOS and Windows.

![A session](docs/session.png)

## Verdict

**Wait on shipping with Rune. Keep it as the first choice for the window, and keep this prototype.**

Rune did this job well. What stops it is its age, not its quality:

- It has no release and no stable API. The 200 newest commits when this was written cover less than two days, and one person made 190 of them.
- The project takes issues but no pull requests, so a fix you need waits on them.
- It fixes security problems only on its newest commit. A pinned viewer has to keep moving.
- It adds about 45 Rune crates with a lot of unsafe code to audit. For a security tool that is a real cost.
- This viewer was never run on a Mac or on Windows. #553 reports native runs on both, which answers part of this for Rune itself.

This is advice, not a decision. Go ahead when Rune tags releases, or when you accept moving the pin about monthly. The reading and search code has no Rune in it, so a terminal view, or egui, can use it as it is.

## Run it

You need Rust from [rustup.rs](https://rustup.rs). The first build fetches Rune and takes several minutes. Run these in `apps/telltale-viewer`.

```sh
cargo run --release -p telltale-viewer -- samples/events.jsonl   # made-up sessions
cargo run --release -p telltale-viewer                           # this user's own Telltale log
```

| System | Also needed | State |
| --- | --- | --- |
| Linux | `libxkbcommon0 libwayland-client0`, and `libxkbcommon-x11-0` on X11 (Debian and Ubuntu names) | Ran on X11, on a virtual screen with no real graphics card. Wayland untested |
| Windows | Visual Studio C++ build tools, which rustup offers | Compiles. A full `.exe` was also made on Linux. Never run |
| macOS | Xcode command line tools (`xcode-select --install`) | Compiles. Never linked or run |

Press `/` or Ctrl+F (Cmd+F on a Mac) to search and Escape to clear. Search takes words and `severity:`, `client:`, `session:`, `rule:` and `tool:`. `severity:high` means high or worse.

## What was measured

On Linux with 4 cores, on Dec 25, 2026, with Telltale at `0107fd75`. Build times include Telltale's own library.

| | |
| --- | --- |
| First debug build | 2 min 6 s |
| Rebuild after a change | 6 to 12 s |
| First release build | 6 min, or 6 min 21 s with all of Rune's default features |
| Program size | Linux 52 MB (58 MB with Rune's defaults), Windows 49 MB. The reading library alone, in a small test program, is 6 MB |
| Debug program size | 1.1 GB |
| Memory, small log | 115 MB, of which 21 MB is the program's own data |
| Memory, 17,145 events | 160 MB |
| CPU at rest | None measurable over 20 s |
| Search over 5,143 findings | 6 to 9 ms |

A trace of the first seven seconds showed no files written and no network use, only the screen and the desktop's local message bus.

## What worked in Rune

- The first version of each screen was close to right. Table, search box, light and dark colours and screen reader labels come with it.
- Any screen renders to a picture without a window. That found most of the layout mistakes here.
- Tests click and type into the real window with no screen, in seconds.
- Its media, image and developer features can be left out. This viewer leaves them out.

## What was awkward

- A scrolling list without a `.growth(..)` setting compiles, then stops the program. The message is clear, but only running it shows the mistake.
- There are thousands of methods and little prose. Finding the right one means searching an index file.
- On X11, a missing system library stops the window from opening. The error names the package.

## What this showed about Telltale

1. **Reading the log is slow.** `LocalEventFeed` reads one byte at a time and checks the file twice for each. A 41 MB log took 61 seconds, and 1.6 with the fix in [#551](https://github.com/Dark-Roast-Cyber/telltale/pull/551). The viewer works without that fix, but a long log then takes that long to load.
2. **Redacted evidence still holds text that attacks a screen**: terminal escapes, right-to-left overrides and invisible characters. A terminal view or anything that prints the log has to handle them. Here `Shown` in `telltale-reader` writes them out, such as `\u{202e}`.
3. **The log has no step-by-step transcript.** It has events per scan and the step numbers a finding points at. A full timeline needs Telltale's session records.
4. **A session is reported again as it grows.** The viewer shows the newest report and keeps the earlier ones in the timeline.
5. **`telltale-core` does not export the types of a record's details**, so a reader also needs `telltale-schema`.

## Layout

- `crates/reader`: reading, grouping, search and safe text. No UI code.
- `crates/viewer`: the window.
- `samples`: made-up sessions, the script that makes them, and the log that telltale 0.8.6 wrote from them.

Rune is pinned to `fe9b5cfd`. The Telltale crates come from this repository. The directory is a workspace with its own lock, so the root workspace never resolves Rune.

```sh
cargo test --workspace
cargo run -p telltale-viewer --features pictures -- --snap out.png --scene session --settle samples/events.jsonl
```
