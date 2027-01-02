# Desktop app

`telltale-gui` is an optional window onto the [`telltale` CLI](install.md). It is
an alpha: expect missing pieces and changes without notice. The CLI does not
need it, and it is not part of a Telltale release.

It runs the `telltale` program beside it, or else the one on your `PATH`.
Archives include a CLI built from the same commit.

The app only reads Telltale's findings and state; just `telltale` itself writes
them. While a session goes on, Telltale reports it again with everything found so
far. The app shows the latest report and lists the earlier ones under its details.

| Page | What it is for |
| --- | --- |
| Overview | Whether something is wrong now, and how new that answer is |
| Findings | What happened, with the evidence, the agent's session and a way to suppress it |
| Agents | Which agents are here, and what Telltale reads of them |
| Rules | What Telltale looks for; turn a rule on or off, or change its score |
| Hooks | Whether risky calls are only recorded or also stopped, and in which agents |
| Settings | How scans run, where events go, your configuration files, and the app itself |

A change is saved at once. If Telltale refuses it, the app says so where the setting
is, or in a message once you have left that page. Quitting waits for a save, and
stops once to show a value that was refused; quit again to leave without it.

In the findings search, every word must match. `session:`, `rule:` and `tool:` look
at one field, and quotes keep words together: `tool:bash "git push"`. Control and
hidden characters from a session are written out, such as `\u{202e}`.

After a scan that the app ran, by hand or in live monitoring, Overview says which
output did not confirm its events. It does not know that of scans run elsewhere.

The app changes configuration only in your own folder, never the machine-wide
one, and only after `telltale` accepts the change. A linked file or folder is
followed, so a configuration kept elsewhere is changed there. An outputs file can
name an environment variable instead of holding a secret.

The app does not offer everything `telltale` can do. `telltale commands` lists all
of it, for use in a terminal.

## Get an archive

Each `Desktop app` [workflow run](https://github.com/Dark-Roast-Cyber/telltale/actions/workflows/gui.yml)
keeps its archives for seven days under **Artifacts** (GitHub sign-in needed).
Check the archive against the `SHA256SUMS` file next to it. The files are not
signed, so the checksum shows a complete download, not who built it.

**Linux.** Unpack and run. The CLI in the archive stays in that directory and
does not replace an installed one.

```sh
sha256sum -c SHA256SUMS
tar -xzf telltale-gui-*.tar.gz
cd telltale-gui-*/
./telltale-gui
```

To add it to the application menu, run this in the same directory and keep the
directory in place:

```sh
id=ai.agentarchaeology.telltale-gui
data="${XDG_DATA_HOME:-$HOME/.local/share}"
mkdir -p "$data/applications" "$data/icons/hicolor/256x256/apps"
cp "$id.png" "$data/icons/hicolor/256x256/apps/"
sed "s|^Exec=.*|Exec=\"$PWD/telltale-gui\"|" "$id.desktop" > "$data/applications/$id.desktop"
```

**macOS.** Unzip and move `Telltale.app` to Applications. macOS blocks the first
start because the app is not notarized; allow it under System Settings, Privacy
& Security.

**Windows.** Unzip and run `telltale-gui.exe`. SmartScreen may warn about an
unknown publisher.

## Build from source

Use the Rust toolchain in `rust-toolchain.toml`. The first build downloads the
[Rune](https://github.com/anomalyco/rune) UI framework from GitHub.

```sh
cargo run --locked --release --manifest-path apps/telltale-gui/Cargo.toml
make gui-check      # format, Clippy, tests
make gui-contract   # tests against the CLI built here
make gui-security   # dependency policy
make gui-package    # archive in target/gui-package
```

On Windows, run `python scripts/package-gui` for the archive.

## Design rules

For changes to the app. `src/ui.rs` has the shared parts and `src/look.rs` the test
that fails a page with a size, space, colour or edge of its own.

- **Type:** 11 for remarks, 12 for code, 13 for most text, 14 for the title of a
  detail, 20 for the one answer on Overview. Medium weight marks names.
- **Space:** only the steps named in `ui.rs`, wider between groups than inside them.
  Words below each other start at one edge.
- **Colour:** grey. Other colours are for severities, for failures (`danger`), and for
  what is incomplete or exposed (`warning`), and always stand with a word.
- **Parts:** flat, without gradients. A card (`ui::section`) is for settings and
  choices, never inside another card. Facts are `ui::facts`, findings and agents
  `ui::listed`. At most one `ui::primary` button in a view.
- **Words:** say it once. The line below a label adds what the label cannot say. A
  button is a verb, with an ellipsis if it asks for more.
- **Security:** never shorten away a severity, a failure, an incomplete scan, or
  whether a call was stopped or only recorded. What is missing comes before what is
  fine, and what the app does not know it says.

## Platforms

| Platform | State |
| --- | --- |
| Linux x86_64 | CI builds, tests and packages it, and draws a frame without a display. |
| Windows x86_64 | CI builds, tests and packages it. Tried on a desktop, except the file dialogs. |
| macOS (Apple silicon) | CI does the same on `main` only. Tried on a desktop with scripted input, except the file dialogs. |

- A Linux archive needs the glibc of the system that built it, or newer. CI
  builds on GitHub's `ubuntu-latest`. It also needs
  `libxkbcommon` and `libwayland-client` to open a window, and a desktop portal
  such as `xdg-desktop-portal-gtk` for file dialogs. Without a Vulkan driver the
  app draws on the CPU.
- There is no installer, updater, signature or notarization.
- Shutting down Windows does not wait for a question about unsaved changes. On
  macOS such a question stops the logout.
