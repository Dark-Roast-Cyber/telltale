# Desktop app

`telltale-gui` is an optional window onto the [`telltale` CLI](install.md). It is
an alpha: expect missing pieces and changes without notice. The CLI does not
need it, and it is not part of a Telltale release.

It runs the `telltale` program beside it, or else the one on your `PATH`.
Archives include a CLI built from the same commit.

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

## Platforms

| Platform | State |
| --- | --- |
| Linux x86_64 | CI builds, tests and packages it, and draws a frame without a display. |
| Windows x86_64 | CI builds, tests and packages it. Not yet tried on a desktop. |
| macOS (Apple silicon) | CI does the same on `main` only. Not yet tried on a desktop. |

- A Linux archive needs the glibc of the system that built it, or newer. CI
  builds on GitHub's `ubuntu-latest`. It also needs
  `libxkbcommon` and `libwayland-client` to open a window. Without a Vulkan
  driver the app draws on the CPU.
- There is no installer, updater, signature or notarization.
