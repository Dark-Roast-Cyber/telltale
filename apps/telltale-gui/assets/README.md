# App icon

`icon.svg` is the source. The PNG files are generated from it; Inkscape 1.4.4
writes the same bytes every time:

```sh
for size in 128 256 512; do inkscape icon.svg -w $size -h $size -o icon-$size.png; done
```

`scripts/package-gui` builds the macOS `.icns` from the PNG files.
