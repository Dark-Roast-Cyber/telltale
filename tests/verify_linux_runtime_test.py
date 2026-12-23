"""Synthetic `readelf` output for scripts/verify-linux-runtime."""

import runpy
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/verify-linux-runtime"
check = runpy.run_path(str(SCRIPT))["check"]

X86 = "  Machine:                           Advanced Micro Devices X86-64\n"
ARM = "  Machine:                           AArch64\n"
DYNAMIC_SEGMENTS = "  PHDR           0x000040\n  INTERP         0x000350 0x350\n"
STATIC_SEGMENTS = "  LOAD           0x000000\n  DYNAMIC        0x1e0000\n"
LIBC = " 0x0000000000000001 (NEEDED)             Shared library: [libc.so.6]\n"


def needs(*versions: str, flags: str = "none") -> str:
    return "".join(
        f"  0x0010:   Name: {version}  Flags: {flags}  Version: 5\n" for version in versions
    )


class Glibc(unittest.TestCase):
    def run_check(self, versions: str, header: str = X86, target: str = "x86_64-unknown-linux-gnu",
                  segments: str = DYNAMIC_SEGMENTS, dynamic: str = LIBC) -> str:
        return check(target, header, segments, dynamic, versions)

    def test_accepts_up_to_2_28(self) -> None:
        self.assertIn("GLIBC_2.28", self.run_check(needs("GLIBC_2.2.5", "GLIBC_2.9", "GLIBC_2.28", "GCC_3.0")))
        self.run_check(needs("GLIBC_2.17"), ARM, "aarch64-unknown-linux-gnu")

    def test_rejects_newer_symbols_even_when_weak(self) -> None:
        for version, flags in (("GLIBC_2.29", "none"), ("GLIBC_2.39", "WEAK"), ("GLIBC_2.28.1", "none")):
            with self.subTest(version), self.assertRaisesRegex(SystemExit, f"needs {version}; the limit"):
                self.run_check(needs("GLIBC_2.17") + needs(version, flags=flags))

    def test_rejects_what_it_cannot_judge(self) -> None:
        for name, options, message in (
            ("no versions", {"versions": needs("GCC_3.0")}, "no GLIBC symbol versions"),
            ("private symbol", {"versions": needs("GLIBC_PRIVATE")}, "unexpected symbol version"),
            ("wrong machine", {"versions": needs("GLIBC_2.17"), "header": ARM}, "not built for x86_64"),
            ("static", {"versions": "", "segments": STATIC_SEGMENTS, "dynamic": ""}, "not dynamically linked"),
            ("target", {"versions": "", "target": "x86_64-apple-darwin"}, "unsupported target"),
        ):
            with self.subTest(name), self.assertRaisesRegex(SystemExit, message):
                self.run_check(**options)


class Musl(unittest.TestCase):
    TARGET = "x86_64-unknown-linux-musl"

    def test_accepts_static(self) -> None:
        self.assertEqual(check(self.TARGET, X86, STATIC_SEGMENTS, "", ""), "static")

    def test_rejects_interpreter_or_library(self) -> None:
        for segments, dynamic in ((DYNAMIC_SEGMENTS, ""), (STATIC_SEGMENTS, LIBC)):
            with self.subTest(segments=segments), self.assertRaisesRegex(SystemExit, "not static"):
                check(self.TARGET, X86, segments, dynamic, "")


if __name__ == "__main__":
    unittest.main()
