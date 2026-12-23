"""scripts/verify-linux-runtime with synthetic `readelf` output, and
scripts/build-linux-release with stub tools."""

import runpy
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
check = runpy.run_path(str(SCRIPTS / "verify-linux-runtime"))["check"]

X86 = "  Machine:                           Advanced Micro Devices X86-64\n"
ARM = "  Machine:                           AArch64\n"
DYNAMIC_SEGMENTS = "  PHDR           0x000040\n  INTERP         0x000350 0x350\n"
STATIC_SEGMENTS = "  LOAD           0x000000\n  DYNAMIC        0x1e0000\n"
LIBC = " 0x0000000000000001 (NEEDED)             Shared library: [libc.so.6]\n"


def needs(*versions: str, flags: str = "none") -> str:
    return "".join(
        f"  0x0010:   Name: {version}  Flags: {flags}  Version: 5\n"
        for version in versions
    )


class Glibc(unittest.TestCase):
    def run_check(
        self,
        versions: str,
        header: str = X86,
        target: str = "x86_64-unknown-linux-gnu",
        segments: str = DYNAMIC_SEGMENTS,
        dynamic: str = LIBC,
    ) -> str:
        return check(target, header, segments, dynamic, versions)

    def test_accepts_up_to_2_28(self) -> None:
        self.assertIn(
            "GLIBC_2.28",
            self.run_check(needs("GLIBC_2.2.5", "GLIBC_2.9", "GLIBC_2.28", "GCC_3.0")),
        )
        self.run_check(needs("GLIBC_2.17"), ARM, "aarch64-unknown-linux-gnu")

    def test_rejects_newer_symbols_even_when_weak(self) -> None:
        for version, flags in (
            ("GLIBC_2.29", "none"),
            ("GLIBC_2.39", "WEAK"),
            ("GLIBC_2.28.1", "none"),
        ):
            with (
                self.subTest(version),
                self.assertRaisesRegex(SystemExit, f"needs {version}; the limit"),
            ):
                self.run_check(needs("GLIBC_2.17") + needs(version, flags=flags))

    def test_rejects_what_it_cannot_judge(self) -> None:
        for name, options, message in (
            ("no versions", {"versions": needs("GCC_3.0")}, "no GLIBC symbol versions"),
            (
                "private symbol",
                {"versions": needs("GLIBC_PRIVATE")},
                "unexpected symbol version",
            ),
            (
                "wrong machine",
                {"versions": needs("GLIBC_2.17"), "header": ARM},
                "not built for x86_64",
            ),
            (
                "static",
                {"versions": "", "segments": STATIC_SEGMENTS, "dynamic": ""},
                "not dynamically linked",
            ),
            (
                "target",
                {"versions": "", "target": "x86_64-apple-darwin"},
                "unsupported target",
            ),
        ):
            with self.subTest(name), self.assertRaisesRegex(SystemExit, message):
                self.run_check(**options)


class Musl(unittest.TestCase):
    TARGET = "x86_64-unknown-linux-musl"

    def test_accepts_static(self) -> None:
        self.assertEqual(check(self.TARGET, X86, STATIC_SEGMENTS, "", ""), "static")

    def test_rejects_interpreter_or_library(self) -> None:
        for segments, dynamic in ((DYNAMIC_SEGMENTS, ""), (STATIC_SEGMENTS, LIBC)):
            with (
                self.subTest(segments=segments),
                self.assertRaisesRegex(SystemExit, "not static"),
            ):
                check(self.TARGET, X86, segments, dynamic, "")


class BuildScript(unittest.TestCase):
    """Runs the script in a scratch checkout; the stubs record their calls."""

    def run_script(
        self, *args: str, linked: bool
    ) -> tuple[subprocess.CompletedProcess, str]:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary, "checkout")
            (root / "scripts").mkdir(parents=True)
            shutil.copy(SCRIPTS / "build-linux-release", root / "scripts")
            shutil.copy(SCRIPTS.parent / "rust-toolchain.toml", root)
            if linked:
                (root / ".git").write_text("gitdir: /elsewhere/.git/worktrees/linked\n")
            else:
                (root / ".git").mkdir()
            (root / "telltale").write_text("synthetic binary")
            calls = Path(temporary, "calls")
            calls.touch()
            tools = Path(temporary, "bin")
            tools.mkdir()
            for name in ("docker", "git", "rustup", "cargo"):
                tool = tools / name
                tool.write_text(
                    f'#!/bin/sh\necho "{name} $*" >> "{calls}"\necho synthetic\n'
                )
                tool.chmod(0o755)
            result = subprocess.run(
                ["/bin/sh", "scripts/build-linux-release", *args],
                cwd=root,
                capture_output=True,
                text=True,
                env={"HOME": temporary, "PATH": f"{tools}:/usr/bin:/bin"},
            )
            return result, calls.read_text()

    def test_build_refuses_a_linked_worktree_before_fetching(self) -> None:
        result, calls = self.run_script("x86_64-unknown-linux-gnu", linked=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn("Build from a normal clone", result.stderr)
        self.assertEqual(calls, "")

        result, calls = self.run_script("x86_64-unknown-linux-gnu", linked=False)
        self.assertNotIn("Build from a normal clone", result.stderr)
        self.assertIn("rustup toolchain install", calls)

    def test_smoke_has_no_network_and_only_read_only_mounts(self) -> None:
        for linked in (False, True):
            result, calls = self.run_script(
                "--smoke", "x86_64-unknown-linux-musl", "telltale", linked=linked
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            run = calls[calls.index("docker run") :]
            self.assertIn("--network none", run)
            self.assertIn("--cap-drop ALL", run)
            mounts = [part.split()[0] for part in run.split(" -v ")[1:]]
            self.assertEqual(len(mounts), 2, mounts)
            self.assertTrue(mounts[0].endswith("/checkout:/src:ro"), mounts)
            self.assertTrue(
                mounts[1].endswith("/checkout/telltale:/smoke/telltale:ro"), mounts
            )
            self.assertNotIn("rustup", calls)
            self.assertNotIn("cargo ", calls)

    def test_rejects_bad_arguments(self) -> None:
        for args in (
            (),
            ("--smoke", "x86_64-unknown-linux-gnu"),
            ("--smoke", "x86_64-unknown-linux-gnu", "absent"),
            ("x86_64-unknown-linux-gnu", "extra"),
            ("riscv64gc-unknown-linux-gnu",),
        ):
            with self.subTest(args):
                result, calls = self.run_script(*args, linked=False)
                self.assertEqual((result.returncode, calls), (2, ""))


if __name__ == "__main__":
    unittest.main()
